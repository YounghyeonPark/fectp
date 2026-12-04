//! ML-KEM-768, as version 2's full handshake uses it.
//!
//! Everything secret here lives as a 64-byte seed. The decapsulation key it
//! expands to is 2,400 bytes and is rebuilt when needed and dropped straight
//! after, so an initiator waiting for message 2 holds 64 bytes rather than
//! 2,400. The rebuild costs one key generation, which is cheap beside the
//! round trip it happens across.
//!
//! The library is RustCrypto's `ml-kem`, driven through its deterministic
//! entry points: key generation from the 64-byte seed above, and
//! encapsulation from 32 bytes drawn here, both from the generator the caller
//! passed. That was first a bridge between `rand_core` 0.6, which FECTP used,
//! and the 0.10 `ml-kem` is written against; since 0.5.0 both are 0.10, and
//! what keeps it deterministic is the seed — it is what lets an initiator
//! hold 64 bytes rather than 2,400. `docs/SPEC-v2.md` section 5 has the
//! comparison that chose the library.

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use rand_core::CryptoRng;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::noise::{hash, Hash, PSK_LEN};

/// Length of an ML-KEM-768 encapsulation key.
pub const KEM_EK_LEN: usize = 1184;

/// Length of an ML-KEM-768 ciphertext.
pub const KEM_CT_LEN: usize = 1088;

/// Length of the seed a key pair is generated from: FIPS 203's `d || z`.
pub const KEM_SEED_LEN: usize = 64;

/// Domain separator for the commitment message 1 makes to the `KemKey`.
const COMMIT_LABEL: &[u8] = b"fectp/2 kem key";

/// Domain separator for turning the ML-KEM result into the `psk2` key.
const PSK_LABEL: &[u8] = b"fectp/2 kem";

/// The commitment `HandshakeInit` carries to the encapsulation key that
/// follows it.
///
/// A hash of a public key, so nothing secret: what it buys is that the
/// `KemKey` frame, which carries no tag, can be checked against a value that
/// arrived authenticated.
pub fn commitment(ek: &[u8]) -> Hash {
    hash(&[COMMIT_LABEL, ek])
}

/// The `psk2` key: the ML-KEM shared secret with the ciphertext bound in.
fn psk(shared: &[u8], ct: &[u8]) -> [u8; PSK_LEN] {
    hash(&[PSK_LABEL, shared, ct])
}

/// An initiator's ephemeral ML-KEM key pair, held as the seed it comes from.
pub(crate) struct KemSeed(Zeroizing<[u8; KEM_SEED_LEN]>);

impl KemSeed {
    /// Draws a fresh seed. One per handshake; a retransmission reuses it.
    pub(crate) fn generate<R: CryptoRng>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
        rng.fill_bytes(&mut seed[..]);
        Self(seed)
    }

    fn decapsulation_key(&self) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::from_seed(Array(*self.0))
    }

    /// Writes the encapsulation key into `out`, which must be exactly
    /// [`KEM_EK_LEN`] bytes, and returns its commitment.
    pub(crate) fn write_encapsulation_key(&self, out: &mut [u8]) -> Result<Hash> {
        if out.len() != KEM_EK_LEN {
            return Err(Error::BufferTooSmall);
        }
        let ek = self.decapsulation_key().encapsulation_key().to_bytes();
        out.copy_from_slice(&ek);
        Ok(commitment(out))
    }

    /// The commitment to this key pair's encapsulation key.
    pub(crate) fn commitment(&self) -> Hash {
        let ek = self.decapsulation_key().encapsulation_key().to_bytes();
        commitment(&ek)
    }

    /// Recovers the `psk2` key from the responder's ciphertext.
    ///
    /// Never fails on a well-sized ciphertext: ML-KEM's implicit rejection
    /// turns an altered one into an unrelated key, and the message-2 tag is
    /// what then refuses it.
    pub(crate) fn decapsulate(&self, ct: &[u8]) -> Result<[u8; PSK_LEN]> {
        let ciphertext = Array::try_from(ct).map_err(|_| Error::MessageTooShort)?;
        let mut shared = self.decapsulation_key().decapsulate(&ciphertext);
        let key = psk(&shared, ct);
        shared.zeroize();
        Ok(key)
    }
}

/// The responder's half: checks `ek`, encapsulates to it into `ct_out`, and
/// returns the `psk2` key.
///
/// `ek` failing FIPS 203's encapsulation-key check is
/// [`Error::BadHeader`]: the initiator committed to a malformed key, and no
/// handshake can come of it.
pub(crate) fn encapsulate<R: CryptoRng>(
    rng: &mut R,
    ek: &[u8],
    ct_out: &mut [u8],
) -> Result<[u8; PSK_LEN]> {
    if ct_out.len() != KEM_CT_LEN {
        return Err(Error::BufferTooSmall);
    }
    let bytes = Array::try_from(ek).map_err(|_| Error::MessageTooShort)?;
    let key = EncapsulationKey::<MlKem768>::new(&bytes).map_err(|_| Error::BadHeader)?;

    let mut m = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut m[..]);
    let (ct, mut shared) = key.encapsulate_deterministic(&Array(*m));
    ct_out.copy_from_slice(&ct);
    let psk = psk(&shared, ct_out);
    shared.zeroize();
    Ok(psk)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(u64);

    impl rand_core::TryRng for Counter {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }
        fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            Ok(self.0)
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
            for b in dest {
                *b = self.try_next_u64()? as u8;
            }
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Counter {}

    #[test]
    fn both_sides_reach_the_same_key() {
        let mut rng = Counter(1);
        let seed = KemSeed::generate(&mut rng);
        let mut ek = [0u8; KEM_EK_LEN];
        let commit = seed.write_encapsulation_key(&mut ek).expect("ek");
        assert_eq!(commit, seed.commitment());

        let mut ct = [0u8; KEM_CT_LEN];
        let responder = encapsulate(&mut rng, &ek, &mut ct).expect("encapsulate");
        assert_eq!(seed.decapsulate(&ct).expect("decapsulate"), responder);
    }

    #[test]
    fn an_altered_ciphertext_yields_a_different_key() {
        let mut rng = Counter(2);
        let seed = KemSeed::generate(&mut rng);
        let mut ek = [0u8; KEM_EK_LEN];
        seed.write_encapsulation_key(&mut ek).expect("ek");
        let mut ct = [0u8; KEM_CT_LEN];
        let responder = encapsulate(&mut rng, &ek, &mut ct).expect("encapsulate");
        ct[100] ^= 1;
        assert_ne!(seed.decapsulate(&ct).expect("decapsulate"), responder);
    }

    #[test]
    fn a_key_failing_the_modulus_check_is_refused() {
        // Every coefficient of t-hat is 12 bits; 0xFFF is above q = 3329.
        let ek = [0xFFu8; KEM_EK_LEN];
        let mut ct = [0u8; KEM_CT_LEN];
        assert_eq!(
            encapsulate(&mut Counter(3), &ek, &mut ct),
            Err(Error::BadHeader)
        );
    }
}
