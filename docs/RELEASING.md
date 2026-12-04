# Releasing

Two crates are publishable, and when they go they have to go in order.
`fectp-bench` and `fectp-footprint` carry `publish = false` and never do.

---

## Published unaudited, on purpose

**No audit is coming.** Not deferred and not being sought — decided against, in
[D74](DECISIONS.md#d74--published-unaudited-with-the-disclosure-moved-to-where-it-is-read),
which reversed [D65](DECISIONS.md#d65--publishable-and-not-published-until-it-has-been-audited).
D65's argument against publishing is still in the record and has not weakened;
the decision went the other way with that argument written beside it.

What replaces the gate is where the disclosure sits. D65 refused because "the
disclosure in a README is read by a fraction of the people who will run it",
which was an argument about placement. So it is now in the two places a reader
meets first:

- the **crate description**, which crates.io shows in search results and at the
  top of the crate page — both end "Not security-audited";
- the **crate-level documentation**, which is the first thing on docs.rs,
  rendered as a warning block.

Keeping those accurate is part of releasing, not decoration. Before each
publish, check that both still say what is true.

A version on crates.io is **permanent**. `0.1.0` cannot be re-uploaded, only
yanked, and yanking does not remove it — a yanked version still resolves for
anyone with it in a lockfile. Publishing also claims the name for good, which
is the one thing here that cannot be undone at all.

---

## What a version number promises

Two version numbers exist here and they are not the same thing. Conflating them
is the mistake this section is for.

**The wire versions are 1 and, since 0.4.0, 2** ([SPEC-v2.md](SPEC-v2.md),
D90), in the high nibble of every frame header, and a receiver MUST reject a
frame whose version it does not implement (SPEC §1.1).
The cipher suite and both handshake patterns are fixed per wire version and are
not negotiated. So two peers interoperate if they implement the same wire
version, whatever crate versions they were built from — and a peer built from
`fectp` 0.1.0 will talk to one built from 0.9.0 as long as they share a wire
version.

**The crate version is `0.x`**, and under Cargo's rules a `0.x` crate may
break its Rust API in any release that changes the minor number. That is what
`0.x` is for, and it has been used once: 0.2.0 broke `Initiator::OVERHEAD`
when the long-term key became a trait (D76). A release that only adds public
items and fixes behaviour changes the patch number — 0.2.1 was that — and the
way to know which it is, is to compare the public items against the previous
release's tag rather than to remember.

The two move independently, in one direction only:

- **A Rust API change does not change the wire.** Most releases will be this.
- **A wire change that a version-1 peer would reject or misread forces a new
  wire version.** The header, both handshake patterns and the cipher suite
  have no room in them (§1.1): D79 found that marking a resent opening frame
  would change the bytes the Noise prologue covers, and so needs version 2. It
  also forces a crate release, but the crate number is the smaller news.
- **An addition a version-1 peer can ignore does not.** The capability block
  has flags and reserved fields a receiver must ignore when it does not know
  them (§4.3), and a codec bit may be used only once the peer has advertised
  it (§6). That is what the `RELIABLE` and `ZSTD` flags are. This list used to
  say there was "no negotiation and no capability bit" at all, which the
  capability block contradicts.
- **A wire version bump is not backwards compatible by construction.** A peer
  that speaks only version 1 and one that speaks only version 2 do not
  interoperate at all; they reject each other's frames. That is why 0.4 ships
  both side by side, answers both by default, and connects in version 2 only
  when asked.

What else is a compatibility surface, stated so it is not discovered:

- **The MSRV is 1.87** (0.3.x: 1.85), declared as `rust-version` and built
  in CI. Raising it is a minor-version change, not a patch.
- **Cargo features are API.** `fectp/compress`, `fectp-core/std` and
  `fectp-core/post-quantum` are all off by default (`fectp` turns the last
  on for itself); removing or renaming any breaks a caller as surely as
  removing a function.
- **`docs/test-vectors.txt` and `docs/test-vectors-v2.txt` are part of the
  wire contract**, not of the crate.
  A release that changed a byte in it without changing the wire version would
  be a bug in the release, and `tests/vectors.rs` is what makes that loud.

## The order

```bash
cargo publish -p fectp-core     # first
cargo publish -p fectp          # then this
```

`fectp` depends on `fectp-core`, so the dependency has to exist on the index
before the dependent can be verified. Until `fectp-core` is actually published,
`cargo publish --dry-run -p fectp` fails with *"no matching package named
`fectp-core` found"* — which is expected and not a fault in the manifest.
`--dry-run -p fectp-core` does work, and is worth running first.

## What was needed to make it publishable

Recorded because each one was a separate failure of `--dry-run`, and none of
them is obvious from the workspace layout.

**A version on the path dependency.** `fectp-core = { path = "..." }` builds
fine in a workspace and is refused on publish: *"all dependencies must have a
version requirement specified when publishing"*. Both are needed — the path is
what this workspace builds against, the version is what a published crate
depends on. **This has to be bumped with the version**, and nothing checks it.

**A README inside each crate.** The `readme` field has to point at a file
within the package directory, so the workspace README at the root cannot serve
— it would not be included. Each crate has its own, and they are the crates.io
front page.

**`all-features = true` for docs.rs.** Both crates have their interesting
feature off by default — `compress` on `fectp`, `std` on `fectp-core` — so
docs.rs would otherwise document them with that API simply absent.

**Keywords and categories**, which are how anyone finds the crate at all.

## The build script is already handled

`crates/fectp/build.rs` extracts the Rust snippets from `README.md`,
`docs/USAGE.md` and `crates/fectp/README.md` so the test suite compiles them.
Two of those are outside the crate directory and none of them is in the
published package. It skips a document it cannot read, so a packaged crate
builds with nothing to check — which is the right answer, because the snippets
were checked before the package was made.

If that skip is ever removed, publishing breaks, and it breaks on docs.rs
rather than locally.

## The Python and npm packages

The bindings are published separately, as `fectp` on PyPI and
`@younghyeonpark/fectp` on npm, and they
are not the crates: each carries the C ABI's shared library, built for the
platform it installs on, and the C ABI is not on crates.io at all. They follow
the workspace version — `setup.py` reads it from `Cargo.toml`, and
`check-claims.py` fails if `package.json` says anything else.

`.github/workflows/bindings.yml` builds them. Every push that touches the C ABI,
the core or the bindings builds the library on Windows, on Linux x64 and arm64
inside the `manylinux_2_28` image for each, and for both macOS architectures
joined with `lipo`;
packs a wheel per platform and one npm package carrying all three; and installs
each on its own platform, outside the checkout, and runs the binding's tests
against what was installed. That last step is the one that matters: a package
that builds and then cannot find its library is the failure packaging produces,
and only an install shows it.

A release can be the bindings' alone. 0.2.2 was: the workspace moved to 0.2.2
so the packages could, and the crates were not republished, because
`fectp-core` and `fectp` had not changed by a line since 0.2.1 — checked with
`git diff --stat v0.2.1 -- crates/fectp-core crates/fectp`, which was empty.
crates.io then simply has no 0.2.2, and the next crate release takes the next
number; Cargo minds a gap in version numbers no more than anyone else does.

The next one was 0.3.0, and the reason it was not 0.2.3 belongs here, since
the rule above would have said patch: the public items only grew. But 0.3.0
also held data sent with a handshake to what fits in 1200 bytes, so a 0-RTT
payload of 1083 to 1200 bytes that had been accepted is refused. No signature
changed, and Cargo compares nothing but signatures — it would take a 0.2.x
release into an existing build on `cargo update` and the call would start
failing. **A change that turns a working call into an error is a minor
release in `0.x`**, whatever the public items say. Comparing them is how to
find the API breaks; it does not find this kind.

Publishing is a tag:

```bash
git tag -a bindings-v0.2.1 -m "..."   # the workspace version
git push origin bindings-v0.2.1
```

and runs only after every install test on that tag has passed. Two things have
to exist first, both on the registries and neither in this repository:

- **PyPI**: a trusted publisher for the project `fectp` — owner
  `YounghyeonPark`, repository `fectp`, workflow `bindings.yml`, environment
  `pypi`. A *pending* publisher works before the project exists. No token is
  stored anywhere.
- **npm**: a trusted publisher on `@younghyeonpark/fectp` — owner
  `YounghyeonPark`, repository `fectp`, workflow `bindings.yml`, environment
  `npm`. No token is stored. npm cannot configure one for a package that does
  not exist yet, so 0.2.1, the first, was published with a short-lived token;
  this workflow no longer reads one, and the token and its `NPM_TOKEN` secret
  are deleted once trusted publishing is in place. The package carries
  provenance, linking it to the run that built it.

  Two things about npm's side, both met publishing 0.2.2. The trusted
  publisher lists the actions it may take, and **publish** has to be ticked:
  without it npm answers `403 OIDC permission denied for this action`, after
  the identity check has already succeeded. And the package uses npm's staged
  publishing — its first version left a `0.0.0-stage` placeholder — so a
  publish the CLI reports as done (`+ @younghyeonpark/fectp@0.2.2`) may not be
  on the registry yet. 0.2.2 appeared only once it was released on npmjs.com.
  Check the registry, not the log: `npm view @younghyeonpark/fectp versions`.

Both are as permanent as crates.io: a version cannot be re-uploaded.

## Afterwards

- Tag the commit, and make the tag match the published version.
- Check docs.rs built both crates. It builds with `--all-features` because the
  manifests now ask it to; if a feature fails to compile there it fails
  silently from the publisher's point of view.
- The version in `Cargo.toml` is `version.workspace = true`, so both crates
  move together. That is deliberate: they are one protocol, and a `fectp` that
  can pair with two different `fectp-core` versions is a support question
  nobody wants.
