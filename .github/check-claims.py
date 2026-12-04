#!/usr/bin/env python3
"""Checks the lists that say what this protocol does not do.

Twice now a feature has been built and left in a list of things that are not
built. Congestion control stayed in one for three commits after it was written
(DECISIONS D30 records that); address migration did the same, and both were
still there weeks later, in the crate-level documentation that is the first
paragraph on docs.rs. Nothing catches a sentence — `doc_snippets.rs` compiles
code blocks, `api_reference.rs` pins constants, `check-links.py` follows links.
None of them reads prose.

This reads the four standing lists and looks for two things:

  1. A claim that something is absent, where README's "Working" list says it is
     present. Two curated lists contradicting each other is the failure that
     actually happened, and it needs no cleverness to see.

  2. A claim that something is absent, where the crate's public API carries a
     name for it. Fuzzier, so every match must either be fixed or written into
     ALLOWED below with a reason — silencing it costs a sentence, which is the
     point.

It also checks the counted claims in COUNTED below -- sentences stating how
many of something the source has. Those go stale in the other direction:
nothing is built or removed, the number just drifts. One had, from twelve to
eight, and read as true for as long as nobody counted.

It also holds SECURITY.md's "what is already known" list against
THREAT-MODEL.md's known weaknesses. That list exists so a reporter does not
spend a day on something understood, and a weakness missing from it wastes
exactly the time it was written to save. Anything deliberately left out goes in
NOT_FOR_REPORTERS with a reason, the same bargain ALLOWED makes.

What it cannot see: a document contradicting itself in prose. SPEC said
"address migration is not supported in version 1" in section 3.3 while
specifying it in 5.8, and no keyword check finds that. It takes a reader.

Output is deliberately ASCII: this runs on a Windows console too, where a
section sign comes out as a replacement character and makes the report look
like the bug.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Words that carry no signal, so a match on one means nothing.
NOISE = {
    "a", "an", "and", "are", "at", "be", "by", "for", "from", "in", "is", "it",
    "its", "no", "not", "of", "on", "one", "or", "own", "per", "that", "the",
    "there", "this", "to", "with", "within", "yet",
    # Common enough in this codebase's names to match anything.
    "data", "frame", "key", "max", "message", "min", "peer", "send", "set",
    "session", "size", "time",
}

# Absent-claims whose words appear in a public name for an unrelated reason.
# Each entry is a claim phrase and why the match is not a contradiction.
ALLOWED = {
    "post-quantum authentication":
        "`post` and `quantum` match PostQuantum and connect_post_quantum, "
        "which protect session keys against a recording (D90); what is absent "
        "is post-quantum identities.",
    "when and what to probe":
        "`probe` matches CAP_PMTU_PROBE, the capability for the probe frame "
        "that SPEC 5.8.7 does specify; what section 10 leaves open is the "
        "schedule, which has no name of its own to collide with.",
    "a relay of version 0.3.1 does not follow a move":
        "`relay` matches RELAY_REFRESH and the relay constants, which are the "
        "following that does exist; what is absent is following on a port "
        "that saw its token in the clear.",
    "on windows, fragmentation is invisible to the frame-size search":
        "`fragmentation` matches forbid_fragmentation, which sets the "
        "don't-fragment bit on Linux, Android and Apple platforms; what is "
        "absent is the same on Windows.",
    "finding peers who share no secret":
        "`peers` and `secret` match the group items (PeerDiscovered, "
        "GroupSecretTooShort), which find peers who do share one; what is "
        "absent is finding a stranger's key with nothing in common.",
    "ordering":
        "`order` matches nothing built; reordering *tolerance* is a different "
        "property and is in the Working list under its own name.",
    "ordered delivery":
        "As above: delivery is deliberately unordered (D12), and reorder "
        "tolerance is the separate thing that exists.",
    "delayed acknowledgement":
        "`acknowledgement` matches the Ack frame type and acknowledgement "
        "block, which are the per-message acknowledgements; what is absent is "
        "a batching algorithm over them.",
    "counter exhaustion ends a session":
        "Describes a bound that exists on purpose rather than a missing "
        "feature; the row is in the gaps table to record the consequence.",
    "a peer timeout needs keep-alives to mean anything":
        "Describes how two built features relate, not something absent.",
    "pre-shared-key mode misuse":
        "Names a mode that exists; the gap is that a protocol cannot enforce "
        "judgement about when to use it.",
    "address migration for a `connection`":
        "An Endpoint migrates and a Connection does not; the names matched are "
        "the Endpoint half, which is the half that exists.",
    "a reply that depends on the request":
        "`reply` matches set_handshake_reply, which is the fixed reply that "
        "exists; what is absent is a per-peer one.",
    "tail latency under load":
        "`latency` and `load` match nothing built; the row records a measured "
        "cost of the single poll loop, not a missing feature.",
    "no dead-peer detection":
        "Superseded row wording; peer timeouts exist (D51) and the gaps table "
        "now says so under a different name.",
    "resumption after a long sleep":
        "Resumption exists; the gap is that a ticket outlives a device's sleep "
        "only if its lifetime is raised.",
    "a stranger's handshake from a new address":
        "`handshake` and `address` match what exists; the row records residual "
        "cost, not an absent feature.",
    "keys must be in process memory":
        "`keys` matches the key types that exist; the row is about there being "
        "no secure element, which is named separately.",
    "cross-message prediction":
        "`prediction` matches nothing; `message` is filtered as noise but the "
        "row is listed here so the reason is on record.",
    "close semantics":
        "`Close` is a frame type that is assigned, which is what SPEC 10 says. "
        "What is undefined is its payload and state machine, and there is no "
        "close() anywhere to contradict that.",
    "bit-packed deltas":
        "`delta` matches the delta transform that exists; what was measured and "
        "declined (D45) is the bit-packed variant of it.",
}


# Known weaknesses that SECURITY.md deliberately does not repeat, and why.
#
# SECURITY.md tells a reporter what is already known so they do not spend a day
# on it. A weakness missing from that list wastes exactly the time the list
# exists to save, so every one in THREAT-MODEL.md is either there or here.
NOT_FOR_REPORTERS = {
    "the c abi is the one place without `#![forbid(unsafe_code)]`":
        "SECURITY.md carries this under 'what is checked mechanically', where "
        "it belongs: it is a statement about how the code is verified rather "
        "than a weakness someone could report.",
    "abandonment reporting is not observable on the wire":
        "Not an attack. It is a place the usual defences cannot reach, which "
        "matters to an implementer and not to someone looking for a way in.",
}


def path_dependency_versions() -> list[str]:
    """Path dependencies whose `version` has drifted from the workspace's.

    `fectp-core = { path = "..." }` builds in a workspace and is refused on
    publish — "all dependencies must have a version requirement specified" — so
    both are written, and the version half has to be bumped by hand every
    release. RELEASING.md said so and said nothing checked it. Missing the bump
    publishes a crate that depends on the *previous* core, which resolves,
    compiles, and is wrong.
    """
    root = re.search(r'^version = "([^"]+)"', read("Cargo.toml"), re.M)
    if not root:
        sys.exit("Cargo.toml: could not find the workspace version")
    want = root.group(1)

    problems = []
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        text = manifest.read_text(encoding="utf-8")
        for dep, version in re.findall(
            r'^(\w[\w-]*) = \{[^}]*path = "[^"]*"[^}]*version = "([^"]+)"', text, re.M
        ):
            if version != want:
                where = manifest.relative_to(ROOT).as_posix()
                problems.append(
                    f"{where}: `{dep}` is pinned at {version} and the workspace "
                    f"is {want}. A release that ships this depends on the "
                    f"previous version of its own core, which resolves and is "
                    f"wrong."
                )

    # The npm package states its version in its manifest, where nothing reads
    # the workspace's. The Python package reads it from Cargo.toml at build
    # time and so cannot drift; this one can, and did: it said 0.1.0 through
    # two crate releases while nothing was published.
    npm = json.loads(read("bindings/typescript/package.json"))
    if npm.get("version") != want:
        problems.append(
            f"bindings/typescript/package.json: version {npm.get('version')} and "
            f"the workspace is {want}. The npm package would carry a library "
            f"built from one version under the number of another."
        )
    return problems


def threat_model_weaknesses() -> list[str]:
    """The `###` headings under THREAT-MODEL.md's Known weaknesses."""
    text = read("docs/THREAT-MODEL.md")
    section = re.search(r"^## Known weaknesses\n(.*?)(?=^## )", text, re.S | re.M)
    if not section:
        sys.exit("docs/THREAT-MODEL.md: could not find the Known weaknesses section")
    return re.findall(r"^### (.+)$", section.group(1), re.M)


def security_md_known() -> list[str]:
    """The bullets under SECURITY.md's 'What is already known'."""
    text = read("SECURITY.md")
    section = re.search(
        r"^## What is already known\n(.*?)(?=^## )", text, re.S | re.M
    )
    if not section:
        sys.exit("SECURITY.md: could not find the 'What is already known' section")
    # Bullets wrap, so join continuation lines onto the one that starts them.
    bullets: list[str] = []
    for line in section.group(1).splitlines():
        if line.startswith("- "):
            bullets.append(line[2:].strip())
        elif bullets and line.startswith("  "):
            bullets[-1] += " " + line.strip()
    return bullets


def weaknesses_reach_reporters() -> list[str]:
    """Each known weakness is in SECURITY.md's list, or excused above."""
    told = [words(b) for b in security_md_known()]
    problems = []
    for heading in threat_model_weaknesses():
        if heading.lower().strip(" .") in NOT_FOR_REPORTERS:
            continue
        mine = words(heading)
        if not any(len(mine & theirs) >= 2 for theirs in told):
            problems.append(
                f'SECURITY.md: THREAT-MODEL.md knows about "{heading}" and the '
                f"'What is already known' list does not say so. A reporter "
                f"reads that list to avoid spending a day on something already "
                f"understood. Add it, or add it to NOT_FOR_REPORTERS in this "
                f"script with a reason."
            )
    return problems


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def words(phrase: str) -> set[str]:
    """The significant words of a claim, lowercased."""
    return {w for w in re.split(r"[^a-z0-9]+", phrase.lower()) if w and w not in NOISE}


def comma_list(text: str) -> list[str]:
    """Splits a prose list like "a, b and c, d" into its items."""
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # drop link targets
    return [item.strip(" .*_`") for item in text.split(",") if item.strip(" .*_`")]


def readme_lists() -> tuple[list[str], list[str]]:
    text = read("README.md")
    working = re.search(r"\*\*Working:\*\*(.+?)\n\n", text, re.S)
    absent = re.search(r"\*\*Not built:\*\*(.+?)\n\n", text, re.S)
    if not working or not absent:
        sys.exit("README.md: could not find the Working and Not built lists")
    return comma_list(working.group(1)), comma_list(absent.group(1))


def spec_not_specified() -> list[str]:
    text = read("docs/SPEC.md")
    section = re.search(r"^## 10\..+?\n(.*?)(?=\n## )", text, re.S | re.M)
    if not section:
        sys.exit("docs/SPEC.md: could not find section 10")
    return re.findall(r"^- \*\*(.+?)\.?\*\*", section.group(1), re.M)


def decisions_gaps() -> list[str]:
    text = read("docs/DECISIONS.md")
    section = re.search(
        r"These are unimplemented, not overlooked\.\n\n(.*?)\n\n", text, re.S
    )
    if not section:
        sys.exit("docs/DECISIONS.md: could not find the gaps table")
    return re.findall(r"^\| \*\*(.+?)\*\* \|", section.group(1), re.M)


def split_name(name: str) -> set[str]:
    """The words of an identifier, in the two conventions Rust uses.

    Splitting before every capital shreds a SCREAMING_SNAKE constant into its
    letters: CODEC_I16_DELTA became {c, o, d, e, i16, d, e, l, t, a}. That put
    almost the whole alphabet into the set of public API words, so any claim
    containing a one-letter word -- "does not cross the C ABI" -- was reported
    as naming something the API provides. Split on a lowercase-to-uppercase
    boundary instead, which is where a camelCase word actually ends, and on the
    underscores the other convention already supplies.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", spaced)
    # A single letter can only be noise: it matches by accident or not at all.
    return {p.lower() for p in re.split(r"[^A-Za-z0-9]+", spaced) if len(p) > 1}


def public_names() -> set[str]:
    """Words appearing in the crates' public item names."""
    found: set[str] = set()
    pattern = re.compile(
        r"^\s*pub(?:\([^)]*\))?\s+(?:fn|const|static|struct|enum|type|trait)\s+(\w+)",
        re.M,
    )
    for source in (ROOT / "crates").rglob("*.rs"):
        # Anywhere under a tests directory, not only directly in it: a helper
        # module in tests/common is a test's, and its `pub` is for the test
        # binaries beside it. Checking only the parent directory let
        # tests/common/nat.rs make "nat" a word of the public API.
        if "target" in source.parts or "tests" in source.parts:
            continue
        text = source.read_text(encoding="utf-8")
        for name in pattern.findall(text):
            found.update(split_name(name))
        # Enum variants of public enums, which carry the feature names.
        for block in re.findall(r"pub enum \w+ \{(.*?)\n\}", text, re.S):
            for variant in re.findall(r"^\s*(\w+)\s*[,{(]", block, re.M):
                found.update(split_name(variant))
    return found


# Numbers stated in prose, with how to count the thing each one claims.
#
# Only for counts a reader would take as current. A number in a decision record
# is a measurement from the day it was written and is not checked here.
WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
}


def as_number(word: str) -> int:
    """A count written either as a word or in digits.

    The first COUNTED entry spelled its numbers out and the second did not,
    which this did not handle — it reported "says 34 ... the source has 34" as a
    disagreement. A guard whose failure message contradicts itself is worse than
    no guard, because it teaches the reader to disbelieve the next one.
    """
    if word.isdigit():
        return int(word)
    return WORDS.get(word.lower(), -1)


def outside_tests(text: str) -> str:
    """The source with `#[cfg(test)]` items removed, by brace matching."""
    out, i = [], 0
    while (at := text.find("#[cfg(test)]", i)) != -1:
        out.append(text[i:at])
        brace = text.find("{", at)
        if brace == -1:
            break
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        i = j + 1
    out.append(text[i:])
    return "".join(out)


def ffi_lines() -> int:
    """Lines in the one file that carries this project's `unsafe`."""
    return len((ROOT / "crates" / "ffi" / "src" / "lib.rs").read_text(encoding="utf-8").splitlines())


def ffi_unsafe_blocks() -> int:
    """`unsafe {` blocks in it.

    Counted as blocks rather than by grepping for the word: the first attempt
    at this number was 48, which is what `grep -c unsafe` returns and includes
    four lines of prose and a lint attribute.
    """
    return (ROOT / "crates" / "ffi" / "src" / "lib.rs").read_text(encoding="utf-8").count("unsafe {")


def workspace_tests() -> int:
    """Tests `cargo test --workspace` runs.

    Counted by running them, which is slower than the rest of this file and is
    the only honest way: the number is the sum of what each binary reports, and
    nothing static predicts it. README has carried three different values for
    this, each correct when written.
    """
    import re
    import subprocess

    done = subprocess.run(
        ["cargo", "test", "--workspace"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    # A run that did not finish reports a partial sum, and comparing that to the
    # document says the document is wrong when it is not. This guard has already
    # done that once, reporting 87 against a true 344 because the run was cut
    # short. Raise instead, so the failure names itself.
    if done.returncode != 0:
        raise RuntimeError(
            "`cargo test --workspace` did not succeed, so the count cannot be "
            "taken and nothing can be said about what README claims. Fix the "
            "tests first. Tail of the run:\n" + done.stdout[-2000:]
        )
    return sum(int(n) for n in re.findall(r"^test result: ok\. (\d+) passed", done.stdout, re.M))


def expect_sites(crate: str) -> int:
    """`.expect(` in a crate's own source, not counting its tests."""
    total = 0
    for source in sorted((ROOT / "crates" / crate / "src").rglob("*.rs")):
        total += outside_tests(source.read_text(encoding="utf-8")).count(".expect(")
    return total


COUNTED = [
    # The one that drifted. A binding turns any of these into the host
    # interpreter dying, so the number is the argument for `catch_unwind` at
    # every entry point, and it is worth keeping true.
    # The count README states, which has been wrong twice.
    (
        "README.md",
        r"`cargo test --workspace` runs ([0-9]+) of them",
        lambda: (workspace_tests(),),
        "tests run by `cargo test --workspace`",
    ),
    # The C ABI's size, which two documents state and which went stale within a
    # day of being written: the Miri commit added five lines to the file whose
    # length the same sentence cites.
    (
        "docs/OTHER-LANGUAGES.md",
        "it is ([0-9]+) lines with ([0-9]+) `unsafe` blocks",
        lambda: (ffi_lines(), ffi_unsafe_blocks()),
        "lines and `unsafe` blocks in crates/ffi/src/lib.rs",
    ),
    (
        "docs/OTHER-LANGUAGES.md",
        "`fectp` has ([a-z]+) `expect` sites outside its tests, "
        "and `fectp-core` ([a-z]+)",
        lambda: (expect_sites("fectp"), expect_sites("fectp-core")),
        "`expect` sites outside tests, in (fectp, fectp-core)",
    ),
]


def counted_claims() -> list[str]:
    """Each COUNTED sentence, against what the source actually has."""
    problems = []
    for where, pattern, count, what in COUNTED:
        match = re.search(pattern, (ROOT / where).read_text(encoding="utf-8"))
        if not match:
            problems.append(
                f"{where}: the sentence stating {what} is gone or reworded, so "
                f"nothing is checking it. Fix the pattern in COUNTED, or drop "
                f"the entry -- an unchecked count is how this one drifted."
            )
            continue
        claimed = tuple(as_number(g) for g in match.groups())
        try:
            actual = count()
        except RuntimeError as why:
            problems.append(f"{where}: cannot check {what} -- {why}")
            continue
        if claimed != actual:
            problems.append(
                f"{where}: says {', '.join(match.groups())} {what}; the source "
                f"has {', '.join(str(n) for n in actual)}."
            )
    return problems


def main() -> int:
    working, readme_absent = readme_lists()
    claims = (
        [("README.md, \"Not built\"", c) for c in readme_absent]
        + [("docs/SPEC.md section 10", c) for c in spec_not_specified()]
        + [("docs/DECISIONS.md, known gaps", c) for c in decisions_gaps()]
    )

    working_words = [(w, words(w)) for w in working]
    names = public_names()
    problems: list[str] = []

    for where, claim in claims:
        claim_words = words(claim)
        if not claim_words:
            continue
        # An allowed claim is allowed against both checks: the reason written
        # beside it explains the words, whichever list they collide with.
        if claim.lower() in ALLOWED:
            continue

        # 1. Two curated lists disagreeing.
        for built, built_words in working_words:
            shared = claim_words & built_words
            if len(shared) >= 2 or (claim_words and claim_words <= built_words):
                problems.append(
                    f"{where}: \"{claim}\" is listed as absent, but README's "
                    f"Working list has \"{built}\" ({', '.join(sorted(shared))})"
                )

        # 2. A public name for something said to be absent.
        matched = sorted(claim_words & names)
        if matched:
            problems.append(
                f"{where}: \"{claim}\" is listed as absent, but the public API "
                f"has {', '.join(matched)} in an item name. Fix the list, or "
                f"add the claim to ALLOWED in this script with a reason."
            )

    problems += counted_claims()
    problems += weaknesses_reach_reporters()
    problems += path_dependency_versions()

    if problems:
        print(f"{len(problems)} claim(s) the code disagrees with:\n")
        for problem in problems:
            print(f"  {problem}")
        return 1

    print(
        f"every absent-claim checks out ({len(claims)} across three lists), "
        f"and {len(COUNTED)} counted claim(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
