# Known issues to fix in the next releases

Found by independent code review (Codex) while building a browser (WASM) receipt checker that must give the same
results as `atl-cli verify`. The checker works around these issues on its side; `atl-core` and `atl-cli` are unchanged.
Revisions reviewed: `atl-core` 0.30.0 (`5d7c6f22`), `atl-cli` 0.11.1 (`19f1ed35`).

## 1. Bitcoin OTS: an intermediate digest can be accepted as the final one

- **Where:** `src/core/ots/timestamp.rs` (`deserialize_step`, operation branch), `src/core/ots/extract.rs`
  (attestation extraction and the root check, `verify_against_block`); used by `atl-cli` `src/verify/online.rs`
  (online decision and the `Valid` branch).
- **What:** the traversal keeps only 32-byte step outputs. If the proof inserts an extra operation before the Bitcoin
  attestation whose output is not 32 bytes (for example 33 bytes), that output is dropped, and the block header's
  Merkle root is compared with the previous, intermediate 32-byte digest. A chain whose real final value does not match
  the block can then be reported `Valid`, and the receipt `VALID` online.
- **Status:** reproduced 28.11.2026 with the pinned `atl-cli` 0.11.1 online: the `rd-full` test receipt with the
  operation bytes `f0 01 aa` inserted before the attestation is reported `valid`, anchor verified, `merkle_match: true`.
- **Fix:** compare the header root with the actual final digest of the selected attestation, in one place; reject an
  attestation whose final digest is not exactly 32 bytes.

## 2. OTS LEB128 integers are decoded into `usize`

- **Where:** `src/core/ots/ser.rs` (the LEB128 reader, the version check and the length reads of operations and
  attestations).
- **What:** values are accumulated in `usize`, which is 32 bits on `wasm32` and other 32-bit targets. High bits are lost
  before the comparison, so a proof with a version or length above `u32::MAX` is read as a different, possibly valid
  value on those targets, while 64-bit builds reject it. Results differ by platform.
- **Status:** reproduced (review 27–28.11.2026): on `wasm32` a proof with version `4294967297` was accepted where
  `atl-cli` on 64-bit reports `bitcoin_ots_proof_invalid`.
- **Fix:** decode into `u64` with explicit range checks before any narrowing, on every read path.

## 3. OTS LEB128 integers of 2^64 or more wrap silently

- **Where:** `src/core/ots/ser.rs` (the LEB128 reader).
- **What:** the reader does not detect overflow past 64 bits; the high bits are dropped, so an encoded integer of 2^64
  or more is read as a small value (for example a version encoded as `0x81 0x80×8 0x02` reads as 1) and the proof is
  accepted on 64-bit builds as well.
- **Status:** reproduced 28.11.2026 against the pinned `atl-cli` 0.11.1.
- **Fix:** reject any LEB128 value that does not fit in 64 bits (and range-check before narrowing, see issue 2).

## 4. Explorer Merkle root compared as text, case-sensitively

- **Where:** `atl-core` root comparison used by `atl-cli` online Bitcoin verification.
- **What:** the Merkle root returned by a block explorer is compared as a string with the proof's lowercase hex root.
  A correct root in capital letters is reported as a mismatch (anchor refuted), although the bytes are equal.
- **Status:** reproduced 28.11.2026 by a test with the first source's root in capitals.
- **Fix:** compare decoded bytes (or normalise case) in one place before the comparison.

## 5. Bitcoin attestation block height is read without validation

- **Where:** `src/core/ots/` (reading the payload of a Bitcoin attestation: the block height); used by `atl-cli`
  online verification to choose the block whose header is fetched.
- **What:** the height payload is decoded leniently: a value of 2^64 or more wraps (see issue 3), a payload whose last
  byte still carries the continuation bit (unterminated) is accepted, and bytes after the end of the integer are
  ignored. A malformed attestation can therefore point to a different block than the bytes say, or be accepted
  although it is not well-formed.
- **Status:** reproduced 28.11.2026 with the pinned `atl-cli` 0.11.1 on the `rd-full` test receipt and two others: all
  three forms (overflow, unterminated, trailing bytes) are accepted.
- **Fix:** require the payload to be exactly one complete LEB128 integer that fits in 64 bits, with nothing after it;
  otherwise reject the attestation as an invalid proof.

## 6. Bitcoin OTS: a correct pending attestation makes a sound anchor refused

- **Where:** `src/core/ots/` (reading the payload of a pending attestation); used by `atl-cli` verification of the
  anchor's proof.
- **What:** in the OpenTimestamps format the payload of a pending attestation is the calendar URI prefixed with its
  own length (varbytes). `atl-core` reads the payload as a bare URI, so a well-formed pending branch next to the
  Bitcoin attestation fails URI validation, and the whole anchor is reported invalid although its Bitcoin branch is
  sound.
- **Status:** reproduced 28.11.2026 with the pinned `atl-cli` 0.11.1: a test receipt with a fork carrying a pending
  attestation whose URI has its length prefix (33 bytes) is refused.
- **Fix:** read the pending payload as length-prefixed bytes and validate the URI inside; keep accepting nothing else.

## 7. Bitcoin OTS: operation results are computed without a size limit

- **Where:** `src/core/ots/timestamp.rs` (deserialization executes the operations of the proof tree), `src/core/ots/op.rs`
  (`Hexlify`, `Append`, `Prepend`).
- **What:** the result of each OTS operation is computed with no bound on its size. `Hexlify` doubles its input, so a
  short chain of `Hexlify` operations in a proof that binds to the receipt grows the digest exponentially and can
  exhaust memory (on `wasm32` the address space) before any verdict on the anchor. OpenTimestamps limits operation
  results to 4096 bytes.
- **Status:** found 28.11.2026 by review of the browser checker; the pinned `atl-cli` 0.11.1 accepts a proof with eight
  `Hexlify` doublings of a 32-byte digest (8192 bytes), which the OpenTimestamps limit forbids.
- **Fix:** track the digest length along each branch during deserialization and reject any operation whose result
  would exceed 4096 bytes, before computing it.

## 8. Bitcoin OTS: attestation payloads are decoded leniently

- **Where:** `src/core/ots/attestation.rs` (pending and unknown attestations).
- **What:** (a) a pending attestation's URI is accepted without its inner length prefix and with characters outside the
  OpenTimestamps URI alphabet; (b) an attestation payload longer than 8192 bytes (the OpenTimestamps limit, applied
  before the tag is parsed) is read as `Unknown` and ignored. A proof that is not well-formed OpenTimestamps is
  therefore accepted when another branch of it is a sound Bitcoin attestation. The anchored claim is still true; the
  issue is format strictness and interoperability with other OpenTimestamps tools.
- **Status:** found 28.11.2026 by review of the browser checker (static trace); not yet reproduced against the pinned
  `atl-cli`.
- **Fix:** decode the pending payload fully by the OpenTimestamps rules (length-prefixed URI, allowed alphabet) and
  reject any attestation payload longer than 8192 bytes, for every tag, before parsing it.
