# Known issues to fix in the next releases

Found by independent code review (Codex) while building a browser (WASM) receipt checker that must give the same
results as `atl-cli verify`. The checker works around both issues on its side; `atl-core` and `atl-cli` are unchanged.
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
