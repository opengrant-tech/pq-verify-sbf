# pq-verify-sbf

**Can you verify an ML-DSA-44 signature inside a Solana program (SBF, no precompile)? Measured: not inside the compute budget.**

[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![network](https://img.shields.io/badge/measured%20on-solana--test--validator%204.4.2-9945FF)](#environment)
[![crate](https://img.shields.io/badge/crate-ml--dsa%200.0.4-informational)](https://docs.rs/ml-dsa)

Every post-quantum-on-Solana discussion quotes CU numbers for a native verifier (agave-pq, SIMD-0781/0782).
This repo asks the smaller, uglier question: **if a program has to do it in SBF itself, what does it cost?**

Short answer: the RustCrypto `ml-dsa` 0.0.4 verifier runs out of the 1.4M CU per-transaction budget while
still decoding the public key. A pure-Rust on-chain ML-DSA verifier is not viable without a native
precompile/syscall — or an implementation re-engineered around SBF's 4 KB stack frames and 1.4M CU cap.

## Measured

Environment: `solana-test-validator` 4.4.2 (Agave), `cargo-build-sbf` 4.5.0, platform-tools v1.57,
rustc 1.95.0, `ml-dsa` 0.0.4 (default-features = false, no_std).

Test vector: ML-DSA-44 keypair + 2,420-byte signature over a 200-byte message, generated with
`fips204` 0.5.2 and cross-verified with `ml-dsa` on the host. The blob `pk || sig || msg` (3,932 B)
lives in one read-only account. A transaction adds `ComputeBudget.setComputeUnitLimit(1_400_000)`.

| instruction | what it does | compute units |
|---|---|---:|
| 0 | empty instruction (baseline) | **299** |
| 4 | `EncodedVerifyingKey::try_from` (slice → `[u8; 1312]`) | **122** |
| 5 | `Signature::decode` | **33,767** |
| 2 | `VerifyingKey::decode` — `expand_a` (SHAKE128) + `t1` NTT + `tr` hash | **> 1,400,000** (exceeded) |
| 3 | decode key + decode signature | **> 1,400,000** (exceeded) |
| 1 | full `verify(msg, sig)` | **> 1,400,000** (exceeded) |

"exceeded" = the transaction logged `consumed 1399850 of 1399850 compute units` →
`failed: exceeded CUs meter at BPF instruction`. 1.4M CU is the per-transaction maximum, so this is a
lower bound on the cost, not the exact value.

The whole verification therefore costs **more than the 1.4M CU ceiling** — and most of it is spent
before the message is even touched.

## Why: the stack

`cargo-build-sbf`'s static stack-frame check (SBF frame limit is 4,096 B):

```
frame 60992 B  pq_verify_cu::verify_blob
frame 34240 B  ml_dsa::VerifyingKey<MlDsa44>::decode
frame 35008 B  pq_verify_cu::do_decode_both
frame 24768 B  pq_verify_cu::do_decode_vk
frame 10368 B  pq_verify_cu::do_decode_sig_only
frame  9920 B  ml_dsa::Signature<MlDsa44>::decode
```

`VerifyingKey` carries `A_hat` (a 4×4 NTT matrix), `t1`, `t1_2d_hat`, `tr` — tens of KB by value.
`fips204` 0.5.2 has the same problem (`PublicKey::try_from_bytes` 29,248 B; `verify` 8,448 B after
splitting; `get_public_key` 69,760 B). The runtime did not trap on the oversized frames in this test,
but the compiler flags them as undefined-behaviour territory — treat as unsupported.

## Host comparison (same vector, Moto G40 Fusion, Cortex-A76)

| step | host aarch64 |
|---|---:|
| `VerifyingKey::decode` | 375 µs |
| `Signature::decode` | 20 µs |
| `verify` | 304 µs |

The host does the whole thing in ~0.7 ms. In SBF the first step alone blows the per-tx compute cap.

## Reproduce

```sh
# 1. vector (host)
cd gen && cargo run --release          # writes ../blob.bin (pk || sig || msg, 3,932 B)

# 2. build the program
cd ../program && cargo-build-sbf       # note the stack-frame warnings above

# 3. local validator with the blob preloaded
solana-keygen new --no-bip39-passphrase -s -o blob.json
# account json from blob.bin -> blob.account.json (base64 data, owner 111…111, 3,932 B)
solana-test-validator --reset --ledger /tmp/pqledger --account "$(solana-keygen pubkey blob.json)" blob.account.json

# 4. deploy + send (needs @solana/web3.js)
solana airdrop 5 -u localhost -k payer.json
solana program deploy program/target/deploy/pq_verify_cu.so --program-id prog.json -u localhost -k payer.json
NODE_PATH=<web3.js node_modules> node send.js <program-id> <blob-pubkey> 2 1400000   # decode vk
NODE_PATH=<web3.js node_modules> node send.js <program-id> <blob-pubkey> 1 1400000   # full verify
```

## What it means

- On-chain, pure-Rust ML-DSA-44 verification is **not** possible within today's 1.4M CU transaction cap.
- That is the gap SIMD-0781/0782 and the agave-pq prototype fill with native verification: quote the
  *native* cost (they do: 97.81 µs p50, 79,292 tx/s on 8 cores) — not an SBF implementation.
- If you do want an SBF verifier, it has to be written for SBF: heap-allocated matrices, no
  by-value 26 KB structs, and probably SHAKE in assembly/syscall with a CU budget of < 1.4M.


## Submit to the leaderboard

The **1.4M challenge** lives at <https://www.opengrant.tech/1.4m>: get an ML-DSA-44 verifier under the
1.4M CU per-transaction cap and land on the board.

Rules: fixed vector (`gen/` → `blob.bin`, 3,932 B), judged on `solana-test-validator` (Agave 4.4.2)
with `ComputeBudget.setComputeUnitLimit(1_400_000)`; the verify instruction must succeed and stay
under 1,400,000 CU; a mutated message must be rejected.

Open a PR adding an entry to `leaderboard.json`:

```json
{"name": "your name", "handle": "@you", "cu": 1234567, "repo": "https://github.com/...", "notes": "what you changed"}
```

The organiser re-runs the submitted program with the fixed vector and updates the entry with the
measured `computeUnitsConsumed` before merging.

## Caveats

- One crate version, one vector, one validator (Agave 4.4.2). "Exceeded" is a lower bound.
- The benchmark program does not do account validation (it's a measurement harness).
- Host timings are for scale, not a claim of equivalence.

## Repo layout

```
program/          Solana program: tag 0 noop, 1 verify, 2 decode vk, 3 decode both, 4 try_from vk, 5 decode sig
gen/              host tool: fips204 keygen + sign -> blob.bin (pk || sig || msg)
send.js           node script that builds the tx with a 1.4M CU limit
results/sbf-cu.json   the numbers above
results/build-frames.txt   raw stack-frame diagnostics
```

## License

MIT — see [LICENSE](LICENSE).
