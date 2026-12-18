# ProofCraft v2.8 — Bittensor Subnet (Live Finney Testnet `NetUID 734`)

> **Decentralized ZK-Circuit Synthesis & Adversarial R1CS Constraint-Minimization Bittensor Subnet**
> Built for **2026 Bittensor Global Hackathon — Track 1: Build a Subnet** (Freshly built from scratch during the hackathon; zero pre-existing codebase).

[![Live Finney Testnet](https://img.shields.io/badge/Bittensor_Finney_Testnet-NetUID_734_(Live_Weights)-00d4ff?style=for-the-badge)](https://proofcraft-tao.vercel.app)
[![Subtensor EVM Chain 945](https://img.shields.io/badge/Subtensor_EVM_945-5%2F5_ZK_Epochs_Attested-10b981?style=for-the-badge)](https://proofcraft-tao.vercel.app)
[![Adversarial Tests](https://img.shields.io/badge/Adversarial_Proof_Suite-43%2F43_PASS_(BN254_Jacobian_+_Pareto_Anti--Sybil)-10b981?style=for-the-badge)](#adversarial-verification-suite)

- **YouTube Live Demo (1080p, 2m59s):** https://youtu.be/rQs1E5d2Mj8
- **Investor & Judge Pitch Deck:** [`docs/PITCH_DECK.md`](docs/PITCH_DECK.md) (`docs/ProofCraft_v2.8_Pitch_Deck.pdf`)
- **Live Web Arena & Real Serverless `circom2` Playground:** https://proofcraft-tao.vercel.app *(edit any `.circom` circuit live in the browser — `POST /api/verify-live` compiles it with `circom2 2.2.3` and attacks it with fresh ephemeral Schwartz-Zippel private test vectors `< 2^-240`!)*
- **Live Bittensor Finney Testnet `NetUID`:** **`734`** (`wss://test.finney.opentensor.ai:443`) — Live Serving Miner Axon (`port 8091`) + Live On-Chain Weights (`UID 0 → UID 1: 65,535`, Validator Stake `2,764.64 α`, `validatorPermit: true`)
- **Live Subtensor EVM Chain 945 Contract (`ProofCraftBountyHub.sol`):** `0xfF6Bb51009f4Fbe5C503f1540cb8Cd4Da5D4D29f` — **5/5 Commercial ZK Epochs Attested (103 Attested R1CS + 21 Bounty R1CS Saved On-Chain)**
- **Zero-Key Live Verification (Run Yourself in 5 Seconds):**
  ```bash
  npm install && node scripts/verify-proofcraft-live.mjs
  ```

---

## 1. The First-Principles Problem
Every ZK-Rollup, Privacy Pool, and zkML protocol pays cloud GPU prover costs linearly proportional to **R1CS / PLONK gate count**. Manual ZK constraint golfing costs **\$50k–\$250k** per protocol and relies on a tiny pool of cryptography auditors.

**ProofCraft** turns ZK circuit minimization into a **mathematically verifiable Bittensor digital commodity**:
- **Hard to Search (Miners):** Synthesize minimal-constraint Circom R1CS circuits across 5 procedural commercial ZK families (`horner-poly`, `sbox-round`, `range-bitpack`, `zkml-dot`, `conditional-mux`), achieving **52% – 95.24% real `circom2` constraint reductions**.
- **Deterministic & Millisecond to Verify (Validators):** Compile with `circom2 2.2.3`, parse the binary `.r1cs` v1 matrix directly, verify 16 hidden BN254 test vectors, and actively attack the R1CS matrix to **slash under-constrained cheat miners (`0.000` weight)** — with zero subjective LLM-judge drift.

---

## 2. Live On-Chain Proofs (Bittensor Finney Testnet + Subtensor EVM Chain 945)

| Layer | Proof / Action | On-Chain Reference |
|---|---|---|
| **Finney Testnet** | Register Live Subnet (`NetUID 734`) | `0x06c1d41582fe000069a900cb8bd1105b1623e760111cc65d5ba5bf05e3cd9ce6` |
| **Finney Testnet** | On-Chain Subnet Identity (`ProofCraft`) | `0x5477901c9739ebdf3763411049bc2b26fe8866bcb117c0ed54f79ba2b3eedce6` |
| **Finney Testnet** | Register Miner Hotkey (`UID 1`) | `0xe4fff69f7de267174c618eb4ab28cc4b3359fe837b20b77fde9a90dd386be61a` |
| **Finney Testnet** | Activate dTAO Alpha (`startCall(734)`) | `0x01362e9765e46fd6b56175cca60ee4ea63b32e623a61b6eea1e6fabfdf86474a` |
| **Finney Testnet** | Stake Validator (`0.5 tTAO -> 2,764.64 α`, `validatorPermit: true`) | `0x0a29872d676407e28559e59eae9d36cdd0b8ec3cd9dec120ef48da09b2e4136d` |
| **Subtensor EVM 945** | Deploy `ProofCraftBountyHub.sol` | `0xfF6Bb51009f4Fbe5C503f1540cb8Cd4Da5D4D29f` (`6,000 bytes`) |
| **Subtensor EVM 945** | `createBounty` (`0.02 tTAO` Escrow) | `0x2effbce22e7c1a0562d1e46680cd91ee9601e63f6379de354efe2c0ba2d54035` |
| **Subtensor EVM 945** | `settleBountyWithReceipt` (EIP-712, `80/10/10`) | `0xaaa63e203755cb5196c0a39f833013743e2c6b914703a318cc66a88bdf57285e` |
| **Subtensor EVM 945** | `recordEpochAttestation` (Epoch #1, `-72.41%`) | `0x18d8515e047622630dd44cc6a4572d4a72a9ca416042243efea9906e5b788f62` |

---

## 3. Architecture & 7-Gate Adversarial Soundness Verifier

```mermaid
flowchart LR
  V["Validator (UID 0)"] -->|"Phase A: Procedural BN254 Circom Spec"| M["Miners (Commit SHA-256)"]
  M -->|"Phase B: Reveal .circom + Salt"| C["circom2 2.2.3 Binary R1CS Engine + Worker Sandbox"]
  C --> T1["Tier 1: 16 Secret Ephemeral Schwartz-Zippel Vectors"]
  T1 --> T2["Tier 2A-2E: Strict <--/-->, No assert/include, I/O Graph, Multi-Witness Poison, Random Domain Bounds, Ghost-Wire Splice, BN254 Jacobian RREF"]
  T2 --> T3["Tier 3: Scale-Invariant Union-Find Anti-Sybil (AST + R1CS Topology) -> 1/k^2 Penalty"]
  T3 -->|"u16 EMA Weights"| BT["Bittensor Subtensor (NetUID 734)"]
  T3 -->|"EIP-712 Receipt"| EVM["ProofCraftBountyHub (Chain 945: 80% Miner / 10% Val / 10% dTAO Buyback)"]
```

### Real `circom2` Benchmark Results Across All 5 Commercial Families
| Family | Commercial Use Case | Baseline R1CS | Optimal R1CS | Verified Reduction |
|---|---|---:|---:|---:|
| `horner-poly` | Batch Polynomial Eval / KZG / FRI | 29 | 8 | **-72.41%** |
| `sbox-round` | Poseidon / Rescue ZK Hash Rounds | 23 | 11 | **-52.17%** |
| `range-bitpack` | 8-Bit DeFi Solvency & Balance Bounds | 52 | 20 | **-61.54%** |
| `zkml-dot` | zkML Quantized Linear Layer Dot Product | 21 | 1 | **-95.24%** |
| `conditional-mux` | Merkle Path & Private Router Selection | 25 | 7 | **-72.00%** |

---

## 4. Adversarial Verification Suite (`43 / 43 PASS`)
- **Core Subnet Engine (`packages/proofcraft-core` — 35/35 PASS):**
  ```bash
  cd packages/proofcraft-core && npm install && npm test
  ```
  Proves: 5-family `circom2` optimization, direct `<--`/`-->` slashing, zero-constraint `assert()` slashing, comment-split `include/**/` sandbox block, isolated `worker_threads` infinite `while()` WASM termination, **Tier-2D Selective Witness-Splice defeating 11-R1CS `b`-stripped `range-bitpack` zero-days (Test #34)**, **Tier-2E BN254 Jacobian Nullspace `w+δ` auto-forgery**, randomized asymmetric Tier-2C bounds, **Scale-Invariant R1CS Union-Find Anti-Sybil + 95% dTAO Sybil Burn Reserve defeating 5-Sybil frontier-griefing hijacks (Test #35)**, bit-exact Yuma u16 weights, and pre-cap R1CS OOM protection.
- **Subtensor EVM Bounty Hub (`contracts/` — 8/8 PASS):**
  ```bash
  cd contracts && npm install && npm test
  ```
  Proves: EIP-712 `challengeId + specHash` receipt verification, atomic `80/10/10` pull-payment split, zero-constraint & `soundnessPassed=false` rejection, replay protection, expired sponsor refund, immutable `NetUID` lock, and 2-step ownership transfer.

---

## 5. Running Python Bittensor Nodes (Docker)
```bash
docker compose up --build
```
See full rubric documentation in [`docs/INCENTIVE_MECHANISM.md`](docs/INCENTIVE_MECHANISM.md), [`docs/GTM_ECONOMICS.md`](docs/GTM_ECONOMICS.md), and [`docs/PITCH_DECK.md`](docs/PITCH_DECK.md).
