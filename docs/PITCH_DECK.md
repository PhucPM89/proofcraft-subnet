# ProofCraft v2.8 — Investor & Judge Pitch Deck (Bittensor NetUID 734)

**Track 1: Build a Subnet · 2026 Bittensor Global Hackathon**  
**Live App:** https://proofcraft-tao.vercel.app · **Demo Video (1080p):** https://youtu.be/rQs1E5d2Mj8 · **GitHub:** https://github.com/PhucPM89/proofcraft-subnet

---

## Slide 1 — The \$400M/yr ZK Constraint Bottleneck
- Zero-Knowledge rollups (Polygon, Scroll, Starknet, zkSync), zkML inference engines, and ZK bridges spend **\$100K–\$2M+/yr in GPU proving costs** because hand-written Circom/Halo2 circuits carry **50%–95% redundant R1CS constraints**.
- Manual ZK optimization costs **\$80K–\$250K per audit** and takes 6–12 weeks — yet a single under-constrained wire causes catastrophic proof forgery exploits.

## Slide 2 — ProofCraft: The First Soundness-First ZK Synthesis Bittensor Subnet
- **ProofCraft (`NetUID 734` on Bittensor Finney Testnet)** turns ZK circuit constraint minimization into an **open, permissionless commodity market**.
- **Miners** compete to synthesize minimal-R1CS Circom circuits across 5 commercial ZK families (`horner-poly`, `sbox-round`, `range-bitpack`, `zkml-dot`, `conditional-mux`).
- **Validators** compile every submission with the real `circom2 2.2.3` binary, run an isolated WASM sandbox + **7-gate algebraic & BN254 Jacobian Nullspace soundness verifier**, and emit bit-exact Yuma weights on Subtensor.

## Slide 3 — Why LLMs & Naive Subnets Fail (First-Principles Soundness Defense)
| Attack Vector | Naive ZK Subnet | **ProofCraft v2.8 (43/43 Adversarial Tests)** |
| :--- | :---: | :--- |
| Unconstrained `out <-- expr` forgery | Bypassed | **SLASHED** (AST guard + Poisoned Output + BN254 Jacobian 0-DOF Nullspace) |
| WASM `1 \ ok` trap + stripped `b` range checks (`11 R1CS`) | Bypassed | **SLASHED** (Changed-Wire Witness-Splice + Tonelli-Shanks Quadratic Solver) |
| Front-running & Copy-Mining | Stolen weights | **BLOCKED** (2-Phase Salted Commit-Reveal + Shift-Invariant Topology Clustering) |
| `k`-Sybil Frontier Griefing (`m+1` hijack) | 95% emission theft | **BLOCKED** (`1/k²` Sybil Penalty + 95% dTAO Sybil Burn Reserve to UID 0) |

## Slide 4 — Proven Real Constraint Savings (Live on Chain 945)
| Commercial ZK Family | Baseline R1CS | ProofCraft Optimal | R1CS Reduction |
| :--- | :---: | :---: | :---: |
| `horner-poly` (Polynomial Commitments) | `29` | **`8`** | **`-72.41%`** |
| `sbox-round` (Poseidon / MiMC Hash) | `23` | **`11`** | **`-52.17%`** |
| `range-bitpack` (DeFi / Rollup Range Proofs) | `52` | **`20`** | **`-61.54%`** |
| `zkml-dot` (Verifiable AI Linear Layers) | `21` | **`1`** | **`-95.24%`** |
| `conditional-mux` (Private State Routing) | `25` | **`7`** | **`-72.00%`** |
| **Total Across 5 Attested Epochs** | **`150`** | **`47`** | **`-68.67%` (`103` Saved)** |

## Slide 5 — Unit Economics & Commercial TAM
- **GPU Proving Cost Savings:** Cutting R1CS constraints by **~69%** cuts Groth16 MSM/FFT proving time and prover cluster spend by **~3×**, saving a mid-sized ZK rollup **\$180K–\$600K/year** immediately.
- **Enterprise Bounty Model (`ProofCraftBountyHub.sol` on Subtensor EVM Chain 945):**
  - **80%** → Winning Miner (instant EIP-712 verified settlement)
  - **10%** → Validator Quorum (compensates `circom2` + Jacobian verification compute)
  - **10%** → **dTAO NetUID 734 Alpha Buyback Treasury** (structural demand flywheel linking enterprise ZK optimization spend directly to subnet Alpha liquidity!)

## Slide 6 — Live Bittensor Finney Testnet & Subtensor EVM Proof
- **Bittensor Finney Testnet (`NetUID 734`):** Live identity `ProofCraft`, `2,764.64 α` Validator stake (`validatorPermit: true`), live Miner Axon (`UID 1`), live `setWeights(734, [1], [65535])`, verifiable zero-key via `node scripts/verify-proofcraft-live.mjs`.
- **Subtensor EVM (`Chain 945`):** `ProofCraftBountyHub.sol` (`0xfF6Bb51009f4Fbe5C503f1540cb8Cd4Da5D4D29f`, `6,000 B` bytecode), `5/5` attested ZK epochs + live EIP-712 `80/10/10` bounty settlement (`0.0020 tTAO` buyback accrued).

## Slide 7 — Go-To-Market Roadmap (Q1–Q4 2027)
1. **Q1 2027 (Mainnet Launch & Seed Bounties):** Launch ProofCraft Mainnet subnet, onboard 3 ZK rollup/zkML design partners with \$50K initial Circom/Halo2 optimization bounties.
2. **Q2 2027 (Multi-DSL Expansion):** Extend verifier engine to **Noir (ACIR)** and **Halo2 (PLONKish)** circuits + automated subtensor `IStaking.addStake` Alpha buyback contract.
3. **Q3–Q4 2027 (Enterprise CI/CD Marketplace):** GitHub Action (`proofcraft-optimize`) letting any ZK repo submit PRs directly to the Bittensor miner marketplace with cryptographically audited R1CS reductions.
