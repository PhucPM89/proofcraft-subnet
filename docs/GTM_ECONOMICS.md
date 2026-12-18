# ProofCraft — Commercial GTM & dTAO Alpha Sustainability

## 1. The Real Commercial Pain Point (\$500M+ Prover Compute Waste)
Every major ZK protocol — ZK-Rollups (Scroll, Starknet, Linea, zkSync), Privacy Pools (Railgun, Tornado-descendants, Zcash/Noir wallets), and zkML networks — pays **direct GPU/cloud prover cost linearly proportional to R1CS / PLONK gate count**.
- Manual ZK circuit auditing & constraint golfing costs **\$50,000–\$250,000 per protocol** and takes weeks of scarce cryptography specialists.
- A **55%–93% R1CS constraint reduction** directly slashes proving latency, RAM footprint, and cloud prover bills by 2×–10× while preserving cryptographic soundness.

## 2. Subtensor EVM Commercial Bridge (`ProofCraftBountyHub.sol` on Chain 945)
ProofCraft converts real B2B enterprise demand directly into **dTAO Subnet Alpha value accrual**:
1. **Enterprise Sponsor** posts a Circom spec + TAO bounty on `ProofCraftBountyHub` (`createBounty`).
2. **Subnet Miners** compete off-chain to synthesize the smallest, provably sound R1CS circuit.
3. **Authorized Subnet Validators** run the 3-Tier `circom2` Soundness Engine and sign an **EIP-712 `OptimizationReceipt`** binding `(bountyId, netuid, optimizedConstraints, canonicalAstHash, soundnessPassed=true)`.
4. **On-Chain Atomic Split (Pull-Payment Safe):**
   - **80%** → Winning Miner (direct revenue beyond TAO emissions)
   - **10%** → Verifying Validator (funds `circom2`/SMT verification hardware)
   - **10%** → **Subnet Alpha Buyback Treasury** (buys & burns/locks Subnet Alpha on dTAO, creating organic non-inflationary demand!)

## 3. 3-Phase Go-To-Market (Bitstarter Fast-Track Plan)
- **Phase 1 (Hackathon / Testnet Live):** Live Bittensor Finney Testnet `NetUID 734` (`2,764.64 α` staked on Validator UID 0, active on-chain weights to Miner UID 1), 5 commercial ZK families (`horner-poly`, `sbox-round`, `range-bitpack`, `zkml-dot`, `conditional-mux`), Subtensor EVM `ProofCraftBountyHub` (`0xfF6Bb51009f4Fbe5C503f1540cb8Cd4Da5D4D29f`), public Circom Soundness Arena dashboard (`https://proofcraft-tao.vercel.app`), and VC Pitch Deck (`docs/PITCH_DECK.md`).
- **Phase 2 (Q1–Q2 Mainnet Launch via Bitstarter):** Expand verifier backend to **Noir (ACIR) + Halo2 (PLONKish)** + SMT formal equivalence (Z3/CVC5) for Tier-2F algebraic proof + threshold validator multi-sig for `ProofCraftBountyHub`; onboard first 5 ZK Rollup & zkML design partners with \$5k–\$25k optimization bounties.
- **Phase 3 (Continuous CI/CD ZK Compiler Plugin):** `proofcraft-cli` GitHub Action — every PR to a protocol's `circuits/` repo automatically submits a micro-bounty to ProofCraft Subnet and opens a PR with formally verified constraint savings.
