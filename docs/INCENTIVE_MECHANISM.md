# ProofCraft — Incentive Mechanism Design (30% Rubric Core)

## 1. Why ZK Circuit Optimization Is the Ideal Asymmetric-Verification Bittensor Commodity
Bittensor rewards digital commodities with **NP-style asymmetric cost**: hard and creative to search/synthesize (miners), fast and cryptographically deterministic to verify (validators).

- **Miner Work (NP-Hard Search):** Finding minimal-constraint Rank-1 Constraint Systems (R1CS) over BN254 requires algebraic rewriting (Horner's scheme, addition chains for Poseidon S-Boxes, bit-packed range decompositions, linear combination folding, symbolic equivalence discovery, SMT/SAT-guided synthesis).
- **Validator Work (Deterministic Millisecond Verification):** Compiling the submitted `.circom` with `circom2`, parsing the binary `.r1cs` v1 matrix directly, verifying 16 hidden BN254 vectors, and running adversarial soundness forgery attacks takes **< 400 ms per miner** with **zero subjective LLM-judge drift**.

---

## 2. Two-Phase Commit-Reveal Protocol (Defeats Frontrunning & Copying)
Every epoch $e$:
1. **Challenge Generation (Anti-Memorization):** Validator derives fresh BN254 coefficients from `SHA256("proofcraft-epoch-" || e || family || block_hash)` across 5 commercial families (`horner-poly`, `sbox-round`, `range-bitpack`, `zkml-dot`, `conditional-mux`).
2. **Phase A (Commit):** Miner computes optimal `.circom`, generates random 128-bit `salt`, and returns:
   $$H_{\text{commit}} = \text{SHA256}(\text{hotkey} \parallel \text{challengeId} \parallel \text{salt} \parallel \text{canonicalAstHash})$$
3. **Phase B (Reveal):** Only after the Commit window closes do Miners reveal `(optimized_circom, salt)`. Copying another miner's revealed circuit fails `H_commit` verification because `hotkey` is bound inside Phase A.

---

## 3. 3-Tier Deterministic Completeness & Adversarial Soundness Verifier
A naive ZK subnet that only checks `calculateWitness(inputs) == expectedOutputs` is **instantly broken** by miners who compute outputs off-chain using `<--` with `0` R1CS constraints! ProofCraft defeats this with three mandatory gates:

| Tier | Check | What It Slashes |
|---|---|---|
| **Tier 1** | 16 hidden BN254 test vectors + exact binary R1CS satisfaction $A\cdot w \odot B\cdot w \equiv C\cdot w \pmod p$ | Wrong logic, corrupted arithmetic, hardcoded lookup tables |
| **Tier 2A** | Unconstrained output wire graph scan + static AST `<--` output guard | Direct `<--` unconstrained assignments (`0` constraints) |
| **Tier 2B** | **Poisoned-Output Witness Forgery Attack** (perturb every public output wire $w_i \leftarrow w_i + 1 \pmod p$ and re-check R1CS) | Under-constrained circuits where a malicious prover can forge fake outputs |
| **Tier 2C** | **Out-of-Domain Boundary Probes** (inject $a = 256$ for 8-bit range checks; inject $\text{sel} = 2$ for boolean muxes) | Range/boolean constraint-stripping cheats |
| **Tier 3** | Alpha-normalized **Canonical AST Hash** + **R1CS Structural Topology Hash** | Variable-renaming & comment-stuffing Sybil clones |

Any Tier 1 or Tier 2 failure receives **immediate hard slash (`rawScore = 0.0`, `u16Weight = 0`)**.

---

## 4. Super-Linear Anti-Sybil Scoring & Yuma Convergence
For sound, complete, strictly-improved circuits ($m < m_{\text{base}}$):
- Reduction ratio: $r = \frac{m_{\text{base}} - m}{m_{\text{base}}} \in (0, 1]$
- Deterministic R1CS wire-efficiency factor (hardware-independent for bit-exact Yuma Consensus `vTrust = 1.0000`): $v = \text{clamp}\!\left(\frac{n_{\text{wires,base}}}{\max(1, n_{\text{wires,miner}})}, 0.5, 2.0\right)$
- Duplicate structural cluster size $k \ge 1$ (Union-Find over `canonicalAstHash` OR `r1csTopologyHash`):
$$S_i = r_i^{1.5} \cdot v_i^{0.25} \cdot \frac{1}{k^2}$$

**Mathematical Anti-Sybil Theorem:**
If an attacker registers $k \ge 2$ Sybil hotkeys submitting identical or variable-renamed clones of the same circuit, the **combined cluster score** is:
$$\sum_{j=1}^{k} S_j = k \cdot \frac{S_{\text{base}}}{k^2} = \frac{S_{\text{base}}}{k} < S_{\text{base}}$$
Cloning across $k$ UIDs **strictly shrinks** the attacker's total reward by $1/k$ (strictly negative Sybil ROI: **0.0% Sybil capture**). Weights are smoothed across epochs via EMA ($\alpha = 0.35$) and normalized into Bittensor `u16` (`0..65535`) for Yuma Consensus.
