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

## 3. 7-Gate Deterministic Completeness & Adversarial Soundness Verifier
A naive ZK subnet that only checks `calculateWitness(inputs) == expectedOutputs` is **instantly broken** by miners who compute outputs off-chain using `<--` with `0` R1CS constraints! ProofCraft v2.8 defeats this with seven mandatory gates:

| Tier | Check | What It Slashes |
|---|---|---|
| **Tier 1** | 16 hidden ephemeral Schwartz-Zippel BN254 test vectors + exact binary R1CS satisfaction $A\cdot w \odot B\cdot w \equiv C\cdot w \pmod p$ | Wrong logic, corrupted arithmetic, hardcoded lookup tables |
| **Tier 2A** | Strict static AST `<--`/`-->` ban, `assert()`/`include` sandbox ban, and I/O wire graph scan | Direct `<--` unconstrained assignments (`0` constraints), silent `assert()` cheats |
| **Tier 2B** | **Multi-Witness Poisoned-Output Forgery Attack** (perturb public output wires $w_i \leftarrow w_i + \delta \pmod p$ across witnesses and re-check R1CS) | Under-constrained circuits where a malicious prover can forge fake outputs |
| **Tier 2C** | **Randomized Asymmetric Out-of-Domain Boundary Probes** (inject $a \in \{256, 256+r\}$ and $b \in \{256, 256+r\}$ independently for 8-bit range checks; $\text{sel} = 2$ for boolean muxes) | Range/boolean constraint-stripping cheats (including asymmetric $b$-stripped circuits) |
| **Tier 2D** | **Selective Witness-Splice & Backtracking Solver** (invalidates only constraints touching changed inputs, preserving unchanged sibling wires up to 512 DFS nodes) | Single-input range stripping (`range-bitpack` 11-R1CS `b`-stripped) and ghost-wire cheats (`x * ghost === 0`) |
| **Tier 2E** | **BN254 Jacobian Nullspace RREF + Tonelli-Shanks Forgery** (computes exact $\ker(J_F(w))$ over $\mathbb{F}_p$ to construct non-trivial forged witnesses $w + \delta$) | Subtle algebraic under-constrained polynomials invisible to output-only perturbation |
| **Tier 3** | Alpha-normalized **Canonical AST Hash** + **Scale-Invariant R1CS Structural Topology Hash** (Union-Find) | Variable-renaming, comment-stuffing, and $(k\cdot A)\cdot B = k\cdot C$ scalar-rescaling Sybil clones |

Any Tier 1 or Tier 2 failure receives **immediate hard slash (`rawScore = 0.0`, `u16Weight = 0`)**.

---

## 4. Super-Linear Anti-Sybil Scoring, Pareto Dominance Invariant & Yuma Convergence
For sound, complete, strictly-improved circuits ($m < m_{\text{base}}$):
- Reduction ratio: $r = \frac{m_{\text{base}} - m}{m_{\text{base}}} \in (0, 1]$
- Deterministic R1CS wire-efficiency factor (hardware-independent for bit-exact Yuma Consensus `vTrust = 1.0000`): $v = \text{clamp}\!\left(\frac{n_{\text{wires,base}}}{\max(1, n_{\text{wires,miner}})}, 0.5, 2.0\right)$
- Duplicate structural cluster size $k \ge 1$ (Union-Find over `canonicalAstHash` OR `r1csTopologyHash`):
$$S_i = r_i^{1.5} \cdot v_i^{0.25} \cdot \frac{1}{k^2}$$

**95% dTAO Sybil Burn Reserve (v2.8 — Defeats Frontier-Griefing Sybils):**
Without a burn reserve, re-normalizing the stripped Sybil penalty $Q\cdot(1 - 1/k)$ to the remaining pool lets an attacker clone an honest $m_{\min}$ circuit across $k$ Sybil UIDs while collecting 95%+ of the re-normalized pool on an inferior $(m_{\min}+1)$ UID. ProofCraft v2.8 routes **95% of every Sybil cluster's stripped penalty to Burn UID 0**:
$$B_{\text{burn}} = 0.95 \sum_{c:\, k_c > 1} Q_c \left(1 - \frac{1}{k_c}\right), \qquad w_i = \frac{S_i}{\sum_j S_j + B_{\text{burn}}}$$
Because $B_{\text{burn}}$ holds the normalization denominator invariant as $k$ grows, spawning $k \ge 2$ frontier-griefing Sybils produces **strictly monotonically decreasing total attacker emission** while preserving strictly negative $1/k$ Sybil ROI and rewarding unique honest miners with the remaining 5%.

**Mathematical Anti-Sybil Theorem:**
If an attacker registers $k \ge 2$ Sybil hotkeys submitting identical or variable-renamed clones of the same circuit, the **combined cluster score** is:
$$\sum_{j=1}^{k} S_j = k \cdot \frac{S_{\text{base}}}{k^2} = \frac{S_{\text{base}}}{k} < S_{\text{base}}$$
Cloning across $k$ UIDs **strictly shrinks** the attacker's total reward by $1/k$ (strictly negative Sybil ROI: **0.0% Sybil capture**). Weights are smoothed across epochs via EMA ($\alpha = 0.35$) and normalized through Bittensor `weight_utils.process_weights_for_netuid` + `convert_weights_and_uids_for_emit` into `u16` (`0..65535`) for Yuma Consensus.
