"""
ProofCraft Bittensor Subnet Protocol (Commit-Reveal Two-Phase Synapses).
Phase A (ProofCraftCommitSynapse): Validator sends procedural ZK baseline Circom spec;
    Miners return SHA-256(hotkey | challenge_id | salt | canonical_ast_hash).
Phase B (ProofCraftRevealSynapse): After commit window closes, Miners reveal their
    optimized `.circom` circuit + salt. Validator compiles with `circom2`, runs
    3-tier completeness + adversarial soundness checks, applies super-linear 1/k^2
    anti-Sybil clustering, and commits Yuma Consensus weights on Subtensor.
"""
from typing import Dict, Optional
import bittensor as bt


class ProofCraftCommitSynapse(bt.Synapse):
    challenge_id: str
    epoch: int
    family: str
    seed_hex: str
    baseline_circom: str
    baseline_constraints: int
    # Populated by Miner in Phase A
    commitment_hex: Optional[str] = None
    claimed_constraints: Optional[int] = None

    def deserialize(self) -> Dict[str, Optional[object]]:
        return {
            "commitment_hex": self.commitment_hex,
            "claimed_constraints": self.claimed_constraints,
        }


class ProofCraftRevealSynapse(bt.Synapse):
    challenge_id: str
    epoch: int
    # Populated by Miner in Phase B
    optimized_circom: Optional[str] = None
    revealed_salt: Optional[str] = None

    def deserialize(self) -> Dict[str, Optional[str]]:
        return {
            "optimized_circom": self.optimized_circom,
            "revealed_salt": self.revealed_salt,
        }
