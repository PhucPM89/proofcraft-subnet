"""
ProofCraft Bittensor Subnet Validator Neuron.
Orchestrates procedural anti-memorization ZK challenges across all 5 families,
queries Miner Axons in two commit-reveal phases, verifies circuits with the real
`circom2` 3-Tier Adversarial Soundness Engine (`@proofcraft/subnet-core`), computes
super-linear anti-Sybil Pareto weights, and submits weights on Subtensor Finney.
"""
import argparse
import json
import os
import subprocess
import time
from typing import Dict, List

import bittensor as bt
import numpy as np

from proofcraft.protocol import ProofCraftCommitSynapse, ProofCraftRevealSynapse

FAMILIES = [
    "horner-poly",
    "sbox-round",
    "range-bitpack",
    "zkml-dot",
    "conditional-mux",
]
CORE_CLI = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "core-bridge.mjs")
)


def run_core_bridge(payload: dict) -> dict:
    proc = subprocess.run(
        ["node", CORE_CLI],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=45,
        check=True,
    )
    return json.loads(proc.stdout)


def run_validator(netuid: int, network: str, wallet_name: str, hotkey_name: str, alpha: float = 0.35):
    wallet = bt.wallet(name=wallet_name, hotkey=hotkey_name)
    subtensor = bt.subtensor(network=network)
    metagraph = subtensor.metagraph(netuid=netuid)
    dendrite = bt.dendrite(wallet=wallet)

    bt.logging.info(f"ProofCraft Validator started | netuid={netuid} | network={network} | hotkey={wallet.hotkey.ss58_address}")
    scores = np.zeros(len(metagraph.uids), dtype=np.float64)
    last_hotkeys: List[str] = list(metagraph.hotkeys)

    while True:
        metagraph.sync(subtensor=subtensor)
        if len(scores) != len(metagraph.uids):
            resized = np.zeros(len(metagraph.uids), dtype=np.float64)
            resized[: min(len(scores), len(resized))] = scores[: min(len(scores), len(resized))]
            scores = resized
            last_hotkeys = (last_hotkeys + [""] * len(metagraph.uids))[: len(metagraph.uids)]

        # Red-Team v2.4: Reset EMA score whenever a UID is deregistered and replaced by a new hotkey!
        for uid_i in range(len(metagraph.uids)):
            if last_hotkeys[uid_i] and last_hotkeys[uid_i] != metagraph.hotkeys[uid_i]:
                scores[uid_i] = 0.0
            last_hotkeys[uid_i] = metagraph.hotkeys[uid_i]

        # Red-Team v2.4: Derive canonical epoch from on-chain block // tempo (prevents restart replay & multi-validator desync!)
        try:
            tempo = max(1, int(subtensor.tempo(netuid=netuid) or 360))
            epoch = max(1, int(subtensor.block) // tempo)
        except Exception:
            epoch = max(1, int(time.time()) // 3600)

        family = FAMILIES[(epoch - 1) % len(FAMILIES)]
        try:
            challenge = run_core_bridge({"action": "generate", "family": family, "epoch": epoch})
        except Exception as gen_err:
            bt.logging.error(f"[Epoch {epoch}] Challenge generation failed: {gen_err}")
            time.sleep(12)
            continue

        miner_uids: List[int] = [
            int(uid) for uid in metagraph.uids if metagraph.axons[int(uid)].is_serving
        ]
        if not miner_uids:
            bt.logging.warning(f"Epoch {epoch}: no serving miners on netuid {netuid}; sleeping 12s.")
            time.sleep(12)
            continue

        axons = [metagraph.axons[uid] for uid in miner_uids]

        # Phase A: Commit
        commit_syn = ProofCraftCommitSynapse(
            challenge_id=challenge["challengeId"],
            epoch=epoch,
            family=family,
            seed_hex=challenge["seedHex"],
            baseline_circom=challenge["baselineCircom"],
            baseline_constraints=challenge["baselineConstraints"],
        )
        commit_resps = dendrite.query(axons=axons, synapse=commit_syn, timeout=15)

        # Phase B: Reveal
        reveal_syn = ProofCraftRevealSynapse(
            challenge_id=challenge["challengeId"],
            epoch=epoch,
        )
        reveal_resps = dendrite.query(axons=axons, synapse=reveal_syn, timeout=15)

        submissions = []
        for idx, uid in enumerate(miner_uids):
            c = commit_resps[idx]
            r = reveal_resps[idx]
            if not c or not r or not c.get("commitment_hex") or not r.get("optimized_circom"):
                continue
            submissions.append(
                {
                    "minerUid": uid,
                    "minerHotkey": metagraph.hotkeys[uid],
                    "commitmentHex": c["commitment_hex"],
                    "revealedSalt": r.get("revealed_salt") or "",
                    "circomSource": r["optimized_circom"],
                }
            )

        if submissions:
            try:
                result = run_core_bridge(
                    {
                        "action": "score_epoch",
                        "family": family,
                        "epoch": epoch,
                        "seedHex": challenge["seedHex"],
                        "submissions": submissions,
                    }
                )
            except Exception as score_err:
                bt.logging.error(f"[Epoch {epoch}] Core verification bridge fault-isolated error: {score_err}")
                time.sleep(12)
                continue
            epoch_vec = np.zeros(len(metagraph.uids), dtype=np.float64)
            for row in result["scores"]:
                uid = int(row["minerUid"])
                epoch_vec[uid] = float(row["normalizedWeight"])
                bt.logging.info(
                    f"[Epoch {epoch}] UID {uid} | constraints={row['minerConstraints']}/{row['baselineConstraints']} "
                    f"({row['reductionPct']}%) | weight={row['normalizedWeight']} | {row['verdict']}"
                )

            scores = alpha * epoch_vec + (1.0 - alpha) * scores
            total = float(scores.sum())
            if total > 0:
                norm = scores / total
                commit_reveal_on = False
                try:
                    commit_reveal_on = bool(subtensor.commit_reveal_enabled(netuid=netuid))
                except Exception:
                    commit_reveal_on = False

                if commit_reveal_on and hasattr(subtensor, "commit_weights"):
                    ok, msg = subtensor.commit_weights(
                        wallet=wallet,
                        netuid=netuid,
                        uids=metagraph.uids,
                        weights=norm,
                        wait_for_inclusion=True,
                    )
                    bt.logging.info(f"[Epoch {epoch}] commit_weights -> ok={ok} msg={msg}")
                else:
                    ok, msg = subtensor.set_weights(
                        wallet=wallet,
                        netuid=netuid,
                        uids=metagraph.uids,
                        weights=norm,
                        wait_for_inclusion=True,
                    )
                    bt.logging.info(f"[Epoch {epoch}] set_weights -> ok={ok} msg={msg}")

        time.sleep(24)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ProofCraft Bittensor Validator")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--subtensor.network", dest="network", default="test")
    parser.add_argument("--wallet.name", dest="wallet_name", default="proofcraft_owner")
    parser.add_argument("--wallet.hotkey", dest="hotkey_name", default="validator")
    args = parser.parse_args()
    run_validator(args.netuid, args.network, args.wallet_name, args.hotkey_name)
