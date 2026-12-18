"""
ProofCraft Bittensor Subnet Validator Neuron.
Orchestrates procedural anti-memorization ZK challenges across all 5 families,
queries Miner Axons in two commit-reveal phases, verifies circuits with the real
`circom2` 3-Tier Adversarial Soundness Engine (`@proofcraft/subnet-core`), computes
super-linear anti-Sybil Pareto weights, and submits weights on Subtensor Finney.
"""
import argparse
import hashlib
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


MAX_CIRCOM_BYTES = 16_000


def run_core_bridge(payload: dict, timeout_sec: int = 30) -> dict:
    proc = subprocess.run(
        ["node", CORE_CLI],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=timeout_sec,
        check=True,
    )
    return json.loads(proc.stdout)


def run_validator(netuid: int, network: str, wallet_name: str, hotkey_name: str, alpha: float = 0.35):
    wallet = bt.Wallet(name=wallet_name, hotkey=hotkey_name)
    subtensor = bt.Subtensor(network=network)
    metagraph = subtensor.metagraph(netuid=netuid)
    dendrite = bt.Dendrite(wallet=wallet)

    bt.logging.info(f"ProofCraft Validator started | netuid={netuid} | network={network} | hotkey={wallet.hotkey.ss58_address}")
    scores = np.zeros(len(metagraph.uids), dtype=np.float64)
    last_hotkeys: List[str] = list(metagraph.hotkeys)
    last_scored_epoch: int = -1
    epoch_empty_attempts: Dict[int, int] = {}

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

        # Red-Team v2.5 Fix [H3]: Derive canonical epoch from block // tempo AND score each epoch ONCE
        # (prevents 180x duplicate EMA corruption & set_weights rate-limit spam!).
        try:
            tempo = max(1, int(subtensor.tempo(netuid=netuid) or 360))
            epoch = max(1, int(subtensor.block) // tempo)
        except Exception:
            epoch = max(1, int(time.time()) // 3600)

        if epoch == last_scored_epoch:
            time.sleep(24)
            continue

        family = FAMILIES[(epoch - 1) % len(FAMILIES)]
        # H-1 Fix: Derive unpredictable, consensus-identical seedHex from the epoch-start Finney block hash
        # so future challenges cannot be precomputed while all Validators keep Yuma vTrust = 1.0000.
        try:
            epoch_start_block = max(1, epoch * tempo)
            epoch_block_hash = str(subtensor.get_block_hash(epoch_start_block) or f"block-{epoch_start_block}")
        except Exception:
            epoch_block_hash = f"fallback-epoch-{epoch}"
        seed_hex = hashlib.sha256(
            f"proofcraft-epoch-{epoch}-{family}-{epoch_block_hash}".encode("utf-8")
        ).hexdigest()

        try:
            challenge = run_core_bridge(
                {"action": "generate", "family": family, "epoch": epoch, "seedHex": seed_hex}
            )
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

        # Wait out the minimum commit-reveal window before requesting Phase-B reveals
        time.sleep(10.5)

        # Phase B: Reveal
        reveal_syn = ProofCraftRevealSynapse(
            challenge_id=challenge["challengeId"],
            epoch=epoch,
        )
        reveal_resps = dendrite.query(axons=axons, synapse=reveal_syn, timeout=15)

        # Red-Team v2.5 Fix [H3]: Fault-isolate EACH miner verification in its own 25s subprocess
        # with strict 16KB source cap so malicious infinite-compile miners can NEVER abort honest miners!
        verified_envelopes = []
        for idx, uid in enumerate(miner_uids):
            c = commit_resps[idx]
            r = reveal_resps[idx]
            src = r.get("optimized_circom") if isinstance(r, dict) else getattr(r, "optimized_circom", None)
            c_hex = c.get("commitment_hex") if isinstance(c, dict) else getattr(c, "commitment_hex", None)
            r_salt = r.get("revealed_salt") if isinstance(r, dict) else getattr(r, "revealed_salt", "")
            if not c_hex or not isinstance(src, str) or not src.strip() or len(src) > MAX_CIRCOM_BYTES:
                continue
            try:
                v_res = run_core_bridge(
                    {
                        "action": "verify_one",
                        "family": family,
                        "epoch": epoch,
                        "seedHex": challenge["seedHex"],
                        "circomSource": src,
                    },
                    timeout_sec=25,
                )
                verified_envelopes.append(
                    {
                        "minerUid": uid,
                        "minerHotkey": metagraph.hotkeys[uid],
                        "challengeId": challenge["challengeId"],
                        "commitmentHex": c_hex,
                        "revealedSalt": r_salt or "",
                        "audit": v_res["audit"],
                    }
                )
            except Exception as miner_err:
                bt.logging.warning(f"[Epoch {epoch}] Slashed/isolated UID {uid} verification error: {miner_err}")

        if verified_envelopes:
            try:
                result = run_core_bridge(
                    {
                        "action": "score_audits",
                        "baselineConstraints": challenge["baselineConstraints"],
                        "baselineWires": challenge.get("baselineWires", 128),
                        "envelopes": verified_envelopes,
                    },
                    timeout_sec=15,
                )
            except Exception as score_err:
                bt.logging.error(f"[Epoch {epoch}] Core scoring error: {score_err}")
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
            # C-2 Fix: Route any unallocated 95% dTAO Sybil Burn Reserve to Subnet Owner Burn UID 0
            epoch_sum = float(epoch_vec.sum())
            if 0.0 < epoch_sum < 1.0 and len(epoch_vec) > 0:
                burn_share = max(0.0, 1.0 - epoch_sum)
                epoch_vec[0] += burn_share
                bt.logging.info(f"[Epoch {epoch}] Routed {burn_share:.4f} Sybil Burn Reserve to Burn UID 0")

            scores = alpha * epoch_vec + (1.0 - alpha) * scores
            total = float(scores.sum())
            if total > 0:
                norm = scores / total
                # H-2 Fix: Process & convert weights using official Bittensor weight_utils + version_key
                try:
                    proc_uids, proc_weights = bt.utils.weight_utils.process_weights_for_netuid(
                        uids=metagraph.uids,
                        weights=norm,
                        netuid=netuid,
                        subtensor=subtensor,
                        metagraph=metagraph,
                    )
                    uint_uids, uint_weights = bt.utils.weight_utils.convert_weights_and_uids_for_emit(
                        uids=proc_uids,
                        weights=proc_weights,
                    )
                except Exception:
                    uint_uids, uint_weights = metagraph.uids, norm

                ok, msg = subtensor.set_weights(
                    wallet=wallet,
                    netuid=netuid,
                    uids=uint_uids,
                    weights=uint_weights,
                    version_key=200,
                    wait_for_inclusion=True,
                )
                bt.logging.info(f"[Epoch {epoch}] set_weights -> ok={ok} msg={msg}")
            last_scored_epoch = epoch
        else:
            # Bounded retry cap so unreachable miners cannot cause infinite query spam all epoch
            attempts = epoch_empty_attempts.get(epoch, 0) + 1
            epoch_empty_attempts[epoch] = attempts
            if attempts >= 2:
                last_scored_epoch = epoch
                epoch_empty_attempts.pop(epoch, None)

        time.sleep(24)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ProofCraft Bittensor Validator")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--subtensor.network", dest="network", default="test")
    parser.add_argument("--wallet.name", dest="wallet_name", default="proofcraft_owner")
    parser.add_argument("--wallet.hotkey", dest="hotkey_name", default="validator")
    args = parser.parse_args()
    run_validator(args.netuid, args.network, args.wallet_name, args.hotkey_name)
