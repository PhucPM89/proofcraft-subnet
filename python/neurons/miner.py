"""
ProofCraft Bittensor Subnet Miner Neuron.
Listens on a Bittensor Axon for Phase-A Commit & Phase-B Reveal ZK optimization challenges,
synthesizes minimal sound Circom R1CS circuits via `@proofcraft/subnet-core`, caches the
salted commitment locally, and reveals only in Phase B to defeat frontrunners.
"""
import argparse
import json
import os
import secrets
import subprocess
import time
from typing import Dict, Tuple

import bittensor as bt

from proofcraft.protocol import ProofCraftCommitSynapse, ProofCraftRevealSynapse

CORE_CLI = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "core-bridge.mjs")
)


def run_core_bridge(payload: dict) -> dict:
    proc = subprocess.run(
        ["node", CORE_CLI],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout)


def run_miner(netuid: int, network: str, wallet_name: str, hotkey_name: str, axon_port: int, strategy: str):
    wallet = bt.wallet(name=wallet_name, hotkey=hotkey_name)
    subtensor = bt.subtensor(network=network)
    metagraph = subtensor.metagraph(netuid=netuid)
    hotkey = wallet.hotkey.ss58_address
    # Red-Team v2.4: Key reveals strictly by (validator_hotkey, challenge_id) with bounded LRU cap (256)
    pending_reveals: Dict[Tuple[str, str], Tuple[str, str]] = {}
    MAX_PENDING_REVEALS = 256

    def is_authorized_validator(caller_hotkey: str) -> Tuple[bool, str]:
        if not caller_hotkey:
            return True, "Missing dendrite hotkey"
        if caller_hotkey not in metagraph.hotkeys:
            metagraph.sync(subtensor=subtensor)
        if caller_hotkey not in metagraph.hotkeys:
            return True, f"Unregistered caller hotkey: {caller_hotkey}"
        uid = metagraph.hotkeys.index(caller_hotkey)
        has_permit = bool(metagraph.validator_permit[uid])
        has_stake = float(metagraph.S[uid]) > 0.0
        if not (has_permit or has_stake):
            return True, f"Caller UID {uid} lacks validator permit/stake"
        return False, "Authorized validator"

    def blacklist_commit(synapse: ProofCraftCommitSynapse) -> Tuple[bool, str]:
        return is_authorized_validator(getattr(synapse.dendrite, "hotkey", "") or "")

    def blacklist_reveal(synapse: ProofCraftRevealSynapse) -> Tuple[bool, str]:
        caller = getattr(synapse.dendrite, "hotkey", "") or ""
        blocked, reason = is_authorized_validator(caller)
        if blocked:
            return True, reason
        if (caller, synapse.challenge_id) not in pending_reveals:
            return True, "No commit recorded for this validator hotkey and challenge_id"
        return False, "Authorized Phase-B reveal"

    def handle_commit(synapse: ProofCraftCommitSynapse) -> ProofCraftCommitSynapse:
        caller = getattr(synapse.dendrite, "hotkey", "") or "unknown"
        salt = secrets.token_hex(16)
        res = run_core_bridge(
            {
                "action": "synthesize_and_commit",
                "family": synapse.family,
                "epoch": synapse.epoch,
                "seedHex": synapse.seed_hex,
                "minerHotkey": hotkey,
                "salt": salt,
                "strategy": strategy,
            }
        )
        if len(pending_reveals) >= MAX_PENDING_REVEALS:
            oldest_key = next(iter(pending_reveals))
            pending_reveals.pop(oldest_key, None)
        pending_reveals[(caller, synapse.challenge_id)] = (res["circomSource"], salt)
        synapse.commitment_hex = res["commitmentHex"]
        synapse.claimed_constraints = res["mConstraints"]
        return synapse

    def handle_reveal(synapse: ProofCraftRevealSynapse) -> ProofCraftRevealSynapse:
        caller = getattr(synapse.dendrite, "hotkey", "") or "unknown"
        item = pending_reveals.pop((caller, synapse.challenge_id), None)
        if item:
            synapse.optimized_circom, synapse.revealed_salt = item
        return synapse

    axon = bt.axon(wallet=wallet, port=axon_port)
    axon.attach(forward_fn=handle_commit, blacklist_fn=blacklist_commit).attach(
        forward_fn=handle_reveal, blacklist_fn=blacklist_reveal
    )
    subtensor.serve_axon(netuid=netuid, axon=axon)
    axon.start()
    bt.logging.info(
        f"ProofCraft Miner serving on port {axon_port} | netuid={netuid} | strategy={strategy} | hotkey={hotkey}"
    )

    try:
        while True:
            time.sleep(30)
    except KeyboardInterrupt:
        axon.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ProofCraft Bittensor Miner")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--subtensor.network", dest="network", default="test")
    parser.add_argument("--wallet.name", dest="wallet_name", default="proofcraft_owner")
    parser.add_argument("--wallet.hotkey", dest="hotkey_name", default="miner")
    parser.add_argument("--axon.port", dest="axon_port", type=int, default=8091)
    parser.add_argument("--strategy", default="honest-optimal")
    args = parser.parse_args()
    run_miner(args.netuid, args.network, args.wallet_name, args.hotkey_name, args.axon_port, args.strategy)
