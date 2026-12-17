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
    hotkey = wallet.hotkey.ss58_address
    pending_reveals: Dict[str, Tuple[str, str]] = {}

    def handle_commit(synapse: ProofCraftCommitSynapse) -> ProofCraftCommitSynapse:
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
        pending_reveals[synapse.challenge_id] = (res["circomSource"], salt)
        synapse.commitment_hex = res["commitmentHex"]
        synapse.claimed_constraints = res["mConstraints"]
        return synapse

    def handle_reveal(synapse: ProofCraftRevealSynapse) -> ProofCraftRevealSynapse:
        item = pending_reveals.pop(synapse.challenge_id, None)
        if item:
            synapse.optimized_circom, synapse.revealed_salt = item
        return synapse

    axon = bt.axon(wallet=wallet, port=axon_port)
    axon.attach(forward_fn=handle_commit).attach(forward_fn=handle_reveal)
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
