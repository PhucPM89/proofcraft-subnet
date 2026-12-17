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
import threading
import time
from typing import Dict, Tuple

import bittensor as bt

from proofcraft.protocol import ProofCraftCommitSynapse, ProofCraftRevealSynapse

CORE_CLI = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "core-bridge.mjs")
)
MIN_REVEAL_DELAY_SECONDS = 10.0
METAGRAPH_SYNC_COOLDOWN_SECONDS = 60.0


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


def run_miner(
    netuid: int,
    network: str,
    wallet_name: str,
    hotkey_name: str,
    axon_port: int,
    strategy: str,
    min_validator_stake: float = 0.1,
    require_validator_permit: bool = True,
):
    wallet = bt.wallet(name=wallet_name, hotkey=hotkey_name)
    subtensor = bt.subtensor(network=network)
    metagraph = subtensor.metagraph(netuid=netuid)
    hotkey = wallet.hotkey.ss58_address
    # Red-Team v2.5 Fix [H2]: Thread-safe lock + commit timestamp enforcing MIN_REVEAL_DELAY_SECONDS
    # so rival miners cannot steal circuits inside Phase-A!
    state_lock = threading.Lock()
    pending_reveals: Dict[Tuple[str, str], Tuple[str, str, float]] = {}
    last_sync_ts = [time.monotonic()]
    MAX_PENDING_REVEALS = 256

    def is_authorized_validator(caller_hotkey: str) -> Tuple[bool, str]:
        if not caller_hotkey:
            return True, "Missing dendrite hotkey"
        with state_lock:
            # Round-4 Fix [MED-2]: Periodically refresh metagraph for ALL hotkeys (not only unknown ones)
            # so stake changes and granted/revoked validator_permit are always reflected!
            now = time.monotonic()
            if now - last_sync_ts[0] >= METAGRAPH_SYNC_COOLDOWN_SECONDS:
                metagraph.sync(subtensor=subtensor)
                last_sync_ts[0] = now
            if caller_hotkey not in metagraph.hotkeys:
                return True, f"Unregistered caller hotkey: {caller_hotkey}"
            uid = metagraph.hotkeys.index(caller_hotkey)
            has_permit = bool(metagraph.validator_permit[uid])
            stake = float(metagraph.S[uid])
        # Require explicit validator_permit (configurable on newly spawned testnets) + min stake threshold
        if (require_validator_permit and not has_permit) or stake < min_validator_stake:
            return True, f"Caller UID {uid} lacks validator_permit ({has_permit}) or min stake ({stake} < {min_validator_stake})"
        return False, "Authorized validator"

    def blacklist_commit(synapse: ProofCraftCommitSynapse) -> Tuple[bool, str]:
        return is_authorized_validator(getattr(synapse.dendrite, "hotkey", "") or "")

    def blacklist_reveal(synapse: ProofCraftRevealSynapse) -> Tuple[bool, str]:
        caller = getattr(synapse.dendrite, "hotkey", "") or ""
        blocked, reason = is_authorized_validator(caller)
        if blocked:
            return True, reason
        with state_lock:
            item = pending_reveals.get((caller, synapse.challenge_id))
        if item is None:
            return True, "No commit recorded for this validator hotkey and challenge_id"
        if time.monotonic() - item[2] < MIN_REVEAL_DELAY_SECONDS:
            return True, f"Phase-B reveal requested too early (< {MIN_REVEAL_DELAY_SECONDS}s commit-reveal window)"
        return False, "Authorized Phase-B reveal"

    def handle_commit(synapse: ProofCraftCommitSynapse) -> ProofCraftCommitSynapse:
        caller = getattr(synapse.dendrite, "hotkey", "") or "unknown"
        salt = secrets.token_hex(16)
        try:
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
        except Exception as err:
            bt.logging.error(f"Miner commit bridge error for {synapse.challenge_id}: {err}")
            return synapse
        with state_lock:
            if len(pending_reveals) >= MAX_PENDING_REVEALS:
                oldest_key = next(iter(pending_reveals))
                pending_reveals.pop(oldest_key, None)
            pending_reveals[(caller, synapse.challenge_id)] = (res["circomSource"], salt, time.monotonic())
        synapse.commitment_hex = res["commitmentHex"]
        synapse.claimed_constraints = res["mConstraints"]
        return synapse

    def handle_reveal(synapse: ProofCraftRevealSynapse) -> ProofCraftRevealSynapse:
        caller = getattr(synapse.dendrite, "hotkey", "") or "unknown"
        with state_lock:
            item = pending_reveals.get((caller, synapse.challenge_id))
            if item and time.monotonic() - item[2] >= MIN_REVEAL_DELAY_SECONDS:
                pending_reveals.pop((caller, synapse.challenge_id), None)
            else:
                item = None
        if item:
            synapse.optimized_circom, synapse.revealed_salt = item[0], item[1]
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
    parser.add_argument(
        "--min-validator-stake",
        dest="min_validator_stake",
        type=float,
        default=None,
        help="Minimum validator stake in TAO (defaults to 0.1 on testnet, 100.0 on finney mainnet)",
    )
    parser.add_argument(
        "--allow-testnet-no-permit",
        dest="allow_testnet_no_permit",
        action="store_true",
        help="Allow testnet validators with >= min_validator_stake before first tempo sets validator_permit",
    )
    args = parser.parse_args()
    default_min_stake = 0.1 if args.network == "test" else 100.0
    min_stake = args.min_validator_stake if args.min_validator_stake is not None else default_min_stake
    require_permit = not (args.allow_testnet_no_permit and args.network == "test")
    run_miner(
        args.netuid,
        args.network,
        args.wallet_name,
        args.hotkey_name,
        args.axon_port,
        args.strategy,
        min_validator_stake=min_stake,
        require_validator_permit=require_permit,
    )
