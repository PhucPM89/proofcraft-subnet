import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApiPromise, WsProvider } from '@polkadot/api';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../deployments/finneyTestnet.json'), 'utf8')
);
const NETUID = manifest.netuid;
const HUB = manifest.subtensorEvm.bountyHubAddress;

async function evmRpc(method, params) {
  const res = await fetch(manifest.evmRpc, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const json = await res.json();
  if (json.error) throw new Error(json.error.message);
  return json.result;
}

console.log(`\n=== ProofCraft Zero-Key Live On-Chain Verifier (NetUID ${NETUID} + Chain 945) ===\n`);

// 1. Verify Bittensor Finney Testnet NetUID 734
const provider = new WsProvider(manifest.wsEndpoint);
const api = await ApiPromise.create({ provider });
const header = await api.rpc.chain.getHeader();
const [subN, identity, valUid, minerUid, valAlpha, crEnabled, weights0, minerAxon] = await Promise.all([
  api.query.subtensorModule.subnetworkN(NETUID),
  api.query.subtensorModule.subnetIdentitiesV3(NETUID),
  api.query.subtensorModule.uids(NETUID, manifest.wallets.validatorHotkey),
  api.query.subtensorModule.uids(NETUID, manifest.wallets.minerHotkey),
  api.query.subtensorModule.totalHotkeyAlpha(manifest.wallets.validatorHotkey, NETUID),
  api.query.subtensorModule.commitRevealWeightsEnabled(NETUID),
  api.query.subtensorModule.weights(NETUID, 0),
  api.query.subtensorModule.axons(NETUID, manifest.wallets.minerHotkey),
]);
await api.disconnect();

const finneyCheck = {
  blockNumber: header.number.toNumber(),
  netuid: NETUID,
  subnetworkN: Number(subN.toString()),
  identity: identity.toHuman(),
  validatorUid: Number(valUid.toString()),
  minerUid: Number(minerUid.toString()),
  validatorAlphaStakeRao: valAlpha.toString(),
  commitRevealWeightsEnabled: crEnabled.toHuman(),
  liveWeightsUid0: weights0.toHuman(),
  liveMinerAxon: minerAxon.toHuman(),
};
console.log('[1/2] Bittensor Finney Testnet Live State:');
console.log(JSON.stringify(finneyCheck, null, 2));
if (finneyCheck.subnetworkN < 2) throw new Error('Expected >= 2 registered neurons on NetUID 734');
if (!Array.isArray(finneyCheck.liveWeightsUid0) || finneyCheck.liveWeightsUid0.length === 0) {
  throw new Error('Expected live non-zero weights for UID 0 on NetUID 734');
}

// 2. Verify Subtensor EVM Chain 945 ProofCraftBountyHub via pure JSON-RPC
// Selectors: subnetNetuid()=0x..., totalBountiesSettled()=..., etc. Use keccak or precomputed selectors:
const chainIdHex = await evmRpc('eth_chainId', []);
const code = await evmRpc('eth_getCode', [HUB, 'latest']);
const txReceipt = await evmRpc('eth_getTransactionReceipt', [
  manifest.subtensorEvm.liveTransactions.settleBountyEip712Tx,
]);
const attReceipt = await evmRpc('eth_getTransactionReceipt', [
  manifest.subtensorEvm.liveTransactions.recordEpochAttestationTx,
]);

const evmCheck = {
  chainId: parseInt(chainIdHex, 16),
  bountyHubAddress: HUB,
  bytecodeBytes: (code.length - 2) / 2,
  settleBountyEip712TxStatus: txReceipt?.status === '0x1' ? 'SUCCESS (0x1)' : 'FAILED',
  settleBountyBlock: txReceipt ? parseInt(txReceipt.blockNumber, 16) : null,
  epochAttestationTxStatus: attReceipt?.status === '0x1' ? 'SUCCESS (0x1)' : 'FAILED',
  epochAttestationBlock: attReceipt ? parseInt(attReceipt.blockNumber, 16) : null,
};
console.log('\n[2/2] Subtensor EVM Chain 945 Live State:');
console.log(JSON.stringify(evmCheck, null, 2));

if (
  evmCheck.chainId !== 945 ||
  evmCheck.bytecodeBytes < 1000 ||
  evmCheck.settleBountyEip712TxStatus !== 'SUCCESS (0x1)' ||
  evmCheck.epochAttestationTxStatus !== 'SUCCESS (0x1)'
) {
  throw new Error('Subtensor EVM live verification invariant failed');
}
console.log('\n[PASS] ALL LIVE ON-CHAIN INVARIANTS VERIFIED ON FINNEY NETUID 734 & SUBTENSOR EVM CHAIN 945!\n');
