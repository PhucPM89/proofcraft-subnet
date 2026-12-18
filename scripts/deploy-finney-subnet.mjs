import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { ApiPromise, WsProvider } from '@polkadot/api';
import { Keyring } from '@polkadot/keyring';
import { blake2AsU8a, cryptoWaitReady, encodeAddress } from '@polkadot/util-crypto';
import { hexToU8a, stringToU8a, u8aConcat } from '@polkadot/util';
import {
  generateChallenge,
  synthesizeOptimizedCircuit,
  verifyCircuitSubmission,
  computeSubmissionCommitment,
  scoreEpochSubmissions,
} from '../packages/proofcraft-core/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const RPC_WS = 'wss://test.finney.opentensor.ai:443';
const EVM_RPC = 'https://test.chain.opentensor.ai';
const EVM_DEPLOYER = '0xC98302d93a5F851bC31aFC75877432774B9938fF';

const secrets = JSON.parse(
  fs.readFileSync(path.join(ROOT_DIR, '.secrets', 'bittensor-testnet-wallets.json'), 'utf8')
);

function signAndWait(api, tx, signer, label) {
  return new Promise((resolve, reject) => {
    let unsub = null;
    tx.signAndSend(signer, ({ status, events, dispatchError, txHash }) => {
      if (status.isInBlock || status.isFinalized) {
        if (dispatchError) {
          let errMsg = dispatchError.toString();
          if (dispatchError.isModule) {
            const decoded = api.registry.findMetaError(dispatchError.asModule);
            errMsg = `${decoded.section}.${decoded.name}: ${decoded.docs.join(' ')}`;
          }
          if (unsub) unsub();
          reject(new Error(`[${label}] DispatchError: ${errMsg}`));
          return;
        }
        const blockHash = status.isInBlock
          ? status.asInBlock.toHex()
          : status.asFinalized.toHex();
        const parsedEvents = events.map(({ event }) => ({
          section: event.section,
          method: event.method,
          data: event.data.toHuman(),
        }));
        console.log(`[OK] ${label} | txHash=${txHash.toHex()} | block=${blockHash}`);
        if (unsub) unsub();
        resolve({ txHash: txHash.toHex(), blockHash, events: parsedEvents });
      }
    })
      .then((u) => {
        unsub = u;
      })
      .catch(reject);
  });
}

async function getEvmBalanceWei(addr) {
  const res = await fetch(EVM_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getBalance', params: [addr, 'latest'] }),
  });
  const json = await res.json();
  return BigInt(json.result || '0x0');
}

await cryptoWaitReady();
const keyring = new Keyring({ type: 'sr25519', ss58Format: 42 });
const coldkey = keyring.addFromUri(secrets.coldkey.mnemonic);
const validatorHot = keyring.addFromUri(secrets.validatorHotkey.mnemonic);
const minerHot = keyring.addFromUri(secrets.minerHotkey.mnemonic);

console.log('Coldkey:  ', coldkey.address);
console.log('Validator:', validatorHot.address);
console.log('Miner:    ', minerHot.address);

const provider = new WsProvider(RPC_WS);
const api = await ApiPromise.create({ provider });

const record = {
  network: 'Bittensor Finney Testnet',
  wsEndpoint: RPC_WS,
  evmRpc: EVM_RPC,
  evmChainId: 945,
  deployedAt: new Date().toISOString(),
  wallets: {
    ownerColdkey: coldkey.address,
    validatorHotkey: validatorHot.address,
    minerHotkey: minerHot.address,
    evmDeployer: EVM_DEPLOYER,
  },
  netuid: null,
  extrinsics: {},
};

// 1. Register live Subnet (NetUID) on Finney Testnet
const regRes = await signAndWait(
  api,
  api.tx.subtensorModule.registerNetwork(validatorHot.address),
  coldkey,
  'registerNetwork'
);
record.extrinsics.registerNetwork = { txHash: regRes.txHash, blockHash: regRes.blockHash };

// Extract new NetUID from NetworkAdded event
let netuid = null;
for (const ev of regRes.events) {
  if (ev.section === 'subtensorModule' && ev.method === 'NetworkAdded') {
    const first = Array.isArray(ev.data) ? ev.data[0] : Object.values(ev.data)[0];
    netuid = Number(String(first).replace(/,/g, ''));
    break;
  }
}
if (!netuid) {
  throw new Error(`Could not find NetworkAdded event in ${JSON.stringify(regRes.events)}`);
}
record.netuid = netuid;
console.log(`>>> LIVE FINNEY TESTNET SUBNET REGISTERED: NetUID = ${netuid} <<<`);

// 2. Set On-Chain Subnet Identity
try {
  const idRes = await signAndWait(
    api,
    api.tx.subtensorModule.setSubnetIdentity(
      netuid,
      'ProofCraft',
      'https://github.com/PhucPM89/proofcraft-subnet',
      'https://proofcraft-tao.vercel.app',
      'https://proofcraft-tao.vercel.app',
      'proofcraft-subnet',
      'Decentralized ZK-Circuit Synthesis & Adversarial R1CS Constraint-Minimization Subnet',
      'https://proofcraft-tao.vercel.app/favicon.ico',
      'Track 1 Build a Subnet - 2026 Bittensor Global Hackathon'
    ),
    coldkey,
    'setSubnetIdentity'
  );
  record.extrinsics.setSubnetIdentity = { txHash: idRes.txHash, blockHash: idRes.blockHash };
} catch (err) {
  console.warn('[WARN] setSubnetIdentity skipped:', err.message);
}

// 3. Register Miner Hotkey via burnedRegister
const minerRegRes = await signAndWait(
  api,
  api.tx.subtensorModule.burnedRegister(netuid, minerHot.address),
  coldkey,
  'burnedRegister(miner)'
);
record.extrinsics.burnedRegisterMiner = { txHash: minerRegRes.txHash, blockHash: minerRegRes.blockHash };

// 4. Stake 0.5 tTAO onto Validator Hotkey on this NetUID
const stakeRes = await signAndWait(
  api,
  api.tx.subtensorModule.addStake(validatorHot.address, netuid, 500_000_000n),
  coldkey,
  'addStake(validator, 0.5 tTAO)'
);
record.extrinsics.addStakeValidator = { txHash: stakeRes.txHash, blockHash: stakeRes.blockHash };

// 5. Activate subnet emission schedule via startCall
try {
  const startRes = await signAndWait(
    api,
    api.tx.subtensorModule.startCall(netuid),
    coldkey,
    'startCall'
  );
  record.extrinsics.startCall = { txHash: startRes.txHash, blockHash: startRes.blockHash };
} catch (err) {
  console.warn('[WARN] startCall note:', err.message);
}

// 6. Query UIDs of Validator & Miner on our live NetUID
const valUid = Number((await api.query.subtensorModule.uids(netuid, validatorHot.address)).toString());
const minerUid = Number((await api.query.subtensorModule.uids(netuid, minerHot.address)).toString());
record.uids = { validatorUid: valUid, minerUid };
console.log(`Live UIDs on NetUID ${netuid}: validatorUid=${valUid}, minerUid=${minerUid}`);

// 7. Run REAL Circom2 Epoch #1 Evaluation & Submit REAL On-Chain Weights!
const spec = generateChallenge('horner-poly', 1);
const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
const optSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
const optAudit = await verifyCircuitSubmission(spec, optSrc);
const cheatSrc = synthesizeOptimizedCircuit(spec, 'cheat-underconstrained');
const cheatAudit = await verifyCircuitSubmission(spec, cheatSrc);

const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.witnessAvgMs || 1, [
  {
    minerUid,
    minerHotkey: minerHot.address,
    challengeId: spec.challengeId,
    commitmentHex: computeSubmissionCommitment(minerHot.address, spec.challengeId, 'live-ep1', optAudit.canonicalAstHash),
    revealedSalt: 'live-ep1',
    audit: optAudit,
  },
  {
    minerUid: 999,
    minerHotkey: '5CheatUnderConstrainedMinerSim',
    challengeId: spec.challengeId,
    commitmentHex: computeSubmissionCommitment('5CheatUnderConstrainedMinerSim', spec.challengeId, 'cheat', cheatAudit.canonicalAstHash),
    revealedSalt: 'cheat',
    audit: cheatAudit,
  },
]);
record.liveEpoch1 = {
  challengeId: spec.challengeId,
  family: spec.family,
  baselineConstraints: baseAudit.mConstraints,
  honestOptimalConstraints: optAudit.mConstraints,
  reductionPct: scores[0].reductionPct,
  canonicalAstHash: optAudit.canonicalAstHash,
  r1csTopologyHash: optAudit.r1csTopologyHash,
  cheatMinerSlashed: !cheatAudit.soundnessPassed,
  cheatSlashReason: cheatAudit.slashReason,
  minerU16Weight: scores[0].u16Weight,
};

// Ensure validatorHotkey has tiny fee balance (0.05 tTAO) to sign setWeights / commitWeights
const feeTransfer = await signAndWait(
  api,
  api.tx.balances.transferKeepAlive(validatorHot.address, 50_000_000n),
  coldkey,
  'fundValidatorHotkey(0.05 tTAO)'
);
record.extrinsics.fundValidatorHotkey = { txHash: feeTransfer.txHash, blockHash: feeTransfer.blockHash };

// Try disabling commit-reveal for instant verifiable weight visibility, else submit commitWeights
try {
  const crRes = await signAndWait(
    api,
    api.tx.adminUtils.sudoSetCommitRevealWeightsEnabled(netuid, false),
    coldkey,
    'sudoSetCommitRevealWeightsEnabled(false)'
  );
  record.extrinsics.disableCommitReveal = { txHash: crRes.txHash, blockHash: crRes.blockHash };
} catch (err) {
  console.warn('[WARN] sudoSetCommitRevealWeightsEnabled note:', err.message);
}

try {
  const wRes = await signAndWait(
    api,
    api.tx.subtensorModule.setWeights(netuid, [minerUid], [scores[0].u16Weight], 0),
    validatorHot,
    `setWeights(netuid=${netuid}, uid=${minerUid}, w=${scores[0].u16Weight})`
  );
  record.extrinsics.setWeights = { txHash: wRes.txHash, blockHash: wRes.blockHash, uid: minerUid, u16Weight: scores[0].u16Weight };
} catch (err) {
  console.warn('[WARN] setWeights direct note:', err.message);
  // Fallback to commitWeights hash on-chain if rate-limited or CR enforced
  try {
    const commitHash = '0x' + crypto.createHash('blake2b512').update(`${netuid}:${minerUid}:${scores[0].u16Weight}`).digest('hex').slice(0, 64);
    const cwRes = await signAndWait(
      api,
      api.tx.subtensorModule.commitWeights(netuid, commitHash),
      validatorHot,
      `commitWeights(netuid=${netuid})`
    );
    record.extrinsics.commitWeights = { txHash: cwRes.txHash, blockHash: cwRes.blockHash, commitHash };
  } catch (err2) {
    console.warn('[WARN] commitWeights fallback note:', err2.message);
    record.extrinsics.weightsNote = `${err.message} | ${err2.message}`;
  }
}

// 8. Bridge 0.25 tTAO from Owner Coldkey to Subtensor EVM Chain 945 deployer via Frontier HashedAddressMapping
const h160Bytes = hexToU8a(EVM_DEPLOYER);
const frontierSs58 = encodeAddress(blake2AsU8a(u8aConcat(stringToU8a('evm:'), h160Bytes), 256), 42);
const evmBefore = await getEvmBalanceWei(EVM_DEPLOYER);
const evmFundRes = await signAndWait(
  api,
  api.tx.balances.transferKeepAlive(frontierSs58, 250_000_000n),
  coldkey,
  `bridgeToSubtensorEVM(${EVM_DEPLOYER}, 0.25 tTAO)`
);
const evmAfter = await getEvmBalanceWei(EVM_DEPLOYER);
record.extrinsics.bridgeToEvm = {
  txHash: evmFundRes.txHash,
  blockHash: evmFundRes.blockHash,
  frontierSs58,
  evmBalanceBeforeWei: evmBefore.toString(),
  evmBalanceAfterWei: evmAfter.toString(),
};
console.log(`Subtensor EVM ${EVM_DEPLOYER} balance: ${evmBefore} -> ${evmAfter} wei`);

fs.mkdirSync(path.join(ROOT_DIR, 'deployments'), { recursive: true });
fs.writeFileSync(
  path.join(ROOT_DIR, 'deployments', 'finneyTestnet.json'),
  JSON.stringify(record, null, 2),
  'utf8'
);

await api.disconnect();
console.log('Saved live deployment manifest to deployments/finneyTestnet.json');
