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
const NETUID = 734;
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
        const blockHash = status.isInBlock ? status.asInBlock.toHex() : status.asFinalized.toHex();
        console.log(`[OK] ${label} | txHash=${txHash.toHex()} | block=${blockHash}`);
        if (unsub) unsub();
        resolve({ txHash: txHash.toHex(), blockHash, events });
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

const provider = new WsProvider(RPC_WS);
const api = await ApiPromise.create({ provider });

const record = {
  network: 'Bittensor Finney Testnet',
  wsEndpoint: RPC_WS,
  evmRpc: EVM_RPC,
  evmChainId: 945,
  netuid: NETUID,
  deployedAt: new Date().toISOString(),
  wallets: {
    ownerColdkey: coldkey.address,
    validatorHotkey: validatorHot.address,
    minerHotkey: minerHot.address,
    evmDeployer: EVM_DEPLOYER,
  },
  extrinsics: {
    registerNetwork: {
      txHash: '0x06c1d41582fe000069a900cb8bd1105b1623e760111cc65d5ba5bf05e3cd9ce6',
      blockHash: '0xc90b1987132af7cb1a7f33edfa89b50f905af78694cad6b2090cd92cd351c255',
    },
    setSubnetIdentity: {
      txHash: '0x5477901c9739ebdf3763411049bc2b26fe8866bcb117c0ed54f79ba2b3eedce6',
      blockHash: '0x66311fc78fb471727577971c03bd5b3f1e6658cd02f98d303e8ed440092e9aaf',
    },
    burnedRegisterMiner: {
      txHash: '0xe4fff69f7de267174c618eb4ab28cc4b3359fe837b20b77fde9a90dd386be61a',
      blockHash: '0xfa03ef6bb94f4bc7ed262f6de1173d7663f18b89dbcac88d6641f0f26cb1388e',
    },
  },
};

// 1. Activate dTAO subtoken & emission schedule via startCall(734)
try {
  const startRes = await signAndWait(api, api.tx.subtensorModule.startCall(NETUID), coldkey, 'startCall(734)');
  record.extrinsics.startCall = { txHash: startRes.txHash, blockHash: startRes.blockHash };
} catch (err) {
  console.warn('[WARN] startCall:', err.message);
}

// 2. Stake 0.5 tTAO onto Validator Hotkey on NetUID 734
try {
  const stakeRes = await signAndWait(
    api,
    api.tx.subtensorModule.addStake(validatorHot.address, NETUID, 500_000_000n),
    coldkey,
    'addStake(validator, 734, 0.5 tTAO)'
  );
  record.extrinsics.addStakeValidator = { txHash: stakeRes.txHash, blockHash: stakeRes.blockHash };
} catch (err) {
  console.warn('[WARN] addStake:', err.message);
}

// 3. Query live UIDs on NetUID 734
const valUid = Number((await api.query.subtensorModule.uids(NETUID, validatorHot.address)).toString());
const minerUid = Number((await api.query.subtensorModule.uids(NETUID, minerHot.address)).toString());
record.uids = { validatorUid: valUid, minerUid };
console.log(`Live UIDs on NetUID ${NETUID}: validatorUid=${valUid}, minerUid=${minerUid}`);

// 4. Fund Validator Hotkey with 0.05 tTAO for weight-setting tx fees
const feeRes = await signAndWait(
  api,
  api.tx.balances.transferKeepAlive(validatorHot.address, 50_000_000n),
  coldkey,
  'fundValidatorHotkey(0.05 tTAO)'
);
record.extrinsics.fundValidatorHotkey = { txHash: feeRes.txHash, blockHash: feeRes.blockHash };

// 5. Disable Commit-Reveal Weights on NetUID 734 so live weights are immediately inspectable on-chain
try {
  const crRes = await signAndWait(
    api,
    api.tx.adminUtils.sudoSetCommitRevealWeightsEnabled(NETUID, false),
    coldkey,
    'sudoSetCommitRevealWeightsEnabled(734, false)'
  );
  record.extrinsics.disableCommitReveal = { txHash: crRes.txHash, blockHash: crRes.blockHash };
} catch (err) {
  console.warn('[WARN] disableCommitReveal:', err.message);
}

// 6. Run REAL Circom2 Epoch #1 Evaluation across honest vs cheat miners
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

// 7. Submit REAL on-chain weights from Validator Hotkey
try {
  const wRes = await signAndWait(
    api,
    api.tx.subtensorModule.setWeights(NETUID, [minerUid], [scores[0].u16Weight], 0),
    validatorHot,
    `setWeights(734, uid=${minerUid}, w=${scores[0].u16Weight})`
  );
  record.extrinsics.setWeights = {
    txHash: wRes.txHash,
    blockHash: wRes.blockHash,
    uid: minerUid,
    u16Weight: scores[0].u16Weight,
  };
} catch (err) {
  console.warn('[WARN] setWeights direct:', err.message);
  try {
    const commitHash =
      '0x' + crypto.createHash('blake2b512').update(`${NETUID}:${minerUid}:${scores[0].u16Weight}`).digest('hex').slice(0, 64);
    const cwRes = await signAndWait(
      api,
      api.tx.subtensorModule.commitWeights(NETUID, commitHash),
      validatorHot,
      `commitWeights(734)`
    );
    record.extrinsics.commitWeights = { txHash: cwRes.txHash, blockHash: cwRes.blockHash, commitHash };
  } catch (err2) {
    console.warn('[WARN] commitWeights:', err2.message);
    record.extrinsics.weightsNote = `${err.message} | ${err2.message}`;
  }
}

// 8. Bridge 0.25 tTAO to Subtensor EVM Chain 945 deployer via Frontier HashedAddressMapping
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
console.log('Done! Manifest written to deployments/finneyTestnet.json');
