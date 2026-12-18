import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApiPromise, WsProvider } from '@polkadot/api';
import { Keyring } from '@polkadot/keyring';
import { cryptoWaitReady } from '@polkadot/util-crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const NETUID = 734;
const secrets = JSON.parse(
  fs.readFileSync(path.join(ROOT_DIR, '.secrets', 'bittensor-testnet-wallets.json'), 'utf8')
);
const manifestPath = path.join(ROOT_DIR, 'deployments', 'finneyTestnet.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

function signAndWait(api, tx, signer, label) {
  return new Promise((resolve, reject) => {
    let unsub = null;
    tx.signAndSend(signer, ({ status, dispatchError, txHash }) => {
      if (status.isInBlock || status.isFinalized) {
        if (dispatchError) {
          let errMsg = dispatchError.toString();
          if (dispatchError.isModule) {
            const decoded = api.registry.findMetaError(dispatchError.asModule);
            errMsg = `${decoded.section}.${decoded.name}: ${decoded.docs.join(' ')}`;
          }
          if (unsub) unsub();
          reject(new Error(`[${label}] ${errMsg}`));
          return;
        }
        const blockHash = status.isInBlock ? status.asInBlock.toHex() : status.asFinalized.toHex();
        console.log(`[OK] ${label} | txHash=${txHash.toHex()} | block=${blockHash}`);
        if (unsub) unsub();
        resolve({ txHash: txHash.toHex(), blockHash });
      }
    })
      .then((u) => {
        unsub = u;
      })
      .catch(reject);
  });
}

await cryptoWaitReady();
const keyring = new Keyring({ type: 'sr25519', ss58Format: 42 });
const coldkey = keyring.addFromUri(secrets.coldkey.mnemonic);
const validatorHot = keyring.addFromUri(secrets.validatorHotkey.mnemonic);

const provider = new WsProvider('wss://test.finney.opentensor.ai:443');
const api = await ApiPromise.create({ provider });

const [vPermit, minW, rateLimit, tempo, lastUpdate, subtensorN, stakes] = await Promise.all([
  api.query.subtensorModule.validatorPermit(NETUID),
  api.query.subtensorModule.minAllowedWeights(NETUID),
  api.query.subtensorModule.weightsSetRateLimit(NETUID),
  api.query.subtensorModule.tempo(NETUID),
  api.query.subtensorModule.lastUpdate(NETUID),
  api.query.subtensorModule.subnetworkN(NETUID),
  api.query.subtensorModule.totalHotkeyAlpha(validatorHot.address, NETUID),
]);

console.log(
  JSON.stringify(
    {
      netuid: NETUID,
      subnetworkN: subtensorN.toHuman(),
      validatorPermit: vPermit.toHuman(),
      minAllowedWeights: minW.toHuman(),
      weightsSetRateLimit: rateLimit.toHuman(),
      tempo: tempo.toHuman(),
      lastUpdate: lastUpdate.toHuman(),
      validatorAlphaStake: stakes.toHuman(),
    },
    null,
    2
  )
);

// Tune rate limit & minAllowedWeights so Validator UID 0 can set weights cleanly
try {
  const r1 = await signAndWait(api, api.tx.adminUtils.sudoSetWeightsSetRateLimit(NETUID, 0), coldkey, 'sudoSetWeightsSetRateLimit(734, 0)');
  manifest.extrinsics.setWeightsRateLimit = r1;
} catch (e) {
  console.warn('[WARN] rateLimit:', e.message);
}
try {
  const r2 = await signAndWait(api, api.tx.adminUtils.sudoSetMinAllowedWeights(NETUID, 1), coldkey, 'sudoSetMinAllowedWeights(734, 1)');
  manifest.extrinsics.setMinAllowedWeights = r2;
} catch (e) {
  console.warn('[WARN] minAllowedWeights:', e.message);
}

// Now submit real on-chain setWeights(734, [1], [65535], 0)
try {
  const wRes = await signAndWait(
    api,
    api.tx.subtensorModule.setWeights(NETUID, [1], [65535], 0),
    validatorHot,
    'setWeights(734, [1], [65535], 0)'
  );
  manifest.extrinsics.setWeights = { ...wRes, uid: 1, u16Weight: 65535 };
  delete manifest.extrinsics.weightsNote;
} catch (e) {
  console.warn('[WARN] setWeights after tune:', e.message);
  // Check weights storage anyway
}

const [onChainWeights, vPermitAfter, activeAfter] = await Promise.all([
  api.query.subtensorModule.weights(NETUID, 0),
  api.query.subtensorModule.validatorPermit(NETUID),
  api.query.subtensorModule.active(NETUID),
]);
console.log('On-chain weights for UID 0:', onChainWeights.toHuman(), '| validatorPermit:', vPermitAfter.toHuman(), '| active:', activeAfter.toHuman());
manifest.onChainWeightsUid0 = onChainWeights.toHuman();
manifest.validatorPermit = vPermitAfter.toHuman();

fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');
fs.copyFileSync(manifestPath, path.join(ROOT_DIR, 'web', 'src', 'data', 'finney-deployment.json'));
await api.disconnect();
