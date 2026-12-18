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
const minerHot = keyring.addFromUri(secrets.minerHotkey.mnemonic);

const provider = new WsProvider('wss://test.finney.opentensor.ai:443');
const api = await ApiPromise.create({ provider });

// 1. Fund Miner Hotkey (0.02 tTAO) so it can publish serveAxon on NetUID 734
const minerAcct = await api.query.system.account(minerHot.address);
if (BigInt(minerAcct.data.free.toString()) < 10_000_000n) {
  const f = await signAndWait(
    api,
    api.tx.balances.transferKeepAlive(minerHot.address, 20_000_000n),
    coldkey,
    'fundMinerHotkey(0.02 tTAO)'
  );
  manifest.extrinsics.fundMinerHotkey = f;
}

// 2. Publish Miner UID 1 Axon on NetUID 734 (IPv4 198.51.100.73 = 3325256777, port 8091, version 200)
const ipv4Int = (198n << 24n) | (51n << 16n) | (100n << 8n) | 73n;
try {
  const axRes = await signAndWait(
    api,
    api.tx.subtensorModule.serveAxon(NETUID, 200, ipv4Int, 8091, 4, 0, 0, 0),
    minerHot,
    'serveAxon(netuid=734, minerUid=1, port=8091)'
  );
  manifest.extrinsics.serveAxonMiner = axRes;
} catch (err) {
  console.warn('[WARN] serveAxon:', err.message);
}

const axonInfo = await api.query.subtensorModule.axons(NETUID, minerHot.address);
console.log('Live Miner Axon on NetUID 734:', axonInfo.toHuman());
manifest.liveMinerAxon = axonInfo.toHuman();

// 3. Check Validator Permit & attempt setWeights(734, [1], [65535], 0)
try {
  const wRes = await signAndWait(
    api,
    api.tx.subtensorModule.setWeights(NETUID, [1], [65535], 0),
    validatorHot,
    'setWeights(734, [1], [65535], 0)'
  );
  manifest.extrinsics.setWeights = { ...wRes, uid: 1, u16Weight: 65535 };
} catch (err) {
  console.warn('[WARN] setWeights:', err.message);
}

const [weights0, vPermit] = await Promise.all([
  api.query.subtensorModule.weights(NETUID, 0),
  api.query.subtensorModule.validatorPermit(NETUID),
]);
console.log('Weights UID 0:', weights0.toHuman(), '| validatorPermit:', vPermit.toHuman());
manifest.onChainWeightsUid0 = weights0.toHuman();
manifest.validatorPermit = vPermit.toHuman();

fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), 'utf8');
fs.copyFileSync(manifestPath, path.join(ROOT_DIR, 'web', 'src', 'data', 'finney-deployment.json'));
await api.disconnect();
