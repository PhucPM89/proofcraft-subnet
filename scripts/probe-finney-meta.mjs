import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApiPromise, WsProvider } from '@polkadot/api';
import { blake2AsU8a, encodeAddress } from '@polkadot/util-crypto';
import { hexToU8a, stringToU8a, u8aConcat } from '@polkadot/util';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const secrets = JSON.parse(
  fs.readFileSync(path.join(ROOT_DIR, '.secrets', 'bittensor-testnet-wallets.json'), 'utf8')
);
const evmAddr = '0xC98302d93a5F851bC31aFC75877432774B9938fF';

const provider = new WsProvider('wss://test.finney.opentensor.ai:443');
const api = await ApiPromise.create({ provider });

const acct = await api.query.system.account(secrets.coldkey.ss58);
const freeRao = BigInt(acct.data.free.toString());
const totalNetworks = Number((await api.query.subtensorModule.totalNetworks()).toString());
const lockCost = api.query.subtensorModule.networkMinLockCost
  ? BigInt((await api.query.subtensorModule.networkMinLockCost()).toString())
  : 0n;

// Standard Frontier HashedAddressMapping: blake2_256("evm:" ++ h160)
const h160Bytes = hexToU8a(evmAddr);
const frontierSs58 = encodeAddress(blake2AsU8a(u8aConcat(stringToU8a('evm:'), h160Bytes), 256), 42);
// TruncatedAddressMapping alternative: h160 ++ 12 zero bytes
const truncatedSs58 = encodeAddress(u8aConcat(h160Bytes, new Uint8Array(12)), 42);

const fns = [
  'registerNetwork',
  'registerNetworkWithIdentity',
  'setSubnetIdentity',
  'burnedRegister',
  'addStake',
  'setWeights',
  'commitWeights',
  'commitTimelockedWeights',
  'startCall',
];
const meta = {};
for (const fn of fns) {
  const tx = api.tx.subtensorModule?.[fn];
  if (tx) {
    meta[fn] = tx.meta.args.map((a) => `${a.name.toString()}:${a.type.toString()}`);
  }
}

const adminFns = [];
if (api.tx.adminUtils) {
  for (const k of Object.keys(api.tx.adminUtils)) {
    if (k.toLowerCase().includes('commit') || k.toLowerCase().includes('weight')) {
      adminFns.push(`${k}(${api.tx.adminUtils[k].meta.args.map((a) => `${a.name}:${a.type}`).join(', ')})`);
    }
  }
}

console.log(
  JSON.stringify(
    {
      coldkey: secrets.coldkey.ss58,
      freeRao: freeRao.toString(),
      freeTAO: Number(freeRao) / 1e9,
      totalNetworks,
      lockCostTAO: Number(lockCost) / 1e9,
      frontierSs58,
      truncatedSs58,
      subtensorTxMeta: meta,
      adminWeightFns: adminFns,
    },
    null,
    2
  )
);

await api.disconnect();
