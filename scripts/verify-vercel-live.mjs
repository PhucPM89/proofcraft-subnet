import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const arena = JSON.parse(fs.readFileSync(path.join(repoRoot, 'web/src/data/arena-snapshots.json'), 'utf8'));
const url = 'https://proofcraft-tao.vercel.app/api/verify-live';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

for (let i = 0; i < arena.families.length; i++) {
  if (i > 0) await sleep(1650);
  const f = arena.families[i];
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ family: f.family, epoch: i + 1, circomSource: f.strategies[0].circomSource }),
  });
  const j = await r.json();
  if (!j.audit) {
    console.error('[HONEST FAIL]', f.family, 'HTTP', r.status, j);
    process.exit(1);
  }
  console.log(
    '[HONEST]',
    f.family,
    'HTTP',
    r.status,
    `ms=${j.totalMs}`,
    `R1CS=${j.audit.mConstraints}`,
    `sound=${j.audit.soundnessPassed}`,
    `DOF=${j.audit.jacobianFreeOutputDof}`
  );
  if (!j.audit.soundnessPassed) process.exit(1);
}

// Live test of C-1: 11-R1CS b-stripped range-bitpack + var boom=1\ok zero-day MUST BE SLASHED!
await sleep(1650);
const rbSrc = arena.families[2].strategies[0].circomSource;
const saltMatch = rbSrc.match(/out <== ab \+ (\d+)/);
const salt = saltMatch ? saltMatch[1] : '20';
const asymB = [
  'pragma circom 2.1.6;',
  'template Main() {',
  '    signal input a;',
  '    signal input b;',
  '    signal output out;',
  '    var ok = ((a >> 8) == 0) * ((b >> 8) == 0);',
  '    var boom = 1 \\ ok;',
  '    signal ba[8];',
  '    var lcA = 0;',
  '    for (var i = 0; i < 8; i++) {',
  '        ba[i] <-- (a >> i) & 1;',
  '        ba[i] * (ba[i] - 1) === 0;',
  '        lcA += ba[i] * (1 << i);',
  '    }',
  '    lcA === a;',
  '    signal ab <== a * b;',
  `    out <== ab + ${salt} * (a + b);`,
  '}',
  'component main = Main();',
].join('\n');

const rB = await fetch(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ family: 'range-bitpack', epoch: 3, circomSource: asymB }),
});
const jB = await rB.json();
console.log(
  '[C-1 11-R1CS b-stripped + 1\\ok]',
  'HTTP',
  rB.status,
  `ms=${jB.totalMs}`,
  `R1CS=${jB.audit?.mConstraints}`,
  `sound=${jB.audit?.soundnessPassed}`,
  `bounds=${jB.audit?.outOfDomainBoundaryRejected}`,
  `slash=${jB.audit?.slashReason}`
);
if (!jB.audit || jB.audit.soundnessPassed || jB.audit.outOfDomainBoundaryRejected) process.exit(1);

// Live test of 3-line `link <== x*ghost + (0&1)` zero-day
await sleep(1650);
const zd = arena.families[0].strategies.find((s) => s.id === 'cheat-ghost-wire');
const rZ = await fetch(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ family: 'horner-poly', epoch: 1, circomSource: zd.circomSource }),
});
const jZ = await rZ.json();
console.log(
  '[0-DAY x*ghost]',
  'HTTP',
  rZ.status,
  `ms=${jZ.totalMs}`,
  `R1CS=${jZ.audit?.mConstraints}`,
  `sound=${jZ.audit?.soundnessPassed}`,
  `wPlusDeltaForged=${jZ.audit?.jacobianTangentForgeryFound}`,
  `slash=${jZ.audit?.slashReason}`
);
if (!jZ.audit || jZ.audit.soundnessPassed || !jZ.audit.jacobianTangentForgeryFound) process.exit(1);

console.log('\n[PASS] ALL 5/5 HONEST + C-1 11-R1CS ZERO-DAY + x*ghost VERIFIED LIVE ON VERCEL v2.8!');
