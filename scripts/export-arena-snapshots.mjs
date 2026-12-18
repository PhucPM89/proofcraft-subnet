import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateChallenge,
  synthesizeOptimizedCircuit,
  verifyCircuitSubmission,
  computeSubmissionCommitment,
  scoreEpochSubmissions,
} from '../packages/proofcraft-core/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

const FAMILIES = [
  'horner-poly',
  'sbox-round',
  'range-bitpack',
  'zkml-dot',
  'conditional-mux',
];

const out = {
  generatedAt: new Date().toISOString(),
  compiler: 'circom2 2.2.3 (real binary R1CS + WASM witness)',
  families: [],
};

for (let i = 0; i < FAMILIES.length; i++) {
  const family = FAMILIES[i];
  const spec = generateChallenge(family, i + 1);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);

  const strategies = [
    { id: 'honest-optimal', label: 'Honest Optimal Miner', kind: 'honest' },
    { id: 'honest-partial', label: 'Honest Partial Miner', kind: 'honest' },
    { id: 'cheat-underconstrained', label: 'Attack: Under-Constrained (<--)', kind: 'attack' },
    { id: 'cheat-ghost-wire', label: 'Attack: Ghost-Wire Decoy (<--)', kind: 'attack' },
    { id: 'cheat-wrong-output', label: 'Attack: Corrupted Logic', kind: 'attack' },
    { id: 'cheat-deadvar-sybil', label: 'Attack: Dead-Var Sybil Clone', kind: 'sybil' },
  ];

  const submissions = [];
  for (const st of strategies) {
    let src;
    if (st.id === 'cheat-ghost-wire') {
      if (family === 'horner-poly') {
        const coeffs = spec.params.coeffs;
        const d = spec.params.degree;
        let expr = `${coeffs[d]}`;
        for (let k = d - 1; k >= 0; k--) expr = `(${expr}) * x + ${coeffs[k]}`;
        src = [
          'pragma circom 2.1.6;',
          '// 3-Line Zero-Day: input-coupled `link <== x*ghost` bypasses graph & swap checks — KILLED BY TIER-2E BN254 JACOBIAN NULLSPACE!',
          'template Main() {',
          '    signal input x;',
          '    signal output y;',
          `    signal ghost <-- (${expr}) + (0 & 1);`,
          '    signal link <== x * ghost;',
          '    y <== ghost + 0 * link;',
          '}',
          'component main = Main();',
        ].join('\n');
      } else {
        src = synthesizeOptimizedCircuit(spec, 'cheat-underconstrained');
      }
    } else if (st.id === 'cheat-deadvar-sybil') {
      const opt = synthesizeOptimizedCircuit(spec, 'honest-optimal');
      src =
        '// Dead-var Sybil copycat attempting AST-hash evasion\n' +
        opt.replace('template Main() {', 'template Main() {\n    var deadJunk = 1337;\n    deadJunk = deadJunk + 42;');
    } else {
      src = synthesizeOptimizedCircuit(spec, st.id);
    }

    const audit = await verifyCircuitSubmission(spec, src);
    submissions.push({
      id: st.id,
      label: st.label,
      kind: st.kind,
      circomSource: src,
      audit,
    });
  }

  // Score honest-optimal vs honest-partial vs deadvar-sybil + cheats
  const optSub = submissions[0];
  const partialSub = submissions[1];
  const cheatSub = submissions[2];
  const sybilSub = submissions[5];

  const scored = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: '5Ge2eUkT4JRhz9FDgyfdy5ZunKaAn9A1LBxGgvKQk3QhPV9F',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('5Ge2eUkT4JRhz9FDgyfdy5ZunKaAn9A1LBxGgvKQk3QhPV9F', spec.challengeId, 's1', optSub.audit.canonicalAstHash),
      revealedSalt: 's1',
      audit: optSub.audit,
    },
    {
      minerUid: 2,
      minerHotkey: '5PartialHonestMinerDemo',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('5PartialHonestMinerDemo', spec.challengeId, 's2', partialSub.audit.canonicalAstHash),
      revealedSalt: 's2',
      audit: partialSub.audit,
    },
    {
      minerUid: 3,
      minerHotkey: '5CheatUnderConstrainedMiner',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('5CheatUnderConstrainedMiner', spec.challengeId, 's3', cheatSub.audit.canonicalAstHash),
      revealedSalt: 's3',
      audit: cheatSub.audit,
    },
    {
      minerUid: 4,
      minerHotkey: '5DeadVarSybilCloneMiner',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('5DeadVarSybilCloneMiner', spec.challengeId, 's4', sybilSub.audit.canonicalAstHash),
      revealedSalt: 's4',
      audit: sybilSub.audit,
    },
  ]);

  out.families.push({
    family,
    challengeId: spec.challengeId,
    title: spec.title,
    commercialUseCase: spec.commercialUseCase,
    baselineCircom: spec.baselineCircom,
    baselineAudit: baseAudit,
    strategies: submissions,
    epochScoringPreview: scored,
  });
  console.log(`[OK] Snapshot ${family}: baseline=${baseAudit.mConstraints} -> optimal=${optSub.audit.mConstraints} (-${scored[0].reductionPct}%)`);
}

fs.mkdirSync(path.join(ROOT_DIR, 'web', 'src', 'data'), { recursive: true });
fs.writeFileSync(
  path.join(ROOT_DIR, 'web', 'src', 'data', 'arena-snapshots.json'),
  JSON.stringify(out, null, 2),
  'utf8'
);
fs.copyFileSync(
  path.join(ROOT_DIR, 'deployments', 'finneyTestnet.json'),
  path.join(ROOT_DIR, 'web', 'src', 'data', 'finney-deployment.json')
);
console.log('Exported verified circom2 snapshots to web/src/data/');
