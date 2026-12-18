import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BN254_PRIME,
  generateChallenge,
  synthesizeOptimizedCircuit,
  verifyCircuitSubmission,
  computeSubmissionCommitment,
  scoreEpochSubmissions,
  updateEmaWeights,
  computeCanonicalAstHash,
} from '../dist/index.js';

const ALL_FAMILIES = [
  'horner-poly',
  'sbox-round',
  'range-bitpack',
  'zkml-dot',
  'conditional-mux',
];

test('1. All 5 ZK circuit families: honest-optimal compiles, reduces R1CS constraints by >= 40%, and passes all 3 verification tiers', async () => {
  for (let i = 0; i < ALL_FAMILIES.length; i++) {
    const family = ALL_FAMILIES[i];
    const spec = generateChallenge(family, 10 + i);
    const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
    assert.equal(baseAudit.compiledOk, true, `baseline ${family} failed compile: ${baseAudit.compileError}`);
    assert.equal(baseAudit.completenessPassed, true, `baseline ${family} failed completeness`);
    assert.equal(baseAudit.soundnessPassed, true, `baseline ${family} failed soundness: ${baseAudit.slashReason}`);

    const optSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
    const optAudit = await verifyCircuitSubmission(spec, optSrc);
    assert.equal(optAudit.compiledOk, true, `optimal ${family} failed compile: ${optAudit.compileError}`);
    assert.equal(optAudit.completenessPassed, true, `optimal ${family} failed completeness`);
    assert.equal(optAudit.soundnessPassed, true, `optimal ${family} failed soundness: ${optAudit.slashReason}`);
    assert.ok(
      optAudit.mConstraints < baseAudit.mConstraints,
      `optimal ${family} did not reduce constraints: ${optAudit.mConstraints} vs ${baseAudit.mConstraints}`
    );
    const reductionPct = ((baseAudit.mConstraints - optAudit.mConstraints) / baseAudit.mConstraints) * 100;
    assert.ok(
      reductionPct >= 40,
      `expected >=40% reduction on ${family}, got ${reductionPct.toFixed(2)}% (${baseAudit.mConstraints} -> ${optAudit.mConstraints})`
    );
  }
});

test('2. Attack #1 (Under-Constrained <-- Cheat Miner): passes naive output check but is SLASHED (score 0.0) by Tier-2 Soundness Engine', async () => {
  for (const family of ['horner-poly', 'sbox-round', 'zkml-dot']) {
    const spec = generateChallenge(family, 42);
    const cheatSrc = synthesizeOptimizedCircuit(spec, 'cheat-underconstrained');
    const audit = await verifyCircuitSubmission(spec, cheatSrc);
    assert.equal(audit.compiledOk, true);
    assert.equal(audit.completenessPassed, true, `cheat miner on ${family} computes right witness`);
    assert.equal(audit.soundnessPassed, false, `cheat miner on ${family} MUST fail soundness`);
    assert.equal(audit.poisonedOutputAttackRejected, false, `forged output should satisfy under-constrained R1CS on ${family}`);
    assert.ok(audit.slashReason && audit.slashReason.length > 0);
  }
});

test('3. Attack #2 (Out-of-Range & Non-Boolean Boundary Stripping): stripped range/boolean check gets SLASHED by Tier-2C boundary probe', async () => {
  // Strip range checks from range-bitpack while keeping output constraint sound for in-range inputs
  const rangeSpec = generateChallenge('range-bitpack', 77);
  const { salt } = rangeSpec.params;
  const strippedRange = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    signal ab <== a * b;',
    `    out <== ab + ${salt} * (a + b);`,
    '}',
    'component main = Main();',
  ].join('\n');
  const rangeAudit = await verifyCircuitSubmission(rangeSpec, strippedRange);
  assert.equal(rangeAudit.compiledOk, true);
  assert.equal(rangeAudit.completenessPassed, true);
  assert.equal(rangeAudit.outOfDomainBoundaryRejected, false, 'a=256 MUST expose missing 8-bit range check');
  assert.equal(rangeAudit.soundnessPassed, false);
  assert.equal(rangeAudit.slashReason, 'OUT_OF_DOMAIN_RANGE_OR_BOOL_BYPASSED');

  // Strip sel*(sel-1)===0 from conditional-mux
  const muxSpec = generateChallenge('conditional-mux', 78);
  const lanes = muxSpec.params.lanes;
  const strippedMux = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input sel;',
    `    signal input a[${lanes}];`,
    `    signal input b[${lanes}];`,
    `    signal output out[${lanes}];`,
    `    for (var i = 0; i < ${lanes}; i++) {`,
    '        out[i] <== sel * (b[i] - a[i]) + a[i];',
    '    }',
    '}',
    'component main = Main();',
  ].join('\n');
  const muxAudit = await verifyCircuitSubmission(muxSpec, strippedMux);
  assert.equal(muxAudit.compiledOk, true);
  assert.equal(muxAudit.completenessPassed, true);
  assert.equal(muxAudit.outOfDomainBoundaryRejected, false, 'sel=2 MUST expose missing boolean constraint');
  assert.equal(muxAudit.soundnessPassed, false);
  assert.equal(muxAudit.slashReason, 'OUT_OF_DOMAIN_RANGE_OR_BOOL_BYPASSED');
});

test('4. Attack #3 (Wrong-Output / Corrupted Logic Miner): SLASHED by Tier-1 hidden test vectors', async () => {
  const spec = generateChallenge('horner-poly', 19);
  const wrongSrc = synthesizeOptimizedCircuit(spec, 'cheat-wrong-output');
  const audit = await verifyCircuitSubmission(spec, wrongSrc);
  assert.equal(audit.compiledOk, true);
  assert.equal(audit.completenessPassed, false);
  assert.ok(audit.slashReason?.startsWith('COMPLETENESS_FAILED'));
});

test('5. Attack #4 (No-Op Baseline Copy Miner): receives 0.0 score & 0 u16 weight', async () => {
  const spec = generateChallenge('sbox-round', 21);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const noopAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'cheat-noop-baseline'));
  const optAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-optimal'));

  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-noop',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-noop', spec.challengeId, 's1', noopAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: noopAudit,
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-honest',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-honest', spec.challengeId, 's2', optAudit.canonicalAstHash),
      revealedSalt: 's2',
      audit: optAudit,
    },
  ]);

  assert.equal(scores[0].rawScore, 0);
  assert.equal(scores[0].u16Weight, 0);
  assert.equal(scores[0].verdict, 'ZERO_SCORE: NO_CONSTRAINT_REDUCTION');
  assert.equal(scores[1].u16Weight, 65535);
});

test('6. Attack #5 (Commit-Reveal Frontrunning / Salt Tampering): REJECTED with 0.0 score', async () => {
  const spec = generateChallenge('zkml-dot', 33);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-optimal'));

  // Attacker commits under someone else's hotkey or tampers salt in Phase B
  const stolenCommit = computeSubmissionCommitment('hk-victim', spec.challengeId, 'salt-victim', optAudit.canonicalAstHash);
  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 10,
      minerHotkey: 'hk-frontrunner',
      challengeId: spec.challengeId,
      commitmentHex: stolenCommit,
      revealedSalt: 'salt-victim',
      audit: optAudit,
    },
  ]);

  assert.equal(scores[0].commitValid, false);
  assert.equal(scores[0].rawScore, 0);
  assert.equal(scores[0].verdict, 'REJECTED: COMMIT_REVEAL_MISMATCH');
});

test('7. Attack #6 (Variable-Renaming & Comment-Stuffing Sybil Copycat): caught by Canonical AST & R1CS Topology Hash', async () => {
  const spec = generateChallenge('horner-poly', 55);
  const honestSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const sybilSrc = synthesizeOptimizedCircuit(spec, 'cheat-sybil-rename');

  assert.notEqual(honestSrc, sybilSrc, 'source text differs via renaming + comments');
  assert.equal(
    computeCanonicalAstHash(honestSrc),
    computeCanonicalAstHash(sybilSrc),
    'Canonical AST hash MUST collide for alpha-renamed Sybil copycat'
  );

  const honestAudit = await verifyCircuitSubmission(spec, honestSrc);
  const sybilAudit = await verifyCircuitSubmission(spec, sybilSrc);
  assert.equal(honestAudit.r1csTopologyHash, sybilAudit.r1csTopologyHash);
});

test('8. Attack #7 (3-Clone Sybil Cluster vs 1 Honest Partial Miner): Super-linear 1/k^2 penalty yields STRICTLY NEGATIVE Sybil return', async () => {
  const spec = generateChallenge('horner-poly', 88);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-optimal'));
  const sybilAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'cheat-sybil-rename'));
  const partialAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-partial'));

  // Scenario A: 1 honest optimal vs 1 honest partial
  const soloScores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-opt-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-opt-1', spec.challengeId, 's1', optAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: optAudit,
    },
    {
      minerUid: 99,
      minerHotkey: 'hk-partial',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-partial', spec.challengeId, 'sp', partialAudit.canonicalAstHash),
      revealedSalt: 'sp',
      audit: partialAudit,
    },
  ]);

  // Scenario B: Attacker spawns 3 Sybil UIDs with identical / alpha-renamed optimal circuits
  const sybilScores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-syb-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-syb-1', spec.challengeId, 's1', optAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: optAudit,
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-syb-2',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-syb-2', spec.challengeId, 's2', sybilAudit.canonicalAstHash),
      revealedSalt: 's2',
      audit: sybilAudit,
    },
    {
      minerUid: 3,
      minerHotkey: 'hk-syb-3',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-syb-3', spec.challengeId, 's3', sybilAudit.canonicalAstHash),
      revealedSalt: 's3',
      audit: sybilAudit,
    },
    {
      minerUid: 99,
      minerHotkey: 'hk-partial',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-partial', spec.challengeId, 'sp', partialAudit.canonicalAstHash),
      revealedSalt: 'sp',
      audit: partialAudit,
    },
  ]);

  const soloShare = soloScores[0].normalizedWeight;
  const combinedSybilShare =
    sybilScores[0].normalizedWeight + sybilScores[1].normalizedWeight + sybilScores[2].normalizedWeight;

  assert.equal(sybilScores[0].duplicateGroupSize, 3);
  assert.ok(
    combinedSybilShare < soloShare,
    `3-Sybil combined share (${combinedSybilShare}) MUST be strictly LESS than 1-honest share (${soloShare})`
  );
  assert.ok(
    sybilScores[3].normalizedWeight > soloScores[1].normalizedWeight,
    'Unique honest partial miner gains share when Sybils clone'
  );
});

test('9. Attack #8 (Multi-Epoch EMA Yuma Consensus Convergence & u16 Normalization)', () => {
  let ema = {};
  for (let ep = 0; ep < 6; ep++) {
    ema = updateEmaWeights(ema, [
      {
        minerUid: 1,
        minerHotkey: 'h1',
        commitValid: true,
        soundAndComplete: true,
        baselineConstraints: 100,
        minerConstraints: 20,
        reductionPct: 80,
        duplicateGroupSize: 1,
        rawScore: 0.8,
        normalizedWeight: 0.75,
        u16Weight: 49151,
        verdict: 'VERIFIED_OPTIMAL_PASS',
      },
      {
        minerUid: 2,
        minerHotkey: 'h2',
        commitValid: true,
        soundAndComplete: true,
        baselineConstraints: 100,
        minerConstraints: 50,
        reductionPct: 50,
        duplicateGroupSize: 1,
        rawScore: 0.27,
        normalizedWeight: 0.25,
        u16Weight: 16384,
        verdict: 'VERIFIED_OPTIMAL_PASS',
      },
      {
        minerUid: 3,
        minerHotkey: 'h3',
        commitValid: true,
        soundAndComplete: false,
        baselineConstraints: 100,
        minerConstraints: 0,
        reductionPct: 100,
        duplicateGroupSize: 0,
        rawScore: 0,
        normalizedWeight: 0,
        u16Weight: 0,
        verdict: 'SLASHED',
      },
    ]);
  }
  assert.ok(Math.abs(ema[1] - 0.75) < 0.01);
  assert.ok(Math.abs(ema[2] - 0.25) < 0.01);
  assert.equal(ema[3], 0);
  const sum = ema[1] + ema[2] + ema[3];
  assert.ok(Math.abs(sum - 1) < 1e-4);
});

test('10. Attack #9 & #10 (Anti-Memorization Procedural Entropy + BN254 Field Invariant)', () => {
  const c1 = generateChallenge('horner-poly', 100);
  const c2 = generateChallenge('horner-poly', 101);
  assert.notEqual(c1.challengeId, c2.challengeId);
  assert.notDeepEqual(c1.params.coeffs, c2.params.coeffs);
  assert.equal(c1.testVectors.length, 16);
  for (const tv of c1.testVectors) {
    const y = BigInt(tv.expectedOutputs.y);
    assert.ok(y >= 0n && y < BN254_PRIME);
  }
});

test('11. Hard Gate #1 Exploit Fix (Ghost-Wire <-- + Dummy Output Constraint Bypass): SLASHED by Tier-2D Cross-Vector Input-Swap & Graph Connectivity', async () => {
  const spec = generateChallenge('horner-poly', 111);
  const coeffs = spec.params.coeffs;
  const d = spec.params.degree;
  let expr = `${coeffs[d]}`;
  for (let k = d - 1; k >= 0; k--) expr = `(${expr}) * x + ${coeffs[k]}`;

  // Sophisticated cheat: uses `<--` into an intermediate `ghost` signal AND binds `y` via quadratic constraint `ghost * one`
  // plus a decoy constraint touching `x` so `x` is not completely unused!
  const ghostCircuit = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    `    signal ghost <-- ${expr};`,
    '    signal decoy <== x * x;',
    '    signal g2 <== ghost * ghost;',
    '    y <== ghost + 0 * decoy + 0 * g2;',
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, ghostCircuit);
  assert.equal(audit.compiledOk, true, audit.compileError);
  assert.equal(audit.completenessPassed, true, 'ghost circuit computes right outputs honestly');
  assert.equal(audit.unconstrainedArrowAuditPassed, false, 'strict <-- audit catches non-bit ghost arrow');
  assert.equal(audit.inputOutputGraphConnected, false, 'R1CS graph check catches decoupled output');
  assert.equal(audit.crossVectorSwapAttackRejected, false, 'Tier-2D Output-Component Splice forges valid proof');
  assert.equal(audit.soundnessPassed, false, 'Ghost-Wire cheat MUST be SLASHED');
  assert.ok(audit.slashReason && audit.slashReason.length > 0);
});

test('12. Hard Gate #1 Exploit Fix (Dead-Var Sybil Evasion): Union-Find R1CS Topology catches 0-constraint source obfuscation', async () => {
  const spec = generateChallenge('horner-poly', 112);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const honestSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  // Insert dead `var` loop that changes canonicalAstHash while compiling to identical R1CS!
  const deadVarSybilSrc = honestSrc.replace(
    'signal output y;',
    'signal output y;\n    var deadJunk = 1337;\n    deadJunk = deadJunk + 42;'
  );

  const honestAudit = await verifyCircuitSubmission(spec, honestSrc);
  const sybilAudit = await verifyCircuitSubmission(spec, deadVarSybilSrc);

  assert.notEqual(honestAudit.canonicalAstHash, sybilAudit.canonicalAstHash, 'dead var changed AST hash');
  assert.equal(honestAudit.r1csTopologyHash, sybilAudit.r1csTopologyHash, 'R1CS topology hash MUST match');

  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-1', spec.challengeId, 's1', honestAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: honestAudit,
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-2',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-2', spec.challengeId, 's2', sybilAudit.canonicalAstHash),
      revealedSalt: 's2',
      audit: sybilAudit,
    },
  ]);

  assert.equal(scores[0].duplicateGroupSize, 2, 'Union-Find MUST cluster dead-var Sybil clone');
  assert.equal(scores[1].duplicateGroupSize, 2);
  assert.ok(scores[1].verdict.includes('PENALIZED_SYBIL_CLUSTER'));
});

test('13. v2.0 First-Principles Upgrade (Schwartz-Zippel Ephemeral Validator Entropy): identical public spec, unpredictable private BN254 test vectors', () => {
  const s1 = generateChallenge('horner-poly', 200);
  const s2 = generateChallenge('horner-poly', 200);

  // Public circuit specification MUST be identical for the same epoch/family
  assert.equal(s1.challengeId, s2.challengeId);
  assert.equal(s1.baselineCircom, s2.baselineCircom);
  assert.deepEqual(s1.params, s2.params);
  assert.equal(s1.vectorEntropyMode, 'ephemeral-hmac-schwartz-zippel');

  // Private Schwartz-Zippel random test vectors (indices 4..15) MUST differ across ephemeral nonces!
  const rand1 = s1.testVectors.slice(4).map((v) => v.inputs.x);
  const rand2 = s2.testVectors.slice(4).map((v) => v.inputs.x);
  assert.notDeepEqual(rand1, rand2, 'Secret Schwartz-Zippel vectors MUST NOT be predictable from public epoch/family');
});

test('14. v2.1 Zero-Day Kill-Shot (Tier-2E BN254 Jacobian Nullspace): defeats 3-line `link <== x*ghost + (0&1)` AND nonlinear `g2 <== ghost^2; link <== x*g2` decoy chains', async () => {
  const spec = generateChallenge('horner-poly', 140);
  const coeffs = spec.params.coeffs;
  const d = spec.params.degree;
  let expr = `${coeffs[d]}`;
  for (let k = d - 1; k >= 0; k--) expr = `(${expr}) * x + ${coeffs[k]}`;

  // Exploit A: 3-line bilinear input-coupled ghost wire + (0 & 1) regex spoof
  const bilinearZeroDay = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    `    signal ghost <-- (${expr}) + (0 & 1);`,
    '    signal link <== x * ghost;',
    '    y <== ghost + 0 * link;',
    '}',
    'component main = Main();',
  ].join('\n');

  const auditA = await verifyCircuitSubmission(spec, bilinearZeroDay);
  assert.equal(auditA.compiledOk, true, auditA.compileError);
  assert.equal(auditA.completenessPassed, true, 'zero-day computes exact polynomial honestly');
  assert.equal(auditA.inputOutputGraphConnected, true, 'zero-day bypassed naive I/O graph connectivity');
  assert.equal(auditA.crossVectorSwapAttackRejected, true, 'zero-day bypassed naive cross-vector swap');
  assert.equal(auditA.jacobianOutputUniquenessPassed, false, 'Tier-2E Jacobian MUST detect free output DOF');
  assert.equal(auditA.jacobianFreeOutputDof, 1);
  assert.equal(auditA.jacobianTangentForgeryFound, true, 'Jacobian nullspace MUST auto-solve exact forged R1CS witness w+delta!');
  assert.equal(auditA.soundnessPassed, false);
  assert.equal(auditA.unconstrainedArrowAuditPassed, false, 'Tightened bit-shift regex also blocks +(0&1)');

  // Exploit B: Nonlinear quadratic decoy chain `g2 <== ghost^2; link <== x * g2;`
  const nonlinearDecoy = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    `    signal ghost <-- ${expr};`,
    '    signal g2 <== ghost * ghost;',
    '    signal link <== x * g2;',
    '    y <== ghost + 0 * link;',
    '}',
    'component main = Main();',
  ].join('\n');

  const auditB = await verifyCircuitSubmission(spec, nonlinearDecoy);
  assert.equal(auditB.compiledOk, true, auditB.compileError);
  assert.equal(auditB.completenessPassed, true);
  assert.equal(auditB.jacobianOutputUniquenessPassed, false, 'Tier-2E Jacobian MUST detect nonlinear decoy output DOF');
  assert.equal(auditB.jacobianFreeOutputDof, 1);
  assert.equal(auditB.soundnessPassed, false);
});

test('15. v2.2 Asymmetric Boundary Exploit Fix: stripping 8-bit range check on `b` ONLY (keeping `a` checked) is SLASHED by Tier-2C `{a:1, b:256}`', async () => {
  const spec = generateChallenge('range-bitpack', 150);
  const { salt } = spec.params;

  // Keeps valid 8-bit range check on `a`, DELETES all 8-bit checks on `b` (10 R1CS vs 20 honest!)
  const asymmetricCheat = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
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

  const audit = await verifyCircuitSubmission(spec, asymmetricCheat);
  assert.equal(audit.compiledOk, true, audit.compileError);
  assert.equal(audit.completenessPassed, true, 'honest 8-bit vectors pass');
  assert.equal(audit.jacobianOutputUniquenessPassed, true, 'Jacobian alone sees locally unique out(a,b)');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Tier-2C MUST probe b=256 and catch missing b range check');
  assert.equal(audit.soundnessPassed, false, 'Asymmetric range-stripping cheat MUST be SLASHED');
  assert.equal(audit.slashReason, 'OUT_OF_DOMAIN_RANGE_OR_BOOL_BYPASSED');
});

test('16. v2.2 Yuma Consensus Bit-For-Bit Determinism: heterogeneous Validator CPUs (different wall-clock ms) produce IDENTICAL u16 weights', async () => {
  const spec = generateChallenge('horner-poly', 160);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-optimal'));
  const partialAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-partial'));

  // Simulate Validator A (fast EPYC: 0.05ms) vs Validator B (slow VPS: 98.4ms)
  const valAScores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-1', spec.challengeId, 's1', optAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: { ...optAudit, witnessAvgMs: 0.05 },
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-2',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-2', spec.challengeId, 's2', partialAudit.canonicalAstHash),
      revealedSalt: 's2',
      audit: { ...partialAudit, witnessAvgMs: 0.09 },
    },
  ]);

  const valBScores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-1', spec.challengeId, 's1', optAudit.canonicalAstHash),
      revealedSalt: 's1',
      audit: { ...optAudit, witnessAvgMs: 98.4 },
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-2',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-2', spec.challengeId, 's2', partialAudit.canonicalAstHash),
      revealedSalt: 's2',
      audit: { ...partialAudit, witnessAvgMs: 41.2 },
    },
  ]);

  assert.deepEqual(
    valAScores.map((s) => ({ uid: s.minerUid, raw: s.rawScore, norm: s.normalizedWeight, u16: s.u16Weight })),
    valBScores.map((s) => ({ uid: s.minerUid, raw: s.rawScore, norm: s.normalizedWeight, u16: s.u16Weight })),
    'All Validators MUST produce bit-for-bit identical u16 weights regardless of CPU speed'
  );
});

test('17. v2.3 Anti-OOM R1CS DoS Guard: 2500-constraint loop bomb is immediately SLASHED before Jacobian allocation', async () => {
  const spec = generateChallenge('horner-poly', 170);
  const oomBomb = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    signal t[2500];',
    '    t[0] <== x * x;',
    '    for (var i = 1; i < 2500; i++) {',
    '        t[i] <== t[i - 1] * x;',
    '    }',
    '    y <== t[2499];',
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, oomBomb);
  assert.equal(audit.compiledOk, true, audit.compileError);
  assert.equal(audit.soundnessPassed, false);
  assert.ok(audit.slashReason?.includes('R1CS_COMPLEXITY_LIMIT_EXCEEDED'));
});

test('18. v2.3 Duplicate Hotkey Guard: repeated hotkey in same epoch is REJECTED without inflating Sybil clusters', async () => {
  const spec = generateChallenge('horner-poly', 180);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optAudit = await verifyCircuitSubmission(spec, synthesizeOptimizedCircuit(spec, 'honest-optimal'));

  const commit = computeSubmissionCommitment('hk-same', spec.challengeId, 's1', optAudit.canonicalAstHash);
  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    { minerUid: 1, minerHotkey: 'hk-same', challengeId: spec.challengeId, commitmentHex: commit, revealedSalt: 's1', audit: optAudit },
    { minerUid: 1, minerHotkey: 'hk-same', challengeId: spec.challengeId, commitmentHex: commit, revealedSalt: 's1', audit: optAudit },
  ]);

  assert.equal(scores[0].duplicateGroupSize, 1, 'first valid submission must NOT be penalized by duplicate replay of own hotkey');
  assert.equal(scores[0].u16Weight, 65535);
  assert.equal(scores[1].u16Weight, 0);
  assert.equal(scores[1].verdict, 'REJECTED: DUPLICATE_HOTKEY_SUBMISSION');
});

test('19. v2.4 Red-Team Kill: Zero-Constraint assert() bypass on range-bitpack is IMMEDIATELY SLASHED', async () => {
  const spec = generateChallenge('range-bitpack', 190);
  const salt = spec.params.salt;
  const assertCheat = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    assert(a < 256);',
    '    assert(b < 256);',
    `    out <== a * b + ${salt} * (a + b);`,
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, assertCheat);
  assert.equal(audit.soundnessPassed, false);
  assert.equal(audit.slashReason, 'FORBIDDEN_ZERO_CONSTRAINT_ASSERT');
});

test('20. v2.4 Red-Team Kill: Rightward arrow (-->) multi-root backdoor & comment-split include/**/ are SLASHED', async () => {
  const spec = generateChallenge('horner-poly', 201);
  const includeLfi = 'pragma circom 2.1.6;\ninclude/**/"/etc/passwd";\ntemplate Main(){ signal input x; signal output y; y <== x; }\ncomponent main = Main();';
  const lfiAudit = await verifyCircuitSubmission(spec, includeLfi);
  assert.equal(lfiAudit.soundnessPassed, false);
  assert.equal(lfiAudit.slashReason, 'SANDBOX_INCLUDE_BLOCKED');

  const rightwardBackdoor = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    var v = x * x;',
    '    v --> y;',
    '    (y - v) * (y - 1337) === 0;',
    '}',
    'component main = Main();',
  ].join('\n');
  const arrowAudit = await verifyCircuitSubmission(spec, rightwardBackdoor);
  assert.equal(arrowAudit.soundnessPassed, false);
  assert.equal(arrowAudit.unconstrainedArrowAuditPassed, false);
});

test('21. v2.4 Red-Team Kill: Infinite WASM while() loop DoS is terminated in isolated Worker without hanging Validator', async () => {
  const spec = generateChallenge('horner-poly', 210);
  const infiniteLoopBomb = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    var i = 0;',
    '    while (x != 999999999999) { i = i + 1; }',
    '    y <== x * x;',
    '}',
    'component main = Main();',
  ].join('\n');

  const t0 = performance.now();
  const audit = await verifyCircuitSubmission(spec, infiniteLoopBomb);
  const elapsed = performance.now() - t0;
  assert.equal(audit.soundnessPassed, false);
  assert.ok(audit.slashReason?.includes('WASM_WITNESS_TIMEOUT_DOS'));
  assert.ok(elapsed < 10_000, `Worker must terminate fast, took ${elapsed}ms`);
});

test('22. v2.4 Red-Team Kill: Zero-Cost Scalar Constraint Rescaling (k*A)*B === k*C is caught by Scale-Invariant R1CS Topology Anti-Sybil', async () => {
  const spec = generateChallenge('conditional-mux', 220);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const honestSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const rescaledSybil = honestSrc.replace('sel * (sel - 1) === 0;', '(777 * sel) * (sel - 1) === 0;');

  const honestAudit = await verifyCircuitSubmission(spec, honestSrc);
  const sybilAudit = await verifyCircuitSubmission(spec, rescaledSybil);
  assert.equal(honestAudit.soundnessPassed, true);
  assert.equal(sybilAudit.soundnessPassed, true);
  assert.equal(honestAudit.r1csTopologyHash, sybilAudit.r1csTopologyHash, 'Scale-invariant R1CS hash MUST cluster scalar-rescaled Sybils!');

  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-a',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-a', spec.challengeId, 'sa', honestAudit.canonicalAstHash),
      revealedSalt: 'sa',
      audit: honestAudit,
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-b',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-b', spec.challengeId, 'sb', sybilAudit.canonicalAstHash),
      revealedSalt: 'sb',
      audit: sybilAudit,
    },
  ]);
  assert.equal(scores[0].duplicateGroupSize, 2);
  assert.equal(scores[1].duplicateGroupSize, 2);
});

test('23. v2.5 Round-3 Kill [C1]: range-bitpack dropping ALL 16 bit-boolean constraints is SLASHED by Full-Rank Jacobian (freeIntDof > 0)', async () => {
  const spec = generateChallenge('range-bitpack', 230);
  const salt = spec.params.salt;
  const droppedBitChecks = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    signal ba[8]; signal bb[8];',
    '    var lcA = 0; var lcB = 0;',
    '    for (var i = 0; i < 8; i++) {',
    '        ba[i] <-- (a >> i) & 1; lcA += ba[i] * (1 << i);',
    '        bb[i] <-- (b >> i) & 1; lcB += bb[i] * (1 << i);',
    '    }',
    '    lcA === a; lcB === b;',
    '    signal ab <== a * b;',
    `    out <== ab + ${salt} * (a + b);`,
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, droppedBitChecks);
  assert.equal(audit.soundnessPassed, false, 'Missing bit-boolean constraints MUST be slashed!');
  assert.equal(audit.jacobianOutputUniquenessPassed, false, 'Full-rank Jacobian MUST catch free intermediate bit wire DOFs!');
  assert.ok(audit.jacobianFreeOutputDof >= 14, `Expected >=14 free intermediate DOFs, got ${audit.jacobianFreeOutputDof}`);
});

test('24. v2.5 Round-3 Kill [C2-A]: range-bitpack 0-constraint WASM array-trap + dummy wire is SLASHED by Direct Algebraic R1CS Solver', async () => {
  const spec = generateChallenge('range-bitpack', 240);
  const salt = spec.params.salt;
  const wasmTrapBypass = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    var ok = ((a >> 8) == 0) * ((b >> 8) == 0);',
    '    var trapArr[1] = [0];',
    '    var trap = trapArr[1 - ok];',
    '    signal pad <== a * a;',
    `    out <== a * b + ${salt} * (a + b) + 0 * pad;`,
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, wasmTrapBypass);
  assert.equal(audit.soundnessPassed, false, 'WASM trap + dummy wire range bypass MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Direct algebraic R1CS solver MUST forge an out-of-domain witness!');
});

test('25. v2.5 Round-3 Kill [C2-B]: conditional-mux reordered signal inputs + WASM trap (6 R1CS) is SLASHED via .sym Exact Wire Mapping', async () => {
  const spec = generateChallenge('conditional-mux', 250);
  const lanes = spec.params.lanes;
  const reorderedTrap = [
    'pragma circom 2.1.6;',
    'template Main() {',
    `    signal input a[${lanes}];`,
    `    signal input b[${lanes}];`,
    '    signal input sel;',
    `    signal output out[${lanes}];`,
    '    var ok = (sel == 0) + (sel == 1);',
    '    var trapArr[1] = [0];',
    '    var trap = trapArr[1 - ok];',
    `    for (var i = 0; i < ${lanes}; i++) { out[i] <== sel * (b[i] - a[i]) + a[i]; }`,
    '}',
    'component main = Main();',
  ].join('\n');

  const audit = await verifyCircuitSubmission(spec, reorderedTrap);
  assert.equal(audit.soundnessPassed, false, 'Reordered input WASM-trap mux bypass MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, '.sym-mapped R1CS propagation MUST forge sel=2 witness!');
});

test('26. v2.5 Round-3 Kill [H1]: Zero-cost linear-term shifts (A+1)*(B-2) produce IDENTICAL shift-invariant quadratic R1CS topology hash', async () => {
  const spec = generateChallenge('conditional-mux', 260);
  const honestSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const shiftedSrc = honestSrc.replace(
    'sel * (sel - 1) === 0;',
    '(sel + 1) * (sel - 2) === -2;'
  );
  const a1 = await verifyCircuitSubmission(spec, honestSrc);
  const a2 = await verifyCircuitSubmission(spec, shiftedSrc);
  assert.equal(a1.soundnessPassed, true);
  assert.equal(a2.soundnessPassed, true);
  assert.equal(a1.r1csTopologyHash, a2.r1csTopologyHash, 'Quadratic-monomial topology hash MUST defeat linear-shift Sybils!');
});

test('27. v2.5 Round-3 Kill [M1]: Dead-template signal input pollution cannot smuggle <-- arbitrary var expression', async () => {
  const spec = generateChallenge('horner-poly', 270);
  const deadTplCheat = [
    'pragma circom 2.1.6;',
    'template Fake() { signal input v; }',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    var v = x * x + 5;',
    '    signal b <-- (v >> 0) & 1;',
    '    b * (b - 1) === 0;',
    '    y <== x * x + b;',
    '}',
    'component main = Main();',
  ].join('\n');
  const audit = await verifyCircuitSubmission(spec, deadTplCheat);
  assert.equal(audit.unconstrainedArrowAuditPassed, false, 'Dead-template signal input MUST NOT whitelist main template <--!');
  assert.equal(audit.soundnessPassed, false);
});

test('28. v2.6 Round-4 Kill [CRIT-1]: 3-constraint range-bitpack with coupled quadratic stall + WASM 1\\ok trap is SLASHED by Tonelli-Shanks Quadratic Branching', async () => {
  const spec = generateChallenge('range-bitpack', 280);
  const salt = spec.params.salt;
  const quadStallCheat = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    var ok = ((a >> 8) == 0) * ((b >> 8) == 0);',
    '    var boom = 1 \\ ok;',
    '    signal ba0 <-- (a >> 0) & 1;',
    '    ba0 * (ba0 - 1) === 0;',
    '    signal u <== (ba0 + 1) * (ba0 + 1);',
    `    out <== a * b + ${salt} * (a + b) + 0 * u;`,
    '}',
    'component main = Main();',
  ].join('\n');
  const audit = await verifyCircuitSubmission(spec, quadStallCheat);
  assert.equal(audit.soundnessPassed, false, '3-constraint quadratic-stall range bypass MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Algebraic solver MUST branch ba0=0, solve u=1, and forge out-of-domain witness!');
});

test('29. v2.6 Round-4 Kill [CRIT-2]: Dropping top-bit boolean check ba[7] (ZERO WASM trap!) is SLASHED by Unconditional Algebraic Solver', async () => {
  const spec = generateChallenge('range-bitpack', 290);
  const salt = spec.params.salt;
  const dropTopBit = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    signal ba[8]; signal bb[8];',
    '    var lcA = 0; var lcB = 0;',
    '    for (var i = 0; i < 8; i++) {',
    '        ba[i] <-- (a >> i) & 1;',
    '        bb[i] <-- (b >> i) & 1;',
    '        if (i < 7) { ba[i] * (ba[i] - 1) === 0; bb[i] * (bb[i] - 1) === 0; }',
    '        lcA += ba[i] * (1 << i);',
    '        lcB += bb[i] * (1 << i);',
    '    }',
    '    lcA === a; lcB === b;',
    '    signal ab <== a * b;',
    `    out <== ab + ${salt} * (a + b);`,
    '}',
    'component main = Main();',
  ].join('\n');
  const audit = await verifyCircuitSubmission(spec, dropTopBit);
  assert.equal(audit.soundnessPassed, false, 'Dropping top-bit boolean check ba[7] MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Algebraic solver MUST synthesize ba[0..6]=0, ba[7]=2 for a=256!');
});

test('30. v2.6 Round-4 Kill [HIGH-1]: Zero-constraint/zero-wire ideal rewrite Sybil on conditional-mux is clustered by Pareto-Tie Sybil Penalty', async () => {
  const spec = generateChallenge('conditional-mux', 300);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const honestSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const idealRewrite = honestSrc.replace(
    'out[i] <== sel * (b[i] - a[i]) + a[i];',
    'out[i] <== sel * (sel - 1 + b[i] - a[i]) + a[i];'
  );
  const a1 = await verifyCircuitSubmission(spec, honestSrc);
  const a2 = await verifyCircuitSubmission(spec, idealRewrite);
  assert.equal(a1.soundnessPassed, true);
  assert.equal(a2.soundnessPassed, true);
  assert.equal(a1.mConstraints, a2.mConstraints);
  assert.equal(a1.nWires, a2.nWires);

  const scores = scoreEpochSubmissions(baseAudit.mConstraints, baseAudit.nWires, [
    {
      minerUid: 1,
      minerHotkey: 'hk-1',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-1', spec.challengeId, 's1', a1.canonicalAstHash),
      revealedSalt: 's1',
      audit: a1,
    },
    {
      minerUid: 2,
      minerHotkey: 'hk-2',
      challengeId: spec.challengeId,
      commitmentHex: computeSubmissionCommitment('hk-2', spec.challengeId, 's2', a2.canonicalAstHash),
      revealedSalt: 's2',
      audit: a2,
    },
  ]);
  assert.equal(scores[0].duplicateGroupSize, 2, 'Exact (mConstraints, nWires) Pareto-tie Sybil MUST be clustered!');
  assert.equal(scores[1].duplicateGroupSize, 2);
});

test('31. v2.6 Round-4 Kill [MED-1]: Sub-template <-- shadowing & log("{") brace-desync are SLASHED by AST guard', async () => {
  const spec = generateChallenge('horner-poly', 310);
  const subTplShadow = [
    'pragma circom 2.1.6;',
    'template Shadow() {',
    '    signal input z;',
    '    signal output r;',
    '    var x = z * z + 7;',
    '    signal b <-- (x >> 0) & 1;',
    '    b * (b - 1) === 0;',
    '    r <== b;',
    '}',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    component s = Shadow();',
    '    s.z <== x;',
    '    y <== x * x + s.r;',
    '}',
    'component main = Main();',
  ].join('\n');
  const a1 = await verifyCircuitSubmission(spec, subTplShadow);
  assert.equal(a1.unconstrainedArrowAuditPassed, false, 'Sub-template <-- MUST be rejected!');

  const logBraceCheat = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input x;',
    '    signal output y;',
    '    log("{");',
    '    var v = x * x + 5;',
    '    signal b <-- (v >> 0) & 1;',
    '    b * (b - 1) === 0;',
    '    y <== x * x + b;',
    '}',
    'template Fake() { signal input v; log("}"); }',
    'component main = Main();',
  ].join('\n');
  const a2 = await verifyCircuitSubmission(spec, logBraceCheat);
  assert.equal(a2.unconstrainedArrowAuditPassed, false, 'String-literal brace desync MUST be rejected!');
});

test('32. v2.7 Round-6 Kill [CRIT-1]: 5-constraint non-zero-root coupled quadratic range-bitpack bypass is SLASHED by Witness-Splice & Honest-Witness-Seeded Solver', async () => {
  const spec = generateChallenge('range-bitpack', 320);
  const salt = spec.params.salt;
  const coupledNonZeroRoot = [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input a;',
    '    signal input b;',
    '    signal output out;',
    '    var ok = ((a >> 8) == 0) * ((b >> 8) == 0);',
    '    var boom = 1 \\ ok;',
    '    signal v0;',
    '    signal v1;',
    '    signal b0 <-- (a >> 0) & 1;',
    '    signal b1 <-- (b >> 0) & 1;',
    '    v0 <== (b0 + 2) * (b0 + 2);',
    '    v1 <== (b1 + 2) * (b1 + 2);',
    '    (v0 + v1) * (v0 - v1) === 13 * (v0 - v1);',
    '    (v0 + 2 * v1) * (v0 - 2 * v1) === 13 * v0 - 52 * v1 + 108;',
    `    out <== a * b + ${salt} * (a + b) + 0 * v0 + 0 * v1;`,
    '}',
    'component main = Main();',
  ].join('\n');
  const audit = await verifyCircuitSubmission(spec, coupledNonZeroRoot);
  assert.equal(audit.soundnessPassed, false, 'Non-zero-root coupled quadratic bypass MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Witness-splice / honest-seeded solver MUST forge out-of-domain witness!');
});

test('33. v2.7 Round-6 Kill [HIGH-1]: Dummy-constraint Ladder Sybil (m+1, m+2, m+3) yields STRICTLY NEGATIVE Sybil ROI via Output-Component Topology + Frontier Decay', async () => {
  const spec = generateChallenge('horner-poly', 330);
  const baseA = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const partSrc = synthesizeOptimizedCircuit(spec, 'honest-partial');
  const syb1Src = optSrc.replace('component main = Main();', '').replace(/\}\s*$/, '    signal d1 <== x * x;\n}\ncomponent main = Main();');
  const syb2Src = optSrc.replace('component main = Main();', '').replace(/\}\s*$/, '    signal d1 <== x * x;\n    signal d2 <== d1 * x;\n}\ncomponent main = Main();');
  const [optA, partA, s1A, s2A] = await Promise.all([
    verifyCircuitSubmission(spec, optSrc),
    verifyCircuitSubmission(spec, partSrc),
    verifyCircuitSubmission(spec, syb1Src),
    verifyCircuitSubmission(spec, syb2Src),
  ]);
  const mk = (uid, hk, a) => ({
    minerUid: uid,
    minerHotkey: hk,
    challengeId: spec.challengeId,
    commitmentHex: computeSubmissionCommitment(hk, spec.challengeId, hk, a.canonicalAstHash),
    revealedSalt: hk,
    audit: a,
  });
  const solo = scoreEpochSubmissions(baseA.mConstraints, baseA.nWires, [mk(1, 'h1', optA), mk(9, 'hp', partA)]);
  const ladder = scoreEpochSubmissions(baseA.mConstraints, baseA.nWires, [
    mk(1, 'h1', optA),
    mk(2, 'h2', s1A),
    mk(3, 'h3', s2A),
    mk(9, 'hp', partA),
  ]);
  const combinedLadder = ladder[0].normalizedWeight + ladder[1].normalizedWeight + ladder[2].normalizedWeight;
  assert.ok(
    combinedLadder < solo[0].normalizedWeight,
    `3-Ladder Sybil (${combinedLadder}) MUST earn STRICTLY LESS than solo honest miner (${solo[0].normalizedWeight})`
  );
});

test('34. v2.8 Round-8 Kill [C-1]: 11-R1CS range-bitpack stripping ALL b range checks + var boom=1\\ok is SLASHED via Changed-Wire Witness-Splice', async () => {
  const spec = generateChallenge('range-bitpack', 340);
  const salt = spec.params.salt;
  const bStrippedZeroDay = [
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

  const audit = await verifyCircuitSubmission(spec, bStrippedZeroDay);
  assert.equal(audit.soundnessPassed, false, '11-R1CS b-stripped range-bitpack zero-day MUST be slashed!');
  assert.equal(audit.outOfDomainBoundaryRejected, false, 'Changed-Wire Witness-Splice MUST forge {a:1, b:256} keeping ba[0..7] intact!');
});

test('35. v2.8 Round-8 Kill [C-2]: 5-Sybil frontier griefing yields STRICTLY NEGATIVE ROI & blocks inferior-UID emission hijack via 95% dTAO Sybil Burn', async () => {
  const spec = generateChallenge('horner-poly', 350);
  const baseA = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const optSrc = synthesizeOptimizedCircuit(spec, 'honest-optimal');
  const partSrc = synthesizeOptimizedCircuit(spec, 'honest-partial');
  const [optA, partA] = await Promise.all([
    verifyCircuitSubmission(spec, optSrc),
    verifyCircuitSubmission(spec, partSrc),
  ]);
  const mk = (uid, hk, a) => ({
    minerUid: uid,
    minerHotkey: hk,
    challengeId: spec.challengeId,
    commitmentHex: computeSubmissionCommitment(hk, spec.challengeId, hk, a.canonicalAstHash),
    revealedSalt: hk,
    audit: a,
  });

  // Baseline attack (k=2): 1 innocent honest optimal (UID 1) + 1 attacker clone (UID 2) + 1 attacker inferior (UID 9)
  const baseAttack = scoreEpochSubmissions(baseA.mConstraints, baseA.nWires, [
    mk(1, 'honest-opt', optA),
    mk(2, 'syb-1', optA),
    mk(9, 'inferior-attacker', partA),
  ]);
  const baseAttackerTotal =
    baseAttack.filter((s) => s.minerUid !== 1).reduce((a, b) => a + b.normalizedWeight, 0);

  // 5-Sybil frontier griefing (k=6): 1 innocent honest optimal (UID 1) + 5 Sybils (UIDs 2..6) + 1 attacker inferior (UID 9)
  const griefScores = scoreEpochSubmissions(baseA.mConstraints, baseA.nWires, [
    mk(1, 'honest-opt', optA),
    mk(2, 'syb-1', optA),
    mk(3, 'syb-2', optA),
    mk(4, 'syb-3', optA),
    mk(5, 'syb-4', optA),
    mk(6, 'syb-5', optA),
    mk(9, 'inferior-attacker', partA),
  ]);
  const griefAttackerTotal =
    griefScores.filter((s) => s.minerUid !== 1).reduce((a, b) => a + b.normalizedWeight, 0);
  const inferior = griefScores.find((s) => s.minerUid === 9);
  const burnWeight = 1 - griefScores.reduce((a, b) => a + b.normalizedWeight, 0);

  assert.ok(inferior);
  assert.ok(
    griefAttackerTotal < baseAttackerTotal,
    `5-Sybil frontier griefing total (${griefAttackerTotal.toFixed(4)}) MUST be STRICTLY LESS than 1-clone baseline (${baseAttackerTotal.toFixed(4)})!`
  );
  assert.ok(
    inferior.normalizedWeight < 0.40,
    `Inferior UID MUST NOT hijack 95% emission during frontier griefing (got ${(inferior.normalizedWeight * 100).toFixed(2)}%)!`
  );
  assert.ok(
    burnWeight > 0.45,
    `95% dTAO Sybil Burn Reserve MUST absorb stripped Sybil emission to Burn UID 0 (got ${(burnWeight * 100).toFixed(2)}%)!`
  );
});
