import crypto from 'node:crypto';
import { BN254_PRIME } from './r1cs-parser.js';

export type CircuitFamily =
  | 'horner-poly'
  | 'sbox-round'
  | 'range-bitpack'
  | 'zkml-dot'
  | 'conditional-mux';

export interface ChallengeSpec {
  challengeId: string;
  epoch: number;
  family: CircuitFamily;
  title: string;
  commercialUseCase: string;
  seedHex: string;
  vectorEntropyMode: 'ephemeral-hmac-schwartz-zippel';
  schwartzZippelBound: string;
  params: Record<string, number | number[]>;
  baselineCircom: string;
  inputNames: string[];
  outputNames: string[];
  /** Hidden deterministic test vectors (inputs -> expected outputs mod BN254_PRIME). */
  testVectors: Array<{
    inputs: Record<string, string>;
    expectedOutputs: Record<string, string>;
  }>;
}

function seededPrng(seedHex: string): () => bigint {
  let counter = 0;
  return () => {
    const h = crypto
      .createHash('sha256')
      .update(seedHex)
      .update(String(counter++))
      .digest('hex');
    return BigInt('0x' + h) % BN254_PRIME;
  };
}

function modP(v: bigint): bigint {
  const r = v % BN254_PRIME;
  return r < 0n ? r + BN254_PRIME : r;
}

function powMod(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = modP(result * b);
    b = modP(b * b);
    e >>= 1n;
  }
  return result;
}

function hmacPrng(secretHex: string, domain: string): () => bigint {
  let counter = 0;
  return () => {
    const h = crypto
      .createHmac('sha256', secretHex)
      .update(`${domain}:${counter++}`)
      .digest('hex');
    return BigInt('0x' + h) % BN254_PRIME;
  };
}

/**
 * Procedural Anti-Memorization ZK Challenge Generator with Schwartz-Zippel Private Entropy.
 * - Public `seedHex` derives the challenge circuit coefficients (reproducible across miners).
 * - Private `validatorSecretNonce` (256-bit ephemeral RAM secret) derives hidden BN254 test
 *   vectors via HMAC-SHA256 so even an adversary holding full Validator source code CANNOT
 *   predict evaluation points (Schwartz-Zippel soundness error < 2^-240).
 */
export function generateChallenge(
  family: CircuitFamily,
  epoch: number,
  seedHex?: string,
  validatorSecretNonce?: string
): ChallengeSpec {
  const resolvedSeed =
    seedHex ||
    crypto
      .createHash('sha256')
      .update(`proofcraft-epoch-${epoch}-${family}`)
      .digest('hex');
  const rng = seededPrng(resolvedSeed);
  const challengeId = `${family}-ep${epoch}-${resolvedSeed.slice(0, 8)}`;
  const privateNonce = validatorSecretNonce || crypto.randomBytes(32).toString('hex');
  const secretRng = hmacPrng(privateNonce, `sz-vectors:${challengeId}`);
  const vectorEntropyMode = 'ephemeral-hmac-schwartz-zippel' as const;
  const schwartzZippelBound = '< 2^-240';

  if (family === 'horner-poly') {
    const degree = 8;
    const coeffs = Array.from({ length: degree + 1 }, () => Number((rng() % 97n) + 3n));

    // Naive baseline: computes each power x^k independently via repeated multiplication -> O(d^2) constraints!
    const lines: string[] = [
      'pragma circom 2.1.6;',
      '',
      'template Main() {',
      '    signal input x;',
      '    signal output y;',
    ];
    for (let k = 2; k <= degree; k++) {
      lines.push(`    signal p${k}_1 <== x * x;`);
      for (let j = 2; j < k; j++) {
        lines.push(`    signal p${k}_${j} <== p${k}_${j - 1} * x;`);
      }
    }
    const sumTerms = [`${coeffs[0]}`, `${coeffs[1]} * x`];
    for (let k = 2; k <= degree; k++) {
      sumTerms.push(`${coeffs[k]} * p${k}_${k - 1}`);
    }
    lines.push(`    y <== ${sumTerms.join(' + ')};`);
    lines.push('}');
    lines.push('component main = Main();');

    const evalPoly = (x: bigint) => {
      let acc = 0n;
      for (let k = 0; k <= degree; k++) {
        acc = modP(acc + BigInt(coeffs[k]) * powMod(x, BigInt(k)));
      }
      return acc;
    };

    const edgeXs = [0n, 1n, 2n, BN254_PRIME - 1n];
    const randXs = Array.from({ length: 12 }, () => secretRng());
    const testVectors = [...edgeXs, ...randXs].map((x) => ({
      inputs: { x: x.toString() },
      expectedOutputs: { y: evalPoly(x).toString() },
    }));

    return {
      challengeId,
      epoch,
      family,
      title: `Degree-${degree} BN254 Polynomial Commitment Evaluation`,
      commercialUseCase: 'KZG / FRI polynomial opening & ZK rollup state-transition evaluators',
      seedHex: resolvedSeed,
      vectorEntropyMode,
      schwartzZippelBound,
      params: { degree, coeffs },
      baselineCircom: lines.join('\n'),
      inputNames: ['x'],
      outputNames: ['y'],
      testVectors,
    };
  }

  if (family === 'sbox-round') {
    const c1 = Number((rng() % 89n) + 7n);
    const c2 = Number((rng() % 89n) + 11n);
    const c3 = Number((rng() % 89n) + 13n);

    // Naive baseline: computes (x+c1)^5, (x+c1)^7, (y+c2)^5, (y+c2)^7 without sharing x^2/x^4 addition chains!
    const baselineCircom = [
      'pragma circom 2.1.6;',
      '',
      'template Main() {',
      '    signal input x;',
      '    signal input y;',
      '    signal output out;',
      `    signal a <== x + ${c1};`,
      `    signal b <== y + ${c2};`,
      // Naive a^5 (4 muls)
      '    signal a2_1 <== a * a;',
      '    signal a3_1 <== a2_1 * a;',
      '    signal a4_1 <== a3_1 * a;',
      '    signal a5 <== a4_1 * a;',
      // Naive a^7 recomputed from scratch (6 muls)
      '    signal a2_2 <== a * a;',
      '    signal a3_2 <== a2_2 * a;',
      '    signal a4_2 <== a3_2 * a;',
      '    signal a5_2 <== a4_2 * a;',
      '    signal a6_2 <== a5_2 * a;',
      '    signal a7 <== a6_2 * a;',
      // Naive b^5 (4 muls)
      '    signal b2_1 <== b * b;',
      '    signal b3_1 <== b2_1 * b;',
      '    signal b4_1 <== b3_1 * b;',
      '    signal b5 <== b4_1 * b;',
      // Naive b^7 recomputed from scratch (6 muls)
      '    signal b2_2 <== b * b;',
      '    signal b3_2 <== b2_2 * b;',
      '    signal b4_2 <== b3_2 * b;',
      '    signal b5_2 <== b4_2 * b;',
      '    signal b6_2 <== b5_2 * b;',
      '    signal b7 <== b6_2 * b;',
      `    out <== a5 + ${c3} * a7 + b5 + b7;`,
      '}',
      'component main = Main();',
    ].join('\n');

    const evalFn = (x: bigint, y: bigint) => {
      const a = modP(x + BigInt(c1));
      const b = modP(y + BigInt(c2));
      return modP(powMod(a, 5n) + BigInt(c3) * powMod(a, 7n) + powMod(b, 5n) + powMod(b, 7n));
    };

    const pairs: Array<[bigint, bigint]> = [
      [0n, 0n],
      [1n, 2n],
      [BN254_PRIME - 1n, 5n],
      [7n, BN254_PRIME - 3n],
      ...Array.from({ length: 12 }, (): [bigint, bigint] => [secretRng(), secretRng()]),
    ];

    return {
      challengeId,
      epoch,
      family,
      title: 'Dual-Lane Poseidon / Rescue Algebraic S-Box (x^5 + c·x^7)',
      commercialUseCase: 'ZK bridge Poseidon hashers, privacy pools & zkLogin nullifier circuits',
      seedHex: resolvedSeed,
      vectorEntropyMode,
      schwartzZippelBound,
      params: { c1, c2, c3 },
      baselineCircom,
      inputNames: ['x', 'y'],
      outputNames: ['out'],
      testVectors: pairs.map(([x, y]) => ({
        inputs: { x: x.toString(), y: y.toString() },
        expectedOutputs: { out: evalFn(x, y).toString() },
      })),
    };
  }

  if (family === 'range-bitpack') {
    const bits = 8;
    const salt = Number((rng() % 53n) + 5n);

    // Naive baseline: checks binary bit constraints with redundant cubic checks b*b*b === b AND separate squares!
    const lines = [
      'pragma circom 2.1.6;',
      '',
      'template Main() {',
      '    signal input a;',
      '    signal input b;',
      '    signal output out;',
      `    signal ba[${bits}];`,
      `    signal bb[${bits}];`,
      `    signal ba2[${bits}];`,
      `    signal bb2[${bits}];`,
      '    var lcA = 0;',
      '    var lcB = 0;',
      `    for (var i = 0; i < ${bits}; i++) {`,
      '        ba[i] <-- (a >> i) & 1;',
      '        ba2[i] <== ba[i] * ba[i];',
      '        ba2[i] * ba[i] === ba[i];',
      '        ba[i] * (ba[i] - 1) === 0;',
      '        lcA += ba[i] * (1 << i);',
      '        bb[i] <-- (b >> i) & 1;',
      '        bb2[i] <== bb[i] * bb[i];',
      '        bb2[i] * bb[i] === bb[i];',
      '        bb[i] * (bb[i] - 1) === 0;',
      '        lcB += bb[i] * (1 << i);',
      '    }',
      '    lcA === a;',
      '    lcB === b;',
      '    signal ab <== a * b;',
      `    out <== ab + ${salt} * (a + b);`,
      '}',
      'component main = Main();',
    ];

    const evalFn = (a: bigint, b: bigint) => modP(a * b + BigInt(salt) * (a + b));
    const pairs: Array<[bigint, bigint]> = [
      [0n, 0n],
      [1n, 255n],
      [255n, 255n],
      [128n, 64n],
      ...Array.from({ length: 12 }, (): [bigint, bigint] => [secretRng() % 256n, secretRng() % 256n]),
    ];

    return {
      challengeId,
      epoch,
      family,
      title: `Dual ${bits}-Bit Range-Checked Private Amount Product`,
      commercialUseCase: 'Confidential DeFi balance overflow guards & shielded AMM swap bounds',
      seedHex: resolvedSeed,
      vectorEntropyMode,
      schwartzZippelBound,
      params: { bits, salt },
      baselineCircom: lines.join('\n'),
      inputNames: ['a', 'b'],
      outputNames: ['out'],
      testVectors: pairs.map(([a, b]) => ({
        inputs: { a: a.toString(), b: b.toString() },
        expectedOutputs: { out: evalFn(a, b).toString() },
      })),
    };
  }

  if (family === 'zkml-dot') {
    const w = Array.from({ length: 4 }, () => Number((rng() % 31n) + 2n));
    const bias = Number((rng() % 41n) + 3n);

    // Naive baseline: expands quadratic activation (w0*x0 + w1*x1 + w2*x2 + w3*x3 + bias)^2 into 16 pairwise cross-products!
    const lines = [
      'pragma circom 2.1.6;',
      '',
      'template Main() {',
      '    signal input x[4];',
      '    signal output y;',
      `    var w[4] = [${w.join(', ')}];`,
      '    signal t[4];',
      '    for (var i = 0; i < 4; i++) {',
      '        t[i] <== w[i] * x[i];',
      '    }',
      '    signal cross[4][4];',
      '    var acc = 0;',
      '    for (var i = 0; i < 4; i++) {',
      '        for (var j = 0; j < 4; j++) {',
      '            cross[i][j] <== t[i] * t[j];',
      '            acc += cross[i][j];',
      '        }',
      '    }',
      `    var lin = t[0] + t[1] + t[2] + t[3];`,
      `    y <== acc + ${2 * bias} * lin + ${bias * bias};`,
      '}',
      'component main = Main();',
    ];

    const evalFn = (xs: bigint[]) => {
      let s = BigInt(bias);
      for (let i = 0; i < 4; i++) s = modP(s + BigInt(w[i]) * xs[i]);
      return modP(s * s);
    };

    const vecs: bigint[][] = [
      [0n, 0n, 0n, 0n],
      [1n, 1n, 1n, 1n],
      [5n, 10n, 15n, 20n],
      [BN254_PRIME - 1n, 2n, 3n, 4n],
      ...Array.from({ length: 12 }, () => [secretRng(), secretRng(), secretRng(), secretRng()]),
    ];

    return {
      challengeId,
      epoch,
      family,
      title: 'Quantized zkML 4-Feature Linear Layer + Quadratic Activation',
      commercialUseCase: 'Verifiable on-chain AI inference (zkML credit scoring & inference proofs)',
      seedHex: resolvedSeed,
      vectorEntropyMode,
      schwartzZippelBound,
      params: { weights: w, bias },
      baselineCircom: lines.join('\n'),
      inputNames: ['x'],
      outputNames: ['y'],
      testVectors: vecs.map((xs) => ({
        inputs: { x: JSON.stringify(xs.map((v) => v.toString())) },
        expectedOutputs: { y: evalFn(xs).toString() },
      })),
    };
  }

  // conditional-mux
  const lanes = 6;
  const lines = [
    'pragma circom 2.1.6;',
    '',
    'template Main() {',
    '    signal input sel;',
    `    signal input a[${lanes}];`,
    `    signal input b[${lanes}];`,
    `    signal output out[${lanes}];`,
    '    sel * (sel - 1) === 0;',
    // Naive baseline: computes (1-sel)*a[i] + sel*b[i] using TWO multiplications per lane + duplicate boolean checks!
    `    signal left[${lanes}];`,
    `    signal right[${lanes}];`,
    `    signal chk[${lanes}];`,
    `    for (var i = 0; i < ${lanes}; i++) {`,
    '        chk[i] <== sel * sel;',
    '        chk[i] === sel;',
    '        left[i] <== (1 - sel) * a[i];',
    '        right[i] <== sel * b[i];',
    '        out[i] <== left[i] + right[i];',
    '    }',
    '}',
    'component main = Main();',
  ];

  const evalFn = (sel: bigint, a: bigint[], b: bigint[]) =>
    a.map((av, i) => (sel === 1n ? b[i] : av));

  const cases = [
    { sel: 0n, a: [1n, 2n, 3n, 4n, 5n, 6n], b: [10n, 20n, 30n, 40n, 50n, 60n] },
    { sel: 1n, a: [1n, 2n, 3n, 4n, 5n, 6n], b: [10n, 20n, 30n, 40n, 50n, 60n] },
    ...Array.from({ length: 14 }, (_, idx) => ({
      sel: BigInt(idx % 2),
      a: Array.from({ length: lanes }, () => secretRng()),
      b: Array.from({ length: lanes }, () => secretRng()),
    })),
  ];

  return {
    challengeId,
    epoch,
    family: 'conditional-mux',
    title: `${lanes}-Lane Shielded State Merkle/Router Multiplexer`,
    commercialUseCase: 'Merkle path selectors & private DeFi order-routing circuits',
    seedHex: resolvedSeed,
    vectorEntropyMode,
    schwartzZippelBound,
    params: { lanes },
    baselineCircom: lines.join('\n'),
    inputNames: ['sel', 'a', 'b'],
    outputNames: ['out'],
    testVectors: cases.map((c) => ({
      inputs: {
        sel: c.sel.toString(),
        a: JSON.stringify(c.a.map((v) => v.toString())),
        b: JSON.stringify(c.b.map((v) => v.toString())),
      },
      expectedOutputs: {
        out: JSON.stringify(evalFn(c.sel, c.a, c.b).map((v) => v.toString())),
      },
    })),
  };
}
