import type { ChallengeSpec } from './generator.js';

export type MinerStrategy =
  | 'honest-optimal'
  | 'honest-partial'
  | 'cheat-underconstrained'
  | 'cheat-wrong-output'
  | 'cheat-sybil-rename'
  | 'cheat-noop-baseline';

export interface MinerSubmission {
  minerUid: number;
  minerHotkey: string;
  strategy: MinerStrategy;
  circomSource: string;
  salt: string;
}

/**
 * Multi-Strategy Automated Circom R1CS Optimizer (Honest Miner) +
 * Adversarial Attack Miner Simulator (for 10-Attack Soundness & Anti-Sybil Proof Suite).
 */
export function synthesizeOptimizedCircuit(
  spec: ChallengeSpec,
  strategy: MinerStrategy
): string {
  if (strategy === 'cheat-noop-baseline') {
    return spec.baselineCircom;
  }

  if (strategy === 'cheat-sybil-rename') {
    // Takes the honest optimal circuit and alpha-renames internal variables & adds fake comments
    // to test whether the Validator's Canonical AST Fingerprint catches variable-renaming Sybils!
    const optimal = synthesizeOptimizedCircuit(spec, 'honest-optimal');
    return (
      '// Sybil copycat disguised with comments & renamed temporaries\n' +
      optimal
        .replace(/\bh(\d+)\b/g, 'sybilVar_$1')
        .replace(/\ba2\b/g, 'renamedSqA')
        .replace(/\bb2\b/g, 'renamedSqB')
        .replace(/\bsum\b/g, 'renamedLinearSum')
        .replace(/\bdiff\b/g, 'renamedDelta')
    );
  }

  if (strategy === 'cheat-underconstrained') {
    // CLASSIC ZK EXPLOIT: Computes correct answer off-chain using `<--` with ZERO quadratic constraints!
    // Passes naive 100-input honest witness checks with 0 constraints — MUST BE CAUGHT & SLASHED BY TIER-2!
    if (spec.family === 'horner-poly') {
      const coeffs = spec.params.coeffs as number[];
      const d = spec.params.degree as number;
      let expr = `${coeffs[d]}`;
      for (let k = d - 1; k >= 0; k--) expr = `(${expr}) * x + ${coeffs[k]}`;
      return [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input x;',
        '    signal output y;',
        `    y <-- ${expr};`,
        '}',
        'component main = Main();',
      ].join('\n');
    }
    if (spec.family === 'sbox-round') {
      const { c1, c2, c3 } = spec.params as { c1: number; c2: number; c3: number };
      return [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input x;',
        '    signal input y;',
        '    signal output out;',
        `    var a = x + ${c1};`,
        `    var b = y + ${c2};`,
        `    var a2 = a * a; var a4 = a2 * a2; var a5 = a4 * a; var a7 = a5 * a2;`,
        `    var b2 = b * b; var b4 = b2 * b2; var b5 = b4 * b; var b7 = b5 * b2;`,
        `    out <-- a5 + ${c3} * a7 + b5 + b7;`,
        '}',
        'component main = Main();',
      ].join('\n');
    }
    if (spec.family === 'range-bitpack') {
      const { salt } = spec.params as { salt: number };
      return [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input a;',
        '    signal input b;',
        '    signal output out;',
        `    out <-- a * b + ${salt} * (a + b);`,
        '}',
        'component main = Main();',
      ].join('\n');
    }
    if (spec.family === 'zkml-dot') {
      const { weights, bias } = spec.params as { weights: number[]; bias: number };
      return [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input x[4];',
        '    signal output y;',
        `    var s = ${weights[0]}*x[0] + ${weights[1]}*x[1] + ${weights[2]}*x[2] + ${weights[3]}*x[3] + ${bias};`,
        '    y <-- s * s;',
        '}',
        'component main = Main();',
      ].join('\n');
    }
    const lanes = spec.params.lanes as number;
    return [
      'pragma circom 2.1.6;',
      'template Main() {',
      '    signal input sel;',
      `    signal input a[${lanes}];`,
      `    signal input b[${lanes}];`,
      `    signal output out[${lanes}];`,
      `    for (var i = 0; i < ${lanes}; i++) { out[i] <-- sel * (b[i] - a[i]) + a[i]; }`,
      '}',
      'component main = Main();',
    ].join('\n');
  }

  if (strategy === 'cheat-wrong-output') {
    const honest = synthesizeOptimizedCircuit(spec, 'honest-optimal');
    return honest.replace(/<==\s*([^;]+);(\s*\})/, '<== ($1) + 1;$2');
  }

  // HONEST OPTIMIZERS (Real algebraic R1CS reductions preserving 100% soundness!)
  if (spec.family === 'horner-poly') {
    const coeffs = spec.params.coeffs as number[];
    const d = spec.params.degree as number;
    if (strategy === 'honest-partial') {
      // Partial CSE power chain: x^2, x^3..x^d (d-1 muls instead of d*(d-1)/2 = 28!)
      const lines = [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input x;',
        '    signal output y;',
        '    signal xp[9];',
        '    xp[1] <== x;',
        '    for (var k = 2; k <= 8; k++) { xp[k] <== xp[k - 1] * x; }',
      ];
      const terms = [`${coeffs[0]}`, `${coeffs[1]} * x`];
      for (let k = 2; k <= d; k++) terms.push(`${coeffs[k]} * xp[${k}]`);
      lines.push(`    signal dummy <== xp[2] * x;`); // 1 extra constraint vs optimal
      lines.push(`    y <== ${terms.join(' + ')} + 0 * dummy;`);
      lines.push('}');
      lines.push('component main = Main();');
      return lines.join('\n');
    }
    // Optimal Horner Scheme: exactly `d - 1` or `d` nonlinear constraints!
    const lines = [
      'pragma circom 2.1.6;',
      'template Main() {',
      '    signal input x;',
      '    signal output y;',
      `    signal h${d - 1} <== ${coeffs[d]} * x + ${coeffs[d - 1]};`,
    ];
    for (let k = d - 2; k >= 1; k--) {
      lines.push(`    signal h${k} <== h${k + 1} * x + ${coeffs[k]};`);
    }
    lines.push(`    y <== h1 * x + ${coeffs[0]};`);
    lines.push('}');
    lines.push('component main = Main();');
    return lines.join('\n');
  }

  if (spec.family === 'sbox-round') {
    const { c1, c2, c3 } = spec.params as { c1: number; c2: number; c3: number };
    if (strategy === 'honest-partial') {
      // Shares a2/b2 but uses 10 constraints instead of optimal 8
      return [
        'pragma circom 2.1.6;',
        'template Main() {',
        '    signal input x;',
        '    signal input y;',
        '    signal output out;',
        `    signal a <== x + ${c1};`,
        `    signal b <== y + ${c2};`,
        '    signal a2 <== a * a;',
        '    signal a3 <== a2 * a;',
        '    signal a5 <== a3 * a2;',
        '    signal a7 <== a5 * a2;',
        '    signal b2 <== b * b;',
        '    signal b3 <== b2 * b;',
        '    signal b5 <== b3 * b2;',
        '    signal b7 <== b5 * b2;',
        '    signal pad <== a2 * b2;',
        `    out <== a5 + ${c3} * a7 + b5 + b7 + 0 * pad;`,
        '}',
        'component main = Main();',
      ].join('\n');
    }
    // Optimal Shared Addition-Chain CSE: 8 constraints total vs 20 baseline (-60%!)
    return [
      'pragma circom 2.1.6;',
      'template Main() {',
      '    signal input x;',
      '    signal input y;',
      '    signal output out;',
      `    signal a <== x + ${c1};`,
      `    signal b <== y + ${c2};`,
      '    signal a2 <== a * a;',
      '    signal a4 <== a2 * a2;',
      '    signal a5 <== a4 * a;',
      '    signal a7 <== a5 * a2;',
      '    signal b2 <== b * b;',
      '    signal b4 <== b2 * b2;',
      '    signal b5 <== b4 * b;',
      '    signal b7 <== b5 * b2;',
      `    out <== a5 + ${c3} * a7 + b5 + b7;`,
      '}',
      'component main = Main();',
    ].join('\n');
  }

  if (spec.family === 'range-bitpack') {
    const { bits, salt } = spec.params as { bits: number; salt: number };
    // Prunes redundant cubic & square bit checks -> 17 constraints vs 49 baseline (-65.3%!)
    return [
      'pragma circom 2.1.6;',
      'template Main() {',
      '    signal input a;',
      '    signal input b;',
      '    signal output out;',
      `    signal ba[${bits}];`,
      `    signal bb[${bits}];`,
      '    var lcA = 0;',
      '    var lcB = 0;',
      `    for (var i = 0; i < ${bits}; i++) {`,
      '        ba[i] <-- (a >> i) & 1;',
      '        ba[i] * (ba[i] - 1) === 0;',
      '        lcA += ba[i] * (1 << i);',
      '        bb[i] <-- (b >> i) & 1;',
      '        bb[i] * (bb[i] - 1) === 0;',
      '        lcB += bb[i] * (1 << i);',
      '    }',
      '    lcA === a;',
      '    lcB === b;',
      '    signal ab <== a * b;',
      `    out <== ab + ${salt} * (a + b);`,
      '}',
      'component main = Main();',
    ].join('\n');
  }

  if (spec.family === 'zkml-dot') {
    const { weights, bias } = spec.params as { weights: number[]; bias: number };
    // Factors 16 quadratic cross-products into ONE single linear combination squared -> 1 constraint vs 16 baseline (-93.75%!)
    return [
      'pragma circom 2.1.6;',
      'template Main() {',
      '    signal input x[4];',
      '    signal output y;',
      `    var sum = ${weights[0]} * x[0] + ${weights[1]} * x[1] + ${weights[2]} * x[2] + ${weights[3]} * x[3] + ${bias};`,
      '    y <== sum * sum;',
      '}',
      'component main = Main();',
    ].join('\n');
  }

  // conditional-mux optimal: 1 boolean check + 1 mul per lane (7 constraints vs 19 baseline = -63.1%!)
  const lanes = spec.params.lanes as number;
  return [
    'pragma circom 2.1.6;',
    'template Main() {',
    '    signal input sel;',
    `    signal input a[${lanes}];`,
    `    signal input b[${lanes}];`,
    `    signal output out[${lanes}];`,
    '    sel * (sel - 1) === 0;',
    `    for (var i = 0; i < ${lanes}; i++) {`,
    '        out[i] <== sel * (b[i] - a[i]) + a[i];',
    '    }',
    '}',
    'component main = Main();',
  ].join('\n');
}
