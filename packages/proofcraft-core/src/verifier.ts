import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import type { ChallengeSpec } from './generator.js';
import {
  BN254_PRIME,
  checkJacobianOutputUniqueness,
  checkR1csSatisfaction,
  findUnconstrainedOutputWires,
  parseR1csBinary,
  parseSymWireMap,
  trySynthesizeOutOfDomainWitness,
  type ParsedR1cs,
} from './r1cs-parser.js';

const execFileAsync = promisify(execFile);
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));

export interface SoundnessAuditReport {
  compiledOk: boolean;
  compileMs: number;
  compileError?: string;
  mConstraints: number;
  nWires: number;
  nPubOut: number;
  completenessPassed: boolean;
  vectorsTested: number;
  vectorsPassed: number;
  /** Tier-2 Soundness checks */
  soundnessPassed: boolean;
  unconstrainedOutputWires: number[];
  poisonedOutputAttackRejected: boolean;
  outOfDomainBoundaryRejected: boolean;
  unconstrainedArrowAuditPassed: boolean;
  crossVectorSwapAttackRejected: boolean;
  inputOutputGraphConnected: boolean;
  jacobianOutputUniquenessPassed: boolean;
  jacobianFreeOutputDof: number;
  jacobianTangentForgeryFound: boolean;
  slashReason?: string;
  /** Tier-3 Anti-Sybil Fingerprints */
  canonicalAstHash: string;
  r1csTopologyHash: string;
  witnessAvgMs: number;
}

function resolveCircomBinary(): { cmd: string; isCmd: boolean } {
  const pkgRoot = path.resolve(MODULE_DIR, '..');
  const repoRoot = path.resolve(MODULE_DIR, '../../..');
  const candidates = [
    path.join(pkgRoot, 'node_modules/.bin/circom2.cmd'),
    path.join(pkgRoot, 'node_modules/.bin/circom2'),
    path.join(repoRoot, 'node_modules/.bin/circom2.cmd'),
    path.join(repoRoot, 'node_modules/.bin/circom2'),
    path.resolve(process.cwd(), 'node_modules/.bin/circom2.cmd'),
    path.resolve(process.cwd(), 'node_modules/.bin/circom2'),
    'circom2',
    'circom',
  ];
  for (const c of candidates) {
    if (c === 'circom2' || c === 'circom') return { cmd: c, isCmd: false };
    if (fs.existsSync(c)) {
      return { cmd: c, isCmd: c.toLowerCase().endsWith('.cmd') };
    }
  }
  return { cmd: 'circom2', isCmd: false };
}

/**
 * Computes a comment-stripped, whitespace-collapsed, alpha-normalized AST hash
 * so Sybil miners who rename local variables or add comments get caught.
 */
export function computeCanonicalAstHash(circomSource: string): string {
  let s = circomSource
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');

  const keywords = new Set([
    'pragma', 'circom', 'template', 'component', 'main', 'signal',
    'input', 'output', 'var', 'for', 'if', 'else', 'while', 'return',
    'public', 'function', 'include', 'Main', 'x', 'y', 'a', 'b', 'sel', 'out',
  ]);
  const idMap = new Map<string, string>();
  let nextId = 0;

  s = s.replace(/\b[A-Za-z_][A-Za-z0-9_]*\b/g, (tok) => {
    if (keywords.has(tok)) return tok;
    let mapped = idMap.get(tok);
    if (!mapped) {
      mapped = `v${nextId++}`;
      idMap.set(tok, mapped);
    }
    return mapped;
  });

  const normalized = s.replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(normalized).digest('hex');
}

/**
 * Shift- & Scale-Invariant Quadratic-Monomial R1CS Topology Hash (Red-Team v2.5 Fix [H1]):
 * Drops constant wire 0 from A/B and ignores linear shift terms in C and unused dummy wires!
 * Invariant under variable renaming, dead `var` injection, scalar rescaling `(k*A)*B === k*C`,
 * AND zero-cost linear-term shifts `(A + c1)*(B + c2) === C + c2*A + c1*B + c1*c2`!
 */
export function computeR1csTopologyHash(r1cs: ParsedR1cs): string {
  // Round-6 HIGH-1 FIX: Iteratively prune dead sink intermediate wires (wires `w > nPubOut + nPubIn + nPrvIn`
  // appearing in only 1 constraint) AND any disconnected non-output components!
  // Completely strips dummy-constraint Ladder Sybil padding (`signal d1 <== x*x; signal d2 <== d1*x;`)
  // so Ladder Sybils collapse into the EXACT SAME R1CS topology cluster (`1 / k^2` super-linear penalty)!
  const ioCutoff = r1cs.nPubOut + r1cs.nPubIn + r1cs.nPrvIn;
  const conWires = r1cs.constraints.map((c) => {
    const ws = new Set<number>();
    for (const t of [...c.a, ...c.b, ...c.c]) {
      if (t.wireId > 0 && t.wireId < r1cs.nWires && t.coeff !== 0n) ws.add(t.wireId);
    }
    return ws;
  });
  const alive = new Uint8Array(r1cs.constraints.length).fill(1);
  let pruned = true;
  while (pruned) {
    pruned = false;
    const wireConCount = new Int32Array(r1cs.nWires);
    for (let i = 0; i < r1cs.constraints.length; i++) {
      if (!alive[i]) continue;
      for (const wid of conWires[i]) wireConCount[wid]++;
    }
    for (let i = 0; i < r1cs.constraints.length; i++) {
      if (!alive[i]) continue;
      let hasDeadSink = false;
      for (const wid of conWires[i]) {
        if (wid > ioCutoff && wireConCount[wid] === 1) {
          hasDeadSink = true;
          break;
        }
      }
      if (hasDeadSink) {
        alive[i] = 0;
        pruned = true;
      }
    }
  }
  const activeConstraints = r1cs.constraints.filter((_, i) => alive[i] === 1);
  const effectiveConstraints = activeConstraints.length > 0 ? activeConstraints : r1cs.constraints;

  const quadDeg = new Int32Array(r1cs.nWires);
  for (const c of effectiveConstraints) {
    const aNonConst = c.a.filter((t) => t.wireId > 0 && t.wireId < r1cs.nWires && t.coeff !== 0n);
    const bNonConst = c.b.filter((t) => t.wireId > 0 && t.wireId < r1cs.nWires && t.coeff !== 0n);
    if (aNonConst.length > 0 && bNonConst.length > 0) {
      for (const t of aNonConst) quadDeg[t.wireId]++;
      for (const t of bNonConst) quadDeg[t.wireId]++;
    }
  }
  const roleOf = (wid: number) =>
    wid <= r1cs.nPubOut
      ? 'O'
      : wid <= r1cs.nPubOut + r1cs.nPubIn + r1cs.nPrvIn
        ? 'I'
        : 'M';
  const lcQuadSig = (terms: { wireId: number; coeff: bigint }[]) =>
    terms
      .filter((t) => t.wireId > 0 && t.wireId < r1cs.nWires && t.coeff !== 0n)
      .map((t) => `${roleOf(t.wireId)}${quadDeg[t.wireId]}`)
      .sort()
      .join('.');
  const sigs = effectiveConstraints
    .map((c) => {
      const aSig = lcQuadSig(c.a);
      const bSig = lcQuadSig(c.b);
      if (!aSig || !bSig) return 'LIN';
      const ab = aSig <= bSig ? `${aSig}|${bSig}` : `${bSig}|${aSig}`;
      const aLen = c.a.filter((t) => t.wireId > 0 && t.coeff !== 0n).length;
      const bLen = c.b.filter((t) => t.wireId > 0 && t.coeff !== 0n).length;
      const [l1, l2] = aLen <= bLen ? [aLen, bLen] : [bLen, aLen];
      return `${l1}:${l2}|${ab}`;
    })
    .sort()
    .join(';');
  const activeQuadDeg = Array.from(quadDeg.slice(1))
    .filter((d) => d > 0)
    .sort((x, y) => x - y)
    .join(',');
  const summary = `o=${r1cs.nPubOut}|i=${r1cs.nPubIn + r1cs.nPrvIn}|m=${effectiveConstraints.length}|qd=${activeQuadDeg}|${sigs}`;
  return crypto.createHash('sha256').update(summary).digest('hex');
}

function stripCircomComments(source: string): string {
  // Round-4 Fix [MED-1]: Also strip double-quoted string literals so `log("{")` cannot desync brace matching!
  return source
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function hasForbiddenIncludeOrAssert(source: string): 'INCLUDE' | 'ASSERT' | null {
  const stripped = stripCircomComments(source);
  if (/\binclude\b/.test(stripped)) return 'INCLUDE';
  if (/\bassert\s*\(/.test(stripped)) return 'ASSERT';
  return null;
}

function extractMainTemplateBody(stripped: string): string | null {
  const mainMatch = stripped.match(
    /\bcomponent\s+main(?:\s*\{[^}]*\})?\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(/
  );
  if (!mainMatch) return null;
  const tplName = mainMatch[1];
  const tplRe = new RegExp(`\\btemplate\\s+${tplName}\\s*\\([^)]*\\)\\s*\\{`);
  const tplMatch = tplRe.exec(stripped);
  if (!tplMatch) return null;
  let depth = 1;
  let pos = tplMatch.index + tplMatch[0].length;
  const start = pos;
  while (pos < stripped.length && depth > 0) {
    const ch = stripped[pos];
    if (ch === '{') depth++;
    else if (ch === '}') depth--;
    pos++;
  }
  return depth === 0 ? stripped.slice(start, pos - 1) : null;
}

/**
 * Static AST guard (Red-Team v2.5 Fix [M1]):
 * - Rejects ALL rightward unconstrained arrows (`-->`) unconditionally!
 * - Scopes `declaredInputs` strictly to the instantiated `component main` template body
 *   (defeats dead-template `signal input` pollution!).
 * - Rejects ALL `<--` assignments EXCEPT exact single-bit shift extractions on a declared `signal input`.
 */
function hasUnverifiedUnconstrainedArrow(source: string): boolean {
  const stripped = stripCircomComments(source);
  if (/-->/.test(stripped)) return true;

  const mainBody = extractMainTemplateBody(stripped);
  if (!mainBody) return /<--/.test(stripped);

  // Round-4 Fix [MED-1]: Reject ANY `<--` occurring outside `mainBody` (in helper/sub-templates)
  // so a sub-template cannot shadow a Main `signal input` name with an unconstrained `var`!
  const outsideMain = stripped.replace(mainBody, '');
  if (/<--/.test(outsideMain)) return true;

  const declaredInputs = new Set<string>();
  for (const im of mainBody.matchAll(/\bsignal\s+input\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
    declaredInputs.add(im[1]);
  }

  const matches = mainBody.matchAll(/<--([^;]+);/g);
  for (const m of matches) {
    const rhs = m[1].trim();
    const bitMatch = rhs.match(/^\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*>>\s*[A-Za-z0-9_]+\s*\)\s*&\s*1$/);
    if (!bitMatch || !declaredInputs.has(bitMatch[1])) {
      return true;
    }
  }
  return false;
}

function sanitizeCompileError(raw: string): string {
  return raw
    .split(/\r?\n/)
    .filter((line) => !/[A-Za-z]:\\|\/etc\/|\/proc\/|\/tmp\/|node_modules/i.test(line))
    .slice(0, 12)
    .join('\n')
    .slice(0, 600);
}

/**
 * Runs untrusted Circom WASM witness generation inside a killable `worker_threads.Worker`
 * with a strict wall-clock timeout (defeats infinite `while` loops & ESM module-cache leaks!).
 */
async function evaluateWitnessesInIsolatedWorker(
  wcCode: string,
  wasmBytes: Buffer,
  inputBatch: Record<string, string | string[]>[],
  timeoutMs = 2500
): Promise<{ timedOut: boolean; results: Array<{ ok: boolean; witness?: string[]; ms: number }> }> {
  const workerScript = `
    const { parentPort, workerData } = require('node:worker_threads');
    const vm = require('node:vm');
    (async () => {
      const wcModule = { exports: {} };
      const sandbox = vm.createContext({
        module: wcModule,
        exports: wcModule.exports,
        WebAssembly,
        BigInt,
        Uint8Array,
        Uint32Array,
        Int32Array,
        DataView,
        ArrayBuffer,
        Buffer,
        TextDecoder,
        Error,
        TypeError,
        RangeError,
        Promise,
      }, { codeGeneration: { strings: false, wasm: true } });
      vm.runInContext(workerData.wcCode, sandbox, { timeout: 1500 });
      const builder = wcModule.exports;
      const wc = await builder(Buffer.from(workerData.wasmBytes));
      const results = [];
      for (const inp of workerData.inputBatch) {
        const t0 = performance.now();
        try {
          const w = await wc.calculateWitness(inp, false);
          results.push({ ok: true, witness: Array.from(w, (v) => BigInt(v).toString()), ms: performance.now() - t0 });
        } catch {
          results.push({ ok: false, ms: performance.now() - t0 });
        }
      }
      parentPort.postMessage({ results });
    })().catch((err) => {
      parentPort.postMessage({ error: String(err && err.message || err) });
    });
  `;

  return new Promise((resolve) => {
    let settled = false;
    const worker = new Worker(workerScript, {
      eval: true,
      workerData: { wcCode, wasmBytes: Uint8Array.from(wasmBytes), inputBatch },
      resourceLimits: { maxOldGenerationSizeMb: 128, maxYoungGenerationSizeMb: 32 },
    });

    const finish = (timedOut: boolean, results: Array<{ ok: boolean; witness?: string[]; ms: number }>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate().catch(() => {});
      resolve({ timedOut, results });
    };

    const timer = setTimeout(() => finish(true, []), timeoutMs);

    worker.on('message', (msg: { results?: Array<{ ok: boolean; witness?: string[]; ms: number }> }) => {
      finish(false, msg.results ?? []);
    });
    worker.on('error', () => finish(false, []));
    worker.on('exit', (code) => {
      if (!settled) finish(code !== 0, []);
    });
  });
}

function randomOutOfRangeBigInt(minVal: bigint, maxVal: bigint): bigint {
  const span = maxVal - minVal + 1n;
  const rnd = BigInt('0x' + crypto.randomBytes(16).toString('hex'));
  return minVal + (rnd % span);
}

/**
 * R1CS Wire Incidence Graph Check:
 * Verifies that every output wire is transitively connected through R1CS constraints
 * (excluding constant wire 0) to at least one input wire. Catches ghost-wire decoupling
 * like `signal ghost <-- f(x); y <== ghost * 1;` where `y` is constrained to `ghost`
 * but NEVER algebraically connected to any `signal input` wire!
 */
function checkInputOutputR1csConnectivity(r1cs: ParsedR1cs): boolean {
  const totalInputs = r1cs.nPubIn + r1cs.nPrvIn;
  if (r1cs.nPubOut === 0 || totalInputs === 0) return false;

  const adj = new Map<number, Set<number>>();
  const addEdge = (u: number, v: number) => {
    if (u === 0 || v === 0 || u === v) return;
    let su = adj.get(u);
    if (!su) {
      su = new Set<number>();
      adj.set(u, su);
    }
    su.add(v);
  };

  for (const c of r1cs.constraints) {
    const wires = new Set<number>();
    for (const t of c.a) if (t.wireId > 0) wires.add(t.wireId);
    for (const t of c.b) if (t.wireId > 0) wires.add(t.wireId);
    for (const t of c.c) if (t.wireId > 0) wires.add(t.wireId);
    const arr = Array.from(wires);
    for (let i = 0; i < arr.length; i++) {
      for (let j = i + 1; j < arr.length; j++) {
        addEdge(arr[i], arr[j]);
        addEdge(arr[j], arr[i]);
      }
    }
  }

  const inputStart = 1 + r1cs.nPubOut;
  const inputEnd = inputStart + totalInputs - 1;
  const visited = new Set<number>();
  const queue: number[] = [];

  for (let w = inputStart; w <= inputEnd; w++) {
    if (adj.has(w)) {
      visited.add(w);
      queue.push(w);
    }
  }

  while (queue.length > 0) {
    const cur = queue.shift()!;
    const nbrs = adj.get(cur);
    if (!nbrs) continue;
    for (const n of nbrs) {
      if (!visited.has(n)) {
        visited.add(n);
        queue.push(n);
      }
    }
  }

  for (let outW = 1; outW <= r1cs.nPubOut; outW++) {
    if (!visited.has(outW)) return false;
  }
  return true;
}

function parseInputRecord(raw: Record<string, string>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v.startsWith('[')) {
      out[k] = JSON.parse(v) as string[];
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * 3-Tier Deterministic Completeness & Adversarial Soundness Verifier.
 * Compiles `.circom` with REAL `circom2`, verifies ALL hidden test vectors,
 * AND actively attacks the compiled `.r1cs` matrix (poisoned-output forgery,
 * ghost-wire cross-vector input-swap forgery, R1CS input-output graph connectivity,
 * and out-of-domain boundary probes) to slash under-constrained circuits.
 */
export async function verifyCircuitSubmission(
  spec: ChallengeSpec,
  circomSource: string
): Promise<SoundnessAuditReport> {
  const canonicalAstHash = computeCanonicalAstHash(circomSource);
  const forbidden = hasForbiddenIncludeOrAssert(circomSource);
  if (forbidden) {
    return {
      compiledOk: false,
      compileMs: 0,
      compileError:
        forbidden === 'INCLUDE'
          ? 'SANDBOX_POLICY: include directives are strictly forbidden'
          : 'SOUNDNESS_POLICY: non-constraint assert() is forbidden (emits 0 R1CS constraints)',
      mConstraints: 0,
      nWires: 0,
      nPubOut: 0,
      completenessPassed: false,
      vectorsTested: 0,
      vectorsPassed: 0,
      soundnessPassed: false,
      unconstrainedOutputWires: [],
      poisonedOutputAttackRejected: false,
      outOfDomainBoundaryRejected: false,
      unconstrainedArrowAuditPassed: false,
      crossVectorSwapAttackRejected: false,
      inputOutputGraphConnected: false,
      jacobianOutputUniquenessPassed: false,
      jacobianFreeOutputDof: 0,
      jacobianTangentForgeryFound: false,
      slashReason: forbidden === 'INCLUDE' ? 'SANDBOX_INCLUDE_BLOCKED' : 'FORBIDDEN_ZERO_CONSTRAINT_ASSERT',
      canonicalAstHash,
      r1csTopologyHash: '',
      witnessAvgMs: 0,
    };
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofcraft-'));

  try {
    const circomPath = path.join(workDir, 'circuit.circom');
    fs.writeFileSync(circomPath, circomSource, 'utf8');

    const { cmd, isCmd } = resolveCircomBinary();
    const t0 = performance.now();
    try {
      if (isCmd) {
        await execFileAsync('cmd.exe', ['/c', cmd, 'circuit.circom', '--r1cs', '--wasm', '--sym', '-o', '.'], {
          cwd: workDir,
          timeout: 20_000,
          windowsHide: true,
        });
      } else {
        await execFileAsync(cmd, ['circuit.circom', '--r1cs', '--wasm', '--sym', '-o', '.'], {
          cwd: workDir,
          timeout: 20_000,
          windowsHide: true,
        });
      }
    } catch (err) {
      const rawErr = (err as { stderr?: string; message?: string }).stderr || (err as Error).message;
      return {
        compiledOk: false,
        compileMs: Math.round(performance.now() - t0),
        compileError: sanitizeCompileError(rawErr),
        mConstraints: 0,
        nWires: 0,
        nPubOut: 0,
        completenessPassed: false,
        vectorsTested: 0,
        vectorsPassed: 0,
        soundnessPassed: false,
        unconstrainedOutputWires: [],
        poisonedOutputAttackRejected: false,
        outOfDomainBoundaryRejected: false,
        unconstrainedArrowAuditPassed: false,
        crossVectorSwapAttackRejected: false,
        inputOutputGraphConnected: false,
        jacobianOutputUniquenessPassed: false,
        jacobianFreeOutputDof: 0,
        jacobianTangentForgeryFound: false,
        slashReason: 'CIRCOM_COMPILE_FAILED',
        canonicalAstHash,
        r1csTopologyHash: '',
        witnessAvgMs: 0,
      };
    }
    const compileMs = Math.round(performance.now() - t0);

    const r1csBytes = fs.readFileSync(path.join(workDir, 'circuit.r1cs'));
    let r1cs: ParsedR1cs;
    try {
      r1cs = parseR1csBinary(r1csBytes, { maxConstraints: 256, maxWires: 512, maxFileBytes: 2_000_000 });
    } catch (parseErr) {
      return {
        compiledOk: true,
        compileMs,
        mConstraints: 0,
        nWires: 0,
        nPubOut: 0,
        completenessPassed: false,
        vectorsTested: 0,
        vectorsPassed: 0,
        soundnessPassed: false,
        unconstrainedOutputWires: [],
        poisonedOutputAttackRejected: false,
        outOfDomainBoundaryRejected: false,
        unconstrainedArrowAuditPassed: false,
        crossVectorSwapAttackRejected: false,
        inputOutputGraphConnected: false,
        jacobianOutputUniquenessPassed: false,
        jacobianFreeOutputDof: 0,
        jacobianTangentForgeryFound: false,
        slashReason: (parseErr as Error).message || 'R1CS_COMPLEXITY_LIMIT_EXCEEDED',
        canonicalAstHash,
        r1csTopologyHash: '',
        witnessAvgMs: 0,
      };
    }
    const r1csTopologyHash = computeR1csTopologyHash(r1cs);

    const wasmBytes = fs.readFileSync(path.join(workDir, 'circuit_js', 'circuit.wasm'));
    const wcCode = fs.readFileSync(path.join(workDir, 'circuit_js', 'witness_calculator.js'), 'utf8');

    // Prepare all Tier-1 honest vectors + Tier-2C randomized out-of-domain probes for ONE isolated killable Worker call!
    const honestInputs = spec.testVectors.map((tv) => parseInputRecord(tv.inputs));
    const badInputs: Record<string, string | string[]>[] = [];
    if (spec.family === 'range-bitpack') {
      const pMinus1 = (BN254_PRIME - 1n).toString();
      const randA = randomOutOfRangeBigInt(257n, 1_000_000_000n).toString();
      const randB = randomOutOfRangeBigInt(257n, 1_000_000_000n).toString();
      badInputs.push(
        { a: '256', b: '0' },
        { a: '0', b: '256' },
        { a: '256', b: '1' },
        { a: '1', b: '256' },
        { a: pMinus1, b: '1' },
        { a: '1', b: pMinus1 },
        { a: '65536', b: '0' },
        { a: randA, b: '7' },
        { a: '7', b: randB }
      );
    } else if (spec.family === 'conditional-mux') {
      const lanes = spec.params.lanes as number;
      const randSel = randomOutOfRangeBigInt(3n, 1_000_000n).toString();
      for (const badSel of ['2', (BN254_PRIME - 1n).toString(), randSel]) {
        badInputs.push({ sel: badSel, a: Array(lanes).fill('1'), b: Array(lanes).fill('2') });
      }
    }

    const workerRun = await evaluateWitnessesInIsolatedWorker(
      wcCode,
      wasmBytes,
      [...honestInputs, ...badInputs],
      2500
    );
    if (workerRun.timedOut) {
      return {
        compiledOk: true,
        compileMs,
        mConstraints: r1cs.mConstraints,
        nWires: r1cs.nWires,
        nPubOut: r1cs.nPubOut,
        completenessPassed: false,
        vectorsTested: spec.testVectors.length,
        vectorsPassed: 0,
        soundnessPassed: false,
        unconstrainedOutputWires: [],
        poisonedOutputAttackRejected: false,
        outOfDomainBoundaryRejected: false,
        unconstrainedArrowAuditPassed: false,
        crossVectorSwapAttackRejected: false,
        inputOutputGraphConnected: false,
        jacobianOutputUniquenessPassed: false,
        jacobianFreeOutputDof: 0,
        jacobianTangentForgeryFound: false,
        slashReason: 'WASM_WITNESS_TIMEOUT_DOS (killed at 2500ms)',
        canonicalAstHash,
        r1csTopologyHash,
        witnessAvgMs: 2500,
      };
    }

    // Tier 1: Completeness across ALL hidden test vectors
    let vectorsPassed = 0;
    let totalWitnessMs = 0;
    const honestWitnesses: bigint[][] = [];

    for (let idx = 0; idx < spec.testVectors.length; idx++) {
      const tv = spec.testVectors[idx];
      const r = workerRun.results[idx];
      if (!r || !r.ok || !r.witness) continue;
      totalWitnessMs += r.ms;

      const witness = r.witness.map((v) => BigInt(v));
      const sat = checkR1csSatisfaction(r1cs, witness);
      if (!sat.satisfied) continue;

      const expectedFlat: bigint[] = [];
      for (const outName of spec.outputNames) {
        const rawExp = tv.expectedOutputs[outName];
        if (rawExp.startsWith('[')) {
          for (const item of JSON.parse(rawExp) as string[]) expectedFlat.push(BigInt(item));
        } else {
          expectedFlat.push(BigInt(rawExp));
        }
      }

      if (expectedFlat.length !== r1cs.nPubOut) continue;
      let outputsMatch = true;
      for (let i = 0; i < expectedFlat.length; i++) {
        if (witness[1 + i] !== expectedFlat[i]) {
          outputsMatch = false;
          break;
        }
      }
      if (outputsMatch) {
        vectorsPassed++;
        honestWitnesses.push(witness);
      }
    }

    const sampleHonestWitness = honestWitnesses[0] ?? null;
    const completenessPassed = vectorsPassed === spec.testVectors.length && sampleHonestWitness !== null;
    const witnessAvgMs = Number((totalWitnessMs / Math.max(1, spec.testVectors.length)).toFixed(3));

    // Tier 2A: Static unconstrained output wire, R1CS input->output connectivity, & strict `<--`/`-->` audit
    const unconstrainedOutputWires = findUnconstrainedOutputWires(r1cs);
    const unconstrainedArrowAuditPassed = !hasUnverifiedUnconstrainedArrow(circomSource);
    const inputOutputGraphConnected = checkInputOutputR1csConnectivity(r1cs);

    // Tier 2B: Multi-Witness Poisoned-Output Forgery Attack (probes BOTH edge x=0 AND interior witnesses!)
    let poisonedOutputAttackRejected = false;
    if (honestWitnesses.length > 0 && r1cs.nPubOut > 0) {
      const bTargets = honestWitnesses.length > 5
        ? [honestWitnesses[0], honestWitnesses[4], honestWitnesses[5]]
        : [honestWitnesses[0]];
      let allForgeriesRejected = true;
      for (const baseW of bTargets) {
        for (let outIdx = 1; outIdx <= r1cs.nPubOut; outIdx++) {
          for (const cand of [(baseW[outIdx] + 1n) % BN254_PRIME, 0n, 1337n]) {
            if (cand === baseW[outIdx]) continue;
            const forged = [...baseW];
            forged[outIdx] = cand;
            if (checkR1csSatisfaction(r1cs, forged).satisfied) {
              allForgeriesRejected = false;
              break;
            }
          }
          if (!allForgeriesRejected) break;
        }
        if (!allForgeriesRejected) break;
      }
      poisonedOutputAttackRejected = allForgeriesRejected;
    }

    const symPath = path.join(workDir, 'circuit.sym');
    const symMap = fs.existsSync(symPath) ? parseSymWireMap(fs.readFileSync(symPath, 'utf8')) : new Map<string, number>();

    // Tier 2C: Randomized Asymmetric Out-of-Domain Soundness Probe + Direct Algebraic R1CS Solver!
    // Red-Team v2.6 Fix [CRIT-1 & CRIT-2]: NEVER trust EITHER a WASM throw OR an honest WASM witness
    // failing satisfaction as proof of R1CS unsatisfiability — ALWAYS run direct algebraic R1CS synthesis
    // (linear propagation + dense RREF + univariate quadratic root branching) whenever `!satBad.satisfied`!
    let outOfDomainBoundaryRejected = true;
    for (let bIdx = 0; bIdx < badInputs.length; bIdx++) {
      const res = workerRun.results[spec.testVectors.length + bIdx];
      let badAccepted = false;
      if (res && res.ok && res.witness) {
        const satBad = checkR1csSatisfaction(r1cs, res.witness.map((v) => BigInt(v)));
        if (satBad.satisfied) badAccepted = true;
      }
      if (!badAccepted) {
        const algForge = trySynthesizeOutOfDomainWitness(r1cs, symMap, badInputs[bIdx], honestWitnesses);
        if (algForge.forged) badAccepted = true;
      }
      if (badAccepted) {
        outOfDomainBoundaryRejected = false;
        break;
      }
    }

    // Tier 2D: Cross-Vector Forgery Attack (Raw Input-Swap + Output-Component Splice)
    // Kills Ghost-Wire `<--` cheats even when decoys touch input wires (`decoy <== x * x`).
    let crossVectorSwapAttackRejected = true;
    const totalInputs = r1cs.nPubIn + r1cs.nPrvIn;
    if (honestWitnesses.length >= 2 && totalInputs > 0) {
      const inputStart = 1 + r1cs.nPubOut;
      const inputEnd = inputStart + totalInputs;

      // Compute connected component of all output wires in R1CS (ignoring wire 0)
      const adj = new Map<number, Set<number>>();
      for (const c of r1cs.constraints) {
        const ws = new Set<number>();
        for (const t of c.a) if (t.wireId > 0) ws.add(t.wireId);
        for (const t of c.b) if (t.wireId > 0) ws.add(t.wireId);
        for (const t of c.c) if (t.wireId > 0) ws.add(t.wireId);
        const arr = Array.from(ws);
        for (let a = 0; a < arr.length; a++) {
          for (let b = a + 1; b < arr.length; b++) {
            if (!adj.has(arr[a])) adj.set(arr[a], new Set());
            if (!adj.has(arr[b])) adj.set(arr[b], new Set());
            adj.get(arr[a])!.add(arr[b]);
            adj.get(arr[b])!.add(arr[a]);
          }
        }
      }
      const outComp = new Set<number>();
      const q: number[] = [];
      for (let o = 1; o <= r1cs.nPubOut; o++) {
        outComp.add(o);
        q.push(o);
      }
      while (q.length > 0) {
        const cur = q.shift()!;
        const nbrs = adj.get(cur);
        if (!nbrs) continue;
        for (const n of nbrs) {
          if (!outComp.has(n)) {
            outComp.add(n);
            q.push(n);
          }
        }
      }

      let checkedPairs = 0;
      for (let i = 0; i < honestWitnesses.length && checkedPairs < 8; i++) {
        for (let j = i + 1; j < honestWitnesses.length && checkedPairs < 8; j++) {
          const wi = honestWitnesses[i];
          const wj = honestWitnesses[j];
          let outputsDiffer = false;
          for (let o = 1; o <= r1cs.nPubOut; o++) {
            if (wi[o] !== wj[o]) {
              outputsDiffer = true;
              break;
            }
          }
          if (!outputsDiffer) continue;
          checkedPairs++;

          // Probe 1: Raw input-wire swap
          const hybridRaw = [...wj];
          for (let k = inputStart; k < inputEnd; k++) hybridRaw[k] = wi[k];
          if (checkR1csSatisfaction(r1cs, hybridRaw).satisfied) {
            crossVectorSwapAttackRejected = false;
            break;
          }

          // Probe 2: Output-component splice onto honest witness `wi` (catches decoy `x*x` ghosts!)
          const hybridComp = [...wi];
          for (const w of outComp) hybridComp[w] = wj[w];
          // Ensure inputs remain wi's inputs (only a valid forgery if inputs didn't change)
          let inputsUnchanged = true;
          for (let k = inputStart; k < inputEnd; k++) {
            if (hybridComp[k] !== wi[k]) {
              inputsUnchanged = false;
              break;
            }
          }
          if (inputsUnchanged && checkR1csSatisfaction(r1cs, hybridComp).satisfied) {
            crossVectorSwapAttackRejected = false;
            break;
          }
        }
        if (!crossVectorSwapAttackRejected) break;
      }
    }

    // Tier 2E: BN254 Finite-Field Jacobian Nullspace Soundness Theorem
    // Evaluates RREF([J_int | J_out]) over F_{BN254} on non-zero random Schwartz-Zippel witnesses
    // to detect ANY free output degree of freedom (kills `link <== x*ghost` and nonlinear decoy chains!).
    let jacobianOutputUniquenessPassed = false;
    let jacobianFreeOutputDof = r1cs.nPubOut;
    let jacobianTangentForgeryFound = false;
    if (honestWitnesses.length > 0) {
      // Probe BOTH edge witnesses (x=0, x=1) AND interior random Schwartz-Zippel witnesses
      // so trigger-input backdoors like `(out - v)*(x - 1) === 0` are caught immediately!
      const probeWitnesses =
        honestWitnesses.length > 6
          ? [honestWitnesses[0], honestWitnesses[1], honestWitnesses[4], honestWitnesses[5], honestWitnesses[6]]
          : honestWitnesses.slice(0, 4);
      let allUnique = true;
      let maxFreeDof = 0;
      for (const w of probeWitnesses) {
        const jRes = checkJacobianOutputUniqueness(r1cs, w);
        if (jRes.freeOutputDof > maxFreeDof) maxFreeDof = jRes.freeOutputDof;
        if (!jRes.outputLocallyUnique) {
          allUnique = false;
        }
        if (jRes.tangentForgerySatisfiedR1cs) {
          jacobianTangentForgeryFound = true;
        }
      }
      jacobianFreeOutputDof = maxFreeDof;
      jacobianOutputUniquenessPassed = allUnique && !jacobianTangentForgeryFound;
    }

    let slashReason: string | undefined;
    if (!completenessPassed) slashReason = `COMPLETENESS_FAILED (${vectorsPassed}/${spec.testVectors.length})`;
    else if (unconstrainedOutputWires.length > 0) slashReason = `UNCONSTRAINED_OUTPUT_WIRES (${unconstrainedOutputWires.join(',')})`;
    else if (!jacobianOutputUniquenessPassed) {
      slashReason = jacobianTangentForgeryFound
        ? `JACOBIAN_NULLSPACE_FORGERY_PROVED (DOF=${jacobianFreeOutputDof})`
        : `UNDER_CONSTRAINED_JACOBIAN_OUTPUT_DOF (DOF=${jacobianFreeOutputDof})`;
    }
    else if (!unconstrainedArrowAuditPassed) slashReason = 'DIRECT_UNCONSTRAINED_OUTPUT_ARROW (<--)';
    else if (!inputOutputGraphConnected) slashReason = 'DISCONNECTED_INPUT_OUTPUT_R1CS_GRAPH';
    else if (!poisonedOutputAttackRejected) slashReason = 'UNDER_CONSTRAINED_FORGERY_ACCEPTED';
    else if (!crossVectorSwapAttackRejected) slashReason = 'GHOST_WIRE_INPUT_DECOUPLED_FORGERY';
    else if (!outOfDomainBoundaryRejected) slashReason = 'OUT_OF_DOMAIN_RANGE_OR_BOOL_BYPASSED';

    const soundnessPassed =
      unconstrainedOutputWires.length === 0 &&
      unconstrainedArrowAuditPassed &&
      inputOutputGraphConnected &&
      poisonedOutputAttackRejected &&
      crossVectorSwapAttackRejected &&
      jacobianOutputUniquenessPassed &&
      outOfDomainBoundaryRejected;

    return {
      compiledOk: true,
      compileMs,
      mConstraints: r1cs.mConstraints,
      nWires: r1cs.nWires,
      nPubOut: r1cs.nPubOut,
      completenessPassed,
      vectorsTested: spec.testVectors.length,
      vectorsPassed,
      soundnessPassed,
      unconstrainedOutputWires,
      poisonedOutputAttackRejected,
      outOfDomainBoundaryRejected,
      unconstrainedArrowAuditPassed,
      crossVectorSwapAttackRejected,
      inputOutputGraphConnected,
      jacobianOutputUniquenessPassed,
      jacobianFreeOutputDof,
      jacobianTangentForgeryFound,
      slashReason,
      canonicalAstHash,
      r1csTopologyHash,
      witnessAvgMs,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}
