import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { promisify } from 'node:util';
import type { ChallengeSpec } from './generator';
import {
  BN254_PRIME,
  checkJacobianOutputUniqueness,
  checkR1csSatisfaction,
  findUnconstrainedOutputWires,
  parseR1csBinary,
  parseSymWireMap,
  trySynthesizeOutOfDomainWitness,
  type ParsedR1cs,
} from './r1cs-parser';

const execFileAsync = promisify(execFile);
const req = createRequire(import.meta.url);

export interface LiveSoundnessReport {
  compiledOk: boolean;
  compileMs: number;
  compileError?: string;
  mConstraints: number;
  nWires: number;
  nPubOut: number;
  completenessPassed: boolean;
  vectorsTested: number;
  vectorsPassed: number;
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
  canonicalAstHash: string;
  r1csTopologyHash: string;
  witnessAvgMs: number;
  vectorEntropyMode: string;
  schwartzZippelBound: string;
}

function resolveCircomCliJs(): string {
  try {
    const pkgPath = req.resolve('circom2/package.json');
    return path.join(path.dirname(pkgPath), 'cli.js');
  } catch {
    const fallback = path.resolve(process.cwd(), 'node_modules/circom2/cli.js');
    if (fs.existsSync(fallback)) return fallback;
    throw new Error('circom2/cli.js not found in serverless bundle');
  }
}

export function computeCanonicalAstHash(circomSource: string): string {
  let s = circomSource.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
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
  return crypto.createHash('sha256').update(s.replace(/\s+/g, ' ').trim()).digest('hex');
}

export function computeR1csTopologyHash(r1cs: ParsedR1cs): string {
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

function hasUnverifiedUnconstrainedArrow(source: string): boolean {
  const stripped = stripCircomComments(source);
  if (/-->/.test(stripped)) return true;
  const mainBody = extractMainTemplateBody(stripped);
  if (!mainBody) return /<--/.test(stripped);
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
    if (!bitMatch || !declaredInputs.has(bitMatch[1])) return true;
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
    worker.on('message', (msg: { results?: Array<{ ok: boolean; witness?: string[]; ms: number }> }) => finish(false, msg.results ?? []));
    worker.on('error', () => finish(false, []));
    worker.on('exit', (code) => { if (!settled) finish(code !== 0, []); });
  });
}

function randomOutOfRangeBigInt(minVal: bigint, maxVal: bigint): bigint {
  const span = maxVal - minVal + 1n;
  const rnd = BigInt('0x' + crypto.randomBytes(16).toString('hex'));
  return minVal + (rnd % span);
}

function checkInputOutputR1csConnectivity(r1cs: ParsedR1cs): boolean {
  const totalInputs = r1cs.nPubIn + r1cs.nPrvIn;
  if (r1cs.nPubOut === 0 || totalInputs === 0) return false;
  const adj = new Map<number, Set<number>>();
  const addEdge = (u: number, v: number) => {
    if (u === 0 || v === 0 || u === v) return;
    if (!adj.has(u)) adj.set(u, new Set());
    adj.get(u)!.add(v);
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
    out[k] = v.startsWith('[') ? (JSON.parse(v) as string[]) : v;
  }
  return out;
}

export async function verifyCircuitLive(
  spec: ChallengeSpec,
  circomSource: string
): Promise<LiveSoundnessReport> {
  const canonicalAstHash = computeCanonicalAstHash(circomSource);
  const forbidden = hasForbiddenIncludeOrAssert(circomSource);
  if (forbidden) {
    return {
      compiledOk: false,
      compileMs: 0,
      compileError:
        forbidden === 'INCLUDE'
          ? 'SANDBOX_POLICY: include directives are strictly forbidden in public live verifier'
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
      vectorEntropyMode: spec.vectorEntropyMode,
      schwartzZippelBound: spec.schwartzZippelBound,
    };
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofcraft-live-'));
  try {
    fs.writeFileSync(path.join(workDir, 'circuit.circom'), circomSource, 'utf8');
    const cliJs = resolveCircomCliJs();
    const t0 = performance.now();
    try {
      await execFileAsync(process.execPath, [cliJs, 'circuit.circom', '--r1cs', '--wasm', '--sym', '-o', '.'], {
        cwd: workDir,
        timeout: 8_000,
        maxBuffer: 512 * 1024,
        windowsHide: true,
      });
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
        vectorEntropyMode: spec.vectorEntropyMode,
        schwartzZippelBound: spec.schwartzZippelBound,
      };
    }
    const compileMs = Math.round(performance.now() - t0);

    let r1cs: ParsedR1cs;
    try {
      r1cs = parseR1csBinary(fs.readFileSync(path.join(workDir, 'circuit.r1cs')), {
        maxConstraints: 256,
        maxWires: 512,
        maxFileBytes: 2_000_000,
      });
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
        vectorEntropyMode: spec.vectorEntropyMode,
        schwartzZippelBound: spec.schwartzZippelBound,
      };
    }
    const r1csTopologyHash = computeR1csTopologyHash(r1cs);
    const wasmBytes = fs.readFileSync(path.join(workDir, 'circuit_js', 'circuit.wasm'));
    const wcCode = fs.readFileSync(path.join(workDir, 'circuit_js', 'witness_calculator.js'), 'utf8');

    const honestInputs = spec.testVectors.map((tv) => parseInputRecord(tv.inputs));
    const badInputs: Record<string, string | string[]>[] = [];
    if (spec.family === 'range-bitpack') {
      const pMinus1 = (BN254_PRIME - 1n).toString();
      badInputs.push(
        { a: '256', b: '0' },
        { a: '0', b: '256' },
        { a: '256', b: '1' },
        { a: '1', b: '256' },
        { a: pMinus1, b: '1' },
        { a: '1', b: pMinus1 },
        { a: '65536', b: '0' },
        { a: randomOutOfRangeBigInt(257n, 1_000_000_000n).toString(), b: '7' },
        { a: '7', b: randomOutOfRangeBigInt(257n, 1_000_000_000n).toString() }
      );
    } else if (spec.family === 'conditional-mux') {
      const lanes = spec.params.lanes as number;
      const randSel = randomOutOfRangeBigInt(3n, 1_000_000n).toString();
      for (const badSel of ['2', (BN254_PRIME - 1n).toString(), randSel]) {
        badInputs.push({ sel: badSel, a: Array(lanes).fill('1'), b: Array(lanes).fill('2') });
      }
    }

    const workerRun = await evaluateWitnessesInIsolatedWorker(wcCode, wasmBytes, [...honestInputs, ...badInputs], 2500);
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
        vectorEntropyMode: spec.vectorEntropyMode,
        schwartzZippelBound: spec.schwartzZippelBound,
      };
    }

    let vectorsPassed = 0;
    let totalWitnessMs = 0;
    const honestWitnesses: bigint[][] = [];

    for (let idx = 0; idx < spec.testVectors.length; idx++) {
      const tv = spec.testVectors[idx];
      const r = workerRun.results[idx];
      if (!r || !r.ok || !r.witness) continue;
      totalWitnessMs += r.ms;

      const witness = r.witness.map((v) => BigInt(v));
      if (!checkR1csSatisfaction(r1cs, witness).satisfied) continue;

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
      let match = true;
      for (let i = 0; i < expectedFlat.length; i++) {
        if (witness[1 + i] !== expectedFlat[i]) {
          match = false;
          break;
        }
      }
      if (match) {
        vectorsPassed++;
        honestWitnesses.push(witness);
      }
    }

    const sampleHonestWitness = honestWitnesses[0] ?? null;
    const completenessPassed = vectorsPassed === spec.testVectors.length && sampleHonestWitness !== null;
    const witnessAvgMs = Number((totalWitnessMs / Math.max(1, spec.testVectors.length)).toFixed(3));

    const unconstrainedOutputWires = findUnconstrainedOutputWires(r1cs);
    const unconstrainedArrowAuditPassed = !hasUnverifiedUnconstrainedArrow(circomSource);
    const inputOutputGraphConnected = checkInputOutputR1csConnectivity(r1cs);

    let poisonedOutputAttackRejected = false;
    if (honestWitnesses.length > 0 && r1cs.nPubOut > 0) {
      const bTargets = honestWitnesses.length > 5
        ? [honestWitnesses[0], honestWitnesses[4], honestWitnesses[5]]
        : [honestWitnesses[0]];
      let ok = true;
      for (const baseW of bTargets) {
        for (let outIdx = 1; outIdx <= r1cs.nPubOut; outIdx++) {
          for (const cand of [(baseW[outIdx] + 1n) % BN254_PRIME, 0n, 1337n]) {
            if (cand === baseW[outIdx]) continue;
            const forged = [...baseW];
            forged[outIdx] = cand;
            if (checkR1csSatisfaction(r1cs, forged).satisfied) {
              ok = false;
              break;
            }
          }
          if (!ok) break;
        }
        if (!ok) break;
      }
      poisonedOutputAttackRejected = ok;
    }

    const symPath = path.join(workDir, 'circuit.sym');
    const symMap = fs.existsSync(symPath) ? parseSymWireMap(fs.readFileSync(symPath, 'utf8')) : new Map<string, number>();

    let outOfDomainBoundaryRejected = true;
    for (let bIdx = 0; bIdx < badInputs.length; bIdx++) {
      const res = workerRun.results[spec.testVectors.length + bIdx];
      let badAccepted = false;
      if (res && res.ok && res.witness) {
        if (checkR1csSatisfaction(r1cs, res.witness.map((v) => BigInt(v))).satisfied) {
          badAccepted = true;
        }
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

    let crossVectorSwapAttackRejected = true;
    const totalInputs = r1cs.nPubIn + r1cs.nPrvIn;
    if (honestWitnesses.length >= 2 && totalInputs > 0) {
      const inputStart = 1 + r1cs.nPubOut;
      const inputEnd = inputStart + totalInputs;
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

      let checked = 0;
      for (let i = 0; i < honestWitnesses.length && checked < 8; i++) {
        for (let j = i + 1; j < honestWitnesses.length && checked < 8; j++) {
          const wi = honestWitnesses[i];
          const wj = honestWitnesses[j];
          let diff = false;
          for (let o = 1; o <= r1cs.nPubOut; o++) {
            if (wi[o] !== wj[o]) {
              diff = true;
              break;
            }
          }
          if (!diff) continue;
          checked++;

          const hybridRaw = [...wj];
          for (let k = inputStart; k < inputEnd; k++) hybridRaw[k] = wi[k];
          if (checkR1csSatisfaction(r1cs, hybridRaw).satisfied) {
            crossVectorSwapAttackRejected = false;
            break;
          }

          const hybridComp = [...wi];
          for (const w of outComp) hybridComp[w] = wj[w];
          let inputsSame = true;
          for (let k = inputStart; k < inputEnd; k++) {
            if (hybridComp[k] !== wi[k]) {
              inputsSame = false;
              break;
            }
          }
          if (inputsSame && checkR1csSatisfaction(r1cs, hybridComp).satisfied) {
            crossVectorSwapAttackRejected = false;
            break;
          }
        }
        if (!crossVectorSwapAttackRejected) break;
      }
    }

    let jacobianOutputUniquenessPassed = false;
    let jacobianFreeOutputDof = r1cs.nPubOut;
    let jacobianTangentForgeryFound = false;
    if (honestWitnesses.length > 0) {
      const probeWitnesses =
        honestWitnesses.length > 6
          ? [honestWitnesses[0], honestWitnesses[1], honestWitnesses[4], honestWitnesses[5], honestWitnesses[6]]
          : honestWitnesses.slice(0, 4);
      let allUnique = true;
      let maxFreeDof = 0;
      for (const w of probeWitnesses) {
        const jRes = checkJacobianOutputUniqueness(r1cs, w);
        if (jRes.freeOutputDof > maxFreeDof) maxFreeDof = jRes.freeOutputDof;
        if (!jRes.outputLocallyUnique) allUnique = false;
        if (jRes.tangentForgerySatisfiedR1cs) jacobianTangentForgeryFound = true;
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
      vectorEntropyMode: spec.vectorEntropyMode,
      schwartzZippelBound: spec.schwartzZippelBound,
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}
