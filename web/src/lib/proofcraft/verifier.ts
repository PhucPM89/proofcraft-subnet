import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { promisify } from 'node:util';
import type { ChallengeSpec } from './generator';
import {
  BN254_PRIME,
  checkJacobianOutputUniqueness,
  checkR1csSatisfaction,
  findUnconstrainedOutputWires,
  parseR1csBinary,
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
  const wireDeg = new Int32Array(r1cs.nWires);
  const sigs = r1cs.constraints
    .map((c) => {
      const aCoeffs = c.a.map((t) => t.coeff.toString(16)).sort().join('.');
      const bCoeffs = c.b.map((t) => t.coeff.toString(16)).sort().join('.');
      const cCoeffs = c.c.map((t) => t.coeff.toString(16)).sort().join('.');
      for (const t of c.a) if (t.wireId > 0 && t.wireId < r1cs.nWires) wireDeg[t.wireId]++;
      for (const t of c.b) if (t.wireId > 0 && t.wireId < r1cs.nWires) wireDeg[t.wireId]++;
      for (const t of c.c) if (t.wireId > 0 && t.wireId < r1cs.nWires) wireDeg[t.wireId]++;
      return `${c.a.length}:${c.b.length}:${c.c.length}|${aCoeffs}|${bCoeffs}|${cCoeffs}`;
    })
    .sort()
    .join(';');
  const degProfile = Array.from(wireDeg.slice(1)).sort((x, y) => x - y).join(',');
  const summary = `w=${r1cs.nWires}|o=${r1cs.nPubOut}|i=${r1cs.nPubIn + r1cs.nPrvIn}|m=${r1cs.mConstraints}|d=${degProfile}|${sigs}`;
  return crypto.createHash('sha256').update(summary).digest('hex');
}

function hasUnverifiedUnconstrainedArrow(source: string): boolean {
  const stripped = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const matches = stripped.matchAll(/<--([^;]+);/g);
  for (const m of matches) {
    const rhs = m[1].trim();
    if (!/^\(\s*[A-Za-z_][A-Za-z0-9_]*\s*>>\s*[A-Za-z0-9_]+\s*\)\s*&\s*1$/.test(rhs)) return true;
  }
  return false;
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
  // Sandbox safety guard: block filesystem `include` directives in public playground
  if (/\binclude\s+["']/.test(circomSource)) {
    return {
      compiledOk: false,
      compileMs: 0,
      compileError: 'SANDBOX_POLICY: include directives are disabled in public live verifier',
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
      slashReason: 'SANDBOX_INCLUDE_BLOCKED',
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
      await execFileAsync(process.execPath, [cliJs, 'circuit.circom', '--r1cs', '--wasm', '-o', '.'], {
        cwd: workDir,
        timeout: 15_000,
        windowsHide: true,
      });
    } catch (err) {
      return {
        compiledOk: false,
        compileMs: Math.round(performance.now() - t0),
        compileError: (err as { stderr?: string; message?: string }).stderr || (err as Error).message,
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

    const r1cs = parseR1csBinary(fs.readFileSync(path.join(workDir, 'circuit.r1cs')));
    const MAX_ALLOWED_R1CS = 2000;
    const MAX_ALLOWED_WIRES = 2000;
    if (r1cs.mConstraints > MAX_ALLOWED_R1CS || r1cs.nWires > MAX_ALLOWED_WIRES) {
      return {
        compiledOk: true,
        compileMs,
        mConstraints: r1cs.mConstraints,
        nWires: r1cs.nWires,
        nPubOut: r1cs.nPubOut,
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
        slashReason: `R1CS_COMPLEXITY_LIMIT_EXCEEDED (${r1cs.mConstraints} constraints / ${r1cs.nWires} wires > ${MAX_ALLOWED_R1CS})`,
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
    const wcModule: { exports: unknown } = { exports: {} };
    // Execute generated witness_calculator inside an isolated VM context (NO process, fs, require, or global env!)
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
    });
    vm.runInContext(wcCode, sandbox, { timeout: 2000 });
    const builder = wcModule.exports as (wasm: Buffer) => Promise<{
      calculateWitness: (inputs: Record<string, string | string[]>, sanity: boolean) => Promise<bigint[]>;
    }>;
    const wc = await builder(wasmBytes);

    let vectorsPassed = 0;
    let totalWitnessMs = 0;
    const honestWitnesses: bigint[][] = [];

    for (const tv of spec.testVectors) {
      const inputs = parseInputRecord(tv.inputs);
      const tw0 = performance.now();
      let witnessRaw: bigint[];
      try {
        witnessRaw = (await wc.calculateWitness(inputs, false)) as bigint[];
      } catch {
        continue;
      }
      totalWitnessMs += performance.now() - tw0;

      const witness = witnessRaw.map((v) => BigInt(v));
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
    if (sampleHonestWitness && r1cs.nPubOut > 0) {
      let ok = true;
      for (let outIdx = 1; outIdx <= r1cs.nPubOut; outIdx++) {
        const forged = [...sampleHonestWitness];
        forged[outIdx] = (forged[outIdx] + 1n) % BN254_PRIME;
        if (checkR1csSatisfaction(r1cs, forged).satisfied) {
          ok = false;
          break;
        }
      }
      poisonedOutputAttackRejected = ok;
    }

    let outOfDomainBoundaryRejected = true;
    if (spec.family === 'range-bitpack') {
      const pMinus1 = (BN254_PRIME - 1n).toString();
      const badCases = [
        { a: '256', b: '1' },
        { a: '1', b: '256' },
        { a: pMinus1, b: '1' },
        { a: '1', b: pMinus1 },
        { a: '65536', b: '0' },
      ];
      for (const badIn of badCases) {
        try {
          const wBad = (await wc.calculateWitness(badIn, false)) as bigint[];
          if (checkR1csSatisfaction(r1cs, wBad.map((v) => BigInt(v))).satisfied) {
            outOfDomainBoundaryRejected = false;
            break;
          }
        } catch {
          // Blocked cleanly
        }
      }
    } else if (spec.family === 'conditional-mux') {
      const lanes = spec.params.lanes as number;
      const badSels = ['2', (BN254_PRIME - 1n).toString()];
      for (const badSel of badSels) {
        try {
          const wBad = (await wc.calculateWitness(
            { sel: badSel, a: Array(lanes).fill('1'), b: Array(lanes).fill('2') },
            false
          )) as bigint[];
          if (checkR1csSatisfaction(r1cs, wBad.map((v) => BigInt(v))).satisfied) {
            outOfDomainBoundaryRejected = false;
            break;
          }
        } catch {
          // Blocked cleanly
        }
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
        honestWitnesses.length > 4
          ? honestWitnesses.slice(4, 7)
          : honestWitnesses.slice(0, 3);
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
