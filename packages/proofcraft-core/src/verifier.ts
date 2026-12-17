import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { ChallengeSpec } from './generator.js';
import {
  BN254_PRIME,
  checkJacobianOutputUniqueness,
  checkR1csSatisfaction,
  findUnconstrainedOutputWires,
  parseR1csBinary,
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
 * Computes an R1CS structural topology hash invariant under variable renaming,
 * comment stuffing, and dead `var` injection (0-constraint source obfuscation).
 */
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

/**
 * Static AST guard: rejects ALL `<--` assignments EXCEPT exact single-bit shift extractions
 * (`(signal >> idx) & 1`), preventing `+ (0 & 1)` regex spoofing!
 */
function hasUnverifiedUnconstrainedArrow(source: string): boolean {
  const stripped = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const matches = stripped.matchAll(/<--([^;]+);/g);
  for (const m of matches) {
    const rhs = m[1].trim();
    if (!/^\(\s*[A-Za-z_][A-Za-z0-9_]*\s*>>\s*[A-Za-z0-9_]+\s*\)\s*&\s*1$/.test(rhs)) {
      return true;
    }
  }
  return false;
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
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofcraft-'));

  try {
    const circomPath = path.join(workDir, 'circuit.circom');
    fs.writeFileSync(circomPath, circomSource, 'utf8');

    const { cmd, isCmd } = resolveCircomBinary();
    const t0 = performance.now();
    try {
      if (isCmd) {
        await execFileAsync('cmd.exe', ['/c', cmd, 'circuit.circom', '--r1cs', '--wasm', '-o', '.'], {
          cwd: workDir,
          timeout: 20_000,
          windowsHide: true,
        });
      } else {
        await execFileAsync(cmd, ['circuit.circom', '--r1cs', '--wasm', '-o', '.'], {
          cwd: workDir,
          timeout: 20_000,
          windowsHide: true,
        });
      }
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
      };
    }
    const compileMs = Math.round(performance.now() - t0);

    const r1csBytes = fs.readFileSync(path.join(workDir, 'circuit.r1cs'));
    const r1cs = parseR1csBinary(r1csBytes);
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
      };
    }
    const r1csTopologyHash = computeR1csTopologyHash(r1cs);

    const wasmBytes = fs.readFileSync(path.join(workDir, 'circuit_js', 'circuit.wasm'));
    const wcMod = await import(
      pathToFileURL(path.join(workDir, 'circuit_js', 'witness_calculator.js')).href
    );
    const builder = wcMod.default || wcMod;
    const wc = await builder(wasmBytes);

    // Tier 1: Completeness across ALL hidden test vectors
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

    // Tier 2A: Static unconstrained output wire, R1CS input->output connectivity, & strict `<--` audit
    const unconstrainedOutputWires = findUnconstrainedOutputWires(r1cs);
    const unconstrainedArrowAuditPassed = !hasUnverifiedUnconstrainedArrow(circomSource);
    const inputOutputGraphConnected = checkInputOutputR1csConnectivity(r1cs);

    // Tier 2B: Poisoned-Output Witness Forgery Attack against the compiled R1CS matrix
    let poisonedOutputAttackRejected = false;
    if (sampleHonestWitness && r1cs.nPubOut > 0) {
      let allForgeriesRejected = true;
      for (let outIdx = 1; outIdx <= r1cs.nPubOut; outIdx++) {
        const forged = [...sampleHonestWitness];
        forged[outIdx] = (forged[outIdx] + 1n) % BN254_PRIME;
        const satForged = checkR1csSatisfaction(r1cs, forged);
        if (satForged.satisfied) {
          allForgeriesRejected = false;
          break;
        }
      }
      poisonedOutputAttackRejected = allForgeriesRejected;
    }

    // Tier 2C: Exhaustive Asymmetric Out-of-Domain / Invalid-Range Soundness Probe
    // Probes EVERY input lane independently (plus BN254 field-wrap p-1) so stripping range
    // checks on `b` while keeping `a` checked is 100% caught!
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
          const satBad = checkR1csSatisfaction(r1cs, wBad.map((v) => BigInt(v)));
          if (satBad.satisfied) {
            outOfDomainBoundaryRejected = false;
            break;
          }
        } catch {
          // Witness calculator rejection confirms out-of-domain input was blocked
        }
      }
    } else if (spec.family === 'conditional-mux') {
      const lanes = spec.params.lanes as number;
      const badSels = ['2', (BN254_PRIME - 1n).toString()];
      for (const badSel of badSels) {
        try {
          const wBad = (await wc.calculateWitness(
            {
              sel: badSel,
              a: Array(lanes).fill('1'),
              b: Array(lanes).fill('2'),
            },
            false
          )) as bigint[];
          const satBad = checkR1csSatisfaction(r1cs, wBad.map((v) => BigInt(v)));
          if (satBad.satisfied) {
            outOfDomainBoundaryRejected = false;
            break;
          }
        } catch {
          // Rejected cleanly
        }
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
      // Pick up to 3 random interior Schwartz-Zippel witnesses (indices >= 4 when available) to avoid degenerate x=0 points
      const probeWitnesses =
        honestWitnesses.length > 4
          ? honestWitnesses.slice(4, 7)
          : honestWitnesses.slice(0, 3);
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
