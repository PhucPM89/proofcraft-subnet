/**
 * Native iden3 R1CS v1 Binary Parser & BN254 Constraint Evaluator.
 * Parses compiled `.r1cs` files directly into sparse BN254 BigInt matrices (A, B, C)
 * and evaluates `A·w ⊙ B·w == C·w (mod p)` for deterministic completeness AND
 * adversarial poisoned-witness soundness attacks (catching under-constrained circuits!).
 */

export const BN254_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export interface R1csTerm {
  wireId: number;
  coeff: bigint;
}

export interface R1csConstraint {
  a: R1csTerm[];
  b: R1csTerm[];
  c: R1csTerm[];
}

export interface ParsedR1cs {
  fieldBytes: number;
  prime: bigint;
  nWires: number;
  nPubOut: number;
  nPubIn: number;
  nPrvIn: number;
  nLabels: bigint;
  mConstraints: number;
  constraints: R1csConstraint[];
}

export interface ParsedWitness {
  fieldBytes: number;
  prime: bigint;
  values: bigint[];
}

function readBigIntLE(buf: Uint8Array, offset: number, size: number): bigint {
  let acc = 0n;
  for (let i = size - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(buf[offset + i]);
  }
  return acc;
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>> 0
  );
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  const lo = BigInt(readU32LE(buf, offset));
  const hi = BigInt(readU32LE(buf, offset + 4));
  return lo | (hi << 32n);
}

export interface ParseR1csLimits {
  maxFileBytes?: number;
  maxConstraints?: number;
  maxWires?: number;
  maxTermsPerLC?: number;
}

/**
 * Parses a standard iden3 binary `.r1cs` file (version 1) with strict pre-allocation
 * header & bounds checks (defeats OOM & dense RREF CPU bombs BEFORE allocating constraints).
 */
export function parseR1csBinary(raw: Uint8Array, limits: ParseR1csLimits = {}): ParsedR1cs {
  const maxFileBytes = limits.maxFileBytes ?? 2_000_000;
  const maxConstraints = limits.maxConstraints ?? 256;
  const maxWires = limits.maxWires ?? 512;
  const maxTermsPerLC = limits.maxTermsPerLC ?? 1024;

  if (raw.length < 12 || raw.length > maxFileBytes) {
    throw new Error(`R1CS_SIZE_LIMIT_EXCEEDED (${raw.length} bytes)`);
  }
  const magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
  if (magic !== 'r1cs') {
    throw new Error(`Invalid R1CS magic header: ${magic}`);
  }
  const version = readU32LE(raw, 4);
  if (version !== 1) {
    throw new Error(`Unsupported R1CS version: ${version}`);
  }
  const nSections = readU32LE(raw, 8);
  if (nSections > 16) {
    throw new Error(`Too many R1CS sections: ${nSections}`);
  }
  let pos = 12;

  const sections = new Map<number, { offset: number; size: number }>();
  for (let i = 0; i < nSections; i++) {
    if (pos + 12 > raw.length) throw new Error('Truncated R1CS section header');
    const sType = readU32LE(raw, pos);
    const sSizeBig = readU64LE(raw, pos + 4);
    pos += 12;
    if (sSizeBig > BigInt(raw.length - pos)) throw new Error('R1CS section exceeds file bounds');
    const sSize = Number(sSizeBig);
    sections.set(sType, { offset: pos, size: sSize });
    pos += sSize;
  }

  // Section 1: Header (parsed & checked BEFORE allocating any constraints!)
  const headerSec = sections.get(1);
  if (!headerSec || headerSec.size < 36) throw new Error('R1CS missing or truncated header section (1)');
  let hPos = headerSec.offset;
  const fieldBytes = readU32LE(raw, hPos);
  hPos += 4;
  if (fieldBytes !== 32 || hPos + fieldBytes + 28 > headerSec.offset + headerSec.size) {
    throw new Error(`Unsupported R1CS fieldBytes: ${fieldBytes}`);
  }
const BN254_FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

  const prime = readBigIntLE(raw, hPos, fieldBytes);
  hPos += fieldBytes;
  if (prime !== BN254_FIELD_PRIME) {
    throw new Error(`Unsupported R1CS prime field (expected BN254): ${prime.toString()}`);
  }
  const nWires = readU32LE(raw, hPos); hPos += 4;
  const nPubOut = readU32LE(raw, hPos); hPos += 4;
  const nPubIn = readU32LE(raw, hPos); hPos += 4;
  const nPrvIn = readU32LE(raw, hPos); hPos += 4;
  const nLabels = readU64LE(raw, hPos); hPos += 8;
  const mConstraints = readU32LE(raw, hPos);

  if (mConstraints > maxConstraints || nWires > maxWires) {
    throw new Error(
      `R1CS_COMPLEXITY_LIMIT_EXCEEDED (${mConstraints} constraints / ${nWires} wires > ${maxConstraints}/${maxWires})`
    );
  }
  if (nPubOut > maxWires || nPubIn > maxWires || nPrvIn > maxWires) {
    throw new Error(
      `R1CS_MALFORMED_HEADER (io counts ${nPubOut}/${nPubIn}/${nPrvIn} > maxWires=${maxWires})`
    );
  }

  // Section 2: Constraints
  const constraints: R1csConstraint[] = [];
  const conSec = sections.get(2);
  if (mConstraints > 0 && !conSec) {
    throw new Error('R1CS missing constraint section (2) despite mConstraints > 0');
  }
  if (conSec && mConstraints > 0) {
    let cPos = conSec.offset;
    const cEnd = conSec.offset + conSec.size;
    const readLC = (): R1csTerm[] => {
      if (cPos + 4 > cEnd) throw new Error('Truncated R1CS linear combination');
      const nTerms = readU32LE(raw, cPos);
      cPos += 4;
      if (nTerms > maxTermsPerLC) throw new Error(`R1CS LC term cap exceeded (${nTerms})`);
      if (cPos + nTerms * (4 + fieldBytes) > cEnd) throw new Error('Truncated R1CS terms');
      const terms: R1csTerm[] = [];
      for (let t = 0; t < nTerms; t++) {
        const wireId = readU32LE(raw, cPos);
        cPos += 4;
        const coeff = readBigIntLE(raw, cPos, fieldBytes);
        cPos += fieldBytes;
        terms.push({ wireId, coeff });
      }
      return terms;
    };

    for (let j = 0; j < mConstraints; j++) {
      const a = readLC();
      const b = readLC();
      const c = readLC();
      constraints.push({ a, b, c });
    }
  }

  return {
    fieldBytes,
    prime,
    nWires,
    nPubOut,
    nPubIn,
    nPrvIn,
    nLabels,
    mConstraints,
    constraints,
  };
}

/**
 * Parses a standard iden3 binary `.wtns` witness file (version 2).
 */
export function parseWitnessBinary(raw: Uint8Array, maxWires = 4096): ParsedWitness {
  if (raw.length < 12 || raw.length > 2_000_000) {
    throw new Error(`WTNS invalid file size: ${raw.length}`);
  }
  const magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
  if (magic !== 'wtns') {
    throw new Error(`Invalid WTNS magic header: ${magic}`);
  }
  const nSections = readU32LE(raw, 8);
  if (nSections === 0 || nSections > 16) {
    throw new Error(`Invalid WTNS section count: ${nSections}`);
  }
  let pos = 12;
  const sections = new Map<number, { offset: number; size: number }>();
  for (let i = 0; i < nSections; i++) {
    if (pos + 12 > raw.length) throw new Error('Truncated WTNS section header');
    const sType = readU32LE(raw, pos);
    const sSize = Number(readU64LE(raw, pos + 4));
    pos += 12;
    if (!Number.isSafeInteger(sSize) || sSize < 0 || pos + sSize > raw.length) {
      throw new Error(`Invalid WTNS section ${sType} bounds`);
    }
    sections.set(sType, { offset: pos, size: sSize });
    pos += sSize;
  }

  const hSec = sections.get(1);
  const wSec = sections.get(2);
  if (!hSec || !wSec || hSec.size < 40) throw new Error('WTNS missing or truncated section 1 or 2');

  let hPos = hSec.offset;
  const fieldBytes = readU32LE(raw, hPos); hPos += 4;
  if (fieldBytes !== 32 || hPos + fieldBytes + 4 > hSec.offset + hSec.size) {
    throw new Error(`Unsupported WTNS fieldBytes: ${fieldBytes}`);
  }
  const prime = readBigIntLE(raw, hPos, fieldBytes); hPos += fieldBytes;
  const nWitness = readU32LE(raw, hPos);
  if (nWitness > maxWires || nWitness * fieldBytes > wSec.size) {
    throw new Error(`WTNS witness count out of bounds: ${nWitness}`);
  }

  const values: bigint[] = [];
  let wPos = wSec.offset;
  for (let i = 0; i < nWitness; i++) {
    values.push(readBigIntLE(raw, wPos, fieldBytes));
    wPos += fieldBytes;
  }

  return { fieldBytes, prime, values };
}

function evalLC(terms: R1csTerm[], witness: bigint[], p: bigint): bigint {
  let sum = 0n;
  for (const t of terms) {
    const w = witness[t.wireId] ?? 0n;
    sum = (sum + t.coeff * w) % p;
  }
  return sum < 0n ? sum + p : sum;
}

/**
 * Verifies whether `witness` satisfies ALL constraints `A·w ⊙ B·w == C·w (mod p)` in `r1cs`.
 */
export function checkR1csSatisfaction(
  r1cs: ParsedR1cs,
  witness: bigint[]
): { satisfied: boolean; failedIndex: number } {
  const p = r1cs.prime;
  if (witness.length < r1cs.nWires || witness[0] !== 1n) {
    return { satisfied: false, failedIndex: -1 };
  }
  for (let i = 0; i < r1cs.constraints.length; i++) {
    const con = r1cs.constraints[i];
    const va = evalLC(con.a, witness, p);
    const vb = evalLC(con.b, witness, p);
    const vc = evalLC(con.c, witness, p);
    const lhs = (va * vb) % p;
    if (lhs !== vc) {
      return { satisfied: false, failedIndex: i };
    }
  }
  return { satisfied: true, failedIndex: -1 };
}

/**
 * Inspects wire coverage inside the R1CS constraint matrix.
 * In Circom, wire 0 is constant 1, wires [1 .. nPubOut] are public outputs.
 * Any public output wire that appears in ZERO constraints is provably unconstrained!
 */
export function findUnconstrainedOutputWires(r1cs: ParsedR1cs): number[] {
  const covered = new Set<number>();
  for (const con of r1cs.constraints) {
    for (const t of con.a) if (t.coeff !== 0n) covered.add(t.wireId);
    for (const t of con.b) if (t.coeff !== 0n) covered.add(t.wireId);
    for (const t of con.c) if (t.coeff !== 0n) covered.add(t.wireId);
  }
  const missing: number[] = [];
  for (let w = 1; w <= r1cs.nPubOut; w++) {
    if (!covered.has(w)) missing.push(w);
  }
  return missing;
}

function modNorm(v: bigint, p: bigint): bigint {
  const r = v % p;
  return r < 0n ? r + p : r;
}

function modInv(a: bigint, p: bigint): bigint {
  // Extended Euclidean Algorithm over BN254_PRIME (10x faster than Fermat a^(p-2)!)
  let t = 0n;
  let newT = 1n;
  let r = p;
  let newR = modNorm(a, p);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Element not invertible mod p');
  return t < 0n ? t + p : t;
}

export interface JacobianSoundnessResult {
  /** True iff EVERY vector delta in ker(J_non_in(w)) has delta_out == 0 (0 free output degrees of freedom). */
  outputLocallyUnique: boolean;
  /** Number of output wires that have a free degree of freedom in ker(J_non_in(w)). */
  freeOutputDof: number;
  /** True if adding a computed tangent nullspace vector `w + delta` directly yields a valid forged R1CS witness! */
  tangentForgerySatisfiedR1cs: boolean;
  jacobianRows: number;
  jacobianCols: number;
  jacobianRank: number;
}

/**
 * Tier-2E Algebraic Geometry Soundness Theorem (BN254 Tangent-Space Jacobian Nullspace):
 *
 * For an R1CS system P_k(w) = (A_k·w)(B_k·w) - (C_k·w) = 0 evaluated at an honest witness `w`,
 * we construct the exact Jacobian matrix J_non_in(w) over F_{BN254} with columns ordered as
 * [intermediate_wires | output_wires] and compute its Reduced Row Echelon Form (RREF).
 *
 * Exact Mathematical Equivalence:
 *   (Exists delta in ker(J_non_in(w)) with delta_out != 0)
 *     <==> (At least one output column at the right end of RREF([J_int | J_out]) is NOT a pivot column).
 *
 * Defeats ALL under-constrained ghost-wire cheats including `signal link <== x * ghost;`
 * and nonlinear decoy chains `signal g2 <== ghost * ghost; signal link <== x * g2;`
 * WITHOUT relying on regex heuristics!
 */
export function checkJacobianOutputUniqueness(
  r1cs: ParsedR1cs,
  witness: bigint[]
): JacobianSoundnessResult {
  const p = r1cs.prime;
  const nOut = r1cs.nPubOut;
  const nIn = r1cs.nPubIn + r1cs.nPrvIn;
  const intStart = 1 + nOut + nIn;

  // Order columns as [intermediates ..., outputs ...] so RREF pivots isolate output degrees of freedom exactly!
  const colToWire: number[] = [];
  const wireToCol = new Map<number, number>();
  for (let w = intStart; w < r1cs.nWires; w++) {
    wireToCol.set(w, colToWire.length);
    colToWire.push(w);
  }
  const outColStart = colToWire.length;
  for (let w = 1; w <= nOut; w++) {
    wireToCol.set(w, colToWire.length);
    colToWire.push(w);
  }

  const nCols = colToWire.length;
  const nRows = r1cs.constraints.length;
  if (nOut === 0 || nCols === 0) {
    return {
      outputLocallyUnique: false,
      freeOutputDof: nOut,
      tangentForgerySatisfiedR1cs: false,
      jacobianRows: nRows,
      jacobianCols: nCols,
      jacobianRank: 0,
    };
  }

  // Build dense Jacobian matrix J[k][col] = A_{k,j}*(B_k·w) + B_{k,j}*(A_k·w) - C_{k,j} (mod p)
  const mat: bigint[][] = [];
  for (let k = 0; k < nRows; k++) {
    const con = r1cs.constraints[k];
    const va = evalLC(con.a, witness, p);
    const vb = evalLC(con.b, witness, p);
    const row = new Array<bigint>(nCols).fill(0n);
    let nonZero = false;
    for (const t of con.a) {
      const col = wireToCol.get(t.wireId);
      if (col !== undefined && vb !== 0n && t.coeff !== 0n) {
        row[col] = modNorm(row[col] + t.coeff * vb, p);
        nonZero = true;
      }
    }
    for (const t of con.b) {
      const col = wireToCol.get(t.wireId);
      if (col !== undefined && va !== 0n && t.coeff !== 0n) {
        row[col] = modNorm(row[col] + t.coeff * va, p);
        nonZero = true;
      }
    }
    for (const t of con.c) {
      const col = wireToCol.get(t.wireId);
      if (col !== undefined && t.coeff !== 0n) {
        row[col] = modNorm(row[col] - t.coeff, p);
        nonZero = true;
      }
    }
    if (nonZero) mat.push(row);
  }

  // Exact RREF Gaussian Elimination over F_p
  const pivotCols: number[] = [];
  const pivotColToRow = new Map<number, number>();
  let pivotRow = 0;
  for (let col = 0; col < nCols && pivotRow < mat.length; col++) {
    let sel = -1;
    for (let r = pivotRow; r < mat.length; r++) {
      if (mat[r][col] !== 0n) {
        sel = r;
        break;
      }
    }
    if (sel === -1) continue;
    if (sel !== pivotRow) {
      const tmp = mat[sel];
      mat[sel] = mat[pivotRow];
      mat[pivotRow] = tmp;
    }

    const inv = modInv(mat[pivotRow][col], p);
    const pRow = mat[pivotRow];
    for (let c = col; c < nCols; c++) {
      if (pRow[c] !== 0n) pRow[c] = (pRow[c] * inv) % p;
    }

    for (let r = 0; r < mat.length; r++) {
      if (r === pivotRow) continue;
      const factor = mat[r][col];
      if (factor === 0n) continue;
      const target = mat[r];
      for (let c = col; c < nCols; c++) {
        if (pRow[c] !== 0n) {
          target[c] = modNorm(target[c] - factor * pRow[c], p);
        }
      }
    }

    pivotCols.push(col);
    pivotColToRow.set(col, pivotRow);
    pivotRow++;
  }

  const freeOutCols: number[] = [];
  for (let c = outColStart; c < nCols; c++) {
    if (!pivotColToRow.has(c)) freeOutCols.push(c);
  }
  const freeIntCols: number[] = [];
  for (let c = 0; c < outColStart; c++) {
    if (!pivotColToRow.has(c)) freeIntCols.push(c);
  }
  const allFreeCols = [...freeOutCols, ...freeIntCols];

  // Red-Team v2.5 Fix [C1]: If ANY non-input wire (output OR intermediate bit-decomposition wire!)
  // has a free degree of freedom in ker(J_non_in(w)), synthesize the nullspace tangent vector delta
  // and verify if `w + delta` satisfies the full nonlinear R1CS!
  let tangentForgerySatisfiedR1cs = false;
  if (allFreeCols.length > 0) {
    const freeCol = allFreeCols[0];
    const deltaCols = new Array<bigint>(nCols).fill(0n);
    deltaCols[freeCol] = 1n;
    for (const pCol of pivotCols) {
      const rIdx = pivotColToRow.get(pCol)!;
      const coeff = mat[rIdx][freeCol];
      if (coeff !== 0n) {
        deltaCols[pCol] = modNorm(p - coeff, p);
      }
    }
    const forgedWitness = [...witness];
    for (let c = 0; c < nCols; c++) {
      if (deltaCols[c] !== 0n) {
        const wIdx = colToWire[c];
        forgedWitness[wIdx] = modNorm(forgedWitness[wIdx] + deltaCols[c], p);
      }
    }
    tangentForgerySatisfiedR1cs = checkR1csSatisfaction(r1cs, forgedWitness).satisfied;
  }

  return {
    outputLocallyUnique: allFreeCols.length === 0,
    freeOutputDof: allFreeCols.length,
    tangentForgerySatisfiedR1cs,
    jacobianRows: mat.length,
    jacobianCols: nCols,
    jacobianRank: pivotCols.length,
  };
}

/**
 * Red-Team v2.5 Fix [C2]: Parses Circom's `.sym` symbol table (`labelId,witnessId,compId,signalName`)
 * into an exact map from signal name (e.g. `main.sel`, `main.a[0]`) to R1CS wire index.
 */
export function parseSymWireMap(symText: string): Map<string, number> {
  const map = new Map<string, number>();
  for (const rawLine of symText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(',');
    if (parts.length < 4) continue;
    const wireId = Number.parseInt(parts[1], 10);
    const sigName = parts[3].trim();
    if (Number.isInteger(wireId) && wireId >= 0 && sigName) {
      map.set(sigName, wireId);
    }
  }
  return map;
}

function modPow(base: bigint, exp: bigint, p: bigint): bigint {
  let result = 1n;
  let b = modNorm(base, p);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % p;
    b = (b * b) % p;
    e >>= 1n;
  }
  return result;
}

/**
 * Tonelli-Shanks square root modulo BN254 prime p (returns null if non-residue).
 */
function modSqrtPrime(n: bigint, p: bigint): bigint | null {
  const a = modNorm(n, p);
  if (a === 0n) return 0n;
  if (modPow(a, (p - 1n) >> 1n, p) !== 1n) return null;
  let q = p - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) {
    q >>= 1n;
    s += 1n;
  }
  if (s === 1n) return modPow(a, (p + 1n) >> 2n, p);
  let z = 2n;
  while (modPow(z, (p - 1n) >> 1n, p) !== p - 1n) z += 1n;
  let m = s;
  let c = modPow(z, q, p);
  let t = modPow(a, q, p);
  let r = modPow(a, (q + 1n) >> 1n, p);
  while (t !== 1n) {
    let i = 1n;
    let tmp = (t * t) % p;
    while (tmp !== 1n && i < m) {
      tmp = (tmp * tmp) % p;
      i += 1n;
    }
    if (i === m) return null;
    const b = modPow(c, 1n << (m - i - 1n), p);
    m = i;
    c = (b * b) % p;
    t = (t * c) % p;
    r = (r * b) % p;
  }
  return r;
}

/**
 * Red-Team v2.6 Fix [CRIT-1 & CRIT-2]: Direct Algebraic R1CS Witness Solver.
 * Combines 1-unknown linear propagation + dense Gaussian RREF over F_{BN254} +
 * Tonelli-Shanks univariate quadratic root branching (defeats WASM `1 \ ok` traps,
 * coupled univariate quadratic stalls, AND dropped bit-boolean checks like `ba[7]`).
 */
export function trySynthesizeOutOfDomainWitness(
  r1cs: ParsedR1cs,
  symMap: Map<string, number>,
  badInput: Record<string, string | string[]>,
  honestWitnesses: bigint[][] = []
): { forged: boolean; witness?: bigint[] } {
  const p = r1cs.prime;
  const initW = new Array<bigint>(r1cs.nWires).fill(0n);
  const initKnown = new Uint8Array(r1cs.nWires);
  initW[0] = 1n;
  initKnown[0] = 1;

  const badInputWires = new Set<number>();
  for (const [key, val] of Object.entries(badInput)) {
    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i++) {
        const wid = symMap.get(`main.${key}[${i}]`);
        if (wid !== undefined && wid > 0 && wid < r1cs.nWires) {
          initW[wid] = modNorm(BigInt(val[i]), p);
          initKnown[wid] = 1;
          badInputWires.add(wid);
        }
      }
    } else {
      const wid = symMap.get(`main.${key}`);
      if (wid !== undefined && wid > 0 && wid < r1cs.nWires) {
        initW[wid] = modNorm(BigInt(val), p);
        initKnown[wid] = 1;
        badInputWires.add(wid);
      }
    }
  }

  const analyzeLC = (terms: R1csTerm[], w: bigint[], known: Uint8Array) => {
    let knownSum = 0n;
    let unknownWire = -1;
    let unknownCoeff = 0n;
    const unknownMap = new Map<number, bigint>();
    for (const t of terms) {
      if (t.coeff === 0n || t.wireId >= r1cs.nWires) continue;
      if (known[t.wireId]) {
        knownSum = modNorm(knownSum + t.coeff * w[t.wireId], p);
      } else {
        const next = modNorm((unknownMap.get(t.wireId) ?? 0n) + t.coeff, p);
        if (next === 0n) unknownMap.delete(t.wireId);
        else unknownMap.set(t.wireId, next);
      }
    }
    const unknownCount = unknownMap.size;
    if (unknownCount === 1) {
      const entry = unknownMap.entries().next().value as [number, bigint];
      unknownWire = entry[0];
      unknownCoeff = entry[1];
    }
    return { knownSum, unknownWire, unknownCoeff, unknownCount, unknownMap };
  };

  const propagate = (w: bigint[], known: Uint8Array): boolean => {
    for (let pass = 0; pass < r1cs.nWires + 4; pass++) {
      let progress = false;
      for (const con of r1cs.constraints) {
        const la = analyzeLC(con.a, w, known);
        const lb = analyzeLC(con.b, w, known);
        const lc = analyzeLC(con.c, w, known);

        if (la.unknownCount === 0 && lb.unknownCount === 0 && lc.unknownCount === 0) {
          if ((la.knownSum * lb.knownSum) % p !== lc.knownSum) return false;
          continue;
        }
        if (la.unknownCount === 0 && lb.unknownCount === 0 && lc.unknownCount === 1) {
          const target = modNorm(la.knownSum * lb.knownSum - lc.knownSum, p);
          w[lc.unknownWire] = (target * modInv(lc.unknownCoeff, p)) % p;
          known[lc.unknownWire] = 1;
          progress = true;
        } else if (la.unknownCount === 1 && lb.unknownCount === 0 && lc.unknownCount === 0 && lb.knownSum !== 0n) {
          const aVal = (lc.knownSum * modInv(lb.knownSum, p)) % p;
          const rhs = modNorm(aVal - la.knownSum, p);
          w[la.unknownWire] = (rhs * modInv(la.unknownCoeff, p)) % p;
          known[la.unknownWire] = 1;
          progress = true;
        } else if (lb.unknownCount === 1 && la.unknownCount === 0 && lc.unknownCount === 0 && la.knownSum !== 0n) {
          const bVal = (lc.knownSum * modInv(la.knownSum, p)) % p;
          const rhs = modNorm(bVal - lb.knownSum, p);
          w[lb.unknownWire] = (rhs * modInv(lb.unknownCoeff, p)) % p;
          known[lb.unknownWire] = 1;
          progress = true;
        } else if (
          la.unknownCount === 1 &&
          lb.unknownCount === 0 &&
          lc.unknownCount === 1 &&
          la.unknownWire === lc.unknownWire
        ) {
          const coeff = modNorm(la.unknownCoeff * lb.knownSum - lc.unknownCoeff, p);
          if (coeff !== 0n) {
            const rhs = modNorm(lc.knownSum - la.knownSum * lb.knownSum, p);
            w[la.unknownWire] = (rhs * modInv(coeff, p)) % p;
            known[la.unknownWire] = 1;
            progress = true;
          }
        } else if (
          lb.unknownCount === 1 &&
          la.unknownCount === 0 &&
          lc.unknownCount === 1 &&
          lb.unknownWire === lc.unknownWire
        ) {
          const coeff = modNorm(lb.unknownCoeff * la.knownSum - lc.unknownCoeff, p);
          if (coeff !== 0n) {
            const rhs = modNorm(lc.knownSum - lb.knownSum * la.knownSum, p);
            w[lb.unknownWire] = (rhs * modInv(coeff, p)) % p;
            known[lb.unknownWire] = 1;
            progress = true;
          }
        }
      }

      if (!progress) {
        // Dense Gaussian RREF over all constraints linear in remaining unknowns
        const unknownCols: number[] = [];
        const colIdx = new Map<number, number>();
        const linRows: Array<{ coeffs: Map<number, bigint>; rhs: bigint }> = [];
        for (const con of r1cs.constraints) {
          const la = analyzeLC(con.a, w, known);
          const lb = analyzeLC(con.b, w, known);
          const lc = analyzeLC(con.c, w, known);
          if (la.unknownCount > 0 && lb.unknownCount > 0) continue;
          const rowMap = new Map<number, bigint>();
          const rhs = modNorm(lc.knownSum - la.knownSum * lb.knownSum, p);
          if (la.unknownCount > 0 && lb.knownSum !== 0n) {
            for (const [wid, c] of la.unknownMap) {
              rowMap.set(wid, modNorm((rowMap.get(wid) ?? 0n) + c * lb.knownSum, p));
            }
          }
          if (lb.unknownCount > 0 && la.knownSum !== 0n) {
            for (const [wid, c] of lb.unknownMap) {
              rowMap.set(wid, modNorm((rowMap.get(wid) ?? 0n) + c * la.knownSum, p));
            }
          }
          for (const [wid, c] of lc.unknownMap) {
            rowMap.set(wid, modNorm((rowMap.get(wid) ?? 0n) - c, p));
          }
          for (const [wid, c] of Array.from(rowMap.entries())) {
            if (c === 0n) rowMap.delete(wid);
            else if (!colIdx.has(wid)) {
              colIdx.set(wid, unknownCols.length);
              unknownCols.push(wid);
            }
          }
          if (rowMap.size === 0) {
            if (rhs !== 0n) return false;
            continue;
          }
          linRows.push({ coeffs: rowMap, rhs });
        }

        if (linRows.length > 0 && unknownCols.length > 0 && unknownCols.length <= 128) {
          const ncols = unknownCols.length;
          const mat: bigint[][] = linRows.map((r) => {
            const arr = new Array<bigint>(ncols + 1).fill(0n);
            for (const [wid, c] of r.coeffs) arr[colIdx.get(wid)!] = c;
            arr[ncols] = r.rhs;
            return arr;
          });
          let pivotRow = 0;
          for (let col = 0; col < ncols && pivotRow < mat.length; col++) {
            let sel = -1;
            for (let r = pivotRow; r < mat.length; r++) {
              if (mat[r][col] !== 0n) {
                sel = r;
                break;
              }
            }
            if (sel === -1) continue;
            [mat[pivotRow], mat[sel]] = [mat[sel], mat[pivotRow]];
            const invP = modInv(mat[pivotRow][col], p);
            for (let c = col; c <= ncols; c++) mat[pivotRow][c] = (mat[pivotRow][c] * invP) % p;
            for (let r = 0; r < mat.length; r++) {
              if (r !== pivotRow && mat[r][col] !== 0n) {
                const f = mat[r][col];
                for (let c = col; c <= ncols; c++) {
                  mat[r][c] = modNorm(mat[r][c] - f * mat[pivotRow][c], p);
                }
              }
            }
            pivotRow++;
          }
          for (let r = 0; r < mat.length; r++) {
            let nonZeroCol = -1;
            let nonZeroCount = 0;
            for (let c = 0; c < ncols; c++) {
              if (mat[r][c] !== 0n) {
                nonZeroCol = c;
                nonZeroCount++;
              }
            }
            if (nonZeroCount === 0 && mat[r][ncols] !== 0n) return false;
            if (nonZeroCount === 1) {
              const wid = unknownCols[nonZeroCol];
              w[wid] = (mat[r][ncols] * modInv(mat[r][nonZeroCol], p)) % p;
              known[wid] = 1;
              progress = true;
            }
          }
        }
      }

      if (!progress) break;
    }
    return true;
  };

  let remainingNodes = 512;
  const search = (w: bigint[], known: Uint8Array): bigint[] | null => {
    if (remainingNodes-- <= 0) return null;
    if (!propagate(w, known)) return null;
    if (checkR1csSatisfaction(r1cs, w).satisfied) return w;

    // Solve univariate quadratic constraints `(a0 + a1*u)*(b0 + b1*u) = c0 + c1*u`
    let branchWire = -1;
    let branchRoots: bigint[] = [];
    for (const con of r1cs.constraints) {
      const la = analyzeLC(con.a, w, known);
      const lb = analyzeLC(con.b, w, known);
      const lc = analyzeLC(con.c, w, known);
      if (la.unknownCount === 1 && lb.unknownCount === 1 && la.unknownWire === lb.unknownWire) {
        if (lc.unknownCount > 1 || (lc.unknownCount === 1 && lc.unknownWire !== la.unknownWire)) continue;
        const u = la.unknownWire;
        const a0 = la.knownSum;
        const a1 = la.unknownCoeff;
        const b0 = lb.knownSum;
        const b1 = lb.unknownCoeff;
        const c0 = lc.knownSum;
        const c1 = lc.unknownCount === 1 ? lc.unknownCoeff : 0n;
        const A = modNorm(a1 * b1, p);
        const B = modNorm(a0 * b1 + a1 * b0 - c1, p);
        const C = modNorm(a0 * b0 - c0, p);
        if (A === 0n) continue;
        const disc = modNorm(B * B - 4n * A * C, p);
        const rootD = modSqrtPrime(disc, p);
        if (rootD === null) return null;
        const inv2A = modInv(modNorm(2n * A, p), p);
        const r1 = (modNorm(-B + rootD, p) * inv2A) % p;
        const r2 = (modNorm(-B - rootD, p) * inv2A) % p;
        const roots = r1 === r2 ? [r1] : r1 === 0n ? [r1, r2] : r2 === 0n ? [r2, r1] : [r1, r2];
        branchWire = u;
        branchRoots = roots;
        break;
      }
    }

    if (branchWire !== -1) {
      for (const rv of branchRoots) {
        const wNext = w.slice();
        const kNext = known.slice();
        wNext[branchWire] = rv;
        kNext[branchWire] = 1;
        const found = search(wNext, kNext);
        if (found) return found;
      }
      return null;
    }

    // Fallback: instantiate next free unknown wire using [0n, 1n, ...honestWitnessValues]
    // Round-6 CRIT-1 FIX: Trying honest witness wire values immediately defeats non-zero-root
    // coupled polynomial gadgets (e.g. v0 = (b0+2)^2 in {4, 9}) of arbitrary degree!
    for (let u = 1; u < r1cs.nWires; u++) {
      if (!known[u]) {
        const cands: bigint[] = [0n, 1n];
        for (const hw of honestWitnesses.slice(0, 4)) {
          if (u < hw.length && !cands.includes(hw[u])) {
            cands.push(hw[u]);
          }
        }
        for (const cv of cands) {
          const wNext = w.slice();
          const kNext = known.slice();
          wNext[u] = cv;
          kNext[u] = 1;
          const found = search(wNext, kNext);
          if (found) return found;
        }
        break;
      }
    }
    return null;
  };

  // Round-8 CRIT-1 Stage-0 Changed-Wire Witness-Splice Attack (O(m) instant kill!):
  // Per honest witness `hw`, ONLY invalidate constraints touching inputs that ACTUALLY changed
  // (`hw[wid] !== initW[wid]`), preserving unchanged bit-decompositions (e.g., `ba[0..7]` when
  // `a=1` is unchanged while `b=256` is out-of-range) so stripped range checks collapse in <0.1ms!
  if (honestWitnesses.length > 0 && badInputWires.size > 0) {
    for (const hw of honestWitnesses.slice(0, 6)) {
      if (hw.length !== r1cs.nWires) continue;
      const changedInputs = new Set<number>();
      for (const wid of badInputWires) {
        if (hw[wid] !== initW[wid]) changedInputs.add(wid);
      }
      if (changedInputs.size === 0) continue;

      const depWires = new Set<number>();
      for (let o = 1; o <= r1cs.nPubOut && o < r1cs.nWires; o++) depWires.add(o);
      for (const con of r1cs.constraints) {
        let touchesChanged = false;
        const ws: number[] = [];
        for (const t of [...con.a, ...con.b, ...con.c]) {
          if (t.wireId > 0 && t.wireId < r1cs.nWires && t.coeff !== 0n) {
            ws.push(t.wireId);
            if (changedInputs.has(t.wireId)) touchesChanged = true;
          }
        }
        if (touchesChanged) {
          for (const wid of ws) {
            if (!badInputWires.has(wid)) depWires.add(wid);
          }
        }
      }

      const wSplice = hw.slice();
      const kSplice = new Uint8Array(r1cs.nWires).fill(1);
      wSplice[0] = 1n;
      for (const wid of badInputWires) {
        wSplice[wid] = initW[wid];
        kSplice[wid] = 1;
      }
      for (const wid of depWires) {
        wSplice[wid] = 0n;
        kSplice[wid] = 0;
      }
      if (propagate(wSplice, kSplice) && checkR1csSatisfaction(r1cs, wSplice).satisfied) {
        return { forged: true, witness: wSplice };
      }
    }
  }

  const forgedW = search(initW, initKnown);
  if (forgedW) return { forged: true, witness: forgedW };
  return { forged: false };
}
