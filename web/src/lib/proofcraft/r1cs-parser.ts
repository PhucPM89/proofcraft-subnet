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

/**
 * Parses a standard iden3 binary `.r1cs` file (version 1).
 */
export function parseR1csBinary(raw: Uint8Array): ParsedR1cs {
  const magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
  if (magic !== 'r1cs') {
    throw new Error(`Invalid R1CS magic header: ${magic}`);
  }
  const version = readU32LE(raw, 4);
  if (version !== 1) {
    throw new Error(`Unsupported R1CS version: ${version}`);
  }
  const nSections = readU32LE(raw, 8);
  let pos = 12;

  const sections = new Map<number, { offset: number; size: number }>();
  for (let i = 0; i < nSections; i++) {
    const sType = readU32LE(raw, pos);
    const sSize = Number(readU64LE(raw, pos + 4));
    pos += 12;
    sections.set(sType, { offset: pos, size: sSize });
    pos += sSize;
  }

  // Section 1: Header
  const headerSec = sections.get(1);
  if (!headerSec) throw new Error('R1CS missing header section (1)');
  let hPos = headerSec.offset;
  const fieldBytes = readU32LE(raw, hPos);
  hPos += 4;
  const prime = readBigIntLE(raw, hPos, fieldBytes);
  hPos += fieldBytes;
  const nWires = readU32LE(raw, hPos); hPos += 4;
  const nPubOut = readU32LE(raw, hPos); hPos += 4;
  const nPubIn = readU32LE(raw, hPos); hPos += 4;
  const nPrvIn = readU32LE(raw, hPos); hPos += 4;
  const nLabels = readU64LE(raw, hPos); hPos += 8;
  const mConstraints = readU32LE(raw, hPos);

  // Section 2: Constraints
  const constraints: R1csConstraint[] = [];
  const conSec = sections.get(2);
  if (conSec && mConstraints > 0) {
    let cPos = conSec.offset;
    const readLC = (): R1csTerm[] => {
      const nTerms = readU32LE(raw, cPos);
      cPos += 4;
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
export function parseWitnessBinary(raw: Uint8Array): ParsedWitness {
  const magic = String.fromCharCode(raw[0], raw[1], raw[2], raw[3]);
  if (magic !== 'wtns') {
    throw new Error(`Invalid WTNS magic header: ${magic}`);
  }
  const nSections = readU32LE(raw, 8);
  let pos = 12;
  const sections = new Map<number, { offset: number; size: number }>();
  for (let i = 0; i < nSections; i++) {
    const sType = readU32LE(raw, pos);
    const sSize = Number(readU64LE(raw, pos + 4));
    pos += 12;
    sections.set(sType, { offset: pos, size: sSize });
    pos += sSize;
  }

  const hSec = sections.get(1);
  const wSec = sections.get(2);
  if (!hSec || !wSec) throw new Error('WTNS missing section 1 or 2');

  let hPos = hSec.offset;
  const fieldBytes = readU32LE(raw, hPos); hPos += 4;
  const prime = readBigIntLE(raw, hPos, fieldBytes); hPos += fieldBytes;
  const nWitness = readU32LE(raw, hPos);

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
