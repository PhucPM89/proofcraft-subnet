import fs from 'node:fs';
import {
  generateChallenge,
  synthesizeOptimizedCircuit,
  verifyCircuitSubmission,
  computeSubmissionCommitment,
  scoreEpochSubmissions,
} from '../packages/proofcraft-core/dist/index.js';

const inputRaw = fs.readFileSync(0, 'utf8').trim();
const req = JSON.parse(inputRaw);

if (req.action === 'generate') {
  const spec = generateChallenge(req.family, req.epoch, req.seedHex);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  process.stdout.write(
    JSON.stringify({
      challengeId: spec.challengeId,
      seedHex: spec.seedHex,
      baselineCircom: spec.baselineCircom,
      baselineConstraints: baseAudit.mConstraints,
      baselineWires: baseAudit.nWires,
      baselineWitnessMs: baseAudit.witnessAvgMs,
    })
  );
} else if (req.action === 'verify_one') {
  if (typeof req.circomSource !== 'string' || !req.circomSource.trim() || req.circomSource.length > 16_000) {
    throw new Error('INVALID_CIRCOM_SOURCE_SIZE');
  }
  const spec = generateChallenge(req.family, req.epoch, req.seedHex);
  const audit = await verifyCircuitSubmission(spec, req.circomSource);
  process.stdout.write(JSON.stringify({ challengeId: spec.challengeId, audit }));
} else if (req.action === 'score_audits') {
  const scores = scoreEpochSubmissions(
    req.baselineConstraints,
    req.baselineWires,
    req.envelopes || []
  );
  process.stdout.write(JSON.stringify({ scores }));
} else if (req.action === 'synthesize_and_commit') {
  const spec = generateChallenge(req.family, req.epoch, req.seedHex);
  const circomSource = synthesizeOptimizedCircuit(spec, req.strategy || 'honest-optimal');
  const audit = await verifyCircuitSubmission(spec, circomSource);
  const commitmentHex = computeSubmissionCommitment(
    req.minerHotkey,
    spec.challengeId,
    req.salt,
    audit.canonicalAstHash
  );
  process.stdout.write(
    JSON.stringify({
      challengeId: spec.challengeId,
      circomSource,
      commitmentHex,
      mConstraints: audit.mConstraints,
      canonicalAstHash: audit.canonicalAstHash,
    })
  );
} else if (req.action === 'score_epoch') {
  const spec = generateChallenge(req.family, req.epoch, req.seedHex);
  const baseAudit = await verifyCircuitSubmission(spec, spec.baselineCircom);
  const envelopes = [];
  for (const s of req.submissions || []) {
    const audit = await verifyCircuitSubmission(spec, s.circomSource);
    envelopes.push({
      minerUid: s.minerUid,
      minerHotkey: s.minerHotkey,
      challengeId: spec.challengeId,
      commitmentHex: s.commitmentHex,
      revealedSalt: s.revealedSalt,
      audit,
    });
  }
  const scores = scoreEpochSubmissions(
    baseAudit.mConstraints,
    baseAudit.nWires,
    envelopes
  );
  process.stdout.write(
    JSON.stringify({
      challengeId: spec.challengeId,
      baselineConstraints: baseAudit.mConstraints,
      scores,
    })
  );
} else {
  throw new Error(`Unknown action: ${req.action}`);
}
