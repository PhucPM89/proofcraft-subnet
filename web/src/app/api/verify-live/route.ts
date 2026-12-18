import { NextResponse } from 'next/server';
import { generateChallenge, type CircuitFamily } from '@/lib/proofcraft/generator';
import { verifyCircuitLive } from '@/lib/proofcraft/verifier';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';
export const maxDuration = 25;

const ALLOWED_FAMILIES = new Set<CircuitFamily>([
  'horner-poly',
  'sbox-round',
  'range-bitpack',
  'zkml-dot',
  'conditional-mux',
]);

let inFlightVerifications = 0;
const MAX_CONCURRENT_VERIFICATIONS = 4;
const ipLastHit = new Map<string, number>();
const MAX_TRACKED_IPS = 500;
const IP_COOLDOWN_MS = 1500;
const MAX_BODY_BYTES = 24_576;

function extractClientIp(request: Request): string {
  const realIp = request.headers.get('x-real-ip')?.trim();
  if (realIp) return realIp;
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1];
  }
  return 'local';
}

export async function POST(request: Request) {
  const clientIp = extractClientIp(request);
  const now = Date.now();
  const prevHit = ipLastHit.get(clientIp) || 0;
  if (now - prevHit < IP_COOLDOWN_MS) {
    return NextResponse.json(
      { liveCompiled: false, error: 'Per-IP rate limit: please wait 1.5s between live compilations' },
      { status: 429 }
    );
  }
  // LRU-style oldest-entry eviction (prevents 501-IP map-wipe bypass!)
  if (ipLastHit.has(clientIp)) {
    ipLastHit.delete(clientIp);
  } else if (ipLastHit.size >= MAX_TRACKED_IPS) {
    const oldestKey = ipLastHit.keys().next().value;
    if (oldestKey !== undefined) ipLastHit.delete(oldestKey);
  }
  ipLastHit.set(clientIp, now);

  if (inFlightVerifications >= MAX_CONCURRENT_VERIFICATIONS) {
    return NextResponse.json(
      { liveCompiled: false, error: 'Live Circom2 verifier busy — retry in 2 seconds' },
      { status: 429 }
    );
  }

  const contentLength = Number(request.headers.get('content-length') || '0');
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return NextResponse.json(
      { liveCompiled: false, error: 'Request payload exceeds 24 KiB limit' },
      { status: 413 }
    );
  }

  inFlightVerifications++;
  try {
    let rawText: string;
    try {
      rawText = await request.text();
    } catch {
      return NextResponse.json({ liveCompiled: false, error: 'Unable to read request body' }, { status: 400 });
    }
    if (Buffer.byteLength(rawText, 'utf8') > MAX_BODY_BYTES) {
      return NextResponse.json(
        { liveCompiled: false, error: 'Request payload exceeds 24 KiB limit' },
        { status: 413 }
      );
    }

    let body: { family?: string; epoch?: number; circomSource?: string };
    try {
      body = JSON.parse(rawText) as { family?: string; epoch?: number; circomSource?: string };
    } catch {
      return NextResponse.json({ liveCompiled: false, error: 'Malformed JSON body' }, { status: 400 });
    }

    const family = body.family as CircuitFamily;
    if (!ALLOWED_FAMILIES.has(family)) {
      return NextResponse.json({ error: 'Invalid ZK circuit family' }, { status: 400 });
    }
    const epoch = Number.isInteger(body.epoch) && (body.epoch as number) > 0 && (body.epoch as number) <= 100_000
      ? (body.epoch as number)
      : 1;
    const circomSource = typeof body.circomSource === 'string' ? body.circomSource : '';
    if (!circomSource.trim() || Buffer.byteLength(circomSource, 'utf8') > 16_000) {
      return NextResponse.json(
        { error: 'circomSource must be non-empty and <= 16,000 bytes' },
        { status: 400 }
      );
    }

    // Generates fresh ephemeral Schwartz-Zippel HMAC secret test vectors in RAM on EVERY request!
    const spec = generateChallenge(family, epoch);
    const t0 = performance.now();
    const audit = await verifyCircuitLive(spec, circomSource);
    const totalMs = Math.round(performance.now() - t0);

    return NextResponse.json({
      liveCompiled: true,
      totalMs,
      challengeId: spec.challengeId,
      family: spec.family,
      epoch: spec.epoch,
      vectorEntropyMode: spec.vectorEntropyMode,
      schwartzZippelBound: spec.schwartzZippelBound,
      audit,
    });
  } catch (err) {
    console.error('[verify-live] unexpected error:', err);
    return NextResponse.json(
      {
        liveCompiled: false,
        error: 'Live verification service encountered an internal error',
      },
      { status: 500 }
    );
  } finally {
    inFlightVerifications = Math.max(0, inFlightVerifications - 1);
  }
}
