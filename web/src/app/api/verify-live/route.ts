import { NextResponse } from 'next/server';
import { generateChallenge, type CircuitFamily } from '@/lib/proofcraft/generator';
import { verifyCircuitLive } from '@/lib/proofcraft/verifier';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const ALLOWED_FAMILIES = new Set<CircuitFamily>([
  'horner-poly',
  'sbox-round',
  'range-bitpack',
  'zkml-dot',
  'conditional-mux',
]);

let inFlightVerifications = 0;
const MAX_CONCURRENT_VERIFICATIONS = 3;

export async function POST(request: Request) {
  if (inFlightVerifications >= MAX_CONCURRENT_VERIFICATIONS) {
    return NextResponse.json(
      { liveCompiled: false, error: 'Live Circom2 verifier busy — retry in 2 seconds' },
      { status: 429 }
    );
  }
  inFlightVerifications++;
  try {
    const body = (await request.json()) as {
      family?: string;
      epoch?: number;
      circomSource?: string;
    };

    const family = body.family as CircuitFamily;
    if (!ALLOWED_FAMILIES.has(family)) {
      return NextResponse.json({ error: 'Invalid ZK circuit family' }, { status: 400 });
    }
    const epoch = Number.isInteger(body.epoch) && (body.epoch as number) > 0 ? (body.epoch as number) : 1;
    const circomSource = typeof body.circomSource === 'string' ? body.circomSource : '';
    if (!circomSource.trim() || circomSource.length > 16_000) {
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
    return NextResponse.json(
      {
        liveCompiled: false,
        error: err instanceof Error ? err.message : 'Live verification failed',
      },
      { status: 500 }
    );
  } finally {
    inFlightVerifications = Math.max(0, inFlightVerifications - 1);
  }
}
