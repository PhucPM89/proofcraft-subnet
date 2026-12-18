import { NextResponse } from 'next/server';
import deployment from '@/data/finney-deployment.json';

export const dynamic = 'force-dynamic';

const EVM_RPC = 'https://test.chain.opentensor.ai';
const HUB = deployment.subtensorEvm.bountyHubAddress;

async function rpc(method: string, params: unknown[]) {
  const res = await fetch(EVM_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    cache: 'no-store',
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`Subtensor EVM RPC HTTP ${res.status}`);
  }
  const json = (await res.json()) as { result?: string; error?: { message: string } };
  if (json.error) throw new Error(json.error.message);
  return json.result ?? '0x0';
}

function hexToNumber(hex: string): number {
  return Number(BigInt(hex || '0x0'));
}

function formatWeiToTao4(wei: bigint): string {
  const scaled = (wei * 10_000n) / 1_000_000_000_000_000_000n;
  const whole = scaled / 10_000n;
  const frac = (scaled % 10_000n).toString().padStart(4, '0');
  return `${whole.toString()}.${frac}`;
}

export async function GET() {
  try {
    const [chainIdHex, blockHex, codeHex, netuidHex, settledHex, savedHex, buybackHex, attHex] =
      await Promise.all([
        rpc('eth_chainId', []),
        rpc('eth_blockNumber', []),
        rpc('eth_getCode', [HUB, 'latest']),
        rpc('eth_call', [{ to: HUB, data: '0x9b1d2ed1' }, 'latest']),
        rpc('eth_call', [{ to: HUB, data: '0xc58a7e2a' }, 'latest']),
        rpc('eth_call', [{ to: HUB, data: '0x63d9bb98' }, 'latest']),
        rpc('eth_call', [{ to: HUB, data: '0x9b8405f2' }, 'latest']),
        rpc('eth_call', [{ to: HUB, data: '0xa15b9321' }, 'latest']),
      ]);

    const buybackWei = BigInt(buybackHex || '0x0');
    return NextResponse.json(
      {
        live: true,
        fetchedAt: new Date().toISOString(),
        chainId: hexToNumber(chainIdHex),
        blockNumber: hexToNumber(blockHex),
        bountyHubAddress: HUB,
        bytecodeBytes: Math.max(0, (codeHex.length - 2) / 2),
        subnetNetuid: hexToNumber(netuidHex),
        totalBountiesSettled: hexToNumber(settledHex),
        totalConstraintsSaved: hexToNumber(savedHex),
        totalBuybackAccruedWei: buybackWei.toString(),
        totalBuybackAccruedTao: formatWeiToTao4(buybackWei),
        attestationCount: hexToNumber(attHex),
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      {
        live: false,
        error: err instanceof Error ? err.message : 'RPC error',
        fallbackNetuid: deployment.netuid,
        bountyHubAddress: HUB,
      },
      { status: 200, headers: { 'Cache-Control': 'no-store' } }
    );
  }
}
