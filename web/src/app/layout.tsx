import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'ProofCraft — Bittensor Subnet NetUID 734 | ZK-Circuit R1CS Synthesis & Soundness Arena',
  description:
    'Decentralized ZK-Circuit Synthesis & Adversarial R1CS Constraint-Minimization Bittensor Subnet (Live Finney Testnet NetUID 734 + Subtensor EVM Chain 945).',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased selection:bg-cyan-500/30 selection:text-cyan-200">
        {children}
      </body>
    </html>
  );
}
