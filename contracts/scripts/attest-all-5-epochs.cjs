const fs = require("fs");
const path = require("path");
const { ethers } = require("hardhat");

async function main() {
  const manifestPath = path.resolve(__dirname, "../../deployments/finneyTestnet.json");
  const arenaPath = path.resolve(__dirname, "../../web/src/data/arena-snapshots.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const arena = JSON.parse(fs.readFileSync(arenaPath, "utf8"));

  const hubAddr = manifest.subtensorEvm.bountyHubAddress;
  const [deployer] = await ethers.getSigners();
  const hub = await ethers.getContractAt("ProofCraftBountyHub", hubAddr, deployer);

  const currentCount = Number(await hub.attestationCount());
  console.log(`ProofCraftBountyHub ${hubAddr} | existing attestations = ${currentCount}`);

  const attestedList = manifest.subtensorEvm.epochAttestations || [
    {
      epoch: 1,
      family: arena.families[0].family,
      challengeId: arena.families[0].challengeId,
      baselineConstraints: arena.families[0].baselineAudit.mConstraints,
      bestConstraints: arena.families[0].strategies[0].audit.mConstraints,
      txHash: manifest.subtensorEvm.liveTransactions.recordEpochAttestationTx,
    },
  ];

  // Anchor remaining families (Epochs 2..5) so ALL 5 commercial ZK families are verified on-chain!
  for (let i = currentCount; i < arena.families.length; i++) {
    const fam = arena.families[i];
    const epochNum = i + 1;
    const baseC = fam.baselineAudit.mConstraints;
    const bestC = fam.strategies[0].audit.mConstraints;
    const astBytes32 = "0x" + fam.strategies[0].audit.canonicalAstHash;

    const tx = await hub.recordEpochAttestation(
      epochNum,
      ethers.id(fam.challengeId),
      baseC,
      bestC,
      astBytes32,
      2,
      3
    );
    const rc = await tx.wait();
    console.log(
      `[OK] Epoch #${epochNum} (${fam.family}: ${baseC} -> ${bestC} R1CS) | tx=${rc.hash}`
    );
    attestedList.push({
      epoch: epochNum,
      family: fam.family,
      challengeId: fam.challengeId,
      baselineConstraints: baseC,
      bestConstraints: bestC,
      txHash: rc.hash,
    });
  }

  const finalCount = Number(await hub.attestationCount());
  const totalSavedAll5 = attestedList.reduce(
    (acc, item) => acc + (item.baselineConstraints - item.bestConstraints),
    0
  );

  manifest.subtensorEvm.epochAttestations = attestedList;
  manifest.subtensorEvm.onChainMetrics.attestationCount = finalCount;
  manifest.subtensorEvm.onChainMetrics.totalFiveFamilyConstraintsSaved = totalSavedAll5;

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), "utf8");
  fs.copyFileSync(
    manifestPath,
    path.resolve(__dirname, "../../web/src/data/finney-deployment.json")
  );
  console.log(
    `[DONE] All ${finalCount} ZK families attested on Chain 945! Total 5-family R1CS saved = ${totalSavedAll5}`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
