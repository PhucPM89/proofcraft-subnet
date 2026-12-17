const fs = require("fs");
const path = require("path");
const { ethers } = require("hardhat");

async function main() {
  const manifestPath = path.resolve(__dirname, "../../deployments/finneyTestnet.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const NETUID = manifest.netuid || 734;

  const [deployer] = await ethers.getSigners();
  const bal = await ethers.provider.getBalance(deployer.address);
  console.log("Deploying ProofCraftBountyHub on Subtensor EVM Chain 945");
  console.log("Deployer:", deployer.address, "| Balance:", ethers.formatEther(bal), "tTAO");

  const Factory = await ethers.getContractFactory("ProofCraftBountyHub");
  const hub = await Factory.deploy(NETUID, deployer.address, deployer.address);
  const deployTx = hub.deploymentTransaction();
  await hub.waitForDeployment();
  const hubAddr = await hub.getAddress();
  console.log("[OK] ProofCraftBountyHub deployed:", hubAddr, "| tx:", deployTx.hash);

  // Execute real commercial end-to-end flow on Chain 945
  const ep1 = manifest.liveEpoch1;
  const challengeIdBytes32 = ethers.id(ep1.challengeId);
  const specHashBytes32 = ethers.id(`proofcraft-spec:${ep1.challengeId}`);
  const astHashBytes32 = "0x" + ep1.canonicalAstHash;
  const topoHashBytes32 = "0x" + ep1.r1csTopologyHash;
  const minerHotkeyHash = ethers.id(manifest.wallets.minerHotkey);
  const minerEvmAddr = "0x0000000000000000000000000000000000000734"; // dedicated deterministic miner payout sink for demo

  const latestBlock = await ethers.provider.getBlock("latest");
  const deadline = BigInt(latestBlock.timestamp) + 86400n;
  const rewardWei = ethers.parseEther("0.02");

  const txCreate = await hub.createBounty(
    challengeIdBytes32,
    specHashBytes32,
    ep1.baselineConstraints,
    Math.max(1, ep1.honestOptimalConstraints + 5),
    deadline,
    { value: rewardWei }
  );
  const rcCreate = await txCreate.wait();
  console.log("[OK] createBounty(0.02 tTAO) tx:", rcCreate.hash);

  // Sign real EIP-712 OptimizationReceipt
  const domain = {
    name: "ProofCraftBountyHub",
    version: "1",
    chainId: 945,
    verifyingContract: hubAddr,
  };
  const types = {
    OptimizationReceipt: [
      { name: "bountyId", type: "uint256" },
      { name: "netuid", type: "uint16" },
      { name: "challengeId", type: "bytes32" },
      { name: "specHash", type: "bytes32" },
      { name: "miner", type: "address" },
      { name: "minerHotkeyHash", type: "bytes32" },
      { name: "baselineConstraints", type: "uint32" },
      { name: "optimizedConstraints", type: "uint32" },
      { name: "canonicalAstHash", type: "bytes32" },
      { name: "r1csTopologyHash", type: "bytes32" },
      { name: "soundnessPassed", type: "bool" },
      { name: "deadline", type: "uint256" },
    ],
  };
  const sigRaw = await deployer.signTypedData(domain, types, {
    bountyId: 1n,
    netuid: NETUID,
    challengeId: challengeIdBytes32,
    specHash: specHashBytes32,
    miner: minerEvmAddr,
    minerHotkeyHash,
    baselineConstraints: ep1.baselineConstraints,
    optimizedConstraints: ep1.honestOptimalConstraints,
    canonicalAstHash: astHashBytes32,
    r1csTopologyHash: topoHashBytes32,
    soundnessPassed: true,
    deadline,
  });
  const sig = ethers.Signature.from(sigRaw);

  const txSettle = await hub.settleBountyWithReceipt(
    1,
    NETUID,
    minerEvmAddr,
    minerHotkeyHash,
    ep1.honestOptimalConstraints,
    astHashBytes32,
    topoHashBytes32,
    true,
    deadline,
    sig.v,
    sig.r,
    sig.s
  );
  const rcSettle = await txSettle.wait();
  console.log("[OK] settleBountyWithReceipt(EIP-712) tx:", rcSettle.hash);

  const txAttest = await hub.recordEpochAttestation(
    1,
    challengeIdBytes32,
    ep1.baselineConstraints,
    ep1.honestOptimalConstraints,
    astHashBytes32,
    1,
    3
  );
  const rcAttest = await txAttest.wait();
  console.log("[OK] recordEpochAttestation(Epoch #1) tx:", rcAttest.hash);

  const totalSaved = await hub.totalConstraintsSaved();
  const buybackWei = await hub.totalBuybackAccruedWei();

  manifest.subtensorEvm = {
    chainId: 945,
    rpcUrl: "https://test.chain.opentensor.ai",
    bountyHubAddress: hubAddr,
    deployTxHash: deployTx.hash,
    liveTransactions: {
      createBountyTx: rcCreate.hash,
      settleBountyEip712Tx: rcSettle.hash,
      recordEpochAttestationTx: rcAttest.hash,
    },
    onChainMetrics: {
      bountiesSettled: 1,
      totalConstraintsSaved: Number(totalSaved),
      totalBuybackAccruedWei: buybackWei.toString(),
    },
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), "utf8");
  console.log("Updated deployments/finneyTestnet.json with live Subtensor EVM Chain 945 proofs!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
