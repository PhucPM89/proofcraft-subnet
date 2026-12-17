const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("ProofCraftBountyHub — Subtensor EVM Security & Incentive Suite", function () {
  const NETUID = 735;

  async function deployFixture() {
    const [owner, validator, sponsor, miner, treasury, attacker] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("ProofCraftBountyHub");
    const hub = await Factory.deploy(NETUID, treasury.address, validator.address);
    await hub.waitForDeployment();
    return { hub, owner, validator, sponsor, miner, treasury, attacker };
  }

  async function signReceipt(hub, validator, params) {
    const network = await ethers.provider.getNetwork();
    const domain = {
      name: "ProofCraftBountyHub",
      version: "1",
      chainId: Number(network.chainId),
      verifyingContract: await hub.getAddress(),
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
    const sig = await validator.signTypedData(domain, types, params);
    return ethers.Signature.from(sig);
  }

  it("1. Creates bounty, verifies EIP-712 receipt, and credits exact 80/10/10 dTAO split via pull-payment", async function () {
    const { hub, validator, sponsor, miner, treasury } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("horner-poly-ep1");
    const specHash = ethers.id("spec-v1");
    const reward = ethers.parseEther("1.0");

    await expect(
      hub.connect(sponsor).createBounty(challengeId, specHash, 28, 12, deadline, { value: reward })
    ).to.emit(hub, "BountyCreated");

    const receiptParams = {
      bountyId: 1n,
      netuid: NETUID,
      challengeId,
      specHash,
      miner: miner.address,
      minerHotkeyHash: ethers.id("5Ge2eUkT4JRhz9FDgyfdy5ZunKaAn9A1LBxGgvKQk3QhPV9F"),
      baselineConstraints: 28,
      optimizedConstraints: 7,
      canonicalAstHash: ethers.id("ast-horner-opt"),
      r1csTopologyHash: ethers.id("topo-horner-opt"),
      soundnessPassed: true,
      deadline: BigInt(deadline),
    };
    const sig = await signReceipt(hub, validator, receiptParams);

    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        receiptParams.minerHotkeyHash,
        7,
        receiptParams.canonicalAstHash,
        receiptParams.r1csTopologyHash,
        true,
        deadline,
        sig.v,
        sig.r,
        sig.s
      )
    ).to.emit(hub, "BountySettled");

    expect(await hub.pendingWithdrawals(miner.address)).to.equal(ethers.parseEther("0.8"));
    expect(await hub.pendingWithdrawals(validator.address)).to.equal(ethers.parseEther("0.1"));
    expect(await hub.pendingWithdrawals(treasury.address)).to.equal(ethers.parseEther("0.1"));
    expect(await hub.totalConstraintsSaved()).to.equal(21n);

    await expect(() => hub.connect(miner).withdraw()).to.changeEtherBalance(
      miner,
      ethers.parseEther("0.8")
    );
    expect(await hub.pendingWithdrawals(miner.address)).to.equal(0n);
  });

  it("2. Rejects receipt with soundnessPassed == false (under-constrained cheat miner)", async function () {
    const { hub, validator, sponsor, miner } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("c2");
    const specHash = ethers.id("s2");
    await hub
      .connect(sponsor)
      .createBounty(challengeId, specHash, 28, 10, deadline, { value: ethers.parseEther("1") });

    const receiptParams = {
      bountyId: 1n,
      netuid: NETUID,
      challengeId,
      specHash,
      miner: miner.address,
      minerHotkeyHash: ethers.id("hk"),
      baselineConstraints: 28,
      optimizedConstraints: 1,
      canonicalAstHash: ethers.id("ast"),
      r1csTopologyHash: ethers.id("topo"),
      soundnessPassed: false,
      deadline: BigInt(deadline),
    };
    const sig = await signReceipt(hub, validator, receiptParams);

    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        receiptParams.minerHotkeyHash,
        1,
        receiptParams.canonicalAstHash,
        receiptParams.r1csTopologyHash,
        false,
        deadline,
        sig.v,
        sig.r,
        sig.s
      )
    ).to.be.revertedWithCustomError(hub, "SoundnessRequired");
  });

  it("3. Rejects unauthorized signer / forged EIP-712 receipt", async function () {
    const { hub, sponsor, attacker } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("c3");
    const specHash = ethers.id("s3");
    await hub
      .connect(sponsor)
      .createBounty(challengeId, specHash, 28, 10, deadline, { value: ethers.parseEther("1") });

    const receiptParams = {
      bountyId: 1n,
      netuid: NETUID,
      challengeId,
      specHash,
      miner: attacker.address,
      minerHotkeyHash: ethers.id("hk"),
      baselineConstraints: 28,
      optimizedConstraints: 7,
      canonicalAstHash: ethers.id("ast"),
      r1csTopologyHash: ethers.id("topo"),
      soundnessPassed: true,
      deadline: BigInt(deadline),
    };
    const sig = await signReceipt(hub, attacker, receiptParams);

    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        attacker.address,
        receiptParams.minerHotkeyHash,
        7,
        receiptParams.canonicalAstHash,
        receiptParams.r1csTopologyHash,
        true,
        deadline,
        sig.v,
        sig.r,
        sig.s
      )
    ).to.be.revertedWithCustomError(hub, "InvalidSignature");
  });

  it("4. Rejects wrong NetUID or insufficient constraint reduction (above targetMaxConstraints)", async function () {
    const { hub, validator, sponsor, miner } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("c4");
    const specHash = ethers.id("s4");
    await hub
      .connect(sponsor)
      .createBounty(challengeId, specHash, 28, 10, deadline, { value: ethers.parseEther("1") });

    const badNetuidParams = {
      bountyId: 1n,
      netuid: 999,
      challengeId,
      specHash,
      miner: miner.address,
      minerHotkeyHash: ethers.id("hk"),
      baselineConstraints: 28,
      optimizedConstraints: 7,
      canonicalAstHash: ethers.id("ast"),
      r1csTopologyHash: ethers.id("topo"),
      soundnessPassed: true,
      deadline: BigInt(deadline),
    };
    const sig1 = await signReceipt(hub, validator, badNetuidParams);
    await expect(
      hub.settleBountyWithReceipt(
        1,
        999,
        miner.address,
        badNetuidParams.minerHotkeyHash,
        7,
        badNetuidParams.canonicalAstHash,
        badNetuidParams.r1csTopologyHash,
        true,
        deadline,
        sig1.v,
        sig1.r,
        sig1.s
      )
    ).to.be.revertedWithCustomError(hub, "InvalidNetuid");

    const weakOptParams = { ...badNetuidParams, netuid: NETUID, optimizedConstraints: 15 };
    const sig2 = await signReceipt(hub, validator, weakOptParams);
    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        weakOptParams.minerHotkeyHash,
        15,
        weakOptParams.canonicalAstHash,
        weakOptParams.r1csTopologyHash,
        true,
        deadline,
        sig2.v,
        sig2.r,
        sig2.s
      )
    ).to.be.revertedWithCustomError(hub, "InsufficientOptimization");
  });

  it("5. Rejects zero-constraint cheating (optimizedConstraints == 0) & replay attacks", async function () {
    const { hub, validator, sponsor, miner } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("c5");
    const specHash = ethers.id("s5");
    await hub
      .connect(sponsor)
      .createBounty(challengeId, specHash, 28, 10, deadline, { value: ethers.parseEther("1") });

    const zeroParams = {
      bountyId: 1n,
      netuid: NETUID,
      challengeId,
      specHash,
      miner: miner.address,
      minerHotkeyHash: ethers.id("hk"),
      baselineConstraints: 28,
      optimizedConstraints: 0,
      canonicalAstHash: ethers.id("ast"),
      r1csTopologyHash: ethers.id("topo"),
      soundnessPassed: true,
      deadline: BigInt(deadline),
    };
    const sigZero = await signReceipt(hub, validator, zeroParams);
    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        zeroParams.minerHotkeyHash,
        0,
        zeroParams.canonicalAstHash,
        zeroParams.r1csTopologyHash,
        true,
        deadline,
        sigZero.v,
        sigZero.r,
        sigZero.s
      )
    ).to.be.revertedWithCustomError(hub, "InsufficientOptimization");

    const okParams = { ...zeroParams, optimizedConstraints: 7 };
    const sigOk = await signReceipt(hub, validator, okParams);
    await hub.settleBountyWithReceipt(
      1,
      NETUID,
      miner.address,
      okParams.minerHotkeyHash,
      7,
      okParams.canonicalAstHash,
      okParams.r1csTopologyHash,
      true,
      deadline,
      sigOk.v,
      sigOk.r,
      sigOk.s
    );
    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        okParams.minerHotkeyHash,
        7,
        okParams.canonicalAstHash,
        okParams.r1csTopologyHash,
        true,
        deadline,
        sigOk.v,
        sigOk.r,
        sigOk.s
      )
    ).to.be.revertedWithCustomError(hub, "BountyNotOpen");
  });

  it("6. Refunds expired bounty to sponsor & blocks early refund", async function () {
    const { hub, sponsor } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 60;
    await hub
      .connect(sponsor)
      .createBounty(ethers.id("c6"), ethers.id("s6"), 28, 10, deadline, { value: ethers.parseEther("0.5") });

    await expect(hub.refundExpiredBounty(1)).to.be.revertedWithCustomError(hub, "BountyNotExpired");

    await ethers.provider.send("evm_increaseTime", [120]);
    await ethers.provider.send("evm_mine", []);

    await expect(hub.refundExpiredBounty(1)).to.emit(hub, "BountyRefunded");
    await expect(() => hub.connect(sponsor).withdraw()).to.changeEtherBalance(
      sponsor,
      ethers.parseEther("0.5")
    );
  });

  it("7. Records live Subnet Epoch Attestation strictly from authorized Validator", async function () {
    const { hub, validator, attacker } = await deployFixture();
    await expect(
      hub.connect(attacker).recordEpochAttestation(1, ethers.id("ch1"), 28, 7, ethers.id("ast1"), 2, 3)
    ).to.be.revertedWithCustomError(hub, "OnlyValidator");

    await expect(
      hub.connect(validator).recordEpochAttestation(1, ethers.id("ch1"), 28, 7, ethers.id("ast1"), 2, 3)
    ).to.emit(hub, "EpochAttested");

    const att = await hub.epochAttestations(1);
    expect(att.netuid).to.equal(NETUID);
    expect(att.bestConstraints).to.equal(7);
    expect(att.slashedCheatMiners).to.equal(2);
    expect(att.sybilDuplicatesDetected).to.equal(3);
  });

  it("8. Hard Gate #1 Fix: Spec-binding EIP-712 rejects mismatched specHash, locks NetUID once set, and enforces 2-step ownership", async function () {
    const { hub, owner, validator, sponsor, miner, attacker } = await deployFixture();
    const block = await ethers.provider.getBlock("latest");
    const deadline = block.timestamp + 3600;
    const challengeId = ethers.id("c8");
    const realSpecHash = ethers.id("real-spec");
    const wrongSpecHash = ethers.id("wrong-spec");

    await hub
      .connect(sponsor)
      .createBounty(challengeId, realSpecHash, 28, 10, deadline, { value: ethers.parseEther("1") });

    // Sign receipt against wrongSpecHash -> MUST fail signature verification!
    const badSpecSig = await signReceipt(hub, validator, {
      bountyId: 1n,
      netuid: NETUID,
      challengeId,
      specHash: wrongSpecHash,
      miner: miner.address,
      minerHotkeyHash: ethers.id("hk"),
      baselineConstraints: 28,
      optimizedConstraints: 7,
      canonicalAstHash: ethers.id("ast"),
      r1csTopologyHash: ethers.id("topo"),
      soundnessPassed: true,
      deadline: BigInt(deadline),
    });

    await expect(
      hub.settleBountyWithReceipt(
        1,
        NETUID,
        miner.address,
        ethers.id("hk"),
        7,
        ethers.id("ast"),
        ethers.id("topo"),
        true,
        deadline,
        badSpecSig.v,
        badSpecSig.r,
        badSpecSig.s
      )
    ).to.be.revertedWithCustomError(hub, "InvalidSignature");

    // NetUID cannot be changed once locked
    await expect(hub.connect(owner).setSubnetNetuid(999)).to.be.revertedWithCustomError(
      hub,
      "NetuidAlreadyLocked"
    );

    // 2-step ownership transfer
    await hub.connect(owner).transferOwnership(validator.address);
    await expect(hub.connect(attacker).acceptOwnership()).to.be.revertedWithCustomError(
      hub,
      "OnlyPendingOwner"
    );
    await hub.connect(validator).acceptOwnership();
    expect(await hub.owner()).to.equal(validator.address);
  });
});
