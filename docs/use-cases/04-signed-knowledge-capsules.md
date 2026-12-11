# Recipe: Exporting & Verifying Post-Quantum Signed Knowledge Capsules (CNSA 2.0)

> **Use Case ID:** `COP-UC-04`  
> **Target Audience:** Release Managers, Open Source Contributors, Security Engineers  
> **Platform Engine:** Immutable Knowledge Capsule & Mergeable Cartridge Engine (`ML-DSA-87` + `SHA-512`)

---

## 1. Problem Statement

When releasing software or sharing architectural invariants across workstations, historical context, ADR decisions, and security mentor cards need cryptographic integrity and long-term post-quantum signature resistance without breaking verification of pre-migration archives.

---

## 2. When to Use This

- Use **`coppermind export`** / **`coppermind import`** for full-vault SQLite snapshots signed with FIPS 204 **`ML-DSA-87`** and verified with **`SHA-512`**.
- Use **`coppermind capsule pack-memories`** / **`coppermind capsule merge`** for selective, mergeable `.capsule v2` cartridges.
- Use **`coppermind verify --migrate-v3`** to non-destructively anchor historical Merkle v1/v2 (`SHA-256`) vaults into **`MERKLE_EPOCH_V3`** (`SHA-512` + `ML-DSA-87` anchor).

---

## 3. Architecture & Dataflow

```mermaid
flowchart LR
    Vault["Coppermind Vault (SQLite WAL)<br/>Merkle v2 → MERKLE_EPOCH_V3 (SHA-512)"] --> Export["coppermind export --key mldsa87.key<br/>or capsule pack-memories"]

    Export --> Package["1. Sanitize & Compute SHA-512 Checksum / Merkle Root<br/>2. Sign with Go 1.27 crypto/mldsa (ML-DSA-87)"]

    Package --> Capsule["release.capsule (Signed Archive)"]
    Capsule --> Verify["coppermind import / capsule verify<br/>--pubkey mldsa87.pub --cnsa2-strict"]
```

---

## 4. Prerequisites

1. **Coppermind:** Version `v0.13.0+` on `$PATH` (built with Go 1.27+ native `crypto/mldsa`, zero CGo, zero third-party PQC deps).
2. **Local ML-DSA-87 Keypair:** Generated with `coppermind capsule keygen --out ./keys` (`mldsa87.key` mode `0600`, `mldsa87.pub` mode `0644`).

---

## 5. Step-by-Step Recipe

### Step 1: Generate an ML-DSA-87 Keypair
```bash
coppermind capsule keygen --out ./keys
```
Creates `./keys/mldsa87.key` (`0600`, 32-byte FIPS 204 seed) and `./keys/mldsa87.pub` (`0644`, 2,592-byte public key).

### Step 2: Export a Signed Full-Vault Snapshot or Selective Cartridge
```bash
# Full-vault snapshot (ML-DSA-87 + SHA-512)
coppermind export --key ./keys/mldsa87.key --out ./release.capsule

# Or selective mergeable cartridge (non-destructive import on target)
coppermind capsule pack-memories --tier TIER_1_ARCHITECTURE --key ./keys/mldsa87.key --out ./arch-pack.capsule
```

### Step 3: Verify & Restore with `--cnsa2-strict`
```bash
# Dry-run verify a snapshot rejecting legacy Ed25519/SHA-256 fail-closed
coppermind import --pubkey ./keys/mldsa87.pub --cnsa2-strict --dry-run ./release.capsule

# Inspect and merge a selective cartridge
coppermind capsule inspect --pubkey ./keys/mldsa87.pub --cnsa2-strict ./arch-pack.capsule
coppermind capsule merge --pubkey ./keys/mldsa87.pub --cnsa2-strict --yes ./arch-pack.capsule
```

### Step 4: Non-Destructive Merkle v2 → v3 Vault Epoch Sealing
```bash
# Seal an existing v1/v2 session without rewriting historical records
coppermind verify --session default --migrate-v3
coppermind doctor --strict
```

---

## 6. Security Invariants & Dual-Verify Transition

- **Algorithm Pinning:** When `--pubkey` is provided, the verifier binds the signature algorithm strictly to the pinned key type (`ML-DSA-87` vs legacy `Ed25519`) and never downgrades an `ML-DSA-87` key to a classical signature.
- **Dual-Verify Transition Window:** Without `--cnsa2-strict` (and with `COPPERMIND_CNSA2_STRICT` unset), pre-`v0.13.0` `Ed25519` / `SHA-256` capsules remain readable so existing workflows migrate smoothly. Enabling `--cnsa2-strict` or `COPPERMIND_CNSA2_STRICT=1` enforces exclusive CNSA 2.0 verification fail-closed.
- **Anti-Rollback Merkle Anchoring:** Once a session enters `MERKLE_EPOCH_V3`, any deletion of `merkle_epochs`, truncation of the anchored v2 head, or replay of legacy v2 rows after the anchor fails `coppermind verify` and `coppermind doctor` closed.
- **Fail-Closed Key Hygiene:** Private key loading enforces `O_NOFOLLOW` symlink rejection, `0600` permission verification, and explicit `clear(seed)` zeroization after instantiation.
