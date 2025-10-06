# VeriChain - Bitcoin-Secured Message Attestation System

> **Tamper-proof message timestamping secured by Bitcoin’s proof-of-work.**
> VeriChain provides immutable, privacy-preserving proofs of existence for any digital content, enabling trustless verification of communications, documents, and agreements — without ever revealing their contents.

---

## 📘 Overview

**VeriChain** is a decentralized temporal proof protocol built on **Stacks Layer 2**, leveraging Bitcoin’s immutability to notarize digital messages, documents, and intellectual property.
By anchoring **SHA-256 hashes** of content to the blockchain, VeriChain enables cryptographic timestamping and verification that is:

* **Tamper-proof** — secured by Bitcoin finality
* **Private** — zero-knowledge, no content disclosure
* **Verifiable** — proofs can be checked by anyone
* **Non-repudiable** — permanent attestations with mathematical certainty

This protocol transforms Bitcoin into a global **zero-trust notary network** for enterprises, creators, and individuals.

---

## 🏗️ System Overview

### Core Objective

To provide **proof-of-existence** and **proof-of-integrity** for any data object (e.g., documents, contracts, messages) by recording its cryptographic fingerprint on the blockchain.

### Key Functions

| Function                    | Description                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------ |
| `create-attestation`        | Submits a cryptographic hash of content to create a permanent timestamped proof.     |
| `verify-attestation`        | Validates that a provided hash matches an on-chain attestation.                      |
| `get-attestation-info`      | Retrieves full metadata for an attestation (originator, recipient, timestamp, etc.). |
| `hash-exists`               | Checks if a content hash has been previously attested.                               |
| `get-verification-attempts` | Returns the number of verification attempts for a given hash.                        |
| `update-protocol-version`   | Allows contract owner to upgrade the protocol version.                               |

### Key Use Cases

* Legal document timestamping
* Intellectual property (IP) protection
* Whistleblower or compliance evidence
* Confidential business communications
* Digital signature audit trails

---

## ⚙️ Contract Architecture

### 1. Core Modules

| Module                     | Purpose                                                                                      |
| -------------------------- | -------------------------------------------------------------------------------------------- |
| **Attestations Registry**  | Stores immutable records linking sender, recipient, hash, timestamp, and verification state. |
| **User Activity Tracking** | Maintains attestation counts per user for analytics and usage control.                       |
| **Verification Registry**  | Tracks hash-based verification attempts and audit histories.                                 |

### 2. Data Structures

#### **Attestation Record**

```clarity
{
  originator: principal,
  recipient: principal,
  content-hash: (buff 32),
  timestamp: uint,
  block-height: uint,
  verification-status: bool
}
```

#### **Verification Registry Entry**

```clarity
{
  attestation-id: uint,
  verification-attempts: uint
}
```

#### **User Attestation Count**

```clarity
{
  user: principal,
  count: uint
}
```

### 3. Protocol Constants

| Constant           | Description                                                |
| ------------------ | ---------------------------------------------------------- |
| `CONTRACT_OWNER`   | Deployer or governing address with administrative control. |
| `NULL_ADDRESS`     | Sentinel address used for principal validation.            |
| `protocol-version` | Current version of the deployed contract.                  |

---

## 🔄 Data Flow

```mermaid
flowchart TD
    A[User/Originator] -->|Submit SHA-256 hash + recipient| B[create-attestation]
    B -->|Validations| C[Attestations Map]
    B -->|Initialize| D[Hash Verification Registry]
    C -->|Emit Proof| E[Stacks Block anchored to Bitcoin]
    F[Verifier/Recipient] -->|Provide hash + attestation-id| G[verify-attestation]
    G -->|Check stored hash| C
    G -->|Update counter| D
    G -->|Return boolean| F
```

### Step Summary

1. **Hash Submission** – User hashes a message/document off-chain.
2. **Attestation Creation** – The hash is recorded on-chain with sender/recipient metadata.
3. **Bitcoin Anchoring** – Stacks settlement finalizes to Bitcoin, ensuring immutability.
4. **Verification** – Any verifier can later check if a hash existed at a given time.
5. **Audit Tracking** – Every verification attempt is logged for accountability.

---

## 🔐 Security Model

* **Zero-Knowledge Storage:** Only SHA-256 hashes are stored; original content never touches the chain.
* **Immutable Proofs:** Once created, attestations cannot be altered or deleted.
* **Anti-Self-Attestation:** Prevents users from attesting to themselves to preserve audit integrity.
* **Bitcoin Anchoring:** Every state change inherits Bitcoin’s proof-of-work finality through Stacks consensus.
* **Role-Based Control:** Only the contract owner can update the protocol version.

---

## 🧩 Public API (Smart Contract Interface)

| Function                                            | Type           | Description                        |
| --------------------------------------------------- | -------------- | ---------------------------------- |
| `create-attestation(recipient, content-hash)`       | Public (Write) | Create immutable attestation.      |
| `verify-attestation(attestation-id, provided-hash)` | Public (Write) | Verify proof integrity.            |
| `get-attestation-info(attestation-id)`              | Read-only      | Retrieve full attestation details. |
| `get-user-attestation-count(user)`                  | Read-only      | Get user’s attestation statistics. |
| `get-total-attestations()`                          | Read-only      | Global attestation counter.        |
| `hash-exists(hash)`                                 | Read-only      | Check if hash was attested.        |
| `get-verification-attempts(hash)`                   | Read-only      | Retrieve audit attempt count.      |
| `update-protocol-version(new-version)`              | Public (Owner) | Upgrade protocol version.          |

---

## 🪙 Deployment & Integration

### Prerequisites

* **Stacks Blockchain** v2.5+
* **Clarity Language** ≥ v2
* **Stacks CLI** or compatible deployment framework (e.g., Clarinet)

### Deployment Steps

```bash
# 1. Compile the contract
clarinet check

# 2. Deploy to testnet
clarinet deploy --network=testnet

# 3. Interact with contract
clarinet console
```

### Example Usage

```clarity
;; Create attestation
(contract-call? .verichain create-attestation 'SP3R3C1P13N7HASH "0xdeadbeef...")

;; Verify attestation
(contract-call? .verichain verify-attestation u1 "0xdeadbeef...")
```

---

## 🧠 Design Philosophy

VeriChain is built under three guiding principles:

1. **Privacy-by-Design** — Never store content, only verifiable proofs.
2. **Minimal Trust** — Verification doesn’t depend on intermediaries.
3. **Bitcoin-Grade Finality** — Every attestation inherits Bitcoin’s immutability.

---

## 📄 License

**MIT License** — Open for modification, research, and commercial integration under attribution.
