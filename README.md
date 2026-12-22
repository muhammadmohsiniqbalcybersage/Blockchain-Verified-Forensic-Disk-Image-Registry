# Blockchain-Verified Forensic Disk Image Registry

**Author:** Muhammad Mohsin Iqbal

A full-stack digital forensics evidence integrity and chain-of-custody management platform that hashes forensic disk images (`E01` / `DD`) locally in Python and anchors cryptographic verification proofs on Ethereum-compatible networks (**Ganache** and **Ethereum Sepolia**).

---

## Project Overview

Digital forensic investigations depend on proving that disk images remain unaltered from acquisition through courtroom presentation. Traditional evidence logs are stored in mutable local databases and lack independent cryptographic tamper detection.

The **Blockchain-Verified Forensic Disk Image Registry** combines local forensic disk image hashing (`SHA-256` and optional `SHA-512`) with Keccak-256 cryptographic commitments anchored to Solidity smart contracts, providing an immutable audit trail alongside role-separated investigation workflows.

## Problem Statement

1. **Mutable Evidence Logs:** Centralized databases can be altered without leaving cryptographic proof of tampering.
2. **Manual Chain of Custody:** Handover logs without receiver acceptance or sequential linking create accountability gaps.
3. **Opaque Integrity Checks:** Re-verifying a disk image without preserving original algorithm scope and commitment schemas can produce false mismatches.
4. **Role Separation:** Forensic examiners, investigators, independent reviewers, and system administrators require strict separation of duties.

## Project Objectives

- Hash forensic disk images (`E01`, `DD`) locally in Python without uploading raw evidence bytes to the blockchain.
- Anchor compact Keccak-256 evidence commitments on local **Ganache** (`Chain ID 1337`) and **Ethereum Sepolia** (`Chain ID 11155111`) using **Web3.py** and **MetaMask**.
- Enforce four-role separation of duties across dedicated dashboards.
- Maintain an automated, receiver-confirmed Chain of Custody linked to on-chain custody events.
- Generate A4 forensic PDF reports with QR codes for public document authenticity verification.

---

## Key Features

- **Multi-Tab Session Isolation:** Per-tab session tokens allow independent logins across browser tabs without session overwriting.
- **Role-Based Access Control (RBAC):** Four distinct dashboards with server-side route and API enforcement.
- **8-Stage Investigation Progress Tracker:** Real-time workflow tracking from case creation to final closure.
- **Local Forensic Hash Engine:** Streaming chunked `SHA-256` (mandatory) and `SHA-512` (optional) calculation for `E01` and `DD` files.
- **Three-Way Integrity Verification:** Compares **Original Baseline**, **Fresh File Recalculation**, and **On-Chain Blockchain Proof** while preserving the original algorithm scope and commitment schema.
- **Automated Chain of Custody:** Records case lifecycle events and enforces receiver-accepted custody handovers.
- **3D Blockchain Visualizer & Explorer:** Interactive Three.js / WebGL 3D block visualization with parent-link validation, transaction inspection, and dual-network comparison.
- **A4 PDF & QR Verification:** Generates downloadable forensic reports whose SHA-256 digests and revocation status can be verified publicly via QR code.

---

## System Architecture

```mermaid
flowchart LR
    UI["Web UI (HTML, CSS, JS, Three.js, Chart.js)"] -->|HTTPS / Flask| API["Flask Backend & RBAC Middleware"]
    UI -->|EIP-1193 Sign & Send| MM["MetaMask Browser Wallet"]
    API -->|Local Disk Read| FS["Protected Evidence Storage (E01 / DD)"]
    API -->|SQL| DB["SQLite Database"]
    API -->|Web3.py JSON-RPC| NODE["Ganache (1337) / Sepolia (11155111)"]
    MM -->|Signed Transactions| NODE
    NODE --> SC1["EvidenceRegistry.sol"]
    NODE --> SC2["CustodyRegistry.sol"]
    NODE --> SC3["DocumentRegistry.sol"]
```

---

## Complete Investigation Workflow

```mermaid
flowchart TD
    S1["01. Case Created (Administrator)"] --> S2["02. Team Assigned (Administrator)"]
    S2 --> S3["03. Investigation Started (Investigator)"]
    S3 --> S4["04. Forensic Examination & Hashing (Forensic Examiner)"]
    S4 --> S5["05. Three-Way Integrity Verification (Forensic Examiner)"]
    S5 --> S6["06. Investigation Submitted (Investigator)"]
    S6 --> S7{"07. Independent Review (Independent Reviewer)"}
    S7 -->|Correction Requested| S3
    S7 -->|Approved for Closure| S8["08. Final Approval & QR PDF Issued (Administrator)"]
```

---

## Four Dashboards & Responsibilities

| Dashboard | Primary Responsibilities | Key Boundaries |
| :--- | :--- | :--- |
| **Administrator** | User registration approval, case creation, team assignment, system settings, Blockchain Control Center, final case approval & PDF closure. | Cannot fabricate examiner hashes or bypass independent review. |
| **Investigator** | Accept assigned cases, record investigation notes, request forensic examinations, submit findings, address returned corrections. | Cannot directly alter examiner evidence hashes or close cases. |
| **Forensic Examiner** | Register `E01`/`DD` images, run SHA-256/SHA-512 hash engine, anchor commitments on-chain, execute three-way integrity checks. | On-chain writes require matched wallet and contract registrar authorization. |
| **Independent Reviewer** | Recalculate hashes, inspect custody trail, verify on-chain proofs, approve or return investigations for correction. | Read-only verification against original baseline; cannot overwrite original evidence. |

---

## Technology Stack

- **Backend:** Python 3.11+, Flask, Werkzeug, SQLite
- **Cryptography & Forensics:** Python `hashlib` (`SHA-256`, `SHA-512`), Keccak-256 commitment serialization
- **Blockchain & Smart Contracts:** Solidity `^0.8.20`, `py-solc-x`, `Web3.py`, MetaMask (EIP-1193 & EIP-4361 wallet verification)
- **Networks:** Local Ganache (`Chain ID 1337`), Ethereum Sepolia Testnet (`Chain ID 11155111`)
- **Frontend:** Jinja2 Templates, Vanilla JavaScript, CSS3 Glassmorphism 3D Design System, Three.js, Chart.js
- **Reporting:** ReportLab / PDF generation with QR verification tokens

---

## Cryptographic Hashing & Smart Contract Architecture

### SHA-256 & SHA-512 Hashing
- Disk images (`E01` / `DD`) are hashed locally in chunks so large files do not exhaust memory.
- **SHA-256** is mandatory for every registered evidence item; **SHA-512** is optional.
- The original algorithm selection and byte scope (`RAW_FILE_BYTES`) are persisted with the evidence record so future verifications compare like-with-like.

### Smart Contracts (`blockchain/contracts/`)
1. **`EvidenceRegistry.sol`:** Anchors unique evidence references, Keccak-256 commitments, and timestamp metadata on-chain.
2. **`CustodyRegistry.sol`:** Appends sequentially linked custody event commitments (`seq_no`, `previous_commitment`, `event_commitment`) with `grantRegistrarRole` / `revokeRegistrarRole` access control.
3. **`DocumentRegistry.sol`:** Registers generated PDF report digests, version history, and revocation status for public QR verification.

---

## Ganache vs. Ethereum Sepolia

| Feature | Local Ganache | Ethereum Sepolia |
| :--- | :--- | :--- |
| **Purpose** | Offline development & local workflow testing | Public Ethereum testnet verification |
| **Chain ID** | `1337` | `11155111` |
| **Default RPC** | `http://127.0.0.1:7545` (loopback HTTP allowed) | HTTPS RPC endpoint (e.g. PublicNode / Infura / Alchemy) |
| **Signing** | Local test accounts / MetaMask | MetaMask user signature required |
| **Block Explorer** | Built-in 3D Visualizer & Local Explorer | Sepolia Etherscan |

---

## Installation & First-Run Setup

### 1. Clone & Create Virtual Environment
```bash
git clone <your-repository-url>
cd ForensicRegistry-GitHub
python -m venv venv
```

Activate the virtual environment:
- **Windows (PowerShell):** `.\venv\Scripts\Activate.ps1`
- **macOS / Linux:** `source venv/bin/activate`

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env` and configure your local settings:
```bash
cp .env.example .env
```
Set a strong random `SECRET_KEY` (if left blank, the application generates an ephemeral per-process key). Keep `FLASK_DEBUG=false` outside active local debugging.

### 4. Initialize a Fresh Database & Create Administrator
```bash
python scripts/init_db.py
python scripts/create_admin.py
```
No default administrator password is shipped with this repository. `create_admin.py` prompts interactively for your administrator name, email, department, and password.

### 5. Start the Application
```bash
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

---

## MetaMask & Smart Contract Setup

1. Install the **MetaMask** browser extension and connect it to **Local Ganache (`1337`)** or **Ethereum Sepolia (`11155111`)**.
2. Register and verify your wallet ownership in **Profile → Wallet Management** using the EIP-4361 signature challenge.
3. Compile smart contracts locally:
   ```bash
   python blockchain/scripts/compile_contract.py
   ```
4. Deploy contracts to your chosen network via the **Administrator → Blockchain Control Center** (using MetaMask) or the deployment scripts in `blockchain/scripts/`.

---

## Running Tests

Run the automated test suite in an isolated testing configuration:
```bash
pytest -q
```

---

## Security & Privacy Considerations

- **No Raw Evidence On-Chain:** Disk images remain in local protected storage; only cryptographic commitments and references are written to the blockchain.
- **No Hardcoded Secrets:** `.env`, SQLite databases, private keys, and local Ganache chaindata are excluded via `.gitignore`.
- **Client-Side Signing Preferred:** MetaMask handles transaction signing for testnet deployments so private keys do not need to reside on the server.
- **Localhost Binding by Default:** `HOST=127.0.0.1` and `FLASK_DEBUG=false` are enforced by default.

---

## Academic Project Disclaimer

This software was developed as a university digital forensics and blockchain engineering portfolio project. It is intended for educational, research, and demonstration purposes. Before using any cryptographic or forensic workflow in legal or production environments, conduct independent validation, legal compliance review, and security hardening.
