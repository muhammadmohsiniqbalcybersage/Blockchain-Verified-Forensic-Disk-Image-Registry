# MetaMask Wallet Registration Guide (Phase 02.1)

## Overview
Forensic Registry uses a three-step public registration workflow:
1. **Step 01 — Personal Information** (`/register`): Validates full name, official email, department, requested role (`Forensic Examiner`, `Investigator`, or `Reviewer`), password (hashed immediately with Werkzeug PBKDF2/scrypt), and Acceptable Use Policy acceptance. Creates a temporary tab-bound `registration_draft`.
2. **Step 02 — Wallet Verification** (`/register/wallet`): Connects to the user's real MetaMask browser extension via EIP-1193 / EIP-6963, requests a single-use EIP-4361 challenge, and verifies the off-chain signature on the Python backend.
3. **Step 03 — Admin Approval Pending** (`/register/submitted`): Atomically creates the `Pending` user account, links the verified wallet, notifies the Administrator, and awaits approval.

## Simple Roman Urdu Explanation

### MetaMask kya hai?
MetaMask aik browser extension aur digital wallet hai jo Ethereum blockchain ke sath connect hota hai. Is mein user ka public wallet address aur private key safe rehti hai.

### Wallet address kya hota hai?
Wallet address aik unique public identifier hota hai (jaise `0x71C...9A21`), jo aap ke bank account number ki tarah hota hai. Yeh public hota hai aur kisi ko bhi dikhaya ja sakta hai.

### Registration mein wallet kyun use ho raha hai?
Registration ke waqt wallet is liye link hota hai taa-ke har approved investigator, examiner ya reviewer ke paas aik verified cryptographic identity ho. Is se proof milta hai ke applicant waqai us wallet ka owner hai.

### Normal login MetaMask ke baghair kaise hota hai?
Approve hone ke baad user ka email aur password hash SQLite database mein save hota hai. Normal `/login` sirf email aur password check karta hai, is liye existing approved users ko login karne ke liye MetaMask ki zaroorat nahi hoti.
