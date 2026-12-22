# Web3.py Integration (`backend/services/blockchain_service.py`)

## Technical Overview
Uses `web3==8.0.0` (`HTTPProvider`) for RPC health checks, `estimate_gas()`, `transact()` / `sign_transaction()`, `wait_for_transaction_receipt()`, `contract.events.EvidenceRegistered().process_receipt()`, and read-only `get_block()` / `get_transaction()` explorer queries.

## Simple Roman Urdu
- **Web3.py ka kya kaam hai?** Web3.py Python aur Ethereum blockchain (Ganache) ke darmiyan bridge ka kaam karta hai — transactions bhejta hai, receipts parhta hai, aur blocks fetch karta hai.
