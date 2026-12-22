# Wallet Digital Signature Verification (EIP-4361)

## Technical Architecture
- **Standard:** EIP-4361 (Sign-In with Ethereum) human-readable message format.
- **Verification Library:** `eth-account` (`Account.recover_message` with `encode_defunct`).
- **Challenge Lifecycle:**
  - Bound to `registration_draft_id`, `tab_binding_id`, and `wallet_address`.
  - Cryptographically random 128-bit `nonce` (`secrets.token_hex(16)`).
  - Maximum validity of 5 minutes (`CHALLENGE_EXPIRY_MINUTES = 5`).
  - Atomically consumed (`consumed_at`) upon verification; cannot be replayed.
  - Strict `APP_DOMAIN` and `APP_ORIGIN` from server config (never trusts `Host` header).

## Simple Roman Urdu Explanation

### Digital signature kya hoti hai?
Digital signature aik cryptographic saboot (proof) hota hai jo aap ki private key se banta hai. Jab aap MetaMask mein "Sign" button dabate hain, to yeh sabit hota hai ke aap hi is wallet ke asli malik hain — baghair kisi ko apni private key bataye.

### Nonce ka kya purpose hai?
Nonce aik unique random number hota hai jo har registration attempt ke liye naya banta hai. Iska maqsad "replay attack" ko rokna hai taa-ke koi purani signature dobara istemal na kar sake.

### Signature verify kaise hoti hai?
1. Flask backend aik unique EIP-4361 message aur nonce banata hai.
2. MetaMask us message ko aap ki private key se off-chain sign karta hai.
3. Backend `eth-account` library ke zariye signature se signer ka wallet address recover karta hai aur check karta hai ke recovered address wahi hai jo register ho raha hai.

### Gas fee kyun nahi lagti?
Kyunki registration verification **off-chain message signing** (`personal_sign`) hai, is mein Ethereum blockchain par koi transaction send nahi hoti. Is liye zero gas fee lagti hai.

### Blockchain transaction aur digital signature mein kya difference hai?
- **Digital Signature:** Off-chain hoti hai, sirf ownership prove karti hai, koi data blockchain par nahi likhti, aur **free (0 gas fee)** hoti hai.
- **Blockchain Transaction:** On-chain hoti hai, blockchain ki state change karti hai (jaise smart contract mein evidence hash store karna), aur is par gas fee lagti hai.
