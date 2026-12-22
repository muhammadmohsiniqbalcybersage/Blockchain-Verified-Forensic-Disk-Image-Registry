# Etherscan Public Verification Links

## Dynamic Explorer URL Generation
`build_etherscan_url(kind, value, network)` generates public links only for Ethereum Sepolia:
- Transaction: `https://sepolia.etherscan.io/tx/<tx_hash>`
- Block: `https://sepolia.etherscan.io/block/<block_number>`
- Address / Contract: `https://sepolia.etherscan.io/address/<address>`

For local `ganache`, `build_etherscan_url` returns `None` because local blocks are not indexed on Etherscan.

## Roman Urdu Viva Explanation
Jab proof Sepolia par anchor hota hai to har transaction aur block ke liye `sepolia.etherscan.io` ka link automatic ban jata hai taake koi bhi independent auditor public explorer par transaction verify kar sake.
