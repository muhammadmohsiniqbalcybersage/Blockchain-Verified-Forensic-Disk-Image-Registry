# Ganache Local Blockchain Setup (Windows PowerShell)

## Configuration
- **RPC URL:** `http://127.0.0.1:8545` (also supports `7545`)
- **Chain ID:** `1337`
- **Artifact:** `blockchain/artifacts/EvidenceRegistry.json`
- **Deployment:** `blockchain/deployments/ganache.json` (`0x0290FB167208Af455bB137780163b7B7a9a10C16`)

### PowerShell Commands
```powershell
cd "D:\blockchain disk image project\ForensicRegistry"
.\venv\Scripts\python.exe blockchain\scripts\compile_contract.py
.\venv\Scripts\python.exe blockchain\scripts\deploy_contract.py
.\venv\Scripts\python.exe blockchain\scripts\verify_deployment.py
```

## Simple Roman Urdu
- **Ganache kya karta hai?** Ganache hamaray computer par ek asli local Ethereum blockchain simulate/run karta hai jis mein test ETH accounts aur blocks hotay hain taake hum bina asli paison ke smart contract test kar sakein.
