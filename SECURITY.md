# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Blockchain-Verified Forensic Disk Image Registry**, please report it responsibly through GitHub's private vulnerability reporting feature (Security Advisories) on the repository rather than opening a public issue.

Please include:
- A clear description of the vulnerability and affected component.
- Steps to reproduce the issue in an isolated environment.
- Potential impact on authentication, role-based access control, forensic integrity, or wallet verification.

## Security Practices for Contributors & Deployers

- Never commit `.env` files, private keys, mnemonics, RPC API keys, or SQLite database files.
- Always run with `FLASK_DEBUG=false` and a strong, unique `SECRET_KEY`.
- Keep Ganache bound to `127.0.0.1` during local testing and never reuse local test mnemonics on public networks.
- Prefer browser-based MetaMask signing over storing server-side private keys.
