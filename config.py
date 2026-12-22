"""Application configuration for Forensic Registry."""

import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _resolve_secret_key() -> str:
    """Return configured SECRET_KEY or generate a secure per-process ephemeral key."""
    configured = (os.environ.get("SECRET_KEY") or "").strip()
    if configured:
        return configured
    # Generate an ephemeral cryptographically random key when SECRET_KEY is unset
    # so the application never relies on a hardcoded static fallback secret.
    return secrets.token_hex(32)


class Config:
    """Base configuration."""

    SECRET_KEY = _resolve_secret_key()
    APP_NAME = "Forensic Registry"
    APP_SUBTITLE = "BLOCKCHAIN-VERIFIED EVIDENCE"
    HOST = os.environ.get("HOST", "127.0.0.1")
    PORT = int(os.environ.get("PORT", 5000))
    DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    TESTING = False

    # Strict configured application origin for EIP-4361 (never trust Host header)
    APP_ORIGIN = os.environ.get("APP_ORIGIN", "http://127.0.0.1:5000")
    APP_DOMAIN = os.environ.get("APP_DOMAIN", "127.0.0.1:5000")

    # SQLite database path
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "instance" / "registry.sqlite3"),
    )

    # Registration & security windows
    DRAFT_EXPIRY_MINUTES = 30
    CHALLENGE_EXPIRY_MINUTES = 5
    SESSION_EXPIRY_HOURS = 12
    SEED_DEMO_USERS = os.environ.get("SEED_DEMO_USERS", "false").lower() == "true"

    # Blockchain monitoring defaults (backend-only RPC config; never expose secrets to frontend)
    BLOCKCHAIN_NETWORK = os.environ.get("BLOCKCHAIN_NETWORK", "ganache")
    GANACHE_RPC_URL = os.environ.get("GANACHE_RPC_URL", "http://127.0.0.1:7545")
    SEPOLIA_RPC_URL = os.environ.get(
        "SEPOLIA_RPC_URL", "https://ethereum-sepolia-rpc.publicnode.com"
    )
    REGISTRY_CONTRACT_ADDRESS = os.environ.get("EVIDENCE_CONTRACT_ADDRESS", os.environ.get("REGISTRY_CONTRACT_ADDRESS", ""))
    BLOCKCHAIN_POLL_SECONDS = 15


class DevelopmentConfig(Config):
    """Development configuration (debug disabled by default unless FLASK_DEBUG=true)."""

    DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"


class TestingConfig(Config):
    """Isolated testing configuration."""

    TESTING = True
    DEBUG = False
    SEED_DEMO_USERS = False


class ProductionConfig(Config):
    """Production configuration."""

    DEBUG = False


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
