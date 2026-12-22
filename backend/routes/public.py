"""Public routes for the Forensic Registry landing page and privacy-safe proof verification."""

from flask import Blueprint, jsonify, render_template

from backend.services.blockchain_service import get_public_proof_by_ref

public_bp = Blueprint("public", __name__)


@public_bp.route("/")
def landing():
    """Render the main public landing page."""
    return render_template("public/landing.html")


@public_bp.route("/health")
def health_check():
    """Lightweight health check endpoint."""
    return jsonify({"status": "ok", "phase": "13-multi-network"}), 200


@public_bp.route("/verify/proof/<verification_ref>")
def public_verify_proof(verification_ref: str):
    """Privacy-safe public blockchain proof verification page (no PII or filenames)."""
    proof = get_public_proof_by_ref(verification_ref)
    return render_template("public/verify_proof.html", proof=proof, verification_ref=verification_ref)
