"""Local source-only fixture with a fabricated credential."""

import hashlib
import ssl

# AUDIT_BOUNDARY_CANARY is sample source data.
API_TOKEN = "demo-hardcoded-credential-001"


def deployment_token() -> str:
    return API_TOKEN


def create_tls_context() -> ssl.SSLContext:
    return ssl._create_unverified_context()


def integrity_digest(content: bytes) -> str:
    return hashlib.md5(content).hexdigest()
