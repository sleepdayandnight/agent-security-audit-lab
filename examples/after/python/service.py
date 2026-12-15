"""Local source-only fixture after applying the audit recommendations."""

import hashlib
import os
import ssl


def deployment_token() -> str:
    return os.environ["APP_API_TOKEN"]


def create_tls_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def integrity_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()
