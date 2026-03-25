# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""Cryptographic utilities for QSAF payload integrity controls."""
from __future__ import annotations
import hashlib, hmac, secrets, time


def sha256_hash(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def sign_payload(payload: str, secret: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def verify_signature(payload: str, signature: str, secret: str) -> bool:
    return hmac.compare_digest(sign_payload(payload, secret), signature)


def generate_nonce() -> str:
    return secrets.token_hex(16)


def build_hash_chain(previous_hash: str, payload: str) -> str:
    return sha256_hash(f"{previous_hash}:{payload}:{time.time_ns()}")
