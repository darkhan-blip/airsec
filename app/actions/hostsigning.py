"""HMAC signing of host commands and results (AIR-sec М1/М3).

The sensor executor runs as root, so it trusts nothing but a valid signature with the shared
key (HOSTSENSOR_HMAC_KEY), a live expiry (60 s) and a nonce it has not seen. The same canonical
form lives in sensor/argus_sensor/signing.py; tests assert both produce identical signatures.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

COMMAND_FIELDS = ('id', 'host', 'action', 'mode', 'params', 'issued_at', 'expires_at', 'nonce')
RESULT_FIELDS = ('id', 'ok', 'summary', 'details', 'rollback_payload')
COMMAND_TTL_SECONDS = 60


def canonical(data: dict[str, Any], fields: tuple[str, ...]) -> bytes:
    return json.dumps({k: data.get(k) for k in fields}, sort_keys=True, separators=(',', ':'), ensure_ascii=True, default=str).encode()


def _key(secret: str) -> bytes:
    return hashlib.sha256(b'airsec-hostsensor:v1:' + secret.encode()).digest()


def sign(data: dict[str, Any], secret: str, fields: tuple[str, ...] = COMMAND_FIELDS) -> str:
    return hmac.new(_key(secret), canonical(data, fields), hashlib.sha256).hexdigest()


def verify(data: dict[str, Any], signature: str, secret: str, fields: tuple[str, ...] = COMMAND_FIELDS) -> bool:
    if not secret or not signature:
        return False
    return hmac.compare_digest(sign(data, secret, fields), str(signature))
