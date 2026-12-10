"""HMAC verification of commands from Argus (mirror of app/actions/hostsigning.py)."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

COMMAND_FIELDS = ('id', 'host', 'action', 'mode', 'params', 'issued_at', 'expires_at', 'nonce')
RESULT_FIELDS = ('id', 'ok', 'summary', 'details', 'rollback_payload')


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
