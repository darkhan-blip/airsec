"""Mint one API key for the AIR-sec demo stand and print it (optionally write it to a file).

Runs inside the api container (it needs DATABASE_URL and the app). The key is an unscoped owner
key for the default tenant, so the sensor and attacker can POST ingest, and the judge and panel can
read detections and actions and post the coverage report — one key for the whole isolated demo.

    docker compose -f compose.demo.yaml exec api python scripts/seed_airsec_demo.py --out /app/data/api_key
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault('ARGUS_LAZY_APP', '1')

from app.core.config import get_settings  # noqa: E402
from app.core.db import make_engine, make_session_factory, session_scope  # noqa: E402
from app.core.security import generate_api_key  # noqa: E402
from app.models import ApiKey, Membership, Tenant, User  # noqa: E402
from sqlalchemy import select  # noqa: E402


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='Mint the AIR-sec demo API key')
    p.add_argument('--name', default='airsec-demo')
    p.add_argument('--out', default='', help='also write the plaintext key to this file')
    args = p.parse_args(argv)

    settings = get_settings()
    factory = make_session_factory(make_engine(settings))
    with session_scope(factory) as db:
        tenant = db.execute(select(Tenant).where(Tenant.slug == settings.default_tenant_slug)).scalar_one_or_none()
        if tenant is None:
            print(f'default tenant {settings.default_tenant_slug!r} not found; is the api up and migrated?', file=sys.stderr)
            return 1
        owner = db.execute(select(User).join(Membership, Membership.user_id == User.id)
                           .where(Membership.tenant_id == tenant.id, Membership.role == 'owner')
                           .order_by(User.created_at)).scalars().first()
        if owner is None:
            print('no owner user on the default tenant; set ADMIN_EMAIL/ADMIN_PASSWORD on the api', file=sys.stderr)
            return 1
        # Reuse an existing demo key by name if present (idempotent re-seed), else mint one.
        existing = db.execute(select(ApiKey).where(ApiKey.tenant_id == tenant.id, ApiKey.name == args.name)).scalars().first()
        if existing is not None:
            db.delete(existing)
            db.flush()
        plaintext, prefix, key_hash = generate_api_key()
        db.add(ApiKey(tenant_id=tenant.id, name=args.name, prefix=prefix, key_hash=key_hash, role='owner',
                      scopes='', allowed_ips='', created_by=owner.id))
        db.commit()

    if args.out:
        Path(args.out).write_text(plaintext + '\n', encoding='utf-8')
    print(plaintext)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
