from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from hcms import __version__
from hcms.audit_events import audit_events
from hcms.config import get_settings
from hcms.integrity import verify_backup
from hcms.store import verify_tree

DEFAULT_ENV_FILE = "/etc/hcms/hcms.env"


def load_env_file(path: str) -> None:
    """Read KEY=VALUE lines (as systemd EnvironmentFile does) without overriding the caller's environment."""
    file = Path(path)
    if not file.is_file():
        return
    for raw in file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key.strip(), value)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="hcms")
    parser.add_argument("--env-file", default=DEFAULT_ENV_FILE)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version")
    sub.add_parser("verify-store")
    vb = sub.add_parser("verify-backup", help="read-only integrity check of one device backup")
    vb.add_argument("device", help="device name or id")
    vb.add_argument("--backup", dest="backup_id", default=None, help="specific backup id (default: latest)")
    vb.add_argument("--data-dir", dest="data_dir", default=None, help="override HCMS_DATA_DIR")
    ae = sub.add_parser("audit-events", help="read-only audit events for one device")
    ae.add_argument("device", help="device name or id")
    ae.add_argument("--since", default=None, help="ISO-8601 start (default: 48 h ago)")
    ae.add_argument("--until", default=None, help="ISO-8601 end (default: none)")
    ae.add_argument("--limit", default=None, help="max events (default 200, max 500)")
    ae.add_argument("--data-dir", dest="data_dir", default=None, help="override HCMS_DATA_DIR")
    tok = sub.add_parser("agent-token", help="manage agent API tokens (docs/adr/0029)")
    tok_sub = tok.add_subparsers(dest="action", required=True)
    create = tok_sub.add_parser("create", help="create a token and print it once on stdout")
    create.add_argument("name")
    create.add_argument("--scopes", default="baseline:triage,baseline:approve",
                        help="comma list from baseline:triage, baseline:approve, baseline:override")
    create.add_argument("--expires-days", type=int, default=None)
    tok_sub.add_parser("list")
    revoke = tok_sub.add_parser("revoke")
    revoke.add_argument("name")
    args = parser.parse_args(argv)
    if args.command == "version":
        print(__version__)
        return
    load_env_file(args.env_file)
    get_settings.cache_clear()
    if args.command == "verify-store":
        asyncio.run(_verify())
        return
    if args.command == "verify-backup":
        data_dir = args.data_dir or get_settings().data_dir
        report, code = verify_backup(data_dir, args.device, args.backup_id)
        print(json.dumps(report))
        raise SystemExit(code)
    if args.command == "audit-events":
        data_dir = args.data_dir or get_settings().data_dir
        report, code = audit_events(data_dir, args.device, args.since, args.until, args.limit)
        print(json.dumps(report))
        raise SystemExit(code)
    _guard_db_owner()
    asyncio.run(_agent_token(args))


def _guard_db_owner() -> None:
    """Refuse to write the SQLite database as a different user (root would leave root-owned WAL files)."""
    db = Path(get_settings().db_path)
    if not db.exists():
        sys.exit(f"no HCMS database at {db}; set HCMS_DATA_DIR (or --env-file) to the live data directory")
    if db.exists() and hasattr(os, "geteuid") and os.geteuid() != db.stat().st_uid:
        sys.exit(f"run this as the database owner, e.g.: runuser -u hcms -- {' '.join(sys.argv)}")


async def _agent_token(args) -> None:
    from sqlalchemy import select

    from hcms.api import create_agent_token
    from hcms.db import dispose_db, init_db, session_scope
    from hcms.models import AgentToken
    from hcms.util import utcnow

    await init_db(get_settings().database_url)
    try:
        async with session_scope() as session:
            if args.action == "create":
                scopes = [item for item in args.scopes.split(",") if item.strip()]
                try:
                    row, token = await create_agent_token(session, name=args.name, scopes=scopes,
                                                          expires_days=args.expires_days, actor="cli")
                except Exception as exc:  # HTTPException from the shared helper
                    sys.exit(f"error: {getattr(exc, 'detail', exc)}")
                await session.commit()
                print(token)
                print(f"created agent token {row.name} ({row.scopes}); the value above is shown once", file=sys.stderr)
            elif args.action == "list":
                rows = (await session.execute(select(AgentToken).order_by(AgentToken.name))).scalars().all()
                for row in rows:
                    state = "revoked" if row.revoked_at else "active"
                    print(json.dumps({"name": row.name, "id": row.id, "scopes": row.scopes, "state": state,
                                      "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None}))
            elif args.action == "revoke":
                row = await session.scalar(select(AgentToken).where(AgentToken.name == args.name))
                if row is None:
                    sys.exit("no agent token with that name")
                if row.revoked_at is None:
                    from hcms.models import AuditEvent
                    from hcms.util import dumps

                    row.revoked_at = utcnow()
                    session.add(AuditEvent(actor="cli", action="agent_token.revoked", target_type="agent_token",
                                           target_id=row.id, detail_json=dumps({"name": row.name})))
                await session.commit()
                print(f"revoked {row.name}")
    finally:
        await dispose_db()


async def _verify() -> None:
    settings = get_settings()
    root = Path(settings.data_dir) / "store"
    manifests = list(root.glob("tree/*/*/*/*/*/manifest.json")) if root.exists() else []
    problems = []
    for path in manifests:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        problems.extend(f"{path.parent.name}: {item}" for item in verify_tree(root, manifest))
    if problems:
        for item in problems:
            print(item)
        raise SystemExit(1)
    print(f"checked {len(manifests)} manifest(s)")


if __name__ == "__main__":
    main()
