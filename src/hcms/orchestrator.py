from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import func, select

from hcms.compliance import evaluate
from hcms.config import get_settings
from hcms.db import session_scope
from hcms.drivers import get_driver
from hcms.drivers.base import DeviceCtx, DriverError, SafetyError
from hcms.drivers.common import is_simulated
from hcms.expiry import ignore_patterns, nearest, scan_files
from hcms.inventory import SCOPES, is_backup_capable
from hcms.maintenance import prune_window
from hcms.models import AuditEvent, Backup, ComplianceResult, Device, Job, JobLog
from hcms.offnode import OffnodeError, copy_store
from hcms.restoretest import probe
from hcms.redact import redact, redact_obj
from hcms.secrets import SecretError, resolve_secret
from hcms.security import new_id
from hcms.store import content_hash, load_files, persist_backup
from hcms.upgrade import run_playbook
from hcms.util import aware, confirm_phrase, dumps, loads, utcnow


class JobError(RuntimeError):
    pass


@dataclass
class JobView:
    id: str
    kind: str
    device_id: str | None
    payload: dict
    dry_run: bool
    created_by: str


def device_ctx(row: Device) -> DeviceCtx:
    return DeviceCtx(
        id=row.id,
        name=row.name,
        device_type=row.device_type,
        address=row.address,
        port=row.port,
        meta=loads(row.meta_json, {}),
        secret_ref=row.secret_ref,
    )


def default_scope(device_type: str) -> str:
    return {
        "mikrotik": "rsc",
        "ad_dc": "gpo",
        "technitium": "settings",
        "unbound": "config",
        "proxmox": "config",
        "opnsense": "config",
    }[device_type]


def phrase_for(device: DeviceCtx, scope: str, options: dict) -> str:
    if device.device_type == "mikrotik" and scope == "binary":
        return confirm_phrase("restore", device.name, scope="binary")
    if device.device_type == "technitium" and options.get("authConfig"):
        return confirm_phrase("restore", device.name, scope="auth")
    return confirm_phrase("restore", device.name)


async def audit(actor: str, action: str, target_type: str, target_id: str, detail: dict | None = None, source_ip: str = "") -> None:
    async with session_scope() as session:
        session.add(
            AuditEvent(
                actor=actor,
                action=action,
                target_type=target_type,
                target_id=target_id,
                detail_json=dumps(redact_obj(detail or {})),
                source_ip=source_ip,
            )
        )
        await session.commit()


async def log_job(job_id: str, message: str, level: str = "info") -> None:
    async with session_scope() as session:
        session.add(JobLog(job_id=job_id, level=level, message=redact(message)[:4000]))
        job = await session.get(Job, job_id)
        if job is not None:
            job.message = redact(message)[:500]
        await session.commit()


async def set_progress(job_id: str, progress: int, message: str) -> None:
    async with session_scope() as session:
        job = await session.get(Job, job_id)
        if job is None:
            return
        job.progress = progress
        job.message = redact(message)[:500]
        session.add(JobLog(job_id=job_id, message=redact(message)[:4000]))
        await session.commit()


async def finish_job(job_id: str, status: str, message: str, result: dict) -> None:
    async with session_scope() as session:
        job = await session.get(Job, job_id)
        if job is None:
            return
        job.status = status
        job.message = redact(message)[:500]
        job.result_json = dumps(redact_obj(result))
        job.finished_at = utcnow()
        if status == "succeeded":
            job.progress = 100
        session.add(JobLog(job_id=job_id, level="error" if status == "failed" else "info", message=redact(message)[:4000]))
        await session.commit()
    # lab-automation-plan 0040: failed jobs -> /ana, flagged pending baselines / drift -> read-only /isaac, in the background.
    from hcms import auto_triage
    auto_triage.schedule_job(job_id)


async def load_job(job_id: str) -> JobView:
    async with session_scope() as session:
        job = await session.get(Job, job_id)
        if job is None:
            raise JobError("job disappeared")
        return JobView(job.id, job.kind, job.device_id, loads(job.payload_json, {}), job.dry_run, job.created_by)


async def load_device(device_id: str) -> DeviceCtx:
    async with session_scope() as session:
        row = await session.get(Device, device_id)
        if row is None or row.deleted_at is not None:
            raise JobError("device not found")
        return device_ctx(row)


async def load_backup_record(backup_id: str) -> dict:
    async with session_scope() as session:
        row = await session.get(Backup, backup_id)
        if row is None:
            raise JobError("backup not found")
        return {
            "id": row.id,
            "device_id": row.device_id,
            "content_hash": row.content_hash,
            "manifest": loads(row.manifest_json, {}),
            "created_at": aware(row.created_at).isoformat(),
            "sensitive": row.sensitive,
        }


def _checked_files(record: dict) -> dict[str, bytes]:
    files = load_files(record["manifest"])
    if content_hash(files) != record["content_hash"]:
        raise JobError("backup hash does not match the blob store")
    return files


async def save_backup(device: DeviceCtx, payload, *, reason: str, job_id: str | None) -> dict:
    backup_id = new_id()
    warnings = list(payload.warnings)
    digest, size, rel, manifest = await persist_backup(
        device_name=device.name,
        device_type=device.device_type,
        backup_id=backup_id,
        files=payload.files,
        metadata=payload.metadata,
        sensitive=payload.sensitive,
        warnings=warnings,
    )
    async with session_scope() as session:
        current = await session.scalar(select(func.max(Backup.version)).where(Backup.device_id == device.id))
        version = int(current or 0) + 1
        session.add(
            Backup(
                id=backup_id,
                device_id=device.id,
                version=version,
                content_hash=digest,
                size_bytes=size,
                sensitive=payload.sensitive,
                reason=reason,
                job_id=job_id,
                manifest_json=dumps(manifest),
                store_relpath=rel,
                approved=False,
            )
        )
        await session.commit()
    return {
        "id": backup_id,
        "version": version,
        "content_hash": digest,
        "size_bytes": size,
        "sensitive": payload.sensitive,
        "warnings": warnings,
        "file_count": len(payload.files),
    }


def _secret(device: DeviceCtx) -> dict:
    try:
        return resolve_secret(device.secret_ref, simulate=is_simulated(device))
    except SecretError as exc:
        raise JobError(str(exc)) from exc


async def handle_backup(job_id: str) -> None:
    view = await load_job(job_id)
    device = await load_device(view.device_id or "")
    await set_progress(job_id, 15, "connecting")
    secret = _secret(device)
    driver = get_driver(device.device_type)
    await set_progress(job_id, 40, "collecting")
    payload = await driver.backup(
        device,
        secret,
        sensitive=bool(view.payload.get("sensitive")),
        dry_run=view.dry_run,
    )
    maintenance_id = str(view.payload.get("maintenance_id") or "")
    maintenance_role = str(view.payload.get("maintenance_role") or "")
    if maintenance_id:
        payload.metadata = {
            **payload.metadata,
            "maintenance_id": maintenance_id,
            "maintenance_role": maintenance_role,
        }
    if view.payload.get("auto_baseline") and not view.payload.get("sensitive"):
        payload.metadata = {**payload.metadata, "auto_baseline": True}
    expiries = scan_files(payload.files, ignore_patterns(get_settings().expiry_ignore))
    if expiries:
        payload.metadata = {**payload.metadata, "expiries": expiries}
        await _merge_meta(device.id, {"expiries": expiries})
    if isinstance(payload.metadata.get("apt"), dict):
        await _merge_meta(device.id, {"apt": payload.metadata["apt"]})
    if view.dry_run:
        await finish_job(
            job_id,
            "succeeded",
            "dry-run finished; nothing was stored",
            {
                "dry_run": True,
                "files": sorted(payload.files),
                "size_bytes": sum(len(item) for item in payload.files.values()),
                "warnings": payload.warnings,
            },
        )
        return
    await set_progress(job_id, 80, "storing")
    saved = await save_backup(device, payload, reason=view.payload.get("reason") or "manual", job_id=job_id)
    removed: list[str] = []
    if device.device_type == "opnsense" and maintenance_id and maintenance_role == "final":
        async with session_scope() as session:
            removed = await prune_window(session, device.id, maintenance_id)
            await session.commit()
        saved["pruned"] = removed
    message = f"stored version {saved['version']}"
    if view.payload.get("auto_baseline") and not view.payload.get("sensitive"):
        await _auto_baseline(device.id, saved["id"])
        saved["baseline"] = True
        message += " and made it the baseline"
    await finish_job(job_id, "succeeded", message, saved)
    await audit(view.created_by, "backup.completed", "backup", saved["id"], {"device": device.name, "version": saved["version"]})
    if saved.get("baseline"):
        await audit(view.created_by, "baseline.auto_approved", "backup", saved["id"], {"device": device.name, "version": saved["version"]})


async def _auto_baseline(device_id: str, backup_id: str) -> None:
    async with session_scope() as session:
        others = (await session.execute(select(Backup).where(Backup.device_id == device_id, Backup.approved.is_(True)))).scalars().all()
        for other in others:
            other.approved = False
        row = await session.get(Backup, backup_id)
        device = await session.get(Device, device_id)
        if row is None or device is None:
            return
        row.approved = True
        device.baseline_backup_id = row.id
        device.updated_at = utcnow()
        await session.commit()


async def handle_restore_plan(job_id: str) -> None:
    view = await load_job(job_id)
    device = await load_device(view.device_id or "")
    record = await load_backup_record(view.payload["backup_id"])
    if record["device_id"] != device.id:
        raise JobError("that backup belongs to a different device")
    scope = view.payload.get("scope") or default_scope(device.device_type)
    if scope not in SCOPES[device.device_type]:
        raise JobError(f"{device.device_type} has no restore scope {scope}")
    options = dict(view.payload.get("options") or {})
    files = _checked_files(record)
    await set_progress(job_id, 35, "reading the live configuration")
    secret = _secret(device)
    plan = await get_driver(device.device_type).plan_restore(device, secret, files, scope=scope, options=options)
    body = plan.to_dict()
    body["scope"] = scope
    body["backup_id"] = record["id"]
    body["device_id"] = device.id
    body["device_name"] = device.name
    body["requires_reboot_ack"] = device.device_type == "mikrotik" and scope == "binary"
    if body["executable"]:
        body["confirm_phrase"] = phrase_for(device, scope, options)
    else:
        body["confirm_phrase"] = ""
    await finish_job(job_id, "succeeded", body["summary"], body)


async def handle_restore_apply(job_id: str) -> None:
    view = await load_job(job_id)
    device = await load_device(view.device_id or "")
    record = await load_backup_record(view.payload["backup_id"])
    if record["device_id"] != device.id:
        raise JobError("that backup belongs to a different device")
    scope = view.payload["scope"]
    options = dict(view.payload.get("options") or {})
    files = _checked_files(record)
    secret = _secret(device)
    driver = get_driver(device.device_type)
    await set_progress(job_id, 15, "taking a pre-restore backup")
    snapshot = await driver.backup(device, secret, sensitive=False, dry_run=False)
    await save_backup(device, snapshot, reason="pre-restore", job_id=job_id)
    await set_progress(job_id, 45, "repeating prechecks")
    plan = await driver.plan_restore(device, secret, files, scope=scope, options=options)
    if not plan.to_dict()["executable"]:
        await finish_job(job_id, "failed", plan.summary, plan.to_dict())
        await audit(view.created_by, "restore.blocked", "device", device.id, {"summary": plan.summary})
        return
    await set_progress(job_id, 70, "applying")
    try:
        result = await driver.apply_restore(device, secret, files, scope=scope, options=options)
    except SafetyError as exc:
        await finish_job(job_id, "failed", str(exc), {"ok": False, "rolled_back": False, "safety": True})
        await audit(view.created_by, "restore.blocked", "device", device.id, {"summary": str(exc)})
        return
    status = "succeeded" if result.ok else "failed"
    await finish_job(
        job_id,
        status,
        result.message,
        {
            "ok": result.ok,
            "changed": result.changed,
            "rolled_back": result.rolled_back,
            "details": result.details,
            "backup_id": record["id"],
            "scope": scope,
        },
    )
    await audit(
        view.created_by,
        "restore.completed" if result.ok else "restore.failed",
        "device",
        device.id,
        {"backup_id": record["id"], "scope": scope, "rolled_back": result.rolled_back, "changed": result.changed},
    )


async def _baseline_files(device_id: str) -> dict[str, bytes] | None:
    async with session_scope() as session:
        device = await session.get(Device, device_id)
        if device is None or not device.baseline_backup_id:
            return None
        backup = await session.get(Backup, device.baseline_backup_id)
        if backup is None or not backup.approved:
            return None
        manifest = loads(backup.manifest_json, {})
    return load_files(manifest)


async def recompute_compliance_from_stored() -> list[dict]:
    """Re-evaluate the latest stored backup per device. Does not contact devices."""
    summaries: list[dict] = []
    async with session_scope() as session:
        devices = (await session.execute(select(Device).where(Device.deleted_at.is_(None)))).scalars().all()
        backups = (await session.execute(select(Backup).order_by(Backup.created_at.desc()))).scalars().all()
        latest: dict[str, Backup] = {}
        approved: dict[str, Backup] = {}
        for item in backups:
            latest.setdefault(item.device_id, item)
            if item.approved and item.device_id not in approved:
                approved[item.device_id] = item
        for device in devices:
            current = latest.get(device.id)
            if current is None:
                summaries.append({"device": device.name, "status": "unknown", "note": "no stored backup"})
                continue
            manifest = loads(current.manifest_json, {})
            files = load_files(manifest)
            facts = {}
            meta = manifest.get("metadata") or {}
            if isinstance(meta, dict) and meta.get("updates_pending") is not None:
                facts["updates_pending"] = meta["updates_pending"]
            baseline_files = None
            base = None
            if device.baseline_backup_id:
                base = await session.get(Backup, device.baseline_backup_id)
            if base is not None and base.approved:
                baseline_files = load_files(loads(base.manifest_json, {}))
            report = evaluate(device.device_type, files, facts, baseline_files)
            session.add(
                ComplianceResult(
                    id=new_id(),
                    device_id=device.id,
                    job_id=current.job_id,
                    status=report["status"],
                    drift=report["drift"],
                    updates_pending=report["updates_pending"],
                    findings_json=dumps(report["findings"]),
                )
            )
            summaries.append(
                {
                    "device": device.name,
                    "status": report["status"],
                    "drift": report["drift"],
                    "has_approved_baseline": baseline_files is not None,
                    "backup_id": current.id,
                    "version": current.version,
                }
            )
        await session.commit()
    from hcms import auto_triage
    await auto_triage.check_compliance_results(summaries)
    return summaries


async def collect_compliance(device: DeviceCtx, *, job_id: str | None = None) -> dict:
    """Collect current config in memory, compare to the approved baseline, and store the result only.

    This must not persist a backup version, write git history, or invoke restic.
    """
    secret = _secret(device)
    driver = get_driver(device.device_type)
    if job_id:
        await set_progress(job_id, 30, "collecting a compliance snapshot")
    payload = await driver.backup(device, secret, sensitive=False, dry_run=False)
    if job_id:
        await set_progress(job_id, 70, "comparing against the approved baseline")
    if isinstance(payload.metadata.get("apt"), dict):
        await _merge_meta(device.id, {"apt": payload.metadata["apt"]})
        device.meta["apt"] = payload.metadata["apt"]
    facts = await driver.facts(device, secret)
    report = evaluate(device.device_type, payload.files, facts, await _baseline_files(device.id))
    result_id = new_id()
    async with session_scope() as session:
        session.add(
            ComplianceResult(
                id=result_id,
                device_id=device.id,
                job_id=job_id,
                status=report["status"],
                drift=report["drift"],
                updates_pending=report["updates_pending"],
                findings_json=dumps(report["findings"]),
            )
        )
        await session.commit()
    report["result_id"] = result_id
    report["stored"] = False
    report["device_id"] = device.id
    report["device_name"] = device.name
    return report


async def handle_compliance(job_id: str) -> None:
    view = await load_job(job_id)
    device = await load_device(view.device_id or "")
    report = await collect_compliance(device, job_id=job_id)
    await finish_job(job_id, "succeeded", report["status"], report)
    await audit(view.created_by, "compliance.completed", "device", device.id, {"status": report["status"], "drift": report["drift"]})


async def _enabled_devices() -> list[DeviceCtx]:
    async with session_scope() as session:
        rows = (await session.execute(select(Device).where(Device.deleted_at.is_(None), Device.enabled.is_(True)).order_by(Device.name))).scalars().all()
        return [device_ctx(row) for row in rows]


async def _merge_meta(device_id: str, patch: dict) -> None:
    async with session_scope() as session:
        row = await session.get(Device, device_id)
        if row is None:
            return
        meta = loads(row.meta_json, {})
        meta.update(patch)
        row.meta_json = dumps(meta)
        await session.commit()


async def _write_health(device_id: str, up: bool, detail: str) -> None:
    async with session_scope() as session:
        row = await session.get(Device, device_id)
        if row is None:
            return
        meta = loads(row.meta_json, {})
        meta["health"] = {"up": up, "detail": detail, "checked_at": utcnow().isoformat()}
        row.meta_json = dumps(meta)
        await session.commit()


async def handle_health(job_id: str) -> None:
    view = await load_job(job_id)
    wanted = set(view.payload.get("device_ids") or [])
    devices = await _enabled_devices()
    if wanted:
        devices = [device for device in devices if device.id in wanted]
    results = []
    for index, device in enumerate(devices):
        await set_progress(job_id, 10 + int(80 * index / max(len(devices), 1)), f"checking {device.name}")
        try:
            secret = _secret(device)
            check = await get_driver(device.device_type).health(device, secret)
            up, detail = check.ok, check.detail
        except Exception as exc:
            up, detail = False, str(exc)
        await _write_health(device.id, up, detail)
        results.append({"device_id": device.id, "device": device.name, "device_type": device.device_type, "up": up, "detail": detail})
    up_count = sum(1 for item in results if item["up"])
    await finish_job(job_id, "succeeded", f"health: {up_count}/{len(results)} up", {"health": results})
    await audit(view.created_by, "health.completed", "job", job_id, {"up": up_count, "devices": len(results)})


async def handle_backup_all(job_id: str) -> None:
    view = await load_job(job_id)
    devices = [device for device in await _enabled_devices() if is_backup_capable(device.device_type)]
    saved = []
    for index, device in enumerate(devices):
        await set_progress(job_id, 5 + int(90 * index / max(len(devices), 1)), f"backing up {device.name}")
        try:
            secret = _secret(device)
            payload = await get_driver(device.device_type).backup(device, secret, sensitive=False, dry_run=False)
            record = await save_backup(device, payload, reason="manual", job_id=job_id)
            saved.append({"device": device.name, "ok": True, "version": record["version"], "id": record["id"]})
        except Exception as exc:
            saved.append({"device": device.name, "ok": False, "detail": str(exc)})
    failed = [item for item in saved if not item["ok"]]
    status = "failed" if failed and len(failed) == len(saved) else "succeeded"
    await finish_job(job_id, status, f"backed up {len(saved) - len(failed)} of {len(saved)}", {"backups": saved})
    await audit(view.created_by, "backup.all", "job", job_id, {"count": len(saved), "failed": len(failed)})


def step_line(step: dict, pre_ok: bool = True) -> str:
    """One progress/log line per device: 'ok (N package(s))', 'skipped: ...' or 'FAILED: reason'."""
    import re

    if step.get("skipped"):
        return step.get("reason") or "skipped"
    if not pre_ok:
        return "FAILED: pre-check"
    if not step.get("ok", False):
        return "FAILED: " + str(step.get("reason") or step.get("detail") or "no detail")[:200]
    m = re.search(r"(\d+) package\(s\)", str(step.get("output") or ""))
    return "ok" + (f" ({m.group(1)} package(s))" if m else "")


async def proxmox_last(ids: list[str]) -> list[str]:
    """Keep the chosen order, but move Proxmox hosts to the end: their reboot restarts every guest, including HCMS."""
    keyed = []
    for device_id in ids:
        try:
            device = await load_device(device_id)
            keyed.append((1 if device.device_type == "proxmox" else 0, device_id))
        except Exception:  # noqa: BLE001 - unknown ids fail later with the normal error
            keyed.append((0, device_id))
    return [device_id for _, device_id in sorted(keyed, key=lambda item: item[0])]


async def handle_upgrade_plan(job_id: str) -> None:
    view = await load_job(job_id)
    ids = await proxmox_last(list(view.payload.get("device_ids") or []))
    if not ids:
        raise JobError("no devices selected")
    steps = []
    names = []
    total = len(ids)
    for index, device_id in enumerate(ids):
        device = await load_device(device_id)
        names.append(device.name)
        secret = _secret(device)
        driver = get_driver(device.device_type)
        tag = f"[{index + 1}/{total}] {device.name}"
        await set_progress(job_id, int(100 * index / total), f"{tag}: checking")
        health = await driver.health(device, secret)
        if device.meta.get("upgrade") is False:
            # Inventory says this host is upgraded by hand (e.g. pibox): never part of an HCMS rollout.
            step = {"ok": True, "skipped": True, "reason": "skipped: marked upgrade=false, upgraded by hand"}
        elif device.device_type == "opnsense" or is_simulated(device):
            step = await driver.upgrade(device, secret, dry_run=True)
        else:
            step = await run_playbook(device, secret, check=True)
        step["device_id"] = device.id
        step["device"] = device.name
        step["device_type"] = device.device_type
        step["pre_health_ok"] = health.ok
        step["pre_health"] = health.detail
        steps.append(step)
        await set_progress(job_id, int(100 * (index + 1) / total), f"{tag}: " + step_line(step, health.ok))
    phrase = confirm_phrase("upgrade", names[0], count=len(names))
    # A device passes only when its dry-run AND its pre-check passed; one failure keeps the plan from running.
    failures = []
    for step in steps:
        if step.get("pre_health_ok") is False:
            step["ok"] = False
            step["reason"] = f"pre-check failed: {step.get('pre_health') or 'no detail'}"
        elif not step.get("ok", False):
            step["reason"] = step.get("reason") or step.get("detail") or "dry-run failed"
        if not step.get("ok", False):
            failures.append({"device": step["device"], "reason": step["reason"]})
    executable = not failures
    summary = (f"serial dry-run for {len(names)} device(s): all passed" if executable else
               f"{len(failures)} of {len(names)} failed the dry-run: "
               + "; ".join(f"{f['device']} ({f['reason'][:80]})" for f in failures[:4]))
    await finish_job(
        job_id,
        "succeeded" if executable else "failed",
        summary,
        {
            "steps": steps,
            "executable": executable,
            "confirm_phrase": phrase,
            "device_ids": ids,
            "device_names": names,
            "serial": True,
            "summary": summary,
            "failures": failures,
            "warnings": [
                "Devices are upgraded one at a time. DNS resolvers stay up because the next node waits for a health check.",
                "Domain controllers are upgraded one at a time for the same reason.",
                "A failed pre-check stops the rollout before that device is changed.",
            ],
        },
    )


async def handle_upgrade_apply(job_id: str) -> None:
    view = await load_job(job_id)
    ids = await proxmox_last(list(view.payload.get("device_ids") or []))
    results = []
    total = max(len(ids), 1)
    for index, device_id in enumerate(ids):
        device = await load_device(device_id)
        secret = _secret(device)
        driver = get_driver(device.device_type)
        tag = f"[{index + 1}/{total}] {device.name}"
        base = int(100 * index / total)
        if device.meta.get("upgrade") is False:
            results.append({"device": device.name, "device_id": device.id, "ok": True, "stage": "skipped",
                            "detail": "marked upgrade=false, upgraded by hand"})
            await set_progress(job_id, int(100 * (index + 1) / total), f"{tag}: skipped: marked upgrade=false, upgraded by hand")
            continue
        await set_progress(job_id, base, f"{tag}: pre-check")
        health = await driver.health(device, secret)
        if not health.ok:
            await set_progress(job_id, base, f"{tag}: FAILED: pre-check ({health.detail[:150]}); rollout stopped")
            results.append({"device": device.name, "device_id": device.id, "ok": False, "stage": "pre-health", "detail": health.detail})
            await finish_job(job_id, "failed", f"stopped before {device.name}", {"steps": results, "stopped": device.name})
            await audit(view.created_by, "upgrade.stopped", "device", device.id, {"stage": "pre-health"})
            return
        pre_backup = None
        if is_backup_capable(device.device_type):
            # Pre-change backup (docs/adr/0030). No backup, no upgrade: a failure stops the rollout here.
            await set_progress(job_id, base, f"{tag}: pre-upgrade backup")
            try:
                payload = await driver.backup(device, secret, sensitive=False, dry_run=False)
                payload.metadata = {**payload.metadata, "upgrade_job_id": job_id}
                pre_backup = await save_backup(device, payload, reason="pre-upgrade", job_id=job_id)
                if isinstance(payload.metadata.get("apt"), dict):
                    await _merge_meta(device.id, {"apt": payload.metadata["apt"]})
            except Exception as exc:  # noqa: BLE001 - any failure must stop before the change
                why = str(exc)[:200] or type(exc).__name__
                await set_progress(job_id, base, f"{tag}: FAILED: pre-upgrade backup ({why}); rollout stopped")
                results.append({"device": device.name, "device_id": device.id, "ok": False, "stage": "pre-backup", "detail": why})
                await finish_job(job_id, "failed", f"stopped before {device.name}: pre-upgrade backup failed", {"steps": results, "stopped": device.name})
                await audit(view.created_by, "upgrade.stopped", "device", device.id, {"stage": "pre-backup"})
                return
            await audit(view.created_by, "backup.completed", "backup", pre_backup["id"],
                        {"device": device.name, "version": pre_backup["version"], "reason": "pre-upgrade"})
        await set_progress(job_id, base + max(1, int(50 / total)), f"{tag}: upgrading")
        if device.device_type == "opnsense" or is_simulated(device):
            outcome = await driver.upgrade(device, secret, dry_run=False)
        else:
            outcome = await run_playbook(device, secret, check=False)
        post = await driver.health(device, secret)
        results.append(
            {
                "device": device.name,
                "device_id": device.id,
                "ok": bool(outcome.get("ok")) and post.ok,
                "stage": "applied",
                "detail": outcome.get("output") or outcome.get("version") or "",
                "post_health_ok": post.ok,
                "post_health": post.detail,
                "pre_backup_id": pre_backup["id"] if pre_backup else None,
                "pre_backup_version": pre_backup["version"] if pre_backup else None,
            }
        )
        if not outcome.get("ok") or not post.ok:
            why = (outcome.get("reason") or "upgrade failed") if not outcome.get("ok") else f"post-check failed ({post.detail[:150]})"
            await set_progress(job_id, int(100 * (index + 1) / total), f"{tag}: FAILED: {why}; rollout stopped")
            await finish_job(job_id, "failed", f"stopped at {device.name}: {why}"[:480], {"steps": results, "stopped": device.name})
            await audit(view.created_by, "upgrade.stopped", "device", device.id, {"stage": "post-health"})
            return
        await set_progress(job_id, int(100 * (index + 1) / total), f"{tag}: " + step_line(outcome) + ", post-check ok")
    done = [r for r in results if r.get("stage") != "skipped"]
    await finish_job(job_id, "succeeded", f"upgraded {len(done)} device(s)"
                     + (f", skipped {len(results) - len(done)}" if len(done) < len(results) else ""),
                     {"steps": results, "stopped": None})
    await audit(view.created_by, "upgrade.completed", "job", job_id, {"devices": len(results)})


async def handle_offnode(job_id: str) -> None:
    view = await load_job(job_id)
    settings = get_settings()
    target = str(view.payload.get("target") or settings.offnode_target or "")
    password = str(view.payload.get("password_file") or settings.offnode_password_file or "")
    if not target or not password:
        raise JobError("set HCMS_OFFNODE_TARGET and HCMS_OFFNODE_PASSWORD_FILE before copying to pibox")
    store = Path(settings.data_dir) / "store"
    await set_progress(job_id, 30, "restic backup to pibox")
    try:
        result = copy_store(
            store,
            target,
            Path(password),
            keep_daily=settings.offnode_keep_daily,
            keep_weekly=settings.offnode_keep_weekly,
            keep_monthly=settings.offnode_keep_monthly,
        )
    except OffnodeError as exc:
        await finish_job(job_id, "failed", str(exc), {"verified": False, "tool": "restic"})
        await audit(view.created_by, "offnode.failed", "store", "pibox", {"detail": str(exc)})
        return
    await finish_job(job_id, "succeeded", f"encrypted restic copy verified ({result['target_kind']})", result)
    await audit(view.created_by, "offnode.completed", "store", "pibox", {"target_kind": result["target_kind"]})


async def handle_restore_test(job_id: str) -> None:
    view = await load_job(job_id)
    devices = [device for device in await _enabled_devices() if device.device_type in {"unbound", "technitium"}]
    results = []
    for device in devices:
        async with session_scope() as session:
            backup = await session.scalar(
                select(Backup).where(Backup.device_id == device.id).order_by(Backup.created_at.desc()).limit(1)
            )
            manifest = loads(backup.manifest_json, {}) if backup else None
            backup_id = backup.id if backup else ""
        if manifest is None:
            outcome = {"ok": False, "detail": "no backup to restore", "device": device.name, "device_type": device.device_type}
        else:
            try:
                outcome = probe(device.device_type, load_files(manifest))
            except Exception as exc:
                outcome = {"ok": False, "detail": str(exc)}
            outcome["device"] = device.name
            outcome["device_type"] = device.device_type
            outcome["backup_id"] = backup_id
        await _merge_meta(
            device.id,
            {"restore_test": {"ok": bool(outcome.get("ok")), "detail": outcome.get("detail", ""), "checked_at": utcnow().isoformat()}},
        )
        results.append(outcome)
    failed = [item for item in results if not item.get("ok")]
    status = "failed" if failed else "succeeded"
    message = "restore test passed" if not failed else f"restore test failed for {failed[0]['device']}"
    await finish_job(job_id, status, message, {"results": results})
    await audit(view.created_by, "restore_test.completed", "job", job_id, {"failed": len(failed), "devices": len(results)})


HANDLERS = {
    "backup": handle_backup,
    "restore_plan": handle_restore_plan,
    "restore_apply": handle_restore_apply,
    "compliance": handle_compliance,
    "upgrade_plan": handle_upgrade_plan,
    "upgrade_apply": handle_upgrade_apply,
    "health": handle_health,
    "backup_all": handle_backup_all,
    "offnode": handle_offnode,
    "restore_test": handle_restore_test,
}


def validate_plan_fresh(created_at, ttl_minutes: int) -> None:
    age = utcnow() - aware(created_at)
    if age.total_seconds() > ttl_minutes * 60:
        raise JobError("dry-run expired; run it again")
