# Let the agents approve benign baselines through a scoped token, only after a server-side diff triage

* Status: accepted
* Deciders: the admin (asked for it on 2026-12-14 after Tim's review), written by Grok
* Date: 2026-12-14

## Context and Problem Statement

After 0025 a compliance scan never stores a backup, so a host stays "drift" until an admin approves a newer backup as its baseline. Most of those diffs are noise (timestamps, serials, regenerated archives) or ordinary config edits, and the admin's assistants (Grok, Dani and Tim) had no way to clear them without an admin login. Auto-baseline (BackupIn.auto_baseline) approves with no triage at all. Tim's review on 2026-12-14 asked for a non-admin path that still keeps security-relevant changes in front of a human.

## Decision

* **Agent tokens.** New table `agent_tokens` (id, unique name, SHA-256 of the token, scopes, created_by, created/expires/last-used/revoked times). A token looks like `hcmsa_<id>_<secret>` and is shown once. It authenticates as a transient principal `agent:<name>` with role `agent`, which ranks below viewer, so every existing endpoint (all gated by `require(role)`) refuses it. Users can never hold the agent role. Scopes: `baseline:triage`, `baseline:approve` (default), and `baseline:override` (only when asked for). Tokens are created and revoked by an admin through `POST/GET/DELETE /api/agent-tokens` or on CT 120 with `runuser -u hcms -- hcms agent-token create|list|revoke`. Only the hash is stored, and `redact.py` masks the token pattern in logs.
* **Triage** (`hcms/triage.py`, pure function). Every changed file is put into one category:
  * `volatile`: collection metadata, regenerated binary archives (`system.backup`, `backup.zip`), files equal after the 0025 normalisation, comment/blank lines, and removed/added lines that pair up once dates, times, epochs and serial/revision counters are masked.
  * `config`: an ordinary text change that is none of the others.
  * `security`: secret material (content never shown), or a change in a security path (accounts, sudoers, SSH, PAM, certs/keys, firewall/nftables/iptables, hosts.allow, audit/AppArmor/SELinux, cron, systemd units, docker, Wazuh, Proxmox users/ACLs/firewall, GPOs) or a line or section naming users, keys, passwords, firewall, ACL, certificates or services.
  * `unclassified`: binary changes outside security paths, or more than 4000 changed lines.
  The verdict is `agent_approvable` only when every file is volatile or config. A device with no approved baseline is always `needs_admin`.
* **Endpoints.** `GET /api/baselines/pending` and `GET /api/backups/{id}/triage` (agent `baseline:triage`, or viewer). `POST /api/backups/{id}/baseline/triage-approve` with `{reason (10+ chars), override, expected_triage_hash}` (agent `baseline:approve`, or admin). The server recomputes the triage. It refuses sensitive backups, backups not newer than the current baseline, and a stale `expected_triage_hash`. An approvable diff is approved exactly as the admin path does it (one approved backup per device, `device.baseline_backup_id`) and audited as `baseline.triage_approved`. A blocked diff returns 409 and is audited as `baseline.triage_refused`, unless `override` is set and the token holds `baseline:override` (or the caller is an admin); that is audited as `baseline.override_approved`. Every audit entry carries the device, versions, reason, token name and an audit-safe triage summary (paths and categories, never line content).
* Unchanged: `POST /api/backups/{id}/baseline` stays admin-only, and auto-baseline behaves as before and stays off unless a device already had it.
* The Backups page gets a "Triage vs baseline" panel.

## Consequences

* Drift from noise and routine config can be cleared by an agent with a written reason; anything touching access, keys, firewall or services still needs the admin, or a deliberate, separately audited override.
* A leaked token can only read triage and approve benign baselines; it cannot read backups, devices, users or the audit log, run jobs, or restore. Revoking is one call.
* Triage is heuristic. Unknown changes fall to `unclassified` (blocking) rather than `config`.
* Tests: `tests/test_agent_baseline.py`.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-14 from this ADR.

- SR-080 (Active): Approve an HCMS baseline only with your own agent token through `POST /api/backups/{id}/baseline/triage-approve`, after reading `GET /api/backups/{id}/triage`. Pass its `triage_hash` and a specific reason. Never use an admin login, session cookie or another agent's token to approve a baseline.
- SR-081 (Active): When triage says `needs_admin` (security or unclassified changes, or a first baseline), leave the baseline pending and tell the admin the files and categories. Use `override` only with a token that has `baseline:override` and only after the admin has approved that specific change; cite his approval in the reason.
- SR-082 (Active): Keep HCMS agent tokens only in your own secret store. Never put them in Nextcloud, the workspace, chat, git or logs. Don't ask for more scopes than triage/approve, and don't turn auto-baseline on for a device without the admin's say-so. If a token leaks, an admin revokes it and issues a new one.
