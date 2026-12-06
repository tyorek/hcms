# Guided AD restore

HCMS automates Group Policy restore only. System state and authoritative restore stay on the console because they need Directory Services Restore Mode and a judgement call. This note folds in the independently written `RESTORE-AD.md`. Real host names from that copy were not brought across.

## Before anything

1. Confirm the other domain controller is healthy: `repadmin /replsummary` and `dcdiag /q`.
2. If only objects were deleted, try the AD Recycle Bin first (`Get-ADObject -IncludeDeletedObjects` then `Restore-ADObject`).
3. If one domain controller is broken and the other is healthy, rebuilding the broken one and letting it replicate is usually safer than a system state restore.
4. Snapshot both domain controllers together, or neither. Rolling one snapshot back alone forks the directory.

## What HCMS will do

- `scripts/powershell/Backup-DC.ps1` collects GPO backups, a GPO XML report, primary DNS zone exports, an LDIF of OUs, groups, users and computers with no passwords, and domain facts. It starts `wbadmin` only when you pass `-SystemStateTarget`. The system state image stays on that target. HCMS does not copy it off the domain controller by default.
- `scripts/powershell/Restore-GPO.ps1` lists GPOs in a backup. It restores only the names you pass, and only with `-Apply`. An empty name list is the dry run.
- The in-app system-state action writes a runbook and does not execute it. The script does not call `ntdsutil`.

## System state, by hand

1. Boot into Directory Services Restore Mode: `bcdedit /set safeboot dsrepair`, reboot, and sign in as the local administrator with the DSRM password.
2. `wbadmin get versions -backupTarget:<target>`
3. `wbadmin start systemstaterecovery -version:<version> -backupTarget:<target>`
4. Non-authoritative, which is the usual case: `bcdedit /deletevalue safeboot`, reboot, and let the surviving domain controller replicate.
5. Authoritative for specific objects only: before that reboot, `ntdsutil "activate instance ntds" "authoritative restore" "restore subtree <DN>" q q`. Do this only when the object is gone from every domain controller, or you will overwrite newer data.
6. If this domain controller hosts the certificate authority, confirm the CA key separately. HCMS does not export it.
7. Run a compliance scan and take a new backup after replication is healthy.

## Objects from the LDIF

The LDIF in a backup is a reference copy. It has no passwords. Recreate one OU or group from an edited single-object file. Do not import the whole file.
