export interface ShellContext {
  me: Me
  setError: (value: string) => void
}

export interface Me {
  id: string
  username: string
  role: string
  auth_source: string
  mode: string
}

export interface Device {
  id: string
  name: string
  device_type: string
  address: string
  port: number
  secret_ref: string
  enabled: boolean
  schedule_cron: string | null
  schedule_enabled: boolean
  baseline_backup_id: string | null
  metadata: Record<string, unknown>
  last_backup_at: string | null
  compliance_status: string
  active_job_id: string | null
  todo: string[]
  setup_status: "ready" | "needs_setup"
  backup_capable: boolean
  health: { up: boolean; detail: string; checked_at?: string } | null
  expiry: { name: string; kind: string; not_after: string; days: number; bucket: string | null } | null
  restore_test: { ok: boolean; detail: string; checked_at?: string } | null
  apt?: AptStatus | null
}

export interface AptStatus {
  held: string[]
  kept_back: string[]
  upgradable: number | null
  not_upgraded?: number
  reboot_required: boolean | null
  reboot_pkgs: string[]
  needrestart: { kernel_pending?: boolean; kernel_running?: string; kernel_expected?: string; services?: string[] } | null
}

export interface TriageFile {
  path: string
  change: string
  category: "volatile" | "config" | "security" | "unclassified"
  note?: string
  counts?: Record<string, number>
  examples?: Record<string, string[]>
}

export interface TriageReport {
  verdict: "agent_approvable" | "needs_admin"
  reason: string
  counts: Record<string, number>
  files: TriageFile[]
  triage_hash: string
  version: number
  baseline_version: number | null
  device_name?: string
  backup_id?: string
}

export interface BackupIntegrityReport {
  device: string
  backup_id: string
  taken_at: string
  stored_sha256: string
  computed_sha256: string
  hash_ok: boolean
  archive_readable: boolean
  files_expected: number
  files_found: number
  missing: string[]
  unexpected: string[]
  ok: boolean
  notes: string[]
}

export interface UiConfig {
  isaac_button: boolean
  ana_button?: boolean
}

export interface IsaacFile {
  path: string
  category: string
  change?: string
  note?: string
  examples?: Record<string, string[]>
}

export interface IsaacReport {
  verdict: string
  version_verdict?: string
  narrative?: string
  device: string
  backup_id: string
  time: string
  evidence: string[]
  reasons: string[]
  summary: string[]
  by: string
  integrity: {
    ok?: boolean
    hash_ok?: boolean
    archive_readable?: boolean
    files_expected?: number
    files_found?: number
    missing?: string[]
    unexpected?: string[]
    notes?: string[]
    unavailable?: string
  }
  triage: {
    verdict: string
    reason: string
    hash: string
    counts: Record<string, number>
    security: IsaacFile[]
    security_total: number
    other: IsaacFile[]
    other_total: number
  } | null
  approval: { status: string; approved: boolean; text: string; by: string; triage_hash: string; override: boolean }
}

export interface IsaacRun {
  status: "none" | "running" | "done" | "error"
  id?: string
  device_id?: string
  device?: string
  backup_id?: string
  version?: number
  by?: string
  started_at?: string
  finished_at?: string | null
  report?: IsaacReport | null
  error?: string | null
}

export interface AnaReport {
  query?: string
  host?: string
  hours?: number
  report: string
  pack_chars?: number
  pack_seconds?: number
  llm_seconds?: number
  seconds?: number
  finish_reason?: string | null
  allowlisted_hints?: string[]
}

export interface AnaRun {
  status: "none" | "running" | "done" | "error"
  id?: string
  device_id?: string
  device?: string
  hours?: number
  by?: string
  started_at?: string
  finished_at?: string | null
  report?: AnaReport | null
  error?: string | null
}

export interface PostureAlert {
  kind: string
  device?: string
  detail: string
  bucket?: string
}

export interface Posture {
  offnode: { configured: boolean; ok: boolean | null; detail: string; cron: string; target_kind: string }
  restore_test: { ok: boolean | null; detail: string; cron: string }
  alerts: PostureAlert[]
  stale_hours: number
}

export interface BackupFile {
  path: string
  size: number
  sha256: string
  binary: boolean
  secret: boolean
}

export interface Backup {
  id: string
  device_id: string
  version: number
  created_at: string
  content_hash: string
  size_bytes: number
  sensitive: boolean
  reason: string
  approved: boolean
  warnings: string[]
  metadata: Record<string, unknown>
  files: BackupFile[]
}

export interface Job {
  id: string
  kind: string
  device_id: string | null
  status: string
  progress: number
  message: string
  dry_run: boolean
  result: Record<string, unknown>
  created_by: string
  created_at: string
  finished_at: string | null
}

export interface Finding {
  check_id: string
  severity: string
  title: string
  detail: string
  passed: boolean
}

export interface ComplianceRow {
  id: string
  device_id: string
  device_name: string
  device_type: string
  status: string
  drift: boolean
  updates_pending: number | null
  findings: Finding[]
  created_at: string
}

export interface AuditRow {
  id: number
  created_at: string
  actor: string
  action: string
  target_type: string
  target_id: string
  detail: Record<string, unknown>
  source_ip: string
}

export interface LogRow {
  id: number
  job_id?: string
  level: string
  message: string
  created_at: string
}

export interface Check {
  name: string
  ok: boolean
  detail: string
  blocking: boolean
}

export interface DiffEntry {
  path: string
  binary: boolean
  secret: boolean
  diff: string
}
