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
