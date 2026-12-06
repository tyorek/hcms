import type { ReactNode } from "react"

export function Pill({ status }: { status: string }) {
  const kind =
    status === "compliant" || status === "succeeded" || status === "ok" || status === "up" || status === "ready"
      ? "ok"
      : status === "drift" || status === "findings" || status === "running" || status === "queued" || status === "needs setup"
        ? "warn"
        : status === "failed" || status === "error" || status === "down"
          ? "bad"
          : "info"
  return <span className={`pill ${kind}`}>{status}</span>
}

export function DiffView({ diff }: { diff: string }) {
  if (!diff) return <p className="muted">No textual changes.</p>
  return (
    <pre className="diff">
      {diff.split("\n").map((line, index) => {
        const kind =
          line.startsWith("+") && !line.startsWith("+++")
            ? "add"
            : line.startsWith("-") && !line.startsWith("---")
              ? "del"
              : line.startsWith("@@")
                ? "hunk"
                : ""
        return (
          <div key={`${index}-${line.slice(0, 12)}`} className={kind}>
            {line || " "}
          </div>
        )
      })}
    </pre>
  )
}

export function Banner({ kind, children }: { kind?: "warn" | "bad" | "ok"; children: ReactNode }) {
  return <div className={`banner ${kind ?? ""}`}>{children}</div>
}

export function Empty({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="card">
      <h2>{title}</h2>
      <p className="muted">{children}</p>
    </div>
  )
}
