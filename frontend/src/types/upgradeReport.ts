/** 5.60.0: the plain-language upgrade report, as GET /api/upgrade/report?format=view returns it.
 * One record per run (report.jsonl) and one rendering of it (report.txt); the server sends both plus the renderer's own summary,
 * so this page words nothing about the run itself. Absent for runs from before the report existed. */
export type ReportEventName = 'run.started' | 'step.started' | 'step.finished' | 'check' | 'evidence' | 'app_error' | 'decision' | 'final_state' | 'truncated'

export interface ReportEvent {
  t: string | null
  seq?: number | null
  run?: string | null
  event: ReportEventName | string
  step: string | null
  ok: boolean | null
  seconds: number | null
  /** A short typed bag; every string in it was redacted by the updater. */
  facts: Record<string, unknown>
  /** The plain sentence for this event. */
  text: string | null
}

export interface ReportSummary {
  result: string | null
  code: string
  service: string
  archive: string
  next: string
  reference: string
  why?: string
}

export interface UpgradeReportView {
  run: string
  /** The rendered report (report.txt), or rendered from the record when the file is missing. */
  text: string | null
  events: ReportEvent[]
  summary: ReportSummary | null
}

export type ReportFormat = 'text' | 'json'
