// Title, group and subtitle per route, moved out of App.tsx's inline JSX (5.56.0). The copy is unchanged apart from sentence case.

export interface PageMeta { group: string; title: string; subtitle: string }

export interface PageMetaInput {
  tab: string
  reportsSubTab: string
  /** The Updates page may replace its subtitle for a state (progress, starting). */
  updatesSubtitle?: string | null
}

const REPORT_META: Record<string, Omit<PageMeta, 'group'>> = {
  browse: { title: 'Compliance Reports', subtitle: 'Records from Okta and OPA history, with proposed SOC 2, ISO/IEC 27001:2022 and SOX ITGC groupings.' },
  groupings: { title: 'Framework groupings', subtitle: 'Reports grouped under a framework, with the rows each holds for the period. Proposed by this project, not reviewed by an auditor.' },
  secrets_access: { title: 'Secrets Access Dashboard', subtitle: 'See who created, updated, retrieved, or deleted each secret and folder in a resource group/project.' },
  service_accounts: { title: 'Service Accounts Dashboard', subtitle: 'Every SaaS app and Okta service account across the tenant, including ones since deleted, with who created, assigned, revealed, checked out or rotated it, and when.' },
  okta_admins: { title: 'Okta Admins', subtitle: 'Who holds an administrator role in Okta, as of any date there is a snapshot for, and which of them also hold an OPA admin role.' },
  change_history: { title: 'Change history', subtitle: "How Okta policies and apps changed, worked out from OCW's sealed daily reads. Each change says between which two reads it was seen; it does not say who changed which field." },
  ad_changes: { title: 'Active Directory account changes', subtitle: "Active Directory accounts that OPA dropped, re-created or un-matched. Okta logs none of this, so it is derived from OPA's own account list, recorded at each refresh." },
  okta_apps: { title: 'Okta apps and policies', subtitle: 'Every Okta app and policy (global session, app sign-in, account management, MFA and more), and how they link to groups, users and devices, as of any date there is a snapshot for.' },
  cross_checks: { title: 'Cross-checks', subtitle: 'Questions only a tool that sees both Okta and OPA can answer. Candidates for review, not findings.' },
  evidence_package: { title: 'Evidence package', subtitle: 'A zip of the archived events of an audit period, grouped under a proposed SOC 2, ISO/IEC 27001:2022 or SOX ITGC mapping, with the data an auditor needs to check it offline.' },
}

export function pageMeta({ tab, reportsSubTab, updatesSubtitle }: PageMetaInput): PageMeta {
  switch (tab) {
    case 'overview':
      return { group: 'Monitor', title: 'Overview', subtitle: 'Okta and OPA privileged access in one place: who can change the gate, who can open the vault, who holds both, and whether the evidence behind it is complete. Counts of people open the list behind them. Home page for administrators and archive viewers; other users land on Compliance Reports.' }
    case 'reports': {
      const m = REPORT_META[reportsSubTab] ?? REPORT_META.browse
      return { group: 'Evidence', ...m }
    }
    case 'access':
      return { group: 'Evidence', title: 'Access Explorer', subtitle: 'Who can reach what in OPA, and how they come to have it.' }
    case 'builder':
      return { group: 'Build', title: 'Folder Builder', subtitle: 'Pick or create a resource group and project, build the folder tree, then preview and create.' }
    case 'audit_log':
      return { group: 'Monitor', title: 'Audit Log', subtitle: 'Every write action across every environment and user. Admin-only, for compliance visibility.' }
    case 'logs':
      return { group: 'Monitor', title: 'Logs', subtitle: 'What the server wrote about itself: requests, jobs, errors and restarts. Administrators only.' }
    case 'activity':
      return { group: 'Monitor', title: 'Activity', subtitle: "What the server did and when, in plain sentences. It is not evidence: who did what is in the Audit Log. Administrators only." }
    case 'health':
      return { group: 'Admin', title: 'System health', subtitle: 'Whether the server is working and whether it is heading for trouble. Administrators only.' }
    case 'updates':
      return { group: 'Admin', title: 'Updates', subtitle: updatesSubtitle ?? 'Check for signed releases, upgrade now or on a schedule, and see every upgrade step in the audit log. Admin-only.' }
    case 'update_keys':
      return { group: 'Admin', title: 'Release signing keys', subtitle: 'The keys this install trusts for release signatures. A primary signs releases; the offline standby can only sign a revocation that replaces a primary. A primary can never change the standby or undo a revocation.' }
    case 'settings':
      return { group: 'Admin', title: 'Settings', subtitle: '' }
    default:
      return { group: '', title: '', subtitle: '' }
  }
}
