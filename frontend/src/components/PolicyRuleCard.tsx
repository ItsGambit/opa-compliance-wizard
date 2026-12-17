import { describePrivilegeRaw } from '../utils/accessResources'
import { useId, useState } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
import type { PolicyRule, ServerSetRef } from '../types'
import { rowQualifier } from '../utils/accessResources'
import { describeCondition } from '../utils/policy'
import { ownerTextOf } from '../utils/accessResources'
import { othersText, ruleCounts, ruleDisplayRows, setServerNames, setIds } from '../utils/ruleResources'
import { Chip } from './explorer/DetailBlocks'

const PAGE = 500

/** A label rule's servers as one chip that opens to their names, 500 at a time (display only: counts and exports hold every server). */
function ServerSetChip({ set, others }: { set: ServerSetRef; others: string }) {
  const [open, setOpen] = useState(false)
  const listId = useId()
  const [shown, setShown] = useState(PAGE)
  const count = setIds(set.set_id).length
  const names = open ? setServerNames(set.set_id) : []
  const label = `${count} server${count === 1 ? '' : 's'} by label, across the team`
  return (
    <span className="flex flex-col items-start gap-1">
      <span className="flex flex-wrap items-center gap-x-2">
        <button type="button" className="xp-linkbtn inline-flex min-h-9 items-center gap-1" aria-expanded={open} aria-controls={listId} onClick={() => setOpen(o => !o)}>
          {label} {open ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
        </button>
        {others && <span className="text-xs text-text-faint">{others}</span>}
      </span>
      {open && (
        <span id={listId} className="flex flex-wrap gap-1.5">
          {names.slice(0, shown).map((n, i) => <Tag key={`${n}-${i}`}>{n}</Tag>)}
          {names.length > shown && <button type="button" className="xp-linkbtn inline-flex min-h-9 items-center" onClick={() => setShown(v => v + PAGE)}>Show {Math.min(PAGE, names.length - shown)} more</button>}
        </span>
      )}
    </span>
  )
}

interface Props {
  rule: PolicyRule
  /** Shown when this card appears outside its own policy's detail view
   * (e.g. listing rules from several policies together) so it is clear
   * which policy granted it. */
  policyName?: string
}

/** The one tag style of the Access Explorer (shared with the new views). */
export const Tag = Chip

export function PolicyRuleCard({ rule, policyName }: Props) {
  const counts = ruleCounts(rule)
  return (
    <div className="card p-3 flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-sm font-medium text-text">{rule.name}</span>
          <Tag>{rule.resource_type_label}</Tag>
        </div>
        {policyName && <span className="text-xs text-text-faint">via {policyName}</span>}
      </div>

      <div className="flex flex-col gap-1">
        <span className="section-label">Applies to</span>
        <div className="flex flex-wrap gap-1.5">
          {ruleDisplayRows(rule).map((res, i) =>
            res.kind === 'server_set' ? <ServerSetChip key={i} set={res} others={othersText(counts.notNamed, counts.standing)} /> : res.kind === 'resolved' ? (
              <Tag key={i}>
                {res.name}
                {rowQualifier(res) ? ` · ${rowQualifier(res)}` : ''}
                {res.project_name
                  ? ` — ${res.project_name}`
                  // relationship_assignment resolutions (see
                  // create_secret_folders.py's
                  // _resolve_relationship_assignment_resources) are
                  // team-wide grants with no project by design -- "(project
                  // unknown)" would wrongly imply a data gap here.
                  : res.resource_kind.startsWith('relationship_assignment:')
                    ? ''
                    : ' (project unknown)'}
                {ownerTextOf(res) && res.account_type === 'INDIVIDUAL' && <span className="text-text-faint"> · {ownerTextOf(res)}</span>}
                {res.relationship_name && res.assignment_name && (
                  <span className="text-text-faint"> · via {res.relationship_name} → {res.assignment_name}</span>
                )}
              </Tag>
            ) : res.kind === 'standing_name' ? (
              <span key={i} className="text-xs text-text-faint">{res.name}: {res.note}</span>
            ) : (
              <span key={i} className="text-xs text-text-faint">
                Not named: {res.heading}. Not listed: {res.reason.text}
              </span>
            )
          )}
          {rule.empty && <span className="text-xs text-text-faint">Matches nothing in the latest scan: {rule.empty.text}.</span>}
        </div>
      </div>

      {rule.privileges.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="section-label">Privileges</span>
          <div className="flex flex-wrap gap-1.5">
            {rule.privileges.map((p, i) => (
              <Tag key={i}>
                {describePrivilegeRaw(p)}
              </Tag>
            ))}
          </div>
        </div>
      )}

      {rule.conditions.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="section-label">Conditions</span>
          <div className="flex flex-wrap gap-1.5">
            {rule.conditions.map((c, i) => (
              <Tag key={i}>{describeCondition(c)}</Tag>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
