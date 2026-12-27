import { GROUP_META, GROUP_ORDER, groupFindings } from '../lib/classification'
import type { Finding } from '../types/api'
import { EmptyState } from './EmptyState'
import { FindingCard } from './FindingCard'

/** Never mixes heuristic recommendations / potential weaknesses with confirmed defects. */
export function FindingGroups({ findings, emptyText }: { findings: Finding[]; emptyText: string }) {
  if (findings.length === 0) return <EmptyState title="No findings">{emptyText}</EmptyState>
  const groups = groupFindings(findings)
  return (
    <div className="stack" data-testid="finding-groups">
      {GROUP_ORDER.filter((k) => groups[k].length > 0).map((k) => (
        <section key={k} data-testid={`group-${k}`} aria-labelledby={`grp-${k}`}>
          <h3 id={`grp-${k}`} style={{ marginBottom: 0 }}>
            {GROUP_META[k].title} ({groups[k].length})
          </h3>
          <p className="muted small">{GROUP_META[k].note}</p>
          <div className="stack">
            {groups[k].map((f) => (
              <FindingCard key={f.id} finding={f} group={k} />
            ))}
          </div>
        </section>
      ))}
    </div>
  )
}
