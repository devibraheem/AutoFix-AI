import { useState } from 'react'
import { agentLabel, blockedReason, deselectAgent, selectAgent, transitiveRequires } from '../lib/agents'
import type { AgentCapability, Platform } from '../types/api'

export function AgentSelector({
  agents,
  selected,
  onChange,
  platform,
}: {
  agents: AgentCapability[]
  selected: string[]
  onChange: (next: string[]) => void
  platform: Platform
}) {
  const [note, setNote] = useState<string | null>(null)
  const visible = agents.filter((a) => a.platforms.includes(platform))

  const toggle = (id: string, checked: boolean) => {
    if (checked) {
      const r = selectAgent(agents, selected, id, platform)
      onChange(r.selected)
      setNote(r.added.length ? `${agentLabel(id)} requires ${r.added.map((a) => agentLabel(a)).join(', ')}, which ${r.added.length > 1 ? 'were' : 'was'} selected automatically.` : null)
    } else {
      const r = deselectAgent(agents, selected, id)
      onChange(r.selected)
      setNote(r.removed.length ? `${r.removed.map((a) => agentLabel(a)).join(', ')} depend${r.removed.length > 1 ? '' : 's'} on ${agentLabel(id)} and ${r.removed.length > 1 ? 'were' : 'was'} deselected.` : null)
    }
  }

  return (
    <fieldset data-testid="agent-selector">
      <legend>Select assessment modules</legend>
      <ul className="agent-list">
        {visible.map((a) => {
          const reason = blockedReason(agents, a.id, platform)
          const checked = selected.includes(a.id)
          const reqs = transitiveRequires(agents, a.id)
          return (
            <li key={a.id} className={`agent-item ${checked ? 'checked' : ''} ${reason ? 'disabled' : ''}`}>
              <input
                id={`agent-${a.id}`}
                type="checkbox"
                data-testid={`agent-${a.id}`}
                checked={checked}
                disabled={Boolean(reason)}
                aria-describedby={`agent-desc-${a.id}`}
                onChange={(e) => toggle(a.id, e.target.checked)}
              />
              <label htmlFor={`agent-${a.id}`} style={{ flex: 1, cursor: reason ? 'not-allowed' : 'pointer' }}>
                <span className="name">
                  {agentLabel(a.id, a.name)} {checked && <span className="checkmark" aria-hidden="true">✓</span>}
                </span>
                <span id={`agent-desc-${a.id}`} className="muted small" style={{ display: 'block' }}>
                  {a.description}
                  {reqs.length > 0 && <> Requires: {reqs.map((r) => agentLabel(r)).join(', ')}.</>}
                </span>
                {reason && (
                  <span className="small" style={{ display: 'block', color: 'var(--warn-fg)', fontWeight: 600 }} data-testid={`agent-reason-${a.id}`}>
                    Unavailable: {reason}
                  </span>
                )}
              </label>
            </li>
          )
        })}
      </ul>
      <p className="small" style={{ marginTop: 12, marginBottom: 0 }} data-testid="agent-count" aria-live="polite">
        <strong>{selected.length}</strong> module{selected.length === 1 ? '' : 's'} selected
      </p>
      {note && (
        <div className="alert info small" role="status" data-testid="agent-note" style={{ marginTop: 8 }}>
          {note}
        </div>
      )}
      <p className="muted small" style={{ marginBottom: 0 }}>
        Dependency rules come from the server: selecting a module also selects what it requires, and deselecting a required module deselects the modules that depend on it.
      </p>
    </fieldset>
  )
}
