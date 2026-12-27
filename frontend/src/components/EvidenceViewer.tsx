import { useState } from 'react'
import { api, errorMessage } from '../lib/api'
import type { EvidenceRef } from '../types/api'

type View =
  | { status: 'loading' }
  | { status: 'error'; message: string }
  | { status: 'image' | 'video' | 'link'; url: string }
  | { status: 'text'; text: string; url: string; truncated: boolean }

const MAX_CHARS = 200_000

function prettify(text: string, contentType: string | null): string {
  if ((contentType ?? '').includes('json') || /^\s*[[{]/.test(text)) {
    try {
      return JSON.stringify(JSON.parse(text), null, 2)
    } catch {
      return text
    }
  }
  return text
}

function EvidenceItem({ ev }: { ev: EvidenceRef }) {
  const [view, setView] = useState<View | null>(null)

  const open = async () => {
    setView({ status: 'loading' })
    try {
      // Signed URLs are short-lived: always fetch right before display.
      const signed = await api.getEvidenceUrl(ev.id)
      const ct = signed.content_type ?? ''
      if (ct.startsWith('image/') || ev.kind === 'screenshot') return setView({ status: 'image', url: signed.url })
      if (ct.startsWith('video/') || ev.kind === 'video') return setView({ status: 'video', url: signed.url })
      if (ev.kind === 'report' && ct.includes('pdf')) return setView({ status: 'link', url: signed.url })
      const res = await fetch(signed.url)
      if (!res.ok) throw new Error(`Evidence download failed (${res.status})`)
      const raw = await res.text()
      const pretty = prettify(raw, signed.content_type)
      setView({ status: 'text', text: pretty.slice(0, MAX_CHARS), url: signed.url, truncated: pretty.length > MAX_CHARS })
    } catch (e) {
      setView({ status: 'error', message: errorMessage(e) })
    }
  }

  return (
    <li data-testid={`evidence-${ev.id}`} className="stack" style={{ gap: 8 }}>
      <div className="row">
        <span className="badge neutral">{ev.kind}</span>
        <button type="button" className="btn small" onClick={open} data-testid={`evidence-open-${ev.id}`} aria-label={`View ${ev.kind} evidence`}>
          {view ? 'Reload' : 'View'}
        </button>
        {view?.status === 'loading' && <span className="muted small">Loading…</span>}
      </div>
      {view?.status === 'error' && (
        <div className="alert bad" role="alert">
          {view.message}
        </div>
      )}
      {view?.status === 'image' && <img src={view.url} alt={`${ev.kind} evidence`} style={{ maxWidth: '100%', border: '1px solid var(--border)', borderRadius: 8 }} data-testid="evidence-image" />}
      {view?.status === 'video' && <video src={view.url} controls style={{ maxWidth: '100%' }} data-testid="evidence-video" />}
      {view?.status === 'link' && (
        <a href={view.url} target="_blank" rel="noreferrer">
          Open report
        </a>
      )}
      {view?.status === 'text' && (
        <>
          <pre className="scroll" tabIndex={0} data-testid="evidence-text" aria-label={`${ev.kind} evidence content`}>
            {view.text || '(empty)'}
          </pre>
          {view.truncated && <p className="muted small">Display truncated to the first {MAX_CHARS.toLocaleString()} characters.</p>}
        </>
      )}
    </li>
  )
}

export function EvidenceViewer({ evidence }: { evidence: EvidenceRef[] }) {
  if (!evidence?.length) return <p className="muted small">No evidence attached.</p>
  return (
    <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }} aria-label="Evidence">
      {evidence.map((e) => (
        <EvidenceItem key={e.id} ev={e} />
      ))}
    </ul>
  )
}
