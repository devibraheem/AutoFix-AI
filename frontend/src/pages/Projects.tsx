import { androidEnabled } from '../lib/features'
import { useState, type FormEvent } from 'react'
import { Async } from '../components/Async'
import { Badge } from '../components/Badge'
import { Card } from '../components/Card'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { EmptyState } from '../components/EmptyState'
import { SkeletonBlock } from '../components/Skeleton'
import { api, errorMessage } from '../lib/api'
import { fmtDate } from '../lib/format'
import { useAsync } from '../lib/hooks'
import type { AuthorizationTarget, Platform, Project } from '../types/api'
import { ErrorState } from '../components/ErrorState'

function AuthorizationsPanel({ project }: { project: Project }) {
  const list = useAsync(() => api.listAuthorizations(project.id), [project.id])
  const [type, setType] = useState<AuthorizationTarget>(project.platform === 'web' ? 'web_host' : 'android_package')
  const [value, setValue] = useState('')
  const [statement, setStatement] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const add = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setErr(null)
    try {
      await api.createAuthorization(project.id, { target_type: type, target_value: value.trim(), statement: statement.trim() })
      setValue('')
      setStatement('')
      list.reload()
    } catch (x) {
      setErr(errorMessage(x))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="stack" data-testid={`auth-panel-${project.id}`}>
      {list.loading && !list.data ? (
        <SkeletonBlock lines={2} />
      ) : list.error && !list.data ? (
        <ErrorState message={list.error} onRetry={list.reload} />
      ) : (list.data ?? []).length === 0 ? (
        <p className="muted small">No authorization statements recorded for this project.</p>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 20 }}>
          {(list.data ?? []).map((a) => (
            <li key={a.id}>
              <strong>{a.target_type.replace('_', ' ')}</strong>: <span className="mono">{a.target_value}</span> — {a.statement}{' '}
              <span className="muted small">
                (granted {fmtDate(a.granted_at)}
                {a.expires_at ? `, expires ${fmtDate(a.expires_at)}` : ''}
                {a.revoked_at ? `, revoked ${fmtDate(a.revoked_at)}` : ''})
              </span>
            </li>
          ))}
        </ul>
      )}
      <form className="stack" onSubmit={add} aria-label="Add authorization statement">
        {err && (
          <div className="alert bad" role="alert">
            {err}
          </div>
        )}
        <div className="grid cols-2">
          <label className="field">
            Target type
            <select value={type} onChange={(e) => setType(e.target.value as AuthorizationTarget)} data-testid={`auth-type-${project.id}`}>
              <option value="web_host">Web host</option>
              {androidEnabled() && <option value="android_package">Android package</option>}
              <option value="repository">Repository</option>
            </select>
          </label>
          <label className="field">
            Target value
            <input type="text" value={value} onChange={(e) => setValue(e.target.value)} placeholder="example.com" data-testid={`auth-value-${project.id}`} />
          </label>
        </div>
        <label className="field">
          Authorization statement
          <textarea value={statement} onChange={(e) => setStatement(e.target.value)} placeholder="I am the owner of this target / I hold written permission from…" data-testid={`auth-statement-${project.id}`} />
        </label>
        <div>
          <button type="submit" className="btn" disabled={busy || !value.trim() || !statement.trim()} data-testid={`auth-add-${project.id}`}>
            {busy ? 'Saving…' : 'Record authorization'}
          </button>
        </div>
      </form>
    </div>
  )
}

export function ProjectsPage() {
  const projects = useAsync(() => api.listProjects(), [])
  const [name, setName] = useState('')
  const [platform, setPlatform] = useState<Platform>('web')
  const [repo, setRepo] = useState('')
  const [repoStatement, setRepoStatement] = useState('')
  const [formErr, setFormErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [toDelete, setToDelete] = useState<Project | null>(null)
  const [delBusy, setDelBusy] = useState(false)
  const [delErr, setDelErr] = useState<string | null>(null)
  const [openAuth, setOpenAuth] = useState<string | null>(null)

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setFormErr(null)
    setBusy(true)
    try {
      const repoUrl = repo.trim()
      const p = await api.createProject({ name: name.trim(), platform, ...(repoUrl ? { repository_url: repoUrl } : {}) })
      if (repoUrl && repoStatement.trim()) {
        try {
          await api.createAuthorization(p.id, { target_type: 'repository', target_value: repoUrl, statement: repoStatement.trim() })
        } catch (x) {
          setFormErr(`Project created, but the repository authorization was not recorded: ${errorMessage(x)}`)
        }
      }
      setName('')
      setRepo('')
      setRepoStatement('')
      projects.reload()
    } catch (x) {
      setFormErr(errorMessage(x))
    } finally {
      setBusy(false)
    }
  }

  const confirmDelete = async () => {
    if (!toDelete) return
    setDelBusy(true)
    setDelErr(null)
    try {
      await api.deleteProject(toDelete.id)
      setToDelete(null)
      projects.reload()
    } catch (x) {
      setDelErr(errorMessage(x))
    } finally {
      setDelBusy(false)
    }
  }

  return (
    <div className="stack">
      <h1 className="page-title">Projects</h1>

      <Card title="Create project">
        <form className="stack" onSubmit={create} aria-label="Create project">
          {formErr && (
            <div className="alert bad" role="alert" data-testid="project-error">
              {formErr}
            </div>
          )}
          <div className="grid cols-2">
            <label className="field">
              Project name
              <input type="text" required value={name} onChange={(e) => setName(e.target.value)} data-testid="project-name" />
            </label>
            <label className="field">
              Platform
              <select value={platform} onChange={(e) => setPlatform(e.target.value as Platform)} data-testid="project-platform">
                <option value="web">Website</option>
                {androidEnabled() && <option value="android">Android app</option>}
              </select>
            </label>
          </div>
          <label className="field">
            Repository URL (optional)
            <input type="url" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="https://github.com/owner/repo" data-testid="project-repo" />
            <span className="hint">Only connect a repository you are authorized to modify. Repair diffs are generated only when a supported repository is connected.</span>
          </label>
          {repo.trim() && (
            <label className="field">
              Repository authorization statement (optional)
              <textarea value={repoStatement} onChange={(e) => setRepoStatement(e.target.value)} placeholder="I am authorized to propose changes to this repository." data-testid="project-repo-statement" />
            </label>
          )}
          <div>
            <button type="submit" className="btn primary" disabled={busy || !name.trim()} data-testid="project-create">
              {busy ? 'Creating…' : 'Create project'}
            </button>
          </div>
        </form>
      </Card>

      <Card title="Your projects" testId="project-list">
        <Async state={projects}>
          {(list) =>
            list.length === 0 ? (
              <EmptyState title="No projects yet">Create a project above to organise your scans.</EmptyState>
            ) : (
              <ul className="stack" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
                {list.map((p) => (
                  <li key={p.id} className="finding" data-testid={`project-${p.id}`}>
                    <div className="row between">
                      <div>
                        <strong>{p.name}</strong> <Badge>{p.platform}</Badge>
                        <div className="muted small">
                          {p.scan_count} scan{p.scan_count === 1 ? '' : 's'} · last scan {fmtDate(p.last_scan_at)}
                          {p.repository_url && (
                            <>
                              {' '}
                              · <span className="mono">{p.repository_url}</span>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="row">
                        <button type="button" className="btn small" aria-expanded={openAuth === p.id} onClick={() => setOpenAuth(openAuth === p.id ? null : p.id)} data-testid={`project-auth-toggle-${p.id}`}>
                          Authorizations
                        </button>
                        <button type="button" className="btn small danger" onClick={() => setToDelete(p)} data-testid={`project-delete-${p.id}`} aria-label={`Delete project ${p.name}`}>
                          Delete
                        </button>
                      </div>
                    </div>
                    {openAuth === p.id && (
                      <div style={{ marginTop: 16 }}>
                        <AuthorizationsPanel project={p} />
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )
          }
        </Async>
      </Card>

      {toDelete && (
        <ConfirmDialog
          title={`Delete project "${toDelete.name}"?`}
          danger
          confirmLabel="Delete project and data"
          busy={delBusy}
          onConfirm={confirmDelete}
          onCancel={() => {
            setToDelete(null)
            setDelErr(null)
          }}
        >
          <p>
            This permanently deletes the project together with <strong>all of its scans, findings and stored evidence files</strong>. This cannot be undone.
          </p>
          {delErr && (
            <div className="alert bad" role="alert">
              {delErr}
            </div>
          )}
        </ConfirmDialog>
      )}
    </div>
  )
}
