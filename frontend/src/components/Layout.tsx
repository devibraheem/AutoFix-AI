import { useEffect, useState } from 'react'
import { Outlet } from 'react-router-dom'
import { ShieldIcon } from './Logo'
import { Sidebar } from './Sidebar'

export function AppLayout() {
  const [open, setOpen] = useState(false)
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open])

  return (
    <div className="app-shell">
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <header className="topbar">
        <span className="row" style={{ gap: 8 }}>
          <ShieldIcon size={22} />
          <span className="brand-name">Auto Detect & Fix</span>
        </span>
        <button type="button" className="btn small" aria-expanded={open} aria-controls="sidebar" aria-label="Toggle navigation menu" onClick={() => setOpen((o) => !o)} data-testid="nav-toggle">
          {open ? 'Close' : 'Menu'}
        </button>
      </header>
      <div className={`scrim ${open ? 'open' : ''}`} onClick={() => setOpen(false)} aria-hidden="true" />
      <Sidebar open={open} onNavigate={() => setOpen(false)} />
      <main id="main" className="main" tabIndex={-1}>
        <Outlet />
      </main>
    </div>
  )
}
