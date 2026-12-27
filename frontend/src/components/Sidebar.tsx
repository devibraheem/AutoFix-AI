import { NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../lib/auth'
import { Brand } from './Logo'

const SCAN_ICON = (
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <circle cx="11" cy="11" r="7" />
    <path d="M20 20l-3.5-3.5" />
  </svg>
)
const LINKS = [{ to: '/app/scan', label: 'Scan', end: true, id: 'scan' }]

export function Sidebar({ open, onNavigate }: { open: boolean; onNavigate: () => void }) {
  const { user, signOut } = useAuth()
  const navigate = useNavigate()
  return (
    <aside id="sidebar" className={`sidebar ${open ? 'open' : ''}`} aria-label="Primary">
      <Brand to="/app/scan" />
      <nav aria-label="Main navigation">
        {LINKS.map((l) => (
          <NavLink key={l.to} to={l.to} end={l.end} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`} data-testid={`nav-${l.id}`} onClick={onNavigate}>
            {SCAN_ICON}
            {l.label}
          </NavLink>
        ))}
      </nav>
      <div className="nav-foot">
        <NavLink to="/faq" className="nav-link subtle" onClick={onNavigate} data-testid="nav-help">
          Help &amp; FAQ
        </NavLink>
        <NavLink to="/" end className="nav-link subtle" onClick={onNavigate} data-testid="nav-website">
          Back to website
        </NavLink>
      </div>
      <div className="user" data-testid="nav-user">
        {user?.email}
      </div>
      <button
        type="button"
        className="btn"
        data-testid="sign-out"
        onClick={async () => {
          await signOut()
          navigate('/', { replace: true })
        }}
      >
        Sign out
      </button>
    </aside>
  )
}
