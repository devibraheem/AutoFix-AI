import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../lib/auth'
import { contactEmail } from '../lib/site'
import { Brand } from './Logo'

const YEAR = new Date().getFullYear()
const LINKS = [
  { to: '/', label: 'Home', end: true },
  { to: '/about', label: 'About' },
  { to: '/faq', label: 'FAQ' },
]

export function PublicNav() {
  const { user } = useAuth()
  const { pathname } = useLocation()
  // the menu is "open" only for the page it was opened on, so navigating closes it without an effect
  const [openOn, setOpenOn] = useState<string | null>(null)
  const open = openOn === pathname
  const [scrolled, setScrolled] = useState(false)
  const barRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    const on = () => {
      setScrolled(window.scrollY > 8)
      const max = document.documentElement.scrollHeight - window.innerHeight
      barRef.current?.style.setProperty('--p', String(max > 0 ? Math.min(1, window.scrollY / max) : 0))
    }
    on()
    window.addEventListener('scroll', on, { passive: true })
    return () => window.removeEventListener('scroll', on)
  }, [])
  const toggle = () => setOpenOn(open ? null : pathname)
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpenOn(null)
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open])
  return (
    <header className={`site-nav ${open ? 'open' : ''} ${scrolled ? 'scrolled' : ''}`} data-testid="public-nav">
      <div className="scroll-progress" ref={barRef} aria-hidden="true" />
      <div className="container site-nav-inner">
        <Brand subtitle={false} />
        <button type="button" className="btn small nav-toggle" aria-expanded={open} aria-controls="site-menu" onClick={toggle} data-testid="public-nav-toggle">
          {open ? 'Close' : 'Menu'}
        </button>
        <nav id="site-menu" className="site-links" aria-label="Website">
          {LINKS.map((l) => (
            <NavLink key={l.to} to={l.to} end={l.end} className={({ isActive }) => `site-link ${isActive ? 'active' : ''}`}>
              {l.label}
            </NavLink>
          ))}
        </nav>
        <div className="site-actions">
          {user ? (
            <Link className="btn primary" to="/app" data-testid="nav-dashboard-link">
              Open dashboard
            </Link>
          ) : (
            <>
              <Link className="btn" to="/login" data-testid="nav-signin">
                Sign in
              </Link>
              <Link className="btn primary" to="/register" data-testid="nav-signup">
                Sign up
              </Link>
            </>
          )}
        </div>
      </div>
    </header>
  )
}

export function PublicFooter() {
  const mail = contactEmail()
  return (
    <footer className="site-footer" data-testid="public-footer">
      <div className="container">
        <div className="footer-grid">
          <div>
            <Brand subtitle={false} />
            <p className="footer-about">Multi-agent quality analysis for websites. Findings are validated, labelled honestly and never auto-deployed.</p>
          </div>
          <div>
            <h2>Product</h2>
            <ul>
              <li>
                <Link to="/">Home</Link>
              </li>
              <li>
                <Link to="/register">Create account</Link>
              </li>
              <li>
                <Link to="/login">Sign in</Link>
              </li>
            </ul>
          </div>
          <div>
            <h2>Company</h2>
            <ul>
              <li>
                <Link to="/about">About us</Link>
              </li>
              <li>
                <Link to="/faq">FAQ</Link>
              </li>
              {mail && (
                <li>
                  <a href={`mailto:${mail}`}>Contact</a>
                </li>
              )}
            </ul>
          </div>
          <div>
            <h2>Legal</h2>
            <ul>
              <li>
                <Link to="/terms">Terms &amp; Conditions</Link>
              </li>
              <li>
                <Link to="/privacy">Privacy Policy</Link>
              </li>
            </ul>
          </div>
        </div>
        <div className="footer-bottom">
          <span>© {YEAR} Auto Detect & Fix. All rights reserved.</span>
          <span>Experimental research software: results are aids to review, not guarantees.</span>
        </div>
      </div>
    </footer>
  )
}

export function PublicLayout() {
  const { pathname } = useLocation()
  useEffect(() => {
    window.scrollTo(0, 0)
  }, [pathname])
  return (
    <div className="site">
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <PublicNav />
      <main id="main" className="site-main" tabIndex={-1}>
        <Outlet />
      </main>
      <PublicFooter />
    </div>
  )
}
