import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <div className="center-page notfound" data-testid="not-found">
      <div className="aurora" aria-hidden="true">
        <span />
        <span />
        <span />
      </div>
      <div className="notfound-card">
        <div className="notfound-code" aria-hidden="true">
          404
        </div>
        <h1>Page not found</h1>
        <p className="muted">The page you are looking for does not exist.</p>
        <div className="notfound-actions">
          <Link className="btn primary" to="/">
            Back to home
          </Link>
          <Link className="btn" to="/faq">
            Read the FAQ
          </Link>
        </div>
      </div>
    </div>
  )
}
