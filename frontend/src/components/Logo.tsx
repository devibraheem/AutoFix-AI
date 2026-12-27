import { Link } from 'react-router-dom'

/** The Auto Detect & Fix logo (public/logo.png). It is drawn on a dark background, so it always sits on a matching dark tile. */
export function ShieldIcon({ size = 26 }: { size?: number }) {
  return <img src="/logo.png" width={size} height={size} alt="" aria-hidden="true" className="logo-img" />
}

export function Brand({ to = '/', subtitle = true }: { to?: string; subtitle?: boolean }) {
  return (
    <Link to={to} className="brand" aria-label="Auto Detect & Fix home">
      <span className="brand-mark">
        <ShieldIcon size={44} />
      </span>
      <span>
        <span className="brand-name">Auto Detect & Fix</span>
        {subtitle && <span className="brand-sub">Multi-Agent Software Quality Intelligence</span>}
      </span>
    </Link>
  )
}
