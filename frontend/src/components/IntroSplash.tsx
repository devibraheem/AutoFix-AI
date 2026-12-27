import { useCallback, useEffect, useState } from 'react'
import { createPortal } from 'react-dom'

/** Total length of the animation. Keep in sync with the keyframe timings in styles/intro.css. */
const DURATION_MS = 4700

const STATUS = ['Waking up the agents', 'Calibrating the scanner', 'All 7 agents online']

/** Plays on every full page load (refresh or new tab). Not in tests or browser automation. */
function shouldPlay(): boolean {
  if (typeof window === 'undefined') return false
  if (new URLSearchParams(window.location.search).get('intro') === '1') return true // force, for review
  if (import.meta.env.MODE === 'test') return false
  if (navigator.webdriver) return false
  return true
}

/**
 * Opening animation: the logo's robot wakes up, its visor scans, the check mark draws, and the visor
 * "opens" into the website. Pure CSS + SVG (no animation library). Click, Esc or Skip ends it early.
 */
export function IntroSplash() {
  const [active, setActive] = useState(shouldPlay)
  const [status, setStatus] = useState(0)

  const finish = useCallback(() => setActive(false), [])

  useEffect(() => {
    if (!active) return
    const root = document.documentElement
    root.classList.add('intro-running')
    const end = window.setTimeout(finish, DURATION_MS)
    const t1 = window.setTimeout(() => setStatus(1), 1300)
    const t2 = window.setTimeout(() => setStatus(2), 2500)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') finish()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      root.classList.remove('intro-running')
      window.clearTimeout(end)
      window.clearTimeout(t1)
      window.clearTimeout(t2)
      window.removeEventListener('keydown', onKey)
    }
  }, [active, finish])

  if (!active) return null

  // Portal into <body>: #root is transformed while the site settles, which would also move a fixed child.
  return createPortal(
    <div className="intro" role="presentation" aria-hidden="true" onClick={finish}>
      <div className="intro-grid" />
      <div className="intro-particles">
        {Array.from({ length: 14 }, (_, i) => (
          <i key={i} style={{ ['--i' as string]: i }} />
        ))}
      </div>

      <div className="intro-stage">
        <svg className="intro-hud" viewBox="0 0 200 200">
          <circle className="hud-ring hud-ring-a" cx="100" cy="100" r="94" />
          <circle className="hud-ring hud-ring-b" cx="100" cy="100" r="86" />
          <g className="hud-ticks">
            {Array.from({ length: 48 }, (_, i) => (
              <line key={i} x1="100" y1="4" x2="100" y2={i % 4 === 0 ? 11 : 8} transform={`rotate(${i * 7.5} 100 100)`} />
            ))}
          </g>
        </svg>

        <div className="intro-logo-wrap">
          <div className="intro-logo">
            <img src="/logo-intro.webp" alt="" draggable={false} />
            <span className="intro-scan" />
            <span className="intro-visor-glow" />
            <span className="intro-shine" />
          </div>
        </div>
      </div>

      <div className="intro-caption">
        <div className="intro-title">
          {'Auto Detect & Fix'.split('').map((ch, i) => (
            <span key={i} style={{ ['--c' as string]: i }}>
              {ch === ' ' ? ' ' : ch}
            </span>
          ))}
        </div>
        <div className="intro-status">{STATUS[status]}</div>
        <div className="intro-bar">
          <span />
        </div>
      </div>

      <div className="intro-portal-ring" />
      <button type="button" className="intro-skip" onClick={(e) => { e.stopPropagation(); finish() }}>
        Skip
      </button>
    </div>,
    document.body,
  )
}
