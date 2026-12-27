import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { Reveal } from '../components/Reveal'
import { useAuth } from '../lib/auth'

const ico = (d: ReactNode) => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {d}
  </svg>
)

const AGENTS: { id: string; name: string; text: string; icon: ReactNode }[] = [
  { id: 'A1', name: 'Functional', text: 'Browses the site like a visitor and records what breaks: errors, dead links, failing requests.', icon: ico(<><path d="M5 3l14 8-6 2-2 6z" /></>) },
  { id: 'A2', name: 'Design & usability', text: 'Measures layout, contrast and tap-target size at three screen sizes.', icon: ico(<><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 10h18M9 10v10" /></>) },
  { id: 'A3', name: 'Security', text: 'Observes headers, cookies and TLS from a visitor\'s point of view. Passive only, never an attack.', icon: ico(<><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" /><path d="M9 12l2 2 4-4" /></>) },
  { id: 'A4', name: 'Performance', text: 'Real Lighthouse lab runs, repeated to show how stable each number is.', icon: ico(<><path d="M4 16a8 8 0 1116 0" /><path d="M12 16l4-5" /></>) },
  { id: 'A5', name: 'Validation (AIBV)', text: 'Re-tests each suspected finding to tell reproducible defects from noise.', icon: ico(<><path d="M9 3h6M10 3v6l-5 9a2 2 0 002 3h10a2 2 0 002-3l-5-9V3" /></>) },
  { id: 'A6', name: 'Repair advice', text: 'Proposes a fix with code. A person decides whether to use it.', icon: ico(<><path d="M14 6l4 4-9 9H5v-4z" /><path d="M13 7l4 4" /></>) },
  { id: 'A7', name: 'Verification', text: 'Checks a proposed fix with the same rule that reported the problem.', icon: ico(<><circle cx="12" cy="12" r="9" /><path d="M8 12l3 3 5-6" /></>) },
  { id: 'HQ', name: 'Orchestrator', text: 'Plans the run, keeps every agent inside the safety rules, and puts the results into one report.', icon: ico(<><circle cx="12" cy="12" r="3" /><path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M18.4 5.6l-2.8 2.8M8.4 15.6l-2.8 2.8" /></>) },
]

const FEATURES: [string, string, string][] = [
  ['One scan, all agents', 'Paste a website address. The crawler and analysers, a real-browser check, design and usability review, finding verification and the AI crew all run on it in one go. Nothing is submitted or attacked: the agents only read, browse and measure.', 'wide'],
  ['Verified findings', 'Findings are re-checked and marked confirmed, suspected or needs review, so likely false alarms are separated from reproducible problems.', ''],
  ['Fixes with code', 'Each problem comes with what it is, where it is, and a code suggestion. Suggestions are checked by the scanner\'s own rule where that is possible.', ''],
  ['Honest stage list', 'The report lists every stage and says whether it completed, was skipped (and why) or failed. Nothing is simulated.', 'wide'],
  ['Reports you can keep', 'Download a self-contained report or PDF and delete your data whenever you like.', 'full'],
]

const STEPS = [
  ['Create an account', 'Sign up with your email and a password. Confirm your email address.'],
  ['Scan a website', 'Paste the address and start. By scanning you confirm you own the site or may test it.'],
  ['Read the report', 'Findings are grouped as confirmed, heuristic or uncertain, each with evidence and a plain-English explanation.'],
]

const SAMPLE: [string, string, string][] = [
  ['bad', 'Form posts a password over plain HTTP', 'confirmed'],
  ['warn', 'No Content-Security-Policy header', 'confirmed'],
  ['warn', 'Hero image is 2 MB and unsized', 'measured'],
  ['info', 'Link text “click here” is not descriptive', 'review'],
]

/** Decorative picture of what a report looks like. The data in it is made up and says so. */
function ReportMock() {
  return (
    <div className="mock" role="img" aria-label="Illustration of a scan report with example data">
      <div className="mock-bar" aria-hidden="true">
        <i /><i /><i />
        <span className="mock-url">your-site.example</span>
      </div>
      <div className="mock-body" aria-hidden="true">
        <div className="mock-head">
          <div className="mock-ring">
            <svg viewBox="0 0 36 36">
              <circle className="track" cx="18" cy="18" r="15.5" />
              <circle className="arc" cx="18" cy="18" r="15.5" />
            </svg>
            <b>4</b>
          </div>
          <div>
            <strong>Scan complete</strong>
            <span>12 pages read · 4 findings</span>
          </div>
        </div>
        <ul className="mock-list">
          {SAMPLE.map(([tone, title, tag], i) => (
            <li key={title} style={{ animationDelay: `${0.5 + i * 0.18}s` }}>
              <span className={`dot ${tone}`} />
              <span className="t">{title}</span>
              <span className="tag">{tag}</span>
            </li>
          ))}
        </ul>
        <div className="mock-code">
          <span className="k">Suggested fix</span>
          <code>Content-Security-Policy: default-src 'self'</code>
        </div>
        <div className="mock-sweep" />
      </div>
      <p className="mock-note">Illustration with example data. Not a real scan.</p>
    </div>
  )
}

export function LandingPage() {
  const { user } = useAuth()
  return (
    <div data-testid="landing">
      <section className="hero-site" aria-labelledby="hero-title">
        <div className="aurora" aria-hidden="true"><span /><span /><span /></div>
        <div className="container hero-grid">
          <div className="hero-copy">
            <span className="pill"><i aria-hidden="true" />Multi-agent quality intelligence</span>
            <h1 id="hero-title">
              Find what is broken on your website, and <em>fix it with confidence.</em>
            </h1>
            <p className="hero-lead">
              Auto Detect & Fix coordinates specialised agents to test functionality, usability, security and performance, validates every finding, and reports honestly what was and was not measured.
            </p>
            <div className="row hero-cta">
              {user ? (
                <Link className="btn primary large glow" to="/app" data-testid="cta-app">
                  Open dashboard
                </Link>
              ) : (
                <>
                  <Link className="btn primary large glow" to="/register" data-testid="cta-register">
                    Get started free
                  </Link>
                  <Link className="btn ghost-light large" to="/login" data-testid="cta-login">
                    Sign in
                  </Link>
                </>
              )}
            </div>
            <ul className="trust" aria-label="Principles">
              <li>Read-only scans</li>
              <li>Evidence for every finding</li>
              <li>A person approves every fix</li>
            </ul>
          </div>
          <div className="hero-visual">
            <ReportMock />
          </div>
        </div>
      </section>

      <div className="container">
        <section className="section" aria-labelledby="agents-title">
          <Reveal className="section-head center">
            <span className="eyebrow dark">The crew</span>
            <h2 id="agents-title">Seven agents and an orchestrator, each with one job</h2>
            <p>Specialists that test the site, check each other&apos;s work, and say plainly what they could not measure.</p>
          </Reveal>
          <div className="agent-grid">
            {AGENTS.map((a, i) => (
              <Reveal key={a.id} delay={i * 60} className="agent">
                <div className="agent-top">
                  <span className="agent-icon">{a.icon}</span>
                  <span className="agent-id">{a.id}</span>
                </div>
                <h3>{a.name}</h3>
                <p>{a.text}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <section className="section" aria-labelledby="features-title">
          <Reveal className="section-head center">
            <span className="eyebrow dark">Features</span>
            <h2 id="features-title">Everything from first scan to verified fix</h2>
            <p>One workspace for finding problems, deciding which are real, and checking that repairs worked.</p>
          </Reveal>
          <div className="bento">
            {FEATURES.map(([t, d, size], i) => (
              <Reveal as="article" key={t} delay={i * 70} className={`feature ${size}`}>
                <div className="icon" aria-hidden="true">{i + 1}</div>
                <h3>{t}</h3>
                <p>{d}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <section className="section" aria-labelledby="how-title">
          <Reveal className="section-head center">
            <span className="eyebrow dark">How it works</span>
            <h2 id="how-title">From sign-up to a verified report in three steps</h2>
          </Reveal>
          <ol className="timeline">
            {STEPS.map(([t, d], i) => (
              <Reveal as="li" key={t} delay={i * 90}>
                <h3>{t}</h3>
                <p className="muted" style={{ margin: 0 }}>{d}</p>
              </Reveal>
            ))}
          </ol>
        </section>

        <section className="section" aria-labelledby="limits-title"><Reveal className="card limits" ><div data-testid="limitations">
          <h2 id="limits-title">Honest limitations</h2>
          <ul>
            <li>By scanning a site you confirm you own it or may test it (see the Terms). The agents only read, browse and measure; private and internal addresses are always blocked.</li>
            <li>Heuristic recommendations, potential weaknesses and optimisation opportunities are never presented as confirmed defects.</li>
            <li>The scan never says a site is &quot;safe&quot;. It reports what it observed, and its rules are heuristics, not a verdict.</li>
            <li>The AIBV priority P(t) = G / (C(1 + N)) is an experimental heuristic, not a proven optimum.</li>
            <li>Modules that are not available, or whose worker is offline, are shown as unavailable. Nothing is simulated.</li>
            <li>Research benchmarks are authored by the same team and do not measure general accuracy.</li>
          </ul>
        </div></Reveal></section>

        {!user && (
          <section className="section" aria-label="Get started">
            <Reveal className="cta-band">
              <div>
                <h2>Ready to see what your site is hiding?</h2>
                <p>Create a free account and run your first scan in under a minute.</p>
              </div>
              <Link className="btn primary large glow" to="/register">
                Create your account
              </Link>
            </Reveal>
          </section>
        )}
      </div>
    </div>
  )
}
