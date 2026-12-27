import { Link } from 'react-router-dom'
import { PageHero } from '../components/PageHero'
import { Reveal } from '../components/Reveal'

const PRINCIPLES = [
  ['Real measurements only', 'Findings come from real browser sessions, real requests and real analysers. If something could not be measured, the report says so instead of guessing.'],
  ['Honest labels', 'A confirmed defect, a heuristic recommendation and an uncertain observation are different things and are shown as different things.'],
  ['Human in control', 'Auto Detect & Fix proposes repairs and records your approval. It never merges code or changes a production site by itself.'],
  ['Authorised testing', 'By scanning you confirm that you own the target or may test it. The agents only read, browse and measure, and private or internal addresses are always blocked.'],
]

const MODULES = [
  ['Functional Testing', 'Explores the site in a real browser and records functional and runtime errors with evidence.'],
  ['HCI & UX', 'Checks usability and design. Measurable defects are kept apart from heuristic advice.'],
  ['Security Analysis', 'Passive checks, labelled as confirmed issues or potential weaknesses.'],
  ['Performance', 'Lighthouse-based lab measurements with variability across repeated runs.'],
  ['Bug Validation (AIBV)', 'Re-tests each finding to separate real bugs from false alarms.'],
  ['Repair & Verification', 'Suggests fixes for validated findings and re-tests them after you apply them.'],
]

export function AboutPage() {
  return (
    <>
      <PageHero title="About Auto Detect & Fix" eyebrow="Our approach">A multi-agent platform that helps teams find, validate and fix quality problems in their websites.</PageHero>
      <div className="container narrow-w">
        <Reveal className="stat-strip" as="ul">
          <li><strong>A1 to A7</strong><span>seven agents, one orchestrator</span></li>
          <li><strong>Read-only</strong><span>nothing is attacked or submitted</span></li>
          <li><strong>You approve</strong><span>fixes are suggestions, never auto-applied</span></li>
        </Reveal>
        <div className="prose">
          <h2>What Auto Detect & Fix is</h2>
          <p>
            Auto Detect & Fix is a quality-assurance platform for websites. Instead of one tool producing a long list of unverified warnings, a crew of specialised agents examines a site from different angles
            (function, usability, security and performance), and a validation step re-tests every finding before it reaches you.
          </p>
          <p>
            The method behind the validation is called AIBV (Adaptive Independent Bug Validation). It is a research-based approach and an experimental heuristic: our own benchmarks do not show it
            beating simple baselines on accuracy, and we do not claim that it does. You can read the measured results on the Research page inside the dashboard.
          </p>

          <h2>Our mission</h2>
          <p>To make thorough, trustworthy quality checks available to every team that ships a website, with results that are honest about what they prove and what they do not.</p>

          <h2>Our vision</h2>
          <p>A workflow where finding a problem, deciding whether it is real, fixing it and proving the fix are one connected process, with a person making every consequential decision.</p>

          <h2>How the platform works</h2>
          <ul>
            <li>
              <strong>Scan:</strong> paste a URL. The crawler (up to 12 pages, obeying robots.txt) and the deterministic analysers cover trust, security, privacy, content, usability and accessibility; a real-browser check, finding verification, a design review and an AI crew follow. These stages are read-only: no form is submitted and no attack is performed.
            </li>
            <li>
              <strong>Active agents:</strong> a central orchestrator (a LangGraph workflow) also starts the functional, validation (AIBV), security and performance agents in a real browser, choosing from a fixed set of allowed actions.
            </li>
            <li>
              <strong>One report:</strong> every finding carries evidence and a classification, and every stage is listed as completed, skipped (with the reason) or failed.
            </li>
          </ul>
        </div>

        <section className="section" aria-labelledby="principles">
          <div className="section-head">
            <h2 id="principles">What we stand for</h2>
          </div>
          <div className="feature-grid">
            {PRINCIPLES.map(([t, d], i) => (
              <Reveal as="article" className="feature numbered" delay={i * 70} key={t}>
                <h3>{t}</h3>
                <p>{d}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <section className="section" aria-labelledby="modules">
          <div className="section-head">
            <h2 id="modules">The assessment modules</h2>
          </div>
          <div className="feature-grid">
            {MODULES.map(([t, d], i) => (
              <Reveal as="article" className="feature numbered" delay={i * 70} key={t}>
                <h3>{t}</h3>
                <p>{d}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <section className="section" aria-label="Get started">
          <div className="cta-band">
            <div>
              <h2>Try it on your own site</h2>
              <p>Create an account and run a scan in under a minute.</p>
            </div>
            <Link className="btn primary large" to="/register">
              Get started
            </Link>
          </div>
        </section>
      </div>
    </>
  )
}
