import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { PageHero } from '../components/PageHero'

interface Qa {
  q: string
  a: string
}
interface Group {
  title: string
  items: Qa[]
}

const FAQ_GROUPS: Group[] = [
  {
    title: 'Getting started',
    items: [
      { q: 'What is Auto Detect & Fix?', a: 'A multi-agent platform that tests websites for functional, usability, security and performance problems, validates each finding, and proposes repairs that a person approves.' },
      { q: 'How do I create an account?', a: 'Choose Sign up, enter your email and a password (at least 8 characters with a letter and a number). We send a confirmation link to your email; open it, then sign in.' },
      { q: 'I did not get the confirmation email. What now?', a: 'Check your spam folder first. If it is not there after a few minutes, try signing up again with the same address or contact the operator of this service.' },
      { q: 'I forgot my password.', a: 'On the Sign in page choose "Forgot password", enter your email and follow the link we send. You can also change your password at any time from Settings once signed in.' },
    ],
  },
  {
    title: 'Scanning',
    items: [
      { q: 'What does a scan do?', a: 'You paste a website address and every agent works on it in one run: crawler and analysers (including what visitor data the site asks for and signs of a scam), a real-browser check, finding verification, the functional, design (HCI), validation and performance agents, A6 fix proposals, A7 re-tests and the AI crew. The security agent (A3) runs in passive, visitor-view mode only: it observes headers, cookies and outside scripts and never attacks.' },
      { q: 'Can I scan any website?', a: 'You can read-scan any public page: it only reads, obeys robots.txt and submits nothing. The active agents need you to confirm that you own the target or have permission to test it, and the server may still refuse a host. Private and internal network addresses are blocked.' },
      { q: 'How long does a scan take?', a: 'A read-only scan usually takes a few minutes because it also opens pages in a browser, verifies findings and runs the AI crew. With the active agents enabled it takes longer, depending on the size of the site.' },
      { q: 'Does the scan tell me a site is safe?', a: 'No. It reports observations such as domain age, certificate state or suspicious wording. Those signals are heuristics, so the result is never a guarantee that a site is safe or unsafe.' },
      { q: 'Why are some agents unavailable?', a: 'An agent is shown as unavailable when its worker or tool is not running on the server. Auto Detect & Fix never simulates results for an agent that did not run.' },
    ],
  },
  {
    title: 'Reports and repairs',
    items: [
      { q: 'How do I read the findings?', a: 'Findings are grouped into confirmed issues, heuristic recommendations, uncertain observations and dismissed items. Each has a severity, a confidence level and evidence.' },
      { q: 'What does validation (AIBV) do?', a: 'It re-tests a finding independently to decide whether it is reproducible. It reduces false alarms but is an experimental method, so you should still review important findings yourself.' },
      { q: 'Will Auto Detect & Fix change my website automatically?', a: 'No. The Repair Center suggests fixes and records your approval. It never merges code or deploys changes by itself.' },
      { q: 'Can I download a report?', a: 'Yes. The report can be downloaded as a PDF or as a self-contained HTML file.' },
    ],
  },
  {
    title: 'Account, data and privacy',
    items: [
      { q: 'What data do you store?', a: 'Your email and display name, the projects you create, your scans, findings and evidence files, and an audit log of account actions. See the Privacy Policy for details.' },
      { q: 'How long is my data kept?', a: 'Finished scans are deleted automatically after your retention period, which defaults to 90 days and can be set between 7 and 365 days in Settings. You can also delete individual scans and projects yourself.' },
      { q: 'Is my password stored safely?', a: 'Passwords are handled by Supabase Auth, which stores only a salted hash. Auto Detect & Fix never sees or stores your password in readable form.' },
      { q: 'How do I sign out?', a: 'Use Sign out in the dashboard sidebar or in Settings. Your session ends on this browser and protected pages are no longer accessible.' },
    ],
  },
]

function Item({ qa, open }: { qa: Qa; open?: boolean }) {
  return (
    <details className="faq-item" open={open}>
      <summary>{qa.q}</summary>
      <div className="answer">
        <p>{qa.a}</p>
      </div>
    </details>
  )
}

export function FaqPage() {
  const [query, setQuery] = useState('')
  const groups = useMemo(() => {
    const t = query.trim().toLowerCase()
    if (!t) return FAQ_GROUPS
    return FAQ_GROUPS.map((g) => ({ ...g, items: g.items.filter((i) => (i.q + ' ' + i.a).toLowerCase().includes(t)) })).filter((g) => g.items.length > 0)
  }, [query])
  return (
    <>
      <PageHero title="Frequently asked questions" eyebrow="Help centre">Answers about scanning, reports, repairs and your account.</PageHero>
      <div className="container narrow-w" data-testid="faq">
        <div className="faq-search">
          <label className="field">
            Search questions
            <input type="text" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. password, scan, retention" data-testid="faq-search" />
          </label>
        </div>
        {groups.length > 0 && (
          <nav className="faq-chips" aria-label="Question groups">
            {groups.map((g) => (
              <a key={g.title} href={`#faq-${g.title.toLowerCase().replace(/[^a-z]+/g, '-')}`}>
                {g.title}
                <span>{g.items.length}</span>
              </a>
            ))}
          </nav>
        )}
        {groups.length === 0 && (
          <div className="alert info" style={{ marginTop: 24 }} data-testid="faq-empty">
            No questions match &quot;{query}&quot;. Try another word, or <button type="button" className="btn linkish" onClick={() => setQuery('')}>clear the search</button>.
          </div>
        )}
        {groups.map((g) => (
          <section key={g.title} id={`faq-${g.title.toLowerCase().replace(/[^a-z]+/g, '-')}`} className="section faq-group" style={{ paddingTop: 32 }} aria-label={g.title}>
            <h2 style={{ marginBottom: 0 }}>{g.title}</h2>
            <div className="faq-list">
              {g.items.map((qa) => (
                <Item key={qa.q} qa={qa} open={query.trim() !== ''} />
              ))}
            </div>
          </section>
        ))}
        <section className="section" aria-label="More help">
          <div className="card">
            <h2>Still have a question?</h2>
            <p className="muted">Read the <Link to="/about">About page</Link>, the <Link to="/terms">Terms</Link> or the <Link to="/privacy">Privacy Policy</Link>, or <Link to="/register">create an account</Link> and try it.</p>
          </div>
        </section>
      </div>
    </>
  )
}
