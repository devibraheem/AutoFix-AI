import { PageHero } from '../components/PageHero'
import { contactEmail, LEGAL_UPDATED } from '../lib/site'

export function TermsPage() {
  const mail = contactEmail()
  return (
    <>
      <PageHero title="Terms & Conditions" eyebrow="Legal">The rules for using Auto Detect & Fix. Please read them before creating an account.</PageHero>
      <div className="container narrow-w">
        <article className="prose" data-testid="terms">
          <p className="updated">Last updated: {LEGAL_UPDATED}</p>
          <nav className="toc" aria-label="Contents">
            <strong>Contents</strong>
            <ol>
              <li><a href="#t1">Acceptance</a></li>
              <li><a href="#t2">The service</a></li>
              <li><a href="#t3">Your account</a></li>
              <li><a href="#t4">Authorised testing</a></li>
              <li><a href="#t5">Acceptable use</a></li>
              <li><a href="#t6">Reports and repairs</a></li>
              <li><a href="#t7">Your content and data</a></li>
              <li><a href="#t8">No warranty</a></li>
              <li><a href="#t9">Liability</a></li>
              <li><a href="#t10">Termination</a></li>
              <li><a href="#t11">Changes and contact</a></li>
            </ol>
          </nav>

          <h2 id="t1">1. Acceptance</h2>
          <p>By creating an account or using Auto Detect & Fix (&quot;the service&quot;) you agree to these terms and to the Privacy Policy. If you do not agree, do not use the service.</p>

          <h2 id="t2">2. The service</h2>
          <p>Auto Detect & Fix analyses websites using automated agents and analysers, validates the findings, and can suggest code repairs. It offers two scan modes:</p>
          <ul>
            <li><strong>The read-only stages of a scan</strong> read public pages only (GET requests, robots.txt obeyed, no forms submitted) and apply deterministic checks.</li>
            <li><strong>The active agents</strong> run in a real browser on every scan. By starting a scan you confirm that you are authorised to test the target.</li>
          </ul>
          <p>Some modules depend on tools that may be offline. The service shows such modules as unavailable and does not simulate their results.</p>

          <h2 id="t3">3. Your account</h2>
          <ul>
            <li>You must provide a valid email address and keep your password confidential.</li>
            <li>You are responsible for activity under your account. Tell the operator promptly if you suspect unauthorised use.</li>
            <li>One person per account. Do not share credentials.</li>
          </ul>

          <h2 id="t4">4. Authorised testing</h2>
          <p>By starting a scan you confirm that you own the target or have explicit permission from its owner to test it. Active testing of systems you are not authorised to test may be illegal. You alone are responsible for that confirmation, and Auto Detect & Fix records it in your audit log.</p>
          <p>The service blocks private, loopback and internal network addresses and limits request rates, but these controls do not replace your obligation to obtain permission.</p>

          <h2 id="t5">5. Acceptable use</h2>
          <p>You agree not to:</p>
          <ul>
            <li>scan or attack systems you are not permitted to test, or use the scan to harass a site or overload it;</li>
            <li>attempt to bypass the service&apos;s safeguards (target restrictions, rate limits, approval steps);</li>
            <li>probe, disrupt or gain unauthorised access to the service or other users&apos; data;</li>
            <li>upload malware or use the service for unlawful purposes.</li>
          </ul>
          <p>We may suspend accounts that breach these rules.</p>

          <h2 id="t6">6. Reports and repairs</h2>
          <ul>
            <li>Reports are aids to review. Findings may be incomplete or wrong, and heuristic or uncertain items are not confirmed defects.</li>
            <li>A scan never certifies a site as safe or unsafe.</li>
            <li>Suggested repairs are proposals. A person must review and approve them. Auto Detect & Fix does not merge or deploy changes. You are responsible for testing any change before using it in production.</li>
            <li>Benchmarks and research results shown in the product were produced by the same team and are not measurements of general accuracy.</li>
          </ul>

          <h2 id="t7">7. Your content and data</h2>
          <p>You keep ownership of the projects, targets and data you provide. You grant the service permission to process them only to run your scans, generate reports and operate the service. Scan data is kept for your retention period (default 90 days, configurable from 7 to 365 days) unless you delete it sooner.</p>
          <p>Where an AI model is enabled on the server, content from scanned pages may be sent to that model provider to produce explanations. See the Privacy Policy.</p>

          <h2 id="t8">8. No warranty</h2>
          <p>The service is provided &quot;as is&quot; and &quot;as available&quot;, without warranties of any kind, to the extent permitted by law. We do not warrant that it will be uninterrupted, error-free, or that it will find every defect or vulnerability.</p>

          <h2 id="t9">9. Liability</h2>
          <p>To the extent permitted by law, we are not liable for indirect or consequential loss, lost profits or data, or for damage caused by acting on a report or applying a suggested repair. Nothing in these terms limits liability that cannot be limited by law.</p>

          <h2 id="t10">10. Termination</h2>
          <p>You may stop using the service at any time and delete your scans and projects from the dashboard. We may suspend or end access for breach of these terms or to protect the service or others.</p>

          <h2 id="t11">11. Changes and contact</h2>
          <p>We may update these terms. The date above shows the latest revision; continued use after a change means you accept it.</p>
          <p>{mail ? <>Questions: <a href={`mailto:${mail}`}>{mail}</a>.</> : 'Questions about these terms should be sent to the operator of this service.'}</p>
        </article>
      </div>
    </>
  )
}
