import { PageHero } from '../components/PageHero'
import { contactEmail, LEGAL_UPDATED } from '../lib/site'

export function PrivacyPage() {
  const mail = contactEmail()
  return (
    <>
      <PageHero title="Privacy Policy" eyebrow="Legal">What we collect, why, where it is kept and the choices you have.</PageHero>
      <div className="container narrow-w">
        <article className="prose" data-testid="privacy">
          <p className="updated">Last updated: {LEGAL_UPDATED}</p>
          <nav className="toc" aria-label="Contents">
            <strong>Contents</strong>
            <ol>
              <li><a href="#p1">Information we collect</a></li>
              <li><a href="#p2">How we use it</a></li>
              <li><a href="#p3">Where it is stored and who processes it</a></li>
              <li><a href="#p4">Retention and deletion</a></li>
              <li><a href="#p5">Security</a></li>
              <li><a href="#p6">Cookies and local storage</a></li>
              <li><a href="#p7">Your choices</a></li>
              <li><a href="#p8">Changes and contact</a></li>
            </ol>
          </nav>

          <h2 id="p1">1. Information we collect</h2>
          <ul>
            <li><strong>Account data:</strong> your email address, an optional display name, and your password (stored only as a salted hash by Supabase Auth).</li>
            <li><strong>Scan inputs:</strong> projects (name, platform, optional repository URL), target URLs, the authorisation you confirm, and the options you choose.</li>
            <li><strong>Scan results:</strong> findings, reports, and evidence collected from the scanned site, such as screenshots, page HTML, request records and console messages. Evidence can contain whatever the scanned page displays.</li>
            <li><strong>Audit log:</strong> security-relevant actions on your account (for example profile changes and scan creation) with timestamps.</li>
            <li><strong>Technical data:</strong> standard server logs of requests to the API (such as time and status), used to operate and secure the service.</li>
          </ul>
          <p>We do not ask for payment details, and we do not sell personal data.</p>

          <h2 id="p2">2. How we use it</h2>
          <ul>
            <li>To authenticate you and keep your data separate from other users&apos;.</li>
            <li>To run scans, build reports, suggest repairs and verify them.</li>
            <li>To enforce rate limits and safety controls, and to investigate abuse.</li>
          </ul>

          <h2 id="p3">3. Where it is stored and who processes it</h2>
          <ul>
            <li><strong>Supabase</strong> provides authentication, the database and private file storage. Access rules (row-level security) restrict each user to their own rows and files; evidence files live in private buckets that are not publicly accessible.</li>
            <li><strong>Scanned sites</strong> receive the requests our scanners make, from our servers. The read-only stages make read-only requests; it also looks up the scanned domain&apos;s registration data through a public RDAP service, and, when configured on the server, sends the URL to Google Safe Browsing.</li>
            <li><strong>AI model provider:</strong> where an AI model (Google Gemini) is enabled on the server, excerpts of scan results and, for design review, page screenshots may be sent to it to produce explanations. The rule-based analysers do not use an AI model; only the AI crew does. If no model is configured, nothing is sent.</li>
            <li><strong>GitHub:</strong> a repository URL you add to a project is stored as text. The current Repair Center records suggestions and your approval; it does not read or write your repository.</li>
          </ul>

          <h2 id="p4">4. Retention and deletion</h2>
          <ul>
            <li>Finished scans and their files are deleted automatically after your retention period: 90 days by default, adjustable from 7 to 365 days in Settings.</li>
            <li>You can delete individual scans from the Scan page; their private files are removed with them.</li>
            <li>The audit log is kept to protect accounts and the service.</li>
            <li>To delete your account entirely, {mail ? <>contact <a href={`mailto:${mail}`}>{mail}</a></> : 'contact the operator of this service'}. Self-service account deletion is not available yet.</li>
          </ul>

          <h2 id="p5">5. Security</h2>
          <ul>
            <li>Connections use HTTPS in production. Sessions use short-lived tokens that the API verifies on every request.</li>
            <li>The browser only holds the public Supabase key; privileged keys stay on the server.</li>
            <li>Scanners refuse private and internal network addresses, and secrets found in scanned pages are shortened or redacted in reports.</li>
            <li>No system is perfectly secure. If you find a vulnerability, please tell the operator so it can be fixed.</li>
          </ul>

          <h2 id="p6">6. Cookies and local storage</h2>
          <p>We use browser storage only to keep you signed in (your Supabase session). We do not use advertising or analytics trackers on this website.</p>

          <h2 id="p7">7. Your choices</h2>
          <ul>
            <li>Update your display name and retention period in Settings; change your password at any time.</li>
            <li>Delete scans and projects whenever you wish.</li>
            <li>Ask for a copy of, correction of, or deletion of your personal data through the contact below. Depending on where you live, you may have additional legal rights.</li>
          </ul>

          <h2 id="p8">8. Changes and contact</h2>
          <p>We will update this page when our handling of data changes; the date above shows the latest revision.</p>
          <p>{mail ? <>Privacy questions: <a href={`mailto:${mail}`}>{mail}</a>.</> : 'Privacy questions should be sent to the operator of this service.'}</p>
        </article>
      </div>
    </>
  )
}
