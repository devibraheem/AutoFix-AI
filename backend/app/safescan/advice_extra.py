"""Second half of the advice catalogue: code for checks that had only text, and entries for checks that had none.

Same rules as advice.py: written by a person, worded as likely causes, never invented per finding. Code is either built from the
quoted line of the page (`_quoted`) or a labelled starting point to adapt (`_snippet`). Checks that describe the VISITOR's safety
(reputation, domain age ...) have no site-owner code by design; they are listed in NO_CODE_BY_DESIGN and say what to do instead."""

from __future__ import annotations

import re

from app.safescan.advice import ADVICE, _after_tag, _both, _quoted, _snippet

_NGINX = "nginx"


def _defer(s: str) -> str:
    return s if re.search(r"\b(defer|async)\b", s) else _after_tag(s, "defer")


def _post(s: str) -> str:
    return re.sub(r"method\s*=\s*([\"'])get\1", 'method="post"', s, flags=re.I)


# ---------------------------------------------------------------- code added to entries that already have text
CODE_FOR_EXISTING = {
    "bare_404_page": _snippet(
        "nginx: a real error page with a 404 status",
        "error_page 404 /404.html;\nlocation = /404.html { internal; }",
    ),
    "soft_404": _snippet(
        "Express: answer unknown addresses with a real 404 status",
        "app.use((req, res) => res.status(404).sendFile(path.join(__dirname, 'public', '404.html')));",
        "javascript",
    ),
    "blocking_scripts": _quoted("Load the script without blocking the page", _defer),
    "broken_links": _snippet(
        "Find each broken address again before fixing it", "curl -sI -o /dev/null -w '%{http_code}\\n' https://YOUR-SITE/the-broken-path"
    ),
    "broken_external_links": _snippet(
        "Check the target, then update or remove the link",
        "curl -sIL -o /dev/null -w '%{http_code} %{url_effective}\\n' https://other-site/the-page",
    ),
    "broken_images": _snippet(
        "Confirm the file exists in the build output, then correct the path",
        "curl -sI https://YOUR-SITE/images/the-file.png | head -n 1\n<img src=\"/images/the-file.png\" alt=\"Describe the picture\" width=\"600\" height=\"400\">",
        "html",
    ),
    "failed_resources": _snippet(
        "nginx: serve the built files and fail clearly",
        "location /assets/ { root /var/www/app; try_files $uri =404; expires 7d; }",
    ),
    "content_built_by_script": _snippet(
        "Give visitors and search engines the content without running scripts",
        "<noscript>This page needs JavaScript. The main content: <a href=\"/plain\">plain version</a></noscript>\n"
        "// Next.js: render on the server\nexport async function getServerSideProps() { return { props: await loadData() } }",
        "html",
    ),
    "empty_after_render": _snippet(
        "Show a state while data loads and when it fails (React)",
        "if (error) return <p role=\"alert\">Could not load. Try again.</p>;\nif (!data) return <p>Loading...</p>;\nreturn <List items={data} />;",
        "javascript",
    ),
    "duplicate_titles": _snippet(
        "One specific title per page",
        "<title>Product name - Category | Brand</title>   <!-- different on every page, about 30-60 characters -->",
        "html",
    ),
    "title_length": _snippet(
        "A title that fits the search result line", "<title>What the page is about, in about 30-60 characters | Brand</title>", "html"
    ),
    "heading_skip": _snippet(
        "Do not skip levels", "<h1>Page title</h1>\n<h2>Section</h2>\n<h3>Part of the section</h3>", "html"
    ),
    "multiple_h1": _snippet(
        "One h1 per page, sections use h2", "<h1>The one main title</h1>\n<h2>Section</h2>\n<h2>Another section</h2>", "html"
    ),
    "no_h1": _snippet("Add one main heading", "<main>\n  <h1>What this page is about</h1>\n</main>", "html"),
    "no_main_landmark": _snippet(
        "Wrap the main content", "<header>...</header>\n<nav>...</nav>\n<main id=\"content\">\n  ...the page's own content...\n</main>\n<footer>...</footer>", "html"
    ),
    "hidden_iframe": _snippet(
        "Remove the hidden frame, or make a needed one visible and titled",
        '<iframe src="https://trusted.example/widget" title="What the frame shows" width="600" height="400"></iframe>',
        "html",
    ),
    "js_console_errors": _snippet(
        "Guard the failing access and show a message instead of failing silently",
        "const name = user?.profile?.name ?? 'Guest';\ntry { await loadItems(); } catch (e) { showError('Could not load items'); }",
        "javascript",
    ),
    "js_uncaught_errors": _snippet(
        "Catch what escapes and report it so it can be found",
        "window.addEventListener('error', e => navigator.sendBeacon('/log', JSON.stringify({ msg: e.message, src: e.filename, line: e.lineno })));\n"
        "window.addEventListener('unhandledrejection', e => navigator.sendBeacon('/log', String(e.reason)));",
        "javascript",
    ),
    "large_html": _snippet(
        "Compress text responses",
        "gzip on;\ngzip_types text/html text/css application/javascript application/json image/svg+xml;\ngzip_min_length 1024;",
    ),
    "links_via_redirect": _snippet(
        "Link straight to the final address", '<a href="/final-page/">Text</a>   <!-- instead of the old address that redirects -->', "html"
    ),
    "many_redirects": _snippet(
        "nginx: one redirect to the final address",
        "server { listen 80; server_name example.com www.example.com; return 301 https://example.com$request_uri; }",
    ),
    "redirect_chain": _snippet(
        "nginx: send old addresses straight to the final one", "location = /old { return 301 /final; }"
    ),
    "redirect_loop": _snippet(
        "Find the two rules that point at each other",
        "curl -sIL --max-redirs 10 https://YOUR-SITE/looping-path | grep -i -E '^(HTTP|location)'",
    ),
    "redirect_to_http": _snippet(
        "Redirect to https, never to http", "return 301 https://$host$request_uri;   # nginx\nRedirect permanent / https://example.com/   # Apache"
    ),
    "many_scripts": _snippet(
        "Bundle and split (Vite)",
        "build: { rollupOptions: { output: { manualChunks: { vendor: ['react', 'react-dom'] } } } }",
        "javascript",
    ),
    "no_cookie_notice": _snippet(
        "Ask before non-essential cookies; a minimal banner",
        '<div id="cookie-banner" role="dialog" aria-label="Cookies">We use cookies for statistics. '
        '<button id="accept">Accept</button> <button id="decline">Decline</button> <a href="/privacy">Details</a></div>',
        "html",
    ),
    "no_privacy_policy": _snippet(
        "Link the policy from every page footer", '<footer><a href="/privacy">Privacy policy</a> · <a href="/terms">Terms</a></footer>', "html"
    ),
    "outdated_library": _snippet(
        "See what is old, update, and run the tests", "npm outdated\nnpm install LIBRARY@latest\nnpm test && npm audit", "bash"
    ),
    "password_posts_elsewhere": _both(
        _quoted("Post the form to your own address over https", _post),
        _snippet("Example", '<form method="post" action="/login">...</form>', "html"),
    ),
    "slow_pages": _snippet(
        "nginx: cache what does not change per visitor",
        "proxy_cache_path /var/cache/nginx keys_zone=app:10m max_size=200m;\nlocation / { proxy_cache app; proxy_cache_valid 200 5m; proxy_pass http://app; }",
    ),
    "slow_ttfb": _snippet(
        "Cache the response and keep the connection warm",
        "proxy_cache app; proxy_cache_valid 200 5m; proxy_cache_use_stale updating error timeout;\nkeepalive_timeout 65;",
    ),
    "tls_expired": _snippet(
        "Renew the certificate now (Let's Encrypt)", "sudo certbot renew --force-renewal && sudo systemctl reload nginx", "bash"
    ),
    "tls_expiring": _snippet(
        "Make renewal automatic", "sudo certbot renew --dry-run\n# systemd timer or cron: 0 3 * * * certbot renew --quiet", "bash"
    ),
    "trackers_present": _snippet(
        "Load trackers only after consent",
        "if (localStorage.getItem('consent') === 'yes') {\n  const s = document.createElement('script'); s.src = 'https://tracker.example/t.js'; document.head.appendChild(s);\n}",
        "javascript",
    ),
}

# ---------------------------------------------------------------- checks that had no entry at all
_NEW = {
    "hidden_iframe_page": (
        "A page contains a frame that is hidden or has no size.",
        "Hidden frames are used for tracking and for attacks; visitors cannot see what loads in them.",
        "Remove it unless it is needed. If it is needed, give it a visible size and a title.",
        _snippet("A visible, titled frame", '<iframe src="https://trusted.example/widget" title="What it shows" width="600" height="400" sandbox></iframe>', "html"),
    ),
    "no_security_txt": (
        "No /.well-known/security.txt file tells researchers how to report a problem.",
        "Someone who finds a weakness has no obvious way to tell you.",
        "Publish the file at /.well-known/security.txt.",
        _snippet("security.txt", "Contact: mailto:security@YOUR-DOMAIN\nExpires: 2027-12-31T23:59:00Z\nPreferred-Languages: en", "text"),
    ),
    "sensitive_data_unsafe_transport": (
        "A form that asks for sensitive data does not send it over https or goes to another site.",
        "What visitors type can be read or redirected.",
        "Serve the page and the form action over https and post to your own server.",
        _snippet("Form", '<form method="post" action="https://YOUR-SITE/submit" autocomplete="on">...</form>', "html"),
    ),
    "sensitive_form_other_site": (
        "A sensitive form sends its data to a different website.",
        "That other site receives what visitors type; they may not expect it.",
        "Send the data to your own server, and from there to the other service if needed.",
        _snippet("Form", '<form method="post" action="/submit">...</form>', "html"),
    ),
    "personal_data_over_http": (
        "A form that asks for personal data is on a page served over http.",
        "The data and the page can be read or changed on the network.",
        "Serve the whole site over https and redirect http to https.",
        _snippet(_NGINX, "server { listen 80; return 301 https://$host$request_uri; }"),
    ),
    "personal_data_forms": (
        "Forms collect personal data (email, phone or password).",
        "This is normal, but it needs a stated purpose and care.",
        "Ask only for what is needed, link the privacy policy beside the form, and use https.",
        _snippet("Beside the form", '<p>We use your email only to reply. <a href="/privacy">Privacy policy</a></p>', "html"),
    ),
    "collects_visitor_data": (
        "The site asks visitors for personal details.",
        "Informational: visitors should know what is collected and why.",
        "State the purpose near each form and keep the privacy policy reachable.",
        None,
    ),
    "many_third_parties": (
        "Content is loaded from many other domains.",
        "Each one can see your visitors, slow the page or fail.",
        "Keep the ones you need, remove or self-host the rest.",
        _snippet("Limit where scripts may come from", "Content-Security-Policy: script-src 'self' https://needed-cdn.example"),
    ),
    "tracking_cookies_on_first_response": (
        "Tracking-style cookies are set before the visitor has chosen anything.",
        "Many privacy rules require consent first.",
        "Set such cookies only after consent.",
        _snippet("Consent first", "if (consent.analytics) { startAnalytics(); }", "javascript"),
    ),
    "emails_in_text": (
        "Email addresses are written in plain text.",
        "Address-collecting robots read them and send spam.",
        "Use a contact form, or hide the address from simple robots.",
        _snippet("Contact form instead of an address", '<form method="post" action="/contact"><label>Message <textarea name="m" required></textarea></label><button>Send</button></form>', "html"),
    ),
    "no_navigation": (
        "The home page has no navigation element and very few links.",
        "Visitors and search engines cannot find the rest of the site.",
        "Add a nav element with the main sections.",
        _snippet("Navigation", '<nav aria-label="Main"><a href="/">Home</a> <a href="/products">Products</a> <a href="/about">About</a> <a href="/contact">Contact</a></nav>', "html"),
    ),
    "inconsistent_navigation": (
        "Some pages have a navigation element and others do not.",
        "Visitors lose their way on the pages without it.",
        "Put the navigation in the shared layout so every page gets it.",
        _snippet("Shared layout (React)", "<Layout><Nav /><Outlet /></Layout>", "javascript"),
    ),
    "no_favicon": (
        "No favicon is declared.",
        "Browsers request /favicon.ico anyway, tabs look unfinished and logs fill with 404s.",
        "Declare one in the head.",
        _snippet("Head", '<link rel="icon" href="/favicon.ico" sizes="any">\n<link rel="icon" href="/icon.svg" type="image/svg+xml">', "html"),
    ),
    "no_contact_info": (
        "No contact, support or about link was found.",
        "Visitors cannot reach you, and a site with no contact details looks less trustworthy.",
        "Add a contact page and link it from the footer.",
        _snippet("Footer", '<footer><a href="/contact">Contact</a> · <a href="/about">About</a> · <a href="mailto:hello@YOUR-DOMAIN">hello@YOUR-DOMAIN</a></footer>', "html"),
    ),
    "no_search": (
        "A large site has no search box.",
        "Visitors cannot find a page by name.",
        "Add a search form.",
        _snippet("Search", '<form role="search" action="/search"><label>Search <input type="search" name="q"></label><button>Go</button></form>', "html"),
    ),
    "redirect_chains": (
        "Internal pages are reached through two or more redirects.",
        "Each hop adds delay and may lose search ranking.",
        "Link to, and redirect straight to, the final address.",
        _snippet(_NGINX, "location = /old-page { return 301 /final-page; }"),
    ),
    "scam_wording": (
        "The text uses wording typical of scams (urgency, prizes, payment by gift card ...).",
        "Visitors may leave, and mail or search filters may flag the site.",
        "Review the wording. This is a signal about text, not proof of anything.",
        None,
    ),
    "cross_site_redirect": (
        "The address redirects to a different domain.",
        "Visitors end up somewhere other than the link suggested.",
        "If it is yours (a rebrand or a shortener), say so on the page. If not, find out what sets the redirect.",
        _snippet("Check where it goes", "curl -sIL https://THE-LINK | grep -i -E '^(HTTP|location)'", "bash"),
    ),
    "meta_refresh_other_site": (
        "The page forwards visitors to another domain with a meta refresh.",
        "Used by phishing and ad pages; visitors do not choose it.",
        "Remove it, or replace it with a visible link.",
        _snippet("Visible link instead", '<p>This page moved: <a href="https://new-site.example/">go to the new address</a></p>', "html"),
    ),
    "tls_not_trusted": (
        "The TLS certificate is not trusted by browsers (self-signed, wrong name, or an incomplete chain).",
        "Visitors see a full-page warning.",
        "Install a certificate from a public authority and include the intermediate certificate.",
        _snippet("Let's Encrypt", "sudo certbot --nginx -d example.com -d www.example.com", "bash"),
    ),
    "unreachable": (
        "The page could not be read at the time of the scan.",
        "Visitors may not reach it either.",
        "Check that the server is up, the name resolves and the firewall allows the request.",
        _snippet("Check from outside", "curl -sv https://YOUR-SITE -o /dev/null 2>&1 | head -n 20", "bash"),
    ),
    "login_form": (
        "The page contains a password form.",
        "Informational: a login form is normal, but only on a page served over https.",
        "Make sure the page and the action are https.",
        None,
    ),
    "ip_literal_host": (
        "The address is a bare IP number, not a domain name.",
        "Legitimate public sites rarely use one; certificates cannot name it properly.",
        "Use a domain name.",
        None,
    ),
    "punycode_host": (
        "The domain uses internationalised (xn--) characters.",
        "These can imitate a well-known name with look-alike letters. It can also be an honest non-Latin name.",
        "A visitor should check the spelling. If it is your own, nothing to fix.",
        None,
    ),
    "deep_subdomain": (
        "The host name has many subdomain levels.",
        "Phishing addresses often hide the real domain behind many levels.",
        "Informational for visitors. Owners can use a shorter name.",
        None,
    ),
    "tls_new": (
        "The TLS certificate was issued in the last 7 days.",
        "Informational: new certificates are normal after renewal, but unusual on an old brand.",
        "Nothing to fix.",
        None,
    ),
    "domain_very_new": (
        "The domain was registered a very short time ago.",
        "Throw-away scam sites are often new. A new genuine business is also possible.",
        "Visitors should look for other signs of trust. Owners: add contact details and a policy page.",
        None,
    ),
    "domain_new": (
        "The domain was registered recently.",
        "Weak signal on its own.",
        "Nothing to fix; it passes with time.",
        None,
    ),
    "domain_age_unknown": (
        "The domain age could not be checked.",
        "Informational.",
        "Nothing to fix.",
        None,
    ),
    "safe_browsing_listed": (
        "Google Safe Browsing lists this address as unsafe.",
        "Browsers show a red warning page.",
        "Visitors should not continue. Owners: remove the malicious content, then request a review in Google Search Console.",
        None,
    ),
    "safe_browsing_not_checked": (
        "The Google Safe Browsing list was not checked (no key configured).",
        "The result says nothing about the list either way.",
        "Configure a Safe Browsing key to include this check.",
        None,
    ),
    "lookalike_domain": (
        "The domain name looks like a well-known brand's name (swapped, added or look-alike letters).",
        "Fake login and shop pages use such names to be mistaken for the real site. An honest site can also resemble a brand by chance.",
        "Visitors should type the brand's real address themselves instead of following this link. If it is your own name, nothing to fix.",
        None,
    ),
    "urlhaus_listed": (
        "abuse.ch URLhaus lists this address as distributing malware.",
        "Security tools and browsers may block it.",
        "Visitors should not open or download anything from it. Owners: remove the malicious files, find how they got there, and ask for a review on abuse.ch.",
        None,
    ),
    "crypto_miner_script": (
        "A script matches a known in-browser crypto-mining library.",
        "It would use the visitor's processor and battery to mine coins, often without telling them.",
        "Visitors should leave. Owners: remove the script and look for how it was added (a hacked plugin, a tampered template or a compromised third-party file).",
        None,
    ),
    "keystroke_exfil_pattern": (
        "An inline script listens to key presses and also sends data out.",
        "A keylogger works this way. Search suggestions and shortcuts look the same, and the sent data was not inspected.",
        "Owners: read that script and confirm what it sends. Visitors: avoid typing passwords here until that is explained.",
        None,
    ),
    "obfuscated_script": (
        "A script uses techniques that hide what the code does (packed eval, decoded eval, long escaped strings).",
        "Malicious code is often hidden this way. Some licensing and anti-copy code does it honestly.",
        "Owners: check where the script came from and replace it with a readable source you trust.",
        None,
    ),
    "onion_link": (
        "The page links to a Tor (.onion) address.",
        "Such links open only through the Tor network. This is legal and used by some privacy services, so it proves nothing by itself.",
        "Visitors: do not follow it unless you know what it is. Owners: if it is intentional, say what it is on the page.",
        None,
    ),
    "blocked_hop": (
        "A redirect pointed to an address that cannot be inspected (private or internal).",
        "The scan stopped there on purpose.",
        "A public page that redirects to an internal address is a misconfiguration; fix the redirect target.",
        None,
    ),
}

NO_CODE_BY_DESIGN = {k for k, v in _NEW.items() if v[3] is None} | {
    "hard_to_read",
    "long_sentences",
    "thin_content",
    "placeholder_text",
}


def install() -> None:
    for fid, maker in CODE_FOR_EXISTING.items():
        if fid in ADVICE:
            c, i, f, old = ADVICE[fid]
            if old is None:
                ADVICE[fid] = (c, i, f, maker)
    for fid, entry in _NEW.items():
        ADVICE.setdefault(fid, entry)


install()
