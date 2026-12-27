"""Root cause, impact and fix for each kind of Simple Scan finding.

This is a written catalogue (rules a person wrote down), not a language model. Where a finding quotes a line of the page source, the code-level fix is
built FROM THAT QUOTE (the same tag with the attribute added or the address changed), so it matches the real page. A finding with no catalogue entry says
so instead of inventing advice. Root causes are the usual reasons for what was observed; the scan cannot see the site's code or server settings, so they
are worded as likely causes, not as facts."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

Code = list[dict[str, str]]


def _first_quotes(f: dict[str, Any], n: int = 3) -> list[str]:
    out = []
    for loc in f.get("locations") or []:
        sn = (loc.get("snippet") or "").strip()
        if sn.startswith("<") and sn not in out:
            out.append(sn)
        if len(out) >= n:
            break
    return out


def _after_tag(s: str, attr: str) -> str:
    m = re.match(r"<\s*(\w+)", s)
    return s if not m else s[: m.end()] + " " + attr + s[m.end() :]


def _add_alt(s: str) -> str:
    return s if re.search(r"\balt\s*=", s) else _after_tag(s, 'alt="Describe what the picture shows"')


def _noopener(s: str) -> str:
    if re.search(r"\brel\s*=\s*([\"'])(.*?)\1", s):
        return re.sub(
            r"\brel\s*=\s*([\"'])(.*?)\1", lambda m: f'rel="{m.group(2)} noopener noreferrer"', s, count=1
        )
    return _after_tag(s, 'rel="noopener noreferrer"')


def _https(s: str) -> str:
    return s.replace("http://", "https://")


def _sri(s: str) -> str:
    return re.sub(
        r"\s*/?>$",
        ' integrity="sha384-HASH_OF_THE_FILE" crossorigin="anonymous"></script>'
        if s.lower().startswith("<script")
        else ' integrity="sha384-HASH_OF_THE_FILE" crossorigin="anonymous">',
        s,
        count=1,
    )


def _label(s: str) -> str:
    return _after_tag(s, 'aria-label="What this field is for"')


def _button(s: str) -> str:
    return s + "Describe the action</button>"


def _link(s: str) -> str:
    return s + "Describe where it goes</a>"


def _quoted(label: str, fn: Callable[[str], str], lang: str = "html") -> Callable[[dict[str, Any]], Code]:
    def make(f: dict[str, Any]) -> Code:
        return [{"label": label, "language": lang, "before": q, "after": fn(q)} for q in _first_quotes(f)]

    return make


def _snippet(label: str, text: str, lang: str = "text") -> Callable[[dict[str, Any]], Code]:
    return lambda _f: [{"label": label, "language": lang, "before": "", "after": text}]


def _both(*makers: Callable[[dict[str, Any]], Code]) -> Callable[[dict[str, Any]], Code]:
    return lambda f: [c for m in makers for c in m(f)]


HEADER_FIX = (
    "Add the header in the web server or CDN configuration (it is a setting, not a change to the pages)."
)

# id -> (root cause, impact, fix, code maker or None)
ADVICE: dict[str, tuple[str, str, str, Callable[[dict[str, Any]], Code] | None]] = {
    "no_hsts": (
        "The server never sends a Strict-Transport-Security header.",
        "A visitor's first request can be intercepted and downgraded to plain http.",
        HEADER_FIX + " Start with a short max-age, raise it once https works everywhere.",
        _snippet(
            "nginx", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
        ),
    ),
    "weak_hsts": (
        "The HSTS max-age is zero or short.",
        "Browsers forget to insist on https after a short time.",
        "Raise max-age to at least 15552000 (180 days); 31536000 is the usual value.",
        _snippet("header", "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ),
    "no_csp": (
        "No Content-Security-Policy is configured.",
        "Injected scripts (XSS) and unwanted third-party code run without a browser-enforced limit.",
        HEADER_FIX
        + " Introduce it as Content-Security-Policy-Report-Only first so nothing breaks, then enforce.",
        _snippet(
            "header (starting point, adjust to the sources your pages really use)",
            "Content-Security-Policy: default-src 'self'; img-src 'self' data:; script-src 'self'; frame-ancestors 'self'",
        ),
    ),
    "no_clickjacking_protection": (
        "Neither X-Frame-Options nor a CSP frame-ancestors rule is set.",
        "Another site can load this page in a hidden frame and trick visitors into clicking.",
        HEADER_FIX,
        _snippet(
            "header", "Content-Security-Policy: frame-ancestors 'self'\n(or) X-Frame-Options: SAMEORIGIN"
        ),
    ),
    "no_nosniff": (
        "X-Content-Type-Options is not set.",
        "Browsers may treat an uploaded or mislabelled file as a script.",
        HEADER_FIX,
        _snippet("header", "X-Content-Type-Options: nosniff"),
    ),
    "no_referrer_policy": (
        "No Referrer-Policy is set.",
        "Full page addresses (which may hold ids or tokens) can be sent to other sites.",
        HEADER_FIX,
        _snippet("header", "Referrer-Policy: strict-origin-when-cross-origin"),
    ),
    "version_disclosure": (
        "The server announces its software and version in a header.",
        "It tells attackers which known weaknesses to try.",
        "Hide the version in the server configuration.",
        _snippet(
            "nginx / Apache",
            "server_tokens off;      # nginx\nServerTokens Prod       # Apache\nProxyPass... Header unset X-Powered-By",
        ),
    ),
    "cookie_flags": (
        "A cookie is set without Secure, HttpOnly or SameSite.",
        "The cookie can travel over http, be read by scripts, or be sent on cross-site requests.",
        "Set the flags where the cookie is created (framework session settings).",
        _snippet("header", "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/"),
    ),
    "cookie_flags_other_pages": (
        "Cookies on other pages lack protective flags.",
        "Same as above, on more pages.",
        "Fix once in the shared cookie/session configuration.",
        _snippet("header", "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax"),
    ),
    "mixed_content": (
        "The page asks for a file with an http:// address although the page itself is https.",
        "Browsers block or warn; anyone on the network can alter what loads.",
        "Change the address to https:// (the other host must support it) or host the file on your own site.",
        _quoted("Change the address", _https),
    ),
    "scripts_without_sri": (
        "A script from another site is loaded without an integrity hash.",
        "If that site is hacked, the attacker's code runs on your page.",
        "Add integrity and crossorigin, or host the file yourself. Compute the hash: openssl dgst -sha384 -binary file.js | openssl base64 -A",
        _quoted("Add the integrity attribute", _sri),
    ),
    "blank_without_noopener": (
        "A link that opens a new tab to another site has no rel=noopener.",
        "The opened page can redirect the original tab (reverse tabnabbing) in older browsers.",
        'Add rel="noopener noreferrer".',
        _quoted("Add rel", _noopener),
    ),
    "form_posts_to_http": (
        "A form sends its data to an http:// address.",
        "What visitors type is readable on the network.",
        "Point the form action at https://.",
        _quoted("Change the action", _https),
    ),
    "password_posts_to_http": (
        "A password form posts to an http:// address.",
        "Passwords travel unencrypted.",
        "Use https:// for the action and redirect all http traffic to https.",
        _quoted("Change the action", _https),
    ),
    "password_on_http": (
        "A password field is on a page served over http.",
        "Passwords can be read or the page altered before the visitor types.",
        "Serve the whole site over https and redirect http to https.",
        _snippet("nginx", "server { listen 80; return 301 https://$host$request_uri; }"),
    ),
    "password_form_uses_get": (
        "A password form uses the GET method.",
        "The password ends up in the address bar, history and server logs.",
        'Use method="post".',
        _quoted("Use POST", lambda s: re.sub(r"method\s*=\s*([\"'])get\1", 'method="post"', s, flags=re.I)),
    ),
    "password_posts_elsewhere": (
        "A password form posts to a different site.",
        "Passwords go to a third party.",
        "Post to your own origin unless a trusted sign-in provider is intended.",
        None,
    ),
    "no_https": (
        "The site is served over plain http.",
        "Everything between visitor and site is readable and changeable.",
        "Install a certificate (Let's Encrypt is free) and redirect http to https.",
        _snippet("nginx", "server { listen 80; return 301 https://$host$request_uri; }"),
    ),
    "http_not_redirected": (
        "The http:// address does not redirect to https://.",
        "Visitors who type the plain address stay unprotected.",
        "Add a permanent redirect from http to https.",
        _snippet(
            "nginx", "server { listen 80; server_name example.com; return 301 https://$host$request_uri; }"
        ),
    ),
    "hidden_iframe": (
        "A frame that visitors cannot see is embedded.",
        "Hidden frames are used for tracking and for loading malicious content.",
        "Remove it unless its purpose is known and needed.",
        None,
    ),
    "outdated_library": (
        "An old version of a library is still served.",
        "Old versions have published security fixes.",
        "Upgrade to a supported version and check the changelog.",
        None,
    ),
    "old_tls": (
        "The server still negotiates a retired TLS version.",
        "Old protocol versions have known weaknesses.",
        "Allow TLS 1.2 and 1.3 only.",
        _snippet("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
    ),
    "tls_expired": (
        "The certificate has expired.",
        "Browsers show a full-page warning.",
        "Renew it and automate renewal.",
        None,
    ),
    "tls_expiring": (
        "The certificate expires soon.",
        "Visitors will see a warning when it does.",
        "Renew it and automate renewal (certbot, your host's auto-renew).",
        None,
    ),
    "images_without_alt": (
        "The <img> tag has no alt attribute.",
        "Screen-reader users get no description (WCAG 1.1.1) and the picture has no text if it fails to load.",
        'Add a short description of what the picture shows; use alt="" only for pure decoration.',
        _quoted("Add alt text", _add_alt),
    ),
    "unlabeled_inputs": (
        "The form field has no label or aria-label.",
        "Screen-reader users cannot tell what to type (WCAG 1.3.1, 3.3.2).",
        "Add a visible <label for=…> (best) or an aria-label.",
        _quoted("Label the field", _label),
    ),
    "empty_buttons": (
        "The button has no text or accessible name.",
        'Screen-reader users hear just "button" (WCAG 4.1.2).',
        "Give it visible text, or an aria-label if it only shows an icon.",
        _quoted("Add a name", _button),
    ),
    "empty_links": (
        "The link has no text or accessible name.",
        'Screen-reader users hear just "link" (WCAG 2.4.4).',
        "Give it descriptive text, or an aria-label for an icon link.",
        _quoted("Add link text", _link),
    ),
    "no_lang": (
        "The <html> tag has no lang attribute.",
        "Screen readers may use the wrong pronunciation (WCAG 3.1.1).",
        "Declare the page language.",
        _snippet("html", '<html lang="en">', "html"),
    ),
    "no_title": (
        "The page has no <title>.",
        "Tabs, bookmarks and search results show nothing useful (WCAG 2.4.2).",
        "Add a short title that is unique for this page.",
        _snippet("html", "<title>Page name — Site name</title>", "html"),
    ),
    "no_viewport": (
        "There is no viewport meta tag.",
        "Phones show a shrunken desktop page.",
        "Add it to <head>.",
        _snippet("html", '<meta name="viewport" content="width=device-width, initial-scale=1">', "html"),
    ),
    "no_h1": (
        "The page has headings but no <h1>.",
        "Screen-reader users and search engines miss the main topic.",
        "Make the main heading an <h1>.",
        None,
    ),
    "heading_skip": (
        "Heading levels jump (for example h2 to h4).",
        "The outline is confusing for screen-reader users.",
        "Use consecutive levels; style size with CSS, not heading level.",
        None,
    ),
    "no_main_landmark": (
        "No <main> region.",
        "Keyboard and screen-reader users cannot jump to the content.",
        "Wrap the main content in <main>.",
        None,
    ),
    "no_skip_link": (
        "No skip-to-content link.",
        "Keyboard users must tab through the whole menu on every page.",
        "Add a first link that jumps to the main content.",
        _snippet("html", '<a href="#main" class="skip">Skip to content</a> … <main id="main">', "html"),
    ),
    "no_meta_description": (
        "The page has no meta description.",
        "Search engines write their own snippet, often a poor one.",
        "Add a 120–160 character summary.",
        _snippet("html", '<meta name="description" content="One or two sentences about this page.">', "html"),
    ),
    "duplicate_titles": (
        "Several pages share one title (often a template default).",
        "Tabs and search results cannot be told apart.",
        "Give each page its own title.",
        None,
    ),
    "title_length": (
        "The title is very short or longer than about 70 characters.",
        "Long titles are cut off in search results.",
        "Aim for roughly 30–60 characters.",
        None,
    ),
    "placeholder_text": (
        "Template or sample text reached the live page.",
        "Visitors see unfinished content; it looks unprofessional.",
        "Replace it or fix the template that fails to fill it in.",
        None,
    ),
    "thin_content": (
        "The page has very little text.",
        "Visitors and search engines get little to go on.",
        "Add useful text, or accept it if the page is mainly an app or a form.",
        None,
    ),
    "multiple_h1": ("More than one <h1>.", "Slightly harder to scan.", "Keep one main heading.", None),
    "bad_structured_data": (
        "A JSON-LD block is not valid JSON or has no @type.",
        "Search engines ignore it and rich results are lost.",
        "Fix the syntax and declare @type; check with a structured-data validator.",
        _snippet(
            "example",
            '<script type="application/ld+json">\n{"@context":"https://schema.org","@type":"Organization","name":"Your name","url":"https://example.com"}\n</script>',
            "html",
        ),
    ),
    "hard_to_read": (
        "Long sentences and long words.",
        "Many visitors give up.",
        "Shorten sentences and prefer common words.",
        None,
    ),
    "long_sentences": (
        "Sentences are very long on average.",
        "Hard to scan on small screens.",
        "Split long sentences.",
        None,
    ),
    "broken_links": (
        "The address a link points to answers with an error (page moved, removed or mistyped).",
        "Visitors reach an error page; search engines lose trust.",
        "Fix the address, redirect the old address to the new page, or remove the link.",
        None,
    ),
    "broken_external_links": (
        "The other website did not answer or returned an error.",
        "Visitors reach an error page.",
        "Re-check; if still gone, update or remove the link.",
        None,
    ),
    "redirect_chain": (
        "An address passes through several redirects.",
        "Each hop adds delay.",
        "Link straight to the final address and point old addresses directly at it.",
        None,
    ),
    "redirect_to_http": (
        "A redirect leads from https to http.",
        "Encryption is lost mid-way.",
        "Redirect to the https address.",
        None,
    ),
    "redirect_loop": (
        "Two or more redirects point at each other.",
        "The page never loads.",
        "Break the loop in the server or CMS redirect rules.",
        None,
    ),
    "links_via_redirect": (
        "Links point at addresses that redirect.",
        "A needless extra round trip.",
        "Update the links to the final address.",
        None,
    ),
    "soft_404": (
        "Missing pages answer 200 OK instead of 404.",
        "Search engines index error pages.",
        "Return a real 404 status for missing pages.",
        None,
    ),
    "bare_404_page": (
        "The missing-page screen offers no way forward.",
        "Visitors leave.",
        "Add navigation and search to the 404 page.",
        None,
    ),
    "slow_ttfb": (
        "The server took long to start answering.",
        "Every page feels slow.",
        "Look at server-side work: caching, database queries, hosting plan, a CDN.",
        None,
    ),
    "slow_pages": (
        "Pages took several seconds to download.",
        "Visitors leave.",
        "Compress, cache and reduce page weight.",
        None,
    ),
    "large_html": (
        "The HTML document is large.",
        "Slower on mobile networks.",
        "Remove inline data, paginate long lists.",
        None,
    ),
    "no_compression": (
        "The server sends text uncompressed.",
        "Several times more data is transferred.",
        "Enable gzip or brotli.",
        _snippet(
            "nginx", "gzip on; gzip_types text/css application/javascript application/json image/svg+xml;"
        ),
    ),
    "no_caching_headers": (
        "No cache rules on the page's reply.",
        "Repeat visits download everything again.",
        "Send Cache-Control for static files.",
        _snippet(
            "header", "Cache-Control: public, max-age=31536000, immutable   (for fingerprinted CSS/JS/images)"
        ),
    ),
    "many_scripts": (
        "Many separate script files load.",
        "Each is a request and may block rendering.",
        "Bundle and defer.",
        None,
    ),
    "blocking_scripts": (
        "Scripts in <head> block the page from drawing.",
        "A blank screen until they finish.",
        "Add defer (or async) to scripts that do not need to run first.",
        None,
    ),
    "many_redirects": (
        "The first request is redirected several times.",
        "Delay before anything loads.",
        "Redirect once, straight to the final address.",
        None,
    ),
    "js_console_errors": (
        "The site's own scripts, or files they need, raise errors.",
        "Features that depend on them may not work.",
        "Open the browser console on that page and fix the first error; later ones are often side effects.",
        None,
    ),
    "js_uncaught_errors": (
        "A script threw an exception nobody handled.",
        "That script stops; menus, forms or content depending on it may fail.",
        "Fix the error at the line shown or wrap the risky call in try/catch.",
        None,
    ),
    "failed_resources": (
        "The page asks for files that are missing or blocked.",
        "Missing CSS/JS breaks layout or behaviour.",
        "Check the file path (upper/lower case matters on servers), that the file was deployed, and cross-origin settings.",
        None,
    ),
    "broken_images": (
        "The image address is wrong, the file was not deployed, or the file is damaged.",
        "A gap or broken-image icon where the picture should be.",
        "Compare the src with the file's real location and case, redeploy it, or replace the file.",
        None,
    ),
    "empty_after_render": (
        "The page stays (almost) empty after scripts run.",
        "Visitors see a blank page.",
        "Check the console for errors, blocked API calls and bot protection.",
        None,
    ),
    "content_built_by_script": (
        "Content only exists after JavaScript runs.",
        "Tools and search engines that do not run scripts see little.",
        "Consider server-side rendering or pre-rendering for the pages that matter for search.",
        None,
    ),
    "trackers_present": (
        "Third-party tracking scripts are loaded.",
        "Visitor data goes to other companies.",
        "Name them in the privacy policy and ask for consent where the law requires it.",
        None,
    ),
    "no_cookie_notice": (
        "Cookies are set but no notice was found.",
        "May break consent rules in some regions.",
        "Add a consent notice that blocks non-essential cookies until accepted.",
        None,
    ),
    "no_privacy_policy": (
        "No privacy policy link was found.",
        "Visitors cannot learn what happens to their data.",
        "Publish a policy and link it from every page footer.",
        None,
    ),
}


def advice_for(f: dict[str, Any]) -> dict[str, Any]:
    entry = ADVICE.get(f.get("id", ""))
    if entry is None:
        return {
            "catalogued": False,
            "root_cause": None,
            "impact": None,
            "fix": "No written guidance exists for this check yet. Use the evidence and exact places above; the explanation under the title says what was observed.",
            "code": [],
        }
    cause, impact, fix, maker = entry
    code = maker(f) if maker else []
    if code:
        try:  # A7 for suggestions: run the scanner's own rule on the suggested code (never breaks the advice)
            from app.safescan.fixcheck import check_advice

            code = check_advice(f, code)
        except Exception:  # noqa: BLE001
            pass
    return {
        "catalogued": True,
        "root_cause": cause,
        "impact": impact,
        "fix": fix,
        "code": code,
    }


from app.safescan import advice_extra as _advice_extra  # noqa: E402,F401  (adds code + the checks that had no entry)
