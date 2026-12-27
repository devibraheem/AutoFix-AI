"""What a page says it is built with. Only reads what the entered page and its HTTP headers already show: file names of scripts and
styles, the generator tag, well-known markers in the HTML and well-known response headers. Every item states HOW it was recognised.
Nothing is probed or guessed: a technology that leaves no visible trace (or hides it) is simply not listed."""

from __future__ import annotations

import re
from typing import Any

from app.safescan.html_checks import Page

_MAX_HTML = 400_000

# (name, category, regex over the lower-cased HTML, what the user is told was seen)
_HTML_MARKERS: list[tuple[str, str, str, str]] = [
    (
        "WordPress",
        "Site builder / CMS",
        r"/wp-content/|/wp-includes/",
        "files under /wp-content/ or /wp-includes/",
    ),
    (
        "Shopify",
        "Site builder / CMS",
        r"cdn\.shopify\.com|shopify\.theme",
        "files loaded from cdn.shopify.com",
    ),
    (
        "Wix",
        "Site builder / CMS",
        r"static\.wixstatic\.com|static\.parastorage\.com",
        "files loaded from Wix servers",
    ),
    (
        "Squarespace",
        "Site builder / CMS",
        r"static1\.squarespace\.com|squarespace-cdn\.com",
        "files loaded from Squarespace servers",
    ),
    (
        "Webflow",
        "Site builder / CMS",
        r"data-wf-page=|webflow\.js|assets\.website-files\.com",
        "Webflow attributes or files",
    ),
    (
        "Drupal",
        "Site builder / CMS",
        r"drupal\.settings|/sites/default/files/",
        "Drupal settings or file paths",
    ),
    ("Joomla", "Site builder / CMS", r"/media/jui/|/media/system/js/", "Joomla file paths"),
    ("Magento", "Site builder / CMS", r"/static/version\d+/|mage-cache-storage", "Magento file paths"),
    (
        "WooCommerce",
        "Shop software",
        r"/plugins/woocommerce/|woocommerce-(?:layout|general|smallscreen)\.css|class=[\"']?[^\"'>]*woocommerce",
        "WooCommerce styles, scripts or page classes",
    ),
    (
        "Next.js",
        "Web framework",
        r"/_next/static/|__next_data__",
        "files under /_next/ or the __NEXT_DATA__ block",
    ),
    ("Nuxt", "Web framework", r"/_nuxt/|window\.__nuxt__", "files under /_nuxt/"),
    ("Gatsby", "Web framework", r"/page-data/|___gatsby", "Gatsby page-data files"),
    (
        "React",
        "Web framework",
        r"data-reactroot|react-dom|react\.production",
        "React markers in the page or script names",
    ),
    (
        "Vue.js",
        "Web framework",
        r"vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js|data-v-[0-9a-f]{6,8}|data-server-rendered",
        "Vue file names or markers",
    ),
    ("Angular", "Web framework", r"ng-version=|<app-root|ng-app", "Angular markers"),
    ("Svelte", "Web framework", r"svelte-[a-z0-9]{5,8}", "Svelte class names"),
    ("Alpine.js", "Web framework", r"alpine(\.min)?\.js|x-data=", "Alpine markers"),
    ("Tailwind CSS", "Styling", r"tailwind(\.min)?\.css|cdn\.tailwindcss\.com", "a Tailwind stylesheet"),
    ("Font Awesome", "Icons", r"font-?awesome|fa-solid|fontawesome", "Font Awesome files or classes"),
    ("Google Fonts", "Fonts", r"fonts\.googleapis\.com|fonts\.gstatic\.com", "fonts loaded from Google"),
    (
        "Google Tag Manager",
        "Marketing tag",
        r"googletagmanager\.com/gtm\.js|googletagmanager\.com/gtag",
        "Google Tag Manager script",
    ),
    ("Cloudflare", "Network / CDN", r"/cdn-cgi/", "Cloudflare service paths (/cdn-cgi/)"),
    ("reCAPTCHA", "Bot protection", r"google\.com/recaptcha|recaptcha/api\.js", "Google reCAPTCHA script"),
]

_VERSIONED: list[tuple[str, str, str, str]] = [
    # (name, category, regex that shows the library is used, file-name token that is followed by its version)
    ("jQuery", "Script library", r"jquery[-.]?(?:min[-.]?)?(?:\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", "jquery"),
    ("jQuery UI", "Script library", r"jquery-ui[-.]?(?:\d+\.\d+(?:\.\d+)?)?", "jquery-ui"),
    (
        "Bootstrap",
        "Styling",
        r"bootstrap[-.]?(?:min[-.]?)?(?:\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.(?:css|js)",
        "bootstrap",
    ),
    ("Lodash", "Script library", r"lodash[-.]?(?:\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", "lodash"),
    ("Moment.js", "Script library", r"moment(?:\.min)?[-.]?(?:\d+\.\d+(?:\.\d+)?)?\.js", "moment"),
    ("Modernizr", "Script library", r"modernizr[-.]?(?:\d+\.\d+(?:\.\d+)?)?", "modernizr"),
    ("Popper", "Script library", r"popper(?:\.min)?[-.]?(?:\d+\.\d+(?:\.\d+)?)?\.js", "popper"),
]

# response header -> (name, category, what is shown)
_HEADER_MARKERS: list[tuple[str, str, str, str]] = [
    ("cf-ray", "Cloudflare", "Network / CDN", "the cf-ray response header"),
    ("x-amz-cf-id", "Amazon CloudFront", "Network / CDN", "the x-amz-cf-id response header"),
    ("x-vercel-id", "Vercel", "Hosting", "the x-vercel-id response header"),
    ("x-nf-request-id", "Netlify", "Hosting", "the x-nf-request-id response header"),
    ("x-github-request-id", "GitHub Pages", "Hosting", "the x-github-request-id response header"),
    ("x-azure-ref", "Microsoft Azure Front Door", "Network / CDN", "the x-azure-ref response header"),
    ("x-served-by", "Fastly (or a Varnish cache)", "Network / CDN", "the x-served-by response header"),
    ("x-wix-request-id", "Wix", "Site builder / CMS", "the x-wix-request-id response header"),
    ("x-shopify-stage", "Shopify", "Site builder / CMS", "the x-shopify-stage response header"),
    ("x-drupal-cache", "Drupal", "Site builder / CMS", "the x-drupal-cache response header"),
    ("x-pingback", "WordPress", "Site builder / CMS", "the x-pingback response header"),
]

# "outdated" notes are only given where there is a published, citable fact (jQuery before 3.5.0: CVE-2020-11022 and CVE-2020-11023).
_OLD_NOTE = "This version is older than 3.5.0. Versions before 3.5.0 have published cross-site scripting issues (CVE-2020-11022 and CVE-2020-11023, fixed in 3.5.0)."


def _split_generator(raw: str) -> tuple[str, str | None]:
    """'Drupal 11 (https://www.drupal.org)' -> ('Drupal', '11'); 'Joomla! - Open Source Content Management' -> ('Joomla', None)."""
    text = re.sub(r"\(.*?\)", "", raw).strip()
    first = re.match(r"[A-Za-z][A-Za-z0-9.+]*", text)
    if not first:
        return text[:40], None
    rest = text[first.end() :]
    ver = re.match(r"[\s!:-]*v?(\d+(?:\.\d+){0,2})", rest, re.I)
    return first.group(0)[:40], (ver.group(1) if ver else None)


def _ver(v: str | None) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


def detect(
    html: str, headers: list[tuple[str, str]], page: Page | None, *, final_url: str = ""
) -> dict[str, Any]:
    low = html[:_MAX_HTML].lower()
    hdr = {k.lower(): v for k, v in headers}
    items: dict[str, dict[str, Any]] = {}

    def put(name: str, cat: str, how: str, version: str | None = None, note: str | None = None) -> None:
        cur = items.get(name)
        if cur is None:
            items[name] = {"name": name, "category": cat, "version": version, "how": how, "note": note}
        elif version and not cur["version"]:
            cur["version"], cur["note"] = version, note or cur["note"]

    server = hdr.get("server", "").strip()
    if server:
        m = re.match(r"([A-Za-z][\w .\-]*?)(?:/(\S+))?(?:\s|$)", server)
        put(
            m.group(1).strip() if m else server[:40],
            "Web server",
            "the Server response header",
            (m.group(2) if m else None),
        )
    powered = hdr.get("x-powered-by", "").strip()
    if powered:
        m = re.match(r"([A-Za-z][\w .\-]*?)(?:/(\S+))?$", powered)
        put(
            m.group(1).strip() if m else powered[:40],
            "Server language / framework",
            "the X-Powered-By response header",
            (m.group(2) if m else None),
        )
    gen = hdr.get("x-generator", "").strip()
    if gen:
        gname, gver = _split_generator(gen)
        put(gname, "Site builder / CMS", "the X-Generator response header", gver)
    for header, name, cat, how in _HEADER_MARKERS:
        if header in hdr:
            put(name, cat, how)
    if "set-cookie" in hdr or any(k == "set-cookie" for k, _ in headers):
        cookies = " ".join(v.lower() for k, v in headers if k == "set-cookie")
        for needle, name, cat in (
            ("phpsessid", "PHP", "Server language / framework"),
            ("laravel_session", "Laravel", "Server language / framework"),
            ("asp.net_sessionid", "ASP.NET", "Server language / framework"),
            ("jsessionid", "Java servlet server", "Server language / framework"),
            ("csrftoken=", "Django", "Server language / framework"),
            ("_rails", "Ruby on Rails", "Server language / framework"),
        ):
            if needle in cookies:
                put(name, cat, f"a cookie named like {needle.strip('=')}")

    head = html[:_MAX_HTML]
    for m2 in re.finditer(r"<meta\s[^>]*?name\s*=\s*[\"']?generator[\"']?[^>]*>", head, re.I):
        c = re.search(r"content\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", m2.group(0), re.I)
        if c:
            gname, gver = _split_generator(next(g for g in c.groups() if g is not None))
            if gname:
                put(gname, "Site builder / CMS", "the generator tag in the page", gver)

    for name, cat, rx, how in _HTML_MARKERS:
        if re.search(rx, low):
            put(name, cat, how)
    sources = " ".join(
        [*(page.scripts if page else []), *re.findall(r"<link[^>]+href=[\"']([^\"']+)", low)]
    ).lower()
    for name, cat, rx, token in _VERSIONED:
        if re.search(rx, sources):
            vm = re.search(re.escape(token) + r"(?:[-./@]|\.min[-.])v?(\d+\.\d+(?:\.\d+)?)", sources)
            ver = vm.group(1) if vm else None
            note = _OLD_NOTE if name == "jQuery" and ver and _ver(ver) < (3, 5, 0) else None
            put(name, cat, "a script or style file named " + token, ver, note)

    doctype = re.match(r"\s*<!doctype\s+([^>]+)>", low)
    structure: dict[str, Any] = {
        "html_version": (
            "HTML5"
            if doctype and doctype.group(1).strip() == "html"
            else (doctype.group(1).strip()[:40] if doctype else "no doctype (browsers use quirks mode)")
        )
    }
    if page is not None:
        structure.update(
            {
                "headings": len(page.headings),
                "links": page.links,
                "images": page.images,
                "forms": len(page.forms),
                "form_fields": page.inputs,
                "scripts": len(page.scripts) + page.inline_scripts,
                "stylesheets": page.stylesheets,
                "embedded_frames": len(page.iframes),
                "language": page.lang,
            }
        )
    order = {
        "Site builder / CMS": 0,
        "Shop software": 1,
        "Web framework": 2,
        "Server language / framework": 3,
        "Web server": 4,
        "Hosting": 5,
        "Network / CDN": 6,
    }
    out = sorted(items.values(), key=lambda x: (order.get(x["category"], 9), x["name"]))
    return {
        "items": out,
        "structure": structure,
        "note": "Recognised from visible traces only (file names, tags, headers). A technology that leaves no trace is not listed, and a trace can be copied by another tool.",
    }
