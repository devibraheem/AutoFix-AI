"""Static analysis of the fetched HTML (stdlib parser only; nothing is executed, nothing is requested). What it cannot see: content that
JavaScript adds after load, and anything behind a login."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

_FORM_SKIP = {"hidden", "submit", "button", "image", "reset"}
_VOID = {
    "img",
    "input",
    "meta",
    "link",
    "br",
    "hr",
    "base",
    "source",
    "area",
    "col",
    "embed",
    "param",
    "track",
    "wbr",
}


def _hidden_iframe(a: dict[str, str]) -> bool:
    style = (a.get("style") or "").replace(" ", "").lower()
    small = lambda v: v is not None and v.strip().rstrip("px") in ("0", "1")  # noqa: E731
    return (
        "display:none" in style
        or "visibility:hidden" in style
        or small(a.get("width"))
        or small(a.get("height"))
        or a.get("hidden") is not None
    )


@dataclass
class Page:
    title: str = ""
    lang: str | None = None
    has_viewport: bool = False
    h1_count: int = 0
    headings: list[int] = field(default_factory=list)
    images: int = 0
    images_without_alt: int = 0
    inputs: int = 0
    inputs_unlabeled: int = 0
    buttons_empty: int = 0
    links: int = 0
    links_empty: int = 0
    external_links: int = 0
    forms: list[dict] = field(default_factory=list)
    iframes: list[dict] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)  # src values (absolute)
    inline_scripts: int = 0
    blocking_scripts_in_head: int = 0
    stylesheets: int = 0
    meta_refresh: str | None = None
    insecure_subresources: list[str] = field(default_factory=list)  # http:// resources referenced by the page
    # --- added for the multi-page Simple Scan
    hrefs: list[str] = field(
        default_factory=list
    )  # absolute <a href> targets (http/https only), in page order
    anchors: list[tuple[str, str]] = field(default_factory=list)  # (absolute href, visible text), first 400
    text: str = ""  # visible text of <body> (script/style/noscript/template/svg excluded), capped
    inline_script_text: str = (
        ""  # contents of inline <script> blocks, capped (only used to look for leaked secrets)
    )
    meta_description: str = ""
    canonical: str = ""
    robots_meta: str = ""
    has_favicon: bool = False
    has_main: bool = False
    has_nav: bool = False
    has_search: bool = False
    has_skip_link: bool = False
    blank_without_noopener: int = 0  # target=_blank links to other sites without rel=noopener/noreferrer
    external_scripts_without_sri: list[str] = field(
        default_factory=list
    )  # cross-origin scripts without integrity=
    resource_hosts: list[str] = field(
        default_factory=list
    )  # hosts of scripts, frames, images, stylesheets (for third-party analysis)
    h1_texts: list[str] = field(default_factory=list)
    mailto: int = 0
    tel: int = 0
    # Exact places of things the security checks report: {"kind", "line", "tag", "selector", "url"?}. Line numbers refer to the page source.
    spots: list[dict] = field(default_factory=list)
    # <script type="application/ld+json"> blocks: {"line", "ok", "types", "error", "snippet"}
    structured: list[dict] = field(default_factory=list)


class _Parser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.p = Page()
        self.in_head = False
        self.in_title = False
        self.form_stack: list[dict] = []
        self.label_for: set[str] = set()
        self.label_depth = 0
        self.inputs_pending: list[
            tuple[dict[str, str], bool, tuple[int, str]]
        ] = []  # (attrs, in <label>, place)
        self.cap: list[dict] = []  # open <a>/<button> elements collecting text
        host = urlsplit(base_url).hostname or ""
        self.host = host
        self.skip_depth = 0  # inside script/style/noscript/template/svg
        self.in_script = False
        self.in_h1 = False
        self.h1_buf = ""
        self.first_anchor_seen = False
        self.ld_line: int | None = None  # set while inside a JSON-LD script block
        self.ld_buf = ""

    # -- helpers
    def _abs(self, v: str) -> str:
        return urljoin(self.base, v)

    def _res_host(self, v: str | None) -> None:
        if v:
            h = urlsplit(self._abs(v)).hostname
            if (
                h
                and h.lower() != self.host.lower()
                and h.lower() not in self.p.resource_hosts
                and len(self.p.resource_hosts) < 80
            ):
                self.p.resource_hosts.append(h.lower())

    def _spot(
        self,
        kind: str,
        tag: str,
        a: dict[str, str],
        url: str | None = None,
        at: tuple[int, str] | None = None,
        **extra: object,
    ) -> None:
        """Remember where in the page source an element is, and a CSS selector that finds it again in a browser.
        `at` = (line, start-tag text) when the element is only judged after it was read (labels, empty buttons)."""
        if sum(1 for x in self.p.spots if x["kind"] == kind) >= 15:
            return
        line = at[0] if at else self.getpos()[0]
        sel: str | None = None
        if a.get("id") and re.fullmatch(r"[A-Za-z][\w-]*", a["id"]):
            sel = f"{tag}#{a['id']}"
        else:
            for attr in ("src", "href", "action"):
                v = a.get(attr)
                if v and len(v) < 300 and '"' not in v and "\\" not in v:
                    sel = f'{tag}[{attr}="{v}"]'
                    break
        if sel is None and kind == "password_field":
            sel = (
                f'input[name="{a["name"]}"]'
                if a.get("name") and '"' not in a["name"]
                else 'input[type="password"]'
            )
        self.p.spots.append(
            {
                "kind": kind,
                "line": line,
                "tag": (at[1] if at else (self.get_starttag_text() or ""))[:240],
                "selector": sel,
                "url": url,
                **extra,
            }
        )

    def _note_resource(self, v: str | None, tag: str = "", a: dict[str, str] | None = None) -> None:
        self._res_host(v)
        if v and self._abs(v).lower().startswith("http://") and self.base.lower().startswith("https://"):
            self.p.insecure_subresources.append(self._abs(v)[:200])
            if tag:
                self._spot("insecure_resource", tag, a or {}, self._abs(v)[:200])

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v if v is not None else "") for k, v in attrs_list}
        p = self.p
        if tag in ("script", "style", "noscript", "template", "svg"):
            self.skip_depth += 1
        if tag == "html":
            p.lang = a.get("lang") or p.lang
        elif tag == "head":
            self.in_head = True
        elif tag == "body":
            self.in_head = False
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            name = a.get("name", "").lower()
            if name == "viewport":
                p.has_viewport = True
            if name == "description":
                p.meta_description = " ".join(a.get("content", "").split())[:400]
            if name == "robots":
                p.robots_meta = a.get("content", "")[:100].lower()
            if a.get("http-equiv", "").lower() == "refresh":
                p.meta_refresh = a.get("content", "")[:300]
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            p.headings.append(int(tag[1]))
            if tag == "h1":
                self.in_h1, self.h1_buf = True, ""
            p.h1_count += tag == "h1"
        elif tag == "img":
            p.images += 1
            if (
                self.cap and a.get("alt", "").strip()
            ):  # an image's alt text is the accessible name of the link or button around it
                self.cap[-1]["text"] += " " + a["alt"]
            if "alt" not in a:
                p.images_without_alt += 1
                self._spot("img_no_alt", "img", a, self._abs(a["src"])[:200] if a.get("src") else None)
            self._note_resource(a.get("src"), "img", a)
        elif tag == "a":
            p.links += 1
            href = a.get("href", "")
            if href.startswith(("http://", "https://")) and (urlsplit(href).hostname or "") != self.host:
                p.external_links += 1
            low = href.strip().lower()
            anchor_idx: int | None = None
            if low.startswith("mailto:"):
                p.mailto += 1
            elif low.startswith("tel:"):
                p.tel += 1
            elif href and not low.startswith(("javascript:", "#", "data:")):
                absu = self._abs(href).split("#")[0]
                if absu.startswith(("http://", "https://")):
                    p.hrefs.append(absu)
                    if len(p.anchors) < 400:
                        p.anchors.append((absu, ""))
                        anchor_idx = len(p.anchors) - 1
            if low.startswith("#") and len(low) > 1 and not self.first_anchor_seen:
                p.has_skip_link = True
            self.first_anchor_seen = True
            if (
                a.get("target", "").lower() == "_blank"
                and low.startswith(("http://", "https://"))
                and (urlsplit(href).hostname or "") != self.host
            ):
                rel = a.get("rel", "").lower()
                if "noopener" not in rel and "noreferrer" not in rel:
                    p.blank_without_noopener += 1
                    self._spot("blank_link", "a", a, self._abs(href)[:200])
            self.cap.append(
                {
                    "tag": "a",
                    "text": "",
                    "label": a.get("aria-label") or a.get("title") or "",
                    "idx": anchor_idx,
                    "attrs": a,
                    "at": (self.getpos()[0], self.get_starttag_text() or ""),
                }
            )
        elif tag == "button":
            self.cap.append(
                {
                    "tag": "button",
                    "text": "",
                    "label": a.get("aria-label") or a.get("title") or "",
                    "attrs": a,
                    "at": (self.getpos()[0], self.get_starttag_text() or ""),
                }
            )
        elif tag == "main" or a.get("role") == "main":
            p.has_main = True
        elif tag == "nav" or a.get("role") == "navigation":
            p.has_nav = True
        elif tag == "label":
            self.label_depth += 1
            if a.get("for"):
                self.label_for.add(a["for"])
        elif tag == "form":
            f: dict = {
                "action": self._abs(a["action"]) if a.get("action") else self.base,
                "method": (a.get("method") or "get").lower(),
                "has_password": False,
                "input_types": [],
                "input_hints": [],  # name / id / autocomplete / placeholder of each field (lower case): what the form asks the visitor for
            }
            self.form_stack.append(f)
            p.forms.append(f)
            self._spot("form", "form", a, f["action"][:200], method=f["method"])
        elif tag in ("input", "select", "textarea"):
            t = (a.get("type") or "text").lower() if tag == "input" else tag
            if (
                t == "search"
                or a.get("role") == "search"
                or "search" in (a.get("name", "") + a.get("id", "")).lower()
            ):
                p.has_search = True
            if self.form_stack:
                self.form_stack[-1]["input_types"].append(t)
                hint = " ".join(a.get(k, "") for k in ("name", "id", "autocomplete", "placeholder", "aria-label")).lower().strip()
                if hint and len(self.form_stack[-1]["input_hints"]) < 40:
                    self.form_stack[-1]["input_hints"].append(hint[:80])
                if t == "password":
                    self.form_stack[-1]["has_password"] = True
                    self._spot("password_field", "input", a)
            elif t == "password":
                self._spot("password_field", "input", a)
            if t not in _FORM_SKIP:
                p.inputs += 1
                self.inputs_pending.append(
                    (a, self.label_depth > 0, (self.getpos()[0], self.get_starttag_text() or ""))
                )
        elif tag == "iframe":
            self._res_host(a.get("src"))
            p.iframes.append(
                {"src": self._abs(a["src"])[:200] if a.get("src") else "", "hidden": _hidden_iframe(a)}
            )
            self._note_resource(a.get("src"), "iframe", a)
            self._spot(
                "iframe",
                "iframe",
                a,
                self._abs(a["src"])[:200] if a.get("src") else "",
                hidden=_hidden_iframe(a),
            )
        elif tag == "script":
            self.in_script = not a.get("src")
            if a.get("type", "").lower().split(";")[0].strip() == "application/ld+json":
                self.ld_line, self.ld_buf = self.getpos()[0], ""
            if a.get("src"):
                src_abs = self._abs(a["src"])
                if (urlsplit(src_abs).hostname or "").lower() != self.host.lower() and not a.get("integrity"):
                    p.external_scripts_without_sri.append(src_abs[:200])
                    self._spot("script_no_sri", "script", a, src_abs[:200])
                p.scripts.append(self._abs(a["src"]))
                self._note_resource(a.get("src"), "script", a)
                if (
                    self.in_head
                    and "async" not in a
                    and "defer" not in a
                    and a.get("type", "").lower() != "module"
                ):
                    p.blocking_scripts_in_head += 1
            else:
                p.inline_scripts += 1
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel:
                p.stylesheets += 1
                self._note_resource(a.get("href"), "link", a)
            if "icon" in rel:
                p.has_favicon = True
            if "canonical" in rel and a.get("href"):
                p.canonical = self._abs(a["href"])[:300]

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "noscript", "template", "svg"):
            self.skip_depth = max(0, self.skip_depth - 1)
            if tag == "script":
                self.in_script = False
                if self.ld_line is not None:
                    self._finish_ld()
        if tag == "h1" and self.in_h1:
            self.in_h1 = False
            t = " ".join(self.h1_buf.split())[:160]
            if t:
                self.p.h1_texts.append(t)
        if tag == "head":
            self.in_head = False
        elif tag == "title":
            self.in_title = False
        elif tag == "label":
            self.label_depth = max(0, self.label_depth - 1)
        elif tag == "form" and self.form_stack:
            self.form_stack.pop()
        elif tag in ("a", "button") and self.cap and self.cap[-1]["tag"] == tag:
            c = self.cap.pop()
            if tag == "a" and c.get("idx") is not None:
                href_, _ = self.p.anchors[c["idx"]]
                self.p.anchors[c["idx"]] = (href_, " ".join((c["text"] or c["label"]).split())[:80])
            if not (c["text"].strip() or c["label"].strip()):
                if tag == "a":
                    self.p.links_empty += 1
                    self._spot("empty_link", "a", c["attrs"], c["attrs"].get("href") or None, at=c["at"])
                else:
                    self.p.buttons_empty += 1
                    self._spot("empty_button", "button", c["attrs"], None, at=c["at"])

    def _finish_ld(self) -> None:
        raw = self.ld_buf.strip()
        line, self.ld_line, self.ld_buf = self.ld_line or 0, None, ""
        if len(self.p.structured) >= 20:
            return
        item: dict = {"line": line, "ok": True, "types": [], "error": None, "snippet": raw[:240]}
        try:
            data = json.loads(raw)

            def walk(x: object) -> None:
                if isinstance(x, dict):
                    t = x.get("@type")
                    for v in t if isinstance(t, list) else [t]:
                        if isinstance(v, str) and v not in item["types"]:
                            item["types"].append(v)
                    for v in x.values():
                        walk(v)
                elif isinstance(x, list):
                    for v in x:
                        walk(v)

            walk(data)
            if not item["types"]:
                item["ok"], item["error"] = False, "no @type: search engines cannot tell what this describes"
        except ValueError as exc:
            item["ok"], item["error"] = False, f"not valid JSON ({str(exc)[:80]})"
        self.p.structured.append(item)

    def handle_data(self, data: str) -> None:
        if self.ld_line is not None:
            self.ld_buf += data
            return
        if self.in_script:
            if len(self.p.inline_script_text) < 150_000:
                self.p.inline_script_text += data[:50_000] + "\n"
            return
        if self.in_h1:
            self.h1_buf += data
        if not self.in_head and self.skip_depth == 0 and len(self.p.text) < 250_000:
            self.p.text += data + " "
        if self.in_title:
            self.p.title += data
        if self.cap:
            self.cap[-1]["text"] += data

    def close(self) -> None:
        super().close()
        for a, wrapped, at in self.inputs_pending:
            if not (
                wrapped
                or a.get("aria-label")
                or a.get("aria-labelledby")
                or a.get("title")
                or (a.get("id") and a["id"] in self.label_for)
            ):
                self.p.inputs_unlabeled += 1
                self._spot("input_unlabeled", "input", a, None, at=at)


def parse_html(html: str, base_url: str) -> Page:
    parser = _Parser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed markup must never fail the scan: report what was parsed so far
        pass
    parser.p.title = " ".join(parser.p.title.split())[:200]
    return parser.p
