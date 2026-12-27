"""Technology recognition: only visible traces are reported, each with the way it was recognised, and nothing is invented."""

from __future__ import annotations

from app.safescan import techstack
from app.safescan.html_checks import parse_html

WP = """<!DOCTYPE html><html lang="en"><head><meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="https://shop.test/wp-content/themes/x/style.css"><script src="https://shop.test/wp-content/plugins/woocommerce/a.js"></script>
<script src="https://code.jquery.com/jquery-1.9.1.min.js"></script><link href="https://cdn.test/bootstrap.min.css" rel="stylesheet"></head><body><h1>Hi</h1></body></html>"""


def names(r: dict) -> dict[str, dict]:
    return {i["name"]: i for i in r["items"]}


def test_recognises_cms_libraries_headers_and_says_how() -> None:
    page = parse_html(WP, "https://shop.test/")
    r = techstack.detect(
        WP,
        [
            ("server", "nginx/1.18.0"),
            ("x-powered-by", "PHP/8.1.2"),
            ("cf-ray", "abc"),
            ("set-cookie", "PHPSESSID=1; path=/"),
        ],
        page,
    )
    n = names(r)
    assert n["WordPress"]["category"] == "Site builder / CMS" and n["WordPress"]["how"]
    assert n["nginx"]["version"] == "1.18.0" and n["PHP"]["category"] in ("Server language / framework",)
    assert n["Cloudflare"]["how"] == "the cf-ray response header" and n["WooCommerce"]
    assert n["jQuery"]["version"] == "1.9.1" and "3.5.0" in n["jQuery"]["note"] and n["Bootstrap"]
    assert r["structure"]["html_version"] == "HTML5" and r["structure"]["headings"] == 1


def test_a_modern_jquery_gets_no_warning_and_a_plain_page_lists_nothing_invented() -> None:
    html = '<!doctype html><html><head><script src="/js/jquery-3.7.1.min.js"></script></head><body><p>hello</p></body></html>'
    r = techstack.detect(html, [], parse_html(html, "https://a.test/"))
    assert names(r)["jQuery"]["note"] is None
    plain = "<html><body><p>hello</p></body></html>"
    r2 = techstack.detect(plain, [], parse_html(plain, "https://a.test/"))
    assert r2["items"] == [] and r2["structure"]["html_version"].startswith("no doctype")


def test_similar_file_names_are_not_mistaken_for_libraries() -> None:
    html = '<!doctype html><html><head><script src="/a/bootstrap-datepicker.js"></script><script src="/a/jquery.cookie.js"></script></head><body></body></html>'
    r = techstack.detect(html, [], parse_html(html, "https://a.test/"))
    assert "Bootstrap" not in names(r) and "jQuery" not in names(r)


def test_version_is_read_from_the_folder_name_too() -> None:
    html = '<!doctype html><html><head><script src="http://ajax.googleapis.com/ajax/libs/jquery/1.9.1/jquery.min.js"></script></head><body></body></html>'
    r = techstack.detect(html, [], parse_html(html, "https://a.test/"))
    assert names(r)["jQuery"]["version"] == "1.9.1" and names(r)["jQuery"]["note"]


def test_generator_tag_is_read_with_or_without_quotes_and_keeps_its_case_and_version() -> None:
    for tag, name, ver in (
        ('<meta name=generator content="Hugo 0.171.1">', "Hugo", "0.171.1"),
        ("<meta name='generator' content='Jekyll v4.3.2'>", "Jekyll", "4.3.2"),
        ('<meta name="generator" content="Joomla! - Open Source Content Management">', "Joomla", None),
    ):
        html = f"<html><head>{tag}</head><body><h1>x</h1></body></html>"
        n = names(techstack.detect(html, [], parse_html(html, "https://a.test/")))
        assert n[name]["version"] == ver and n[name]["how"] == "the generator tag in the page"
    n = names(
        techstack.detect("<html></html>", [("x-generator", "Drupal 11 (https://www.drupal.org)")], None)
    )
    assert list(n) == ["Drupal"] and n["Drupal"]["version"] == "11"


def test_a_mere_mention_of_woocommerce_is_not_a_woocommerce_shop() -> None:
    html = '<html><body><h1>x</h1><script>{"isWooCommerceBlocksEnabled":false}</script></body></html>'
    assert "WooCommerce" not in names(techstack.detect(html, [], parse_html(html, "https://a.test/")))
