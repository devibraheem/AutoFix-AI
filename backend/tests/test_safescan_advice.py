from app.safescan.advice import ADVICE, advice_for


def test_code_fix_is_built_from_the_quoted_line_not_invented():
    f = {
        "id": "images_without_alt",
        "locations": [{"snippet": '<img src="/a.png">'}, {"snippet": "not a tag"}],
    }
    a = advice_for(f)
    assert a["catalogued"] and len(a["code"]) == 1
    c = a["code"][0]
    assert c["before"] == '<img src="/a.png">' and 'src="/a.png"' in c["after"] and "alt=" in c["after"]
    assert (
        advice_for({"id": "mixed_content", "locations": [{"snippet": '<img src="http://c/x.png">'}]})["code"][
            0
        ]["after"]
        == '<img src="https://c/x.png">'
    )
    rel = advice_for(
        {
            "id": "blank_without_noopener",
            "locations": [{"snippet": '<a href="https://x" target="_blank" rel="nofollow">'}],
        }
    )["code"][0]["after"]
    assert 'rel="nofollow noopener noreferrer"' in rel


def test_unknown_check_says_so_instead_of_inventing():
    a = advice_for({"id": "something_new", "locations": []})
    assert a["catalogued"] is False and a["root_cause"] is None and a["code"] == []


def test_no_code_fix_needs_a_quote_that_is_missing():
    assert advice_for({"id": "images_without_alt", "locations": []})["code"] == []
    assert all(len(v) == 4 for v in ADVICE.values())


def _scanner_ids():
    import glob
    import re

    ids = set()
    for p in glob.glob("app/safescan/*.py"):
        if p.endswith(("advice.py", "advice_extra.py", "crew.py")):
            continue
        s = open(p, encoding="utf-8").read()
        ids |= set(re.findall(r"(?:add|_f)\(\s*\n?\s*[\"']([a-z][a-z0-9_]{3,})[\"']", s))
    return ids


def test_every_check_the_scanner_can_raise_has_an_entry():
    missing = sorted(i for i in _scanner_ids() if i not in ADVICE)
    assert not missing, missing


def test_only_visitor_signals_and_wording_checks_have_no_code():
    from app.safescan.advice_extra import NO_CODE_BY_DESIGN

    no_code = {k for k, v in ADVICE.items() if v[3] is None}
    assert no_code <= NO_CODE_BY_DESIGN, sorted(no_code - NO_CODE_BY_DESIGN)


def test_new_code_is_labelled_and_never_empty():
    for fid, entry in ADVICE.items():
        if entry[3] is None:
            continue
        code = entry[3]({"id": fid, "locations": [{"snippet": '<script src="https://x/a.js"></script>'}, {"snippet": '<form method="get" action="http://x/l">'}]})
        for c in code:
            assert c["label"] and c["after"].strip(), fid


def test_code_built_from_quotes_for_the_new_checks():
    a = advice_for({"id": "blocking_scripts", "locations": [{"snippet": '<script src="/a.js"></script>'}]})["code"][0]
    assert a["before"] == '<script src="/a.js"></script>' and "defer" in a["after"] and 'src="/a.js"' in a["after"]
    b = advice_for({"id": "password_posts_elsewhere", "locations": [{"snippet": '<form method="get" action="http://x/l">'}]})["code"]
    assert any('method="post"' in c["after"] for c in b)
