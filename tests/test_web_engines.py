"""Offline checks for the engine list in the web panel."""

import re
from pathlib import Path

INDEX = Path(__file__).resolve().parents[1] / "surface_mapper" / "web" / "static" / "index.html"


def _html() -> str:
    return INDEX.read_text(encoding="utf-8")


def _engine_block() -> str:
    html = _html()
    start = html.index("const ENGINE_GROUPS = [")
    end = html.index("const DORK_GROUPS = [")
    return html[start:end]


def test_panel_html_exists():
    assert INDEX.is_file()
    assert "Ciberespai" in _html()


def test_engine_groups_are_present():
    assert "const ENGINE_GROUPS = [" in _html()
    block = _engine_block()
    for title in (
        "Normal web",
        "Devices, code, certificates and archives",
        "Leaks, breaches and data",
        "Tor network",
    ):
        assert title in block


def test_engine_count_is_large():
    engines = re.findall(r"\{ name: '", _engine_block())
    assert len(engines) >= 44


def test_every_group_has_a_link_or_an_onion():
    for line in _engine_block().splitlines():
        line = line.strip()
        if line.startswith("{ name:"):
            assert "url: 'https://" in line or "onion: '" in line, line


def test_onion_addresses_have_56_chars():
    onions = re.findall(r"onion: '([a-z2-7]+\.onion)'", _engine_block())
    assert len(onions) >= 4
    for addr in onions:
        assert len(addr) == 56 + len(".onion"), addr
        assert addr.endswith(".onion")


def test_every_onion_has_an_official_page():
    for line in _engine_block().splitlines():
        line = line.strip()
        if line.startswith("{ name:") and "onion: '" in line:
            assert "src: 'https://" in line, line


def test_unconfirmed_onions_are_not_listed():
    block = _engine_block()
    for addr in (
        "haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid",
        "search7tdrcvri22rieiwgi5g46qnwsesvnubqav2xakhezv4hjzkkad",
        "adkjynq6cgcgzw75xptpakthkrrysihwuruv6gb632i4ovaqqbgtt7id",
        "xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd",
    ):
        assert addr not in block


def test_tor_cards_show_the_check_date():
    html = _html()
    assert "const TOR_CHECKED = '2026-12-09';" in html
    assert "checked ${TOR_CHECKED}" in html
    assert "tor: true" in _engine_block()


def test_engine_filter_and_pins_are_wired():
    html = _html()
    assert 'id="engineFilter"' in html
    assert "function togglePin" in html
    assert "new Set(" in html
    assert "data-pin=" in html
    assert 'aria-pressed="' in html
    assert 'class="clear-pins"' in html
    assert "function clearPins" in html
    assert "'Escape'" in html
    assert "renderPanel(data.target)" in html
    # the filter text is escaped before it goes into the page
    assert "esc(f)" in html


def test_panel_simplifications_are_wired():
    html = _html()
    assert "const ENGINE_LIST = ENGINE_GROUPS.flatMap" in html
    assert "replace('{n}', g.items.length)" in html
    assert "replace('{o}', onionCount)" in html
    assert "x.e.onion || ''" in html
    assert "x.e.src || ''" in html
    assert "setTimeout(() => { btn.textContent = label" in html
    assert "saved.size ? '' : 'none'" in html
    # pinned engines are not duplicated in their original group
    assert "!saved.has(e.name)" in html
    assert 'rel="noopener noreferrer"' in html
    assert '<details class="tor-details">' in html
    assert "renderPanel($('targetInput').value.trim())" in html
    # dork groups are filtered by the same box
    assert (
        "${d[0]} ${d[1]}`.toLowerCase().includes(f)" in html
        or "`${d[0]} ${d[1]}`.toLowerCase().includes(f)" in html
    )


def test_dork_groups_use_encoded_placeholder():
    html = _html()
    assert "const DORK_GROUPS = [" in html
    assert "function renderDorks" in html
    assert "encodeURIComponent(d[1].replace('{t}', t))" in html


def test_sort_reset_and_copy_link_are_behavioral():
    html = _html()
    # sort control
    assert 'id="engineSort"' in html
    assert '<option value="default">Default order</option>' in html
    assert '<option value="az">A to Z</option>' in html
    assert '<option value="za">Z to A</option>' in html
    assert "const sortBox = $('engineSort');" in html
    assert "const sorted = arr => sort === 'az'" in html
    assert "sort === 'za'" in html
    # most used sort uses click counts saved in this browser
    assert '<option value="most">Most used</option>' in html
    assert "const USED_KEY = 'ciberespai.used';" in html
    assert "function usedCounts()" in html
    assert "function bumpUsed(name)" in html
    assert "sort === 'most'" in html
    assert "closest('.engine-link[data-used]')" in html
    assert 'class="used"' in html
    # reset control clears the filter and re-renders
    assert 'id="resetFilters"' in html
    assert "closest('.reset-filters')" in html
    assert "if (box) box.value = '';" in html
    assert "renderPanel($('targetInput').value.trim())" in html
    # copy link button on engines with a url
    assert "Copy link</button>" in html
    assert "data-copy=\"${esc(e.url.replace('{q}', q))}\"" in html
    # copy all .onion addresses button
    assert 'id="copyAllOnions"' in html
    assert "Copy all .onion" in html
    assert "function copyAllOnions()" in html
    assert "ENGINE_LIST.filter(x => x.e.onion).map(x => x.e.onion)" in html
    # open all dorks button
    assert 'id="openAllDorks"' in html
    assert "Open all dorks" in html
    assert "function openAllDorks()" in html
    # copy all engine links button
    assert 'id="copyAllLinks"' in html
    assert "Copy all links" in html
    assert "function copyAllLinks()" in html
    assert "ENGINE_LIST.filter(x => x.e.url).map(x => x.e.url.replace('{q}', target))" in html
    assert "function copyTextToClipboard(text, okMsg)" in html
    # copy all dork links button
    assert 'id="copyAllDorks"' in html
    assert "Copy all dorks" in html
    assert "function copyAllDorks()" in html
    assert (
        "DORK_GROUPS.flatMap(g => g.items.map(d => g.base + encodeURIComponent(d[1].replace('{t}', target))))"
        in html
    )
    # leak engines search with the target
    assert "url: 'https://dehashed.com/search?query={q}'" in html
    assert "url: 'https://leakcheck.io/?q={q}'" in html
