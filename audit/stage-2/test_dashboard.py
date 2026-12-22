"""Ledger items 56 to 60, in a real browser. Screenshots of every state go to --shots."""
import pathlib
import re

import pytest

from kit import FEED, OPS, SCANNER, fleet
from versions import ECOSYSTEMS

playwright = pytest.importorskip("playwright.sync_api")
SIZES = {"phone": (390, 844), "desktop": (1440, 900)}
FIELDS = ("day", "open_exposures", "overdue", "exploited_open", "risk")


def tid(name):
    return f"[data-testid='{name}']"


@pytest.fixture(scope="session")
def browser():
    with playwright.sync_playwright() as driver:
        one = driver.chromium.launch()
        yield one
        one.close()


@pytest.fixture
def page(browser, s, request):
    """A page of the dashboard that records every request and every script error."""
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    one = context.new_page()
    one.asked, one.errors = [], []
    one.on("request", lambda r: one.asked.append(r.url))
    one.on("pageerror", lambda e: one.errors.append(str(e)))
    one.set_default_timeout(5000)
    one.base = s.url
    folder = request.config.getoption("--shots")

    def shoot(state):
        if folder:
            pathlib.Path(folder).mkdir(parents=True, exist_ok=True)
            for size, (width, height) in SIZES.items():
                one.set_viewport_size({"width": width, "height": height})
                one.wait_for_timeout(150)
                one.screenshot(path=f"{folder}/{state}-{size}.png")
                select = one.locator(tid("exposures-ecosystem"))
                if select.is_visible():
                    select.evaluate("e => e.scrollIntoView()")
                    one.screenshot(path=f"{folder}/{state}-{size}-rows.png")
                    one.evaluate("scrollTo(0, 0)")
            one.set_viewport_size({"width": 1440, "height": 900})
    one.shoot = shoot
    one.goto(s.url + "/dashboard")
    yield one
    assert not one.errors, one.errors
    context.close()


def fill(s, advisories=2):
    """Exposures in all four ecosystems, in each of the three states."""
    for ecosystem in ECOSYSTEMS:
        for version in ("1.0.0", "2.0.0"):
            assert s.post("/releases", FEED, {"ecosystem": ecosystem, "package": f"lib-{ecosystem}",
                                              "version": version, "day": 0})[0] == 201
        for i in range(advisories):
            assert s.advise(f"{ecosystem}-{i:02}", 0, ecosystem=ecosystem, severity=95 - 60 * (i % 2),
                            package=f"lib-{ecosystem}",
                            ranges=[{"introduced": None, "fixed": "2.0.0"}])[0] == 201
    for one in ("d1", "d2", "d3"):
        assert s.post(f"/deployments/{one}/scans", SCANNER, {"day": 0, "packages": [
            {"ecosystem": e, "package": f"lib-{e}", "version": "1.0.0"} for e in ECOSYSTEMS]})[0] == 200
    assert s.flag("wren-00", 9)[0] == s.flag("wren-01", 9)[0] == 200


def opened(page, token=OPS):
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible").first.wait_for()
    return page


def rows(page):
    """The rows as shown: (id, package, version, due, state)."""
    return page.evaluate("""() => [...document.querySelector("[data-testid='exposures']").children]
        .map(row => { const id = row.dataset.testid; const text = part =>
            row.querySelector(`[data-testid='${id}-${part}']`)?.innerText.trim();
            return [id, text('package'), text('version'), text('due'), text('state')]; })""")


def wanted(s, **params):
    return [[f"exposure-{e['deployment_id']}/{e['advisory_id']}", f"{e['ecosystem']} {e['package']}",
             e["version"], str(e["fix_by"]),
             "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"]
            for e in s.exposures(**{"limit": 50, **params})]


def settled(page, s, **params):
    want = wanted(s, **params)
    for _ in range(50):
        if rows(page) == want:
            return
        page.wait_for_timeout(100)
    assert rows(page) == want


def no_fleet(page):
    """Nothing of the fleet can be seen."""
    seen = page.evaluate("""() => [...document.querySelectorAll('[data-testid]')].filter(e =>
        /^(summary|exposure)-/.test(e.dataset.testid) && e.checkVisibility(
        {visibilityProperty: true, opacityProperty: true}) && e.getClientRects().length)
        .map(e => e.dataset.testid)""")
    assert seen == [], seen


def shows_summary(page, s):
    want = s.summary()
    for name in FIELDS:
        text = page.locator(tid(f"summary-{name.replace('_', '-')}")).inner_text().strip()
        assert text == str(want[name]), name


def test_before_opening(page, s):                                             # items 56, 57, 59
    fill(s)
    no_fleet(page)
    assert not page.locator(tid("dashboard-error")).is_visible()
    for name in ("dashboard-token", "dashboard-open"):
        assert page.locator(tid(name)).is_visible() and page.locator(tid(name)).is_enabled()
    page.shoot("1-initial")


def test_loaded(page, s):                                                     # items 57, 58, 60
    fill(s)
    opened(page)
    shows_summary(page, s)
    settled(page, s)
    assert {r[4] for r in rows(page)} == {"open", "overdue", "exploited"} and len(rows(page)) == 24
    assert not page.locator(tid("dashboard-error")).is_visible()
    options = page.eval_on_selector(tid("exposures-ecosystem"),
                                    "e => [e.tagName, ...[...e.options].map(o => o.value)]")
    assert options[:2] == ["SELECT", ""] and sorted(options[2:]) == sorted(ECOSYSTEMS)
    page.shoot("2-loaded")


def test_filter_and_refresh(page, s):                                                # item 58
    fill(s)
    opened(page)
    for ecosystem in (*ECOSYSTEMS, ""):
        page.select_option(tid("exposures-ecosystem"), ecosystem)
        settled(page, s, **({"ecosystem": ecosystem} if ecosystem else {}))
        shows_summary(page, s)
    page.select_option(tid("exposures-ecosystem"), "crane")
    settled(page, s, ecosystem="crane")
    page.shoot("3-filtered")
    assert s.scan("d2", 100)[0] == 200
    page.click(tid("dashboard-refresh"))
    settled(page, s, ecosystem="crane")
    shows_summary(page, s)
    assert page.input_value(tid("exposures-ecosystem")) == "crane"
    assert page.input_value(tid("dashboard-token")) == OPS


def test_first_fifty(page, s):                                                       # item 58
    fill(s, 20)
    opened(page)
    settled(page, s)
    assert len(rows(page)) == 50
    page.select_option(tid("exposures-ecosystem"), "wren")
    settled(page, s, ecosystem="wren")
    assert len(rows(page)) == 50
    page.shoot("4-fifty")


@pytest.mark.parametrize("token", ["nobody", FEED, SCANNER, "tok-1", "", "\u00e9\u4e2d"], ids=ascii)
@pytest.mark.parametrize("after_open", [False, True])
def test_wrong_tokens(page, s, token, after_open):                                  # item 59
    fill(s)
    if after_open:
        opened(page)
        page.locator(tid("summary-day")).wait_for()
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    error = page.locator(tid("dashboard-error"))
    page.wait_for_timeout(700)
    page.shoot("5-error-" + (token if token.isascii() and token else "empty" if not token else "non-ascii"))
    assert error.is_visible() and error.inner_text().strip()
    no_fleet(page)
    opened(page)                                             # and it recovers
    page.locator(tid("summary-day")).wait_for()
    assert not error.is_visible()
    settled(page, s)


def test_empty(page, s):                                                      # items 58, 60
    opened(page)
    shows_summary(page, s)
    assert rows(page) == []
    page.shoot("6-empty")
    assert s.release("1.0.0")[0] == s.advise()[0] == 201 and s.scan("d1", 0, libz="1.0.0")[0] == 200
    page.click(tid("dashboard-refresh"))
    settled(page, s)
    page.select_option(tid("exposures-ecosystem"), "heron")
    settled(page, s, ecosystem="heron")
    page.shoot("7-filtered-empty")


def test_loading_and_failure(page, s):                                               # item 60
    fill(s)
    held = []
    page.route(re.compile("/(summary|exposures)"), lambda route: held.append(route))
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.wait_for_timeout(300)
    if held:                                                   # not when rendered by the server
        page.shoot("8-loading")
        no_fleet(page)
        for one in held:
            one.abort()
        page.wait_for_timeout(500)
        page.shoot("9-network-failure")
        no_fleet(page)
        page.unroute(re.compile("/(summary|exposures)"))
        opened(page)
        page.locator(tid("summary-day")).wait_for()
        settled(page, s)


def test_late_answer_of_an_earlier_filter(page, s):                                  # item 58
    fill(s)
    opened(page)
    settled(page, s)
    held = []
    page.route(re.compile("ecosystem=wren"), lambda route: held.append(route))
    page.select_option(tid("exposures-ecosystem"), "wren")
    page.wait_for_timeout(200)
    page.select_option(tid("exposures-ecosystem"), "heron")
    settled(page, s, ecosystem="heron")
    for one in held:
        try:
            one.continue_()
        except playwright.Error:
            pass                                                     # the page had cancelled it
    page.wait_for_timeout(500)
    assert rows(page) == wanted(s, ecosystem="heron")


def test_token_replaced_while_open(page, s):                                   # items 58, 59
    fill(s)
    s.reset(fleet(ops_token="ops-first"))
    opened(page, "ops-first")
    s.reset()
    page.click(tid("dashboard-refresh"))
    page.locator(tid("dashboard-error")).wait_for()
    no_fleet(page)


def test_private_and_self_contained(page, s):                                        # item 56
    fill(s)
    opened(page)
    page.select_option(tid("exposures-ecosystem"), "wren")
    settled(page, s, ecosystem="wren")
    page.click(tid("dashboard-refresh"))
    page.wait_for_timeout(300)
    assert all(u.startswith((page.base + "/", "data:")) for u in page.asked), page.asked
    assert not any(OPS in u for u in (*page.asked, page.url))
    stored = page.evaluate("() => JSON.stringify([{...localStorage}, {...sessionStorage}, "
                           "document.cookie, history.state])")
    assert OPS not in stored
    got = s.http.get("/dashboard")
    assert got.status_code == 200 and got.headers["content-type"].startswith("text/html")


def test_layout_and_access(page, s):                                                 # item 60
    fill(s)

    def fits(state):
        for width in (320, 390, 768, 1024, 1920):
            page.set_viewport_size({"width": width, "height": 800})
            page.wait_for_timeout(100)
            wide = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
            assert wide <= 0, f"{state}: {wide} px too wide at {width}"

    fits("initial")
    page.set_viewport_size({"width": 1440, "height": 900})
    # open it with the keyboard alone
    for _ in range(10):
        page.keyboard.press("Tab")
        if page.evaluate("() => document.activeElement.dataset.testid") == "dashboard-token":
            break
    page.keyboard.type(OPS)
    page.keyboard.press("Enter")
    page.locator(tid("summary-day")).wait_for()
    settled(page, s)
    fits("loaded")
    facts = page.evaluate("""() => ({
        lang: document.documentElement.lang, title: document.title,
        viewport: !!document.querySelector('meta[name=viewport]'),
        h1: document.querySelectorAll('h1').length,
        unnamed: [...document.querySelectorAll('input, select, button')].filter(e =>
            e.checkVisibility() && !(e.labels?.length || e.getAttribute('aria-label')
            || e.getAttribute('aria-labelledby') || e.innerText.trim())).length,
        live: !!document.querySelector('[role=alert], [aria-live], [role=status]')})""")
    assert facts["lang"] and facts["title"] and facts["viewport"] and facts["h1"] == 1, facts
    assert facts["unnamed"] == 0 and facts["live"], facts
    for name in ("dashboard-token", "dashboard-refresh", "exposures-ecosystem"):
        page.focus(tid(name))
        page.keyboard.press("Shift+Tab")
        page.keyboard.press("Tab")
        ring = page.evaluate("() => { const c = getComputedStyle(document.activeElement); "
                             "return [document.activeElement.dataset.testid, c.outlineStyle, c.boxShadow]; }")
        assert ring[0] == name and (ring[1] != "none" or ring[2] != "none"), ring
