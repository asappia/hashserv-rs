"""Exercise the shipped HTML/CSS/JS in Chrome with synthetic API data."""
from pathlib import Path
import json
import shutil
from playwright.sync_api import sync_playwright, expect

web = Path(__file__).resolve().parents[1] / "web"
out = Path("target/screenshots")
out.mkdir(parents=True, exist_ok=True)
origin = "https://portal.invalid"
endpoint = "wss://hashes.example.org/ws"
name = "dev-01234567-89ab-cdef-0123-456789abcdef"


def viewport(browser, width, height):
    page = browser.new_page(viewport={"width":width,"height":height}, has_touch=width<1024,
                            is_mobile=width<1024, locale="en-US", timezone_id="UTC")
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("dialog", lambda dialog: dialog.accept())
    days = 100 if width == 768 else 90
    devices = []
    signed_in = False
    def route(r):
        nonlocal signed_in
        path = r.request.url.removeprefix(origin)
        if path in ("/","/app.js","/main.css"):
            r.fulfill(path=web/("index.html" if path == "/" else path[1:]))
        elif path == "/api/devices":
            if not signed_in:
                r.fulfill(status=401)
            elif r.request.method == "GET":
                r.fulfill(json={"csrf":"fixture","devices":devices,"ttl":days*86400,"endpoint":endpoint})
            else:
                assert r.request.headers["x-csrf-token"] == "fixture"
                data = json.loads(r.request.post_data)
                if data["action"] == "create":
                    devices.append({"label":data["label"],"username":name,"expires":1893456000})
                if data["action"] == "rotate":
                    assert data["username"] == name
                if data["action"] == "revoke":
                    devices.clear()
                    r.fulfill(json={"ok":True})
                else:
                    r.fulfill(json={"username":name,"token":data["action"]*11,"endpoint":endpoint})
        else:
            r.abort()
    page.route("**/*", route)

    def check_layout(state):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        for elem in page.locator("button:visible, a:visible, input:visible, pre:visible").all():
            box = elem.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= width + 0.5, (state, width, box)
            if elem.evaluate("e => e.tagName") == "PRE":
                assert elem.evaluate("e => e.scrollWidth <= e.clientWidth")
            else:
                assert box["height"] >= 44
        page.screenshot(path=out/f"{width}-{state}.png",full_page=True)

    page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async text => { window.testClipboard = text; }}
    });""")
    page.goto(origin)
    expect(page.get_by_text("Sign in with SAML",exact=False)).to_be_visible()
    assert " ".join(page.locator("body").inner_text().split()) == "# hashserv-rs Sign in with SAML"
    expect(page.locator("#account")).to_be_hidden()
    check_layout("login")
    signed_in = True
    page.reload()
    expect(page.locator("#lifetime")).to_contain_text(f"{days} days")
    page.get_by_label("Device name").fill("build-laptop")
    page.get_by_text("Create credential").click()
    expect(page.locator("#secret")).to_contain_text("create"*11)
    expect(page.locator(".device")).to_have_count(1)
    check_layout("issued")
    page.get_by_text("Copy .netrc line").click()
    assert page.evaluate("window.testClipboard") == f"machine {endpoint} login {name} password " + "create"*11
    page.get_by_text("I’ve saved it").click()
    expect(page.locator("#secret")).to_have_text("")
    page.get_by_role("button", name="Rotate token", exact=True).click()
    expect(page.locator("#secret")).to_contain_text("rotate"*11)
    page.get_by_role("button", name="Revoke", exact=True).click()
    expect(page.locator(".device")).to_have_count(0)
    page.get_by_label("Device name").fill("A"*80)
    page.get_by_text("Create credential").click()
    expect(page.locator(".device")).to_have_count(1)
    check_layout("long-label")
    assert not errors, errors
    page.close()
    print(f"{width}x{height}: sign in, issue, hide, rotate, revoke, long label and password wrapping passed")


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"))
    for dims in [(320,640),(390,844),(768,1024),(1440,900)]:
        viewport(browser, *dims)
    browser.close()
