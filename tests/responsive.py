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
    long_subject = True
    admin = False
    role = "reader"
    def route(r):
        nonlocal signed_in, role
        path = r.request.url.removeprefix(origin)
        if path in ("/","/app.js","/main.css"):
            r.fulfill(path=web/("index.html" if path == "/" else path[1:]))
        elif path == "/api/stats":
            assert signed_in
            r.fulfill(json={"mappings":1234567,"outputs":1190034,"unihashes":832558,
                            "methods":3,"asOf":1797505200})
        elif path.startswith("/api/admin/users"):
            assert signed_in and admin
            if r.request.method == "GET":
                r.fulfill(json={"users":[{"id":1,"subject":"build-user:17","role":role,"admin":True},
                                         {"id":2,"subject":"x"*110 if long_subject else "developer-42","role":"reader","admin":False}],
                                "next":None})
            else:
                assert r.request.headers["x-csrf-token"] == "fixture"
                data = r.request.post_data_json
                assert data["id"] == 1 and data["role"] in ("reader","publisher")
                role = data["role"]
                r.fulfill(json={"ok":True})
        elif path == "/api/devices":
            if not signed_in:
                r.fulfill(status=401)
            elif r.request.method == "GET":
                r.fulfill(json={"csrf":"fixture","devices":devices,"ttl":days*86400,
                                "endpoint":endpoint,"admin":admin,"role":role})
            else:
                assert r.request.headers["x-csrf-token"] == "fixture"
                data = json.loads(r.request.post_data)
                if data["action"] == "create":
                    assert data["scope"] == ("write" if role == "publisher" else "read")
                    devices.append({"label":data["label"],"username":name,"expires":1797505200 + days*86400,
                                    "scope":data["scope"]})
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

    def guide_shot(state):
        # Only these captures are candidates for the public guide.
        expect(page.locator("#secret")).to_have_text("")
        expect(page.locator("#once")).to_be_hidden()
        if state != "admin":
            expect(page.locator("#mappings")).to_have_text("1,234,567")
        if width == 1440 or (width == 390 and state == "devices"):
            page.mouse.move(0, 0)
            page.locator("main").screenshot(path=out/f"guide-{width}-{state}.png")

    def check_layout(state):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        for elem in page.locator("button:visible, a:visible, input:visible, select:visible, pre:visible").all():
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
    expect(page.get_by_text("Sign in with SSO",exact=False)).to_be_visible()
    assert " ".join(page.locator("body").inner_text().split()) == "# hashserv-rs Sign in with SSO"
    expect(page.locator("#account")).to_be_hidden()
    check_layout("login")
    if width == 1440:
        top = page.locator("header").bounding_box()
        bottom = page.locator("#welcome").bounding_box()
        page.screenshot(path=out/"guide-1440-login.png", clip={
            "x": (width - 420) / 2, "y": top["y"] - 42, "width": 420,
            "height": bottom["y"] + bottom["height"] - top["y"] + 84,
        })
    signed_in = True
    page.reload()
    expect(page.locator("#lifetime")).to_contain_text(f"{days} days")
    expect(page.locator("#mappings")).to_have_text("1,234,567")
    expect(page.locator("#nav")).to_be_hidden()
    expect(page.locator("#scope")).to_be_hidden()
    page.get_by_label("Device name").fill("build-laptop")
    guide_shot("create")
    page.get_by_text("Create credential").click()
    expect(page.locator("#secret")).to_contain_text("create"*11)
    expect(page.locator("#devices .device")).to_have_count(1)
    check_layout("issued")
    page.get_by_text("Copy .netrc line").click()
    assert page.evaluate("window.testClipboard") == f"machine {endpoint} login {name} password " + "create"*11
    page.get_by_text("I’ve saved it").click()
    expect(page.locator("#secret")).to_have_text("")
    guide_shot("devices")
    page.get_by_role("button", name="Rotate token", exact=True).click()
    expect(page.locator("#secret")).to_contain_text("rotate"*11)
    page.get_by_role("button", name="Revoke", exact=True).click()
    expect(page.locator(".device")).to_have_count(0)
    admin = True
    page.reload()
    page.get_by_role("button", name="Manage access").click()
    expect(page.locator("#users .device")).to_have_count(2)
    check_layout("roles")
    long_subject = False
    page.get_by_role("button", name="Grant write access").first.click()
    expect(page.get_by_role("button", name="Remove write access")).to_be_visible()
    expect(page.get_by_text("developer-42", exact=True)).to_be_visible()
    guide_shot("admin")
    page.get_by_role("button", name="My tokens").click()
    expect(page.locator("#scope")).to_have_value("read")
    page.get_by_label("Token access").select_option("write")
    expect(page.locator("#write-note")).to_be_visible()
    check_layout("publisher")
    guide_shot("publisher")
    page.get_by_label("Device name").fill("A"*80)
    page.get_by_text("Create credential").click()
    expect(page.locator("#devices .device")).to_have_count(1)
    expect(page.locator("#devices small").first).to_contain_text("Read and write")
    check_layout("long-label")
    page.get_by_role("button", name="Manage access").click()
    page.get_by_role("button", name="Remove write access").click()
    expect(page.get_by_role("button", name="Grant write access")).to_have_count(2)
    assert not errors, errors
    page.close()
    print(f"{width}x{height}: sign in, issue, hide, rotate, revoke, long label and password wrapping passed")


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"))
    for dims in [(320,640),(390,844),(768,1024),(1440,900)]:
        viewport(browser, *dims)
    browser.close()
