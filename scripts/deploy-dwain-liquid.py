"""Install and verify only Dwain More Liquid. Used by the private HA manager."""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import websocket

REPO = "cleverk2000-code/Dwain-more-liquid"
FILE = "dwain-more-liquid.js"
SLUG = "dwain-more-liquid"
TAG = "dwain-more-liquid"
RESOURCE_PREFIXES = ("/hacsfiles/dwain-more-liquid/", "/local/community/dwain-more-liquid/")
RESOURCE_PATHS = tuple(prefix + FILE for prefix in RESOURCE_PREFIXES)
DASH = {
    "title": "Liquid",
    "url_path": SLUG,
    "icon": "mdi:home-variant-outline",
    "mode": "storage",
    "show_in_sidebar": True,
    "require_admin": True,
}
CONFIG = {
    "views": [{"title": "홈", "type": "panel", "path": "home", "cards": [{"type": "custom:" + TAG, "weather_entity": "weather.forecast_jib"}]}]
}
CORE_GUARD_FIELDS = ("title", "url_path", "mode", "require_admin")


class DeploymentError(RuntimeError):
    pass


class CommandError(DeploymentError):
    def __init__(self, operation, response):
        self.operation = operation
        self.code = response.get("error", {}).get("code", "unexpected")
        super().__init__(operation + " failed (code " + self.code + ")")


def check(ok, message):
    if not ok:
        raise DeploymentError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


HTTP = urllib.request.build_opener(NoRedirect())


def fetch(url, token=None):
    req = urllib.request.Request(url, headers={"User-Agent": "Dwain-More-Liquid-Deploy/1"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with HTTP.open(req, timeout=30) as response:
        return response.read(5 * 1024 * 1024 + 1)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def active_plan(path):
    plan = json.loads(Path(path).read_text(encoding="utf-8"))
    if plan.get("enabled") is not True:
        return None
    check(re.fullmatch(r"[a-f0-9]{40}", plan.get("commit", "")),
          "Set commit to the full, reviewed, public Git commit SHA.")
    check(re.fullmatch(r"[a-f0-9]{64}", plan.get("sha256", "")),
          "Set sha256 to the SHA-256 of dist/dwain-more-liquid.js.")
    check(re.fullmatch(r"(main|v?[0-9]+\.[0-9]+\.[0-9]+)", plan.get("version", "")),
          "Set version to main or an actual published semantic release.")
    check(plan.get("operation", "install") in {"install", "update"},
          "Set operation to install or update.")
    check(isinstance(plan.get("browser_qa", False), bool), "Set browser_qa to true or false.")
    return plan


def verify_public_release(plan):
    source = "https://raw.githubusercontent.com/" + REPO + "/" + plan["commit"] + "/"
    manifest = json.loads(fetch(source + "hacs.json"))
    check(manifest.get("filename") == FILE,
          "The public repository hacs.json must name the exact lowercase bundle filename.")
    check(digest(fetch(source + "dist/" + FILE)) == plan["sha256"],
          "The pinned public bundle does not match the reviewed SHA-256.")
    if plan["version"] == "main":
        ref = json.loads(fetch("https://api.github.com/repos/" + REPO + "/git/ref/heads/main"))
        check(ref.get("object", {}).get("sha") == plan["commit"],
              "Public main moved from the reviewed commit. Update the private plan deliberately.")
    else:
        # Check a published release exists before HACS receives a tag; author may
        # attach an asset or let HACS use the tree at the release tag.
        metadata = json.loads(fetch("https://api.github.com/repos/" + REPO
                                    + "/releases/tags/" + plan["version"]))
        check(not metadata.get("draft") and not metadata.get("prerelease"),
              "Pin a published stable GitHub release, not a bare tag or a draft.")
        for asset in metadata.get("assets", []):
            if asset.get("name") == FILE:
                url = asset.get("browser_download_url", "")
                check(url == "https://github.com/" + REPO + "/releases/download/"
                      + plan["version"] + "/" + FILE, "Unexpected release asset URL.")
                # HACS download is post-verified by the same hash. The release
                # redirect is not followed here (no ambiguity over target).
                break


class HA:
    def __init__(self):
        parsed = urllib.parse.urlsplit(os.environ["HA_URL"].strip())
        self.token = os.environ["HA_TOKEN"].strip()
        check(parsed.scheme == "https" and parsed.hostname and parsed.port not in (0,)
              and not parsed.username and not parsed.password and not parsed.query
              and not parsed.fragment and parsed.path in ("", "/"),
              "HA_URL must be a private-manager HTTPS origin.")
        check(bool(self.token), "HA_TOKEN is missing.")
        self.origin = urllib.parse.urlunsplit(("https", parsed.netloc, "", "", ""))
        self.ws = websocket.create_connection(
            "wss://" + parsed.netloc + "/api/websocket", timeout=120, redirect_limit=0
        )
        self._seq = 0
        try:
            check(json.loads(self.ws.recv()).get("type") == "auth_required",
                  "No expected Home Assistant authentication challenge.")
            self.ws.send(json.dumps({"type": "auth", "access_token": self.token}))
            check(json.loads(self.ws.recv()).get("type") == "auth_ok",
                  "Home Assistant authentication failed.")
        except Exception:
            self.close()
            raise

    def close(self):
        self.ws.close()

    def call(self, operation, **params):
        self._seq += 1
        self.ws.send(json.dumps({"id": self._seq, "type": operation, **params}))
        while True:
            response = json.loads(self.ws.recv())
            if response.get("id") == self._seq and response.get("type") == "result":
                if not response.get("success"):
                    raise CommandError(operation, response)
                return response.get("result")


def revisions(ha, dashboard_list):
    """Protected configurations excluding ours; digest data locally, emit no household data."""
    protected = {}
    slugs = {None, *(r.get("url_path") for r in dashboard_list)}
    for slug in slugs - {SLUG}:
        try:
            protected[slug] = digest(json.dumps(
                ha.call("lovelace/config", **({} if slug is None else {"url_path": slug})),
                sort_keys=True, ensure_ascii=False
            ).encode())
        except CommandError as exc:
            if exc.code not in {"config_not_found", "not_found"}:
                raise
            protected[slug] = exc.code
    return protected


def reload_lists(ha):
    dashboards = ha.call("lovelace/dashboards/list")
    resources = ha.call("lovelace/resources")
    panels = ha.call("get_panels")
    return dashboards, resources, panels


def same_prefix(r):
    return (urllib.parse.urlsplit(r.get("url", "")).path
            .casefold().startswith(RESOURCE_PREFIXES))


def read_target(ha):
    try:
        return ha.call("lovelace/config", url_path=SLUG)
    except CommandError as exc:
        if exc.code not in {"config_not_found", "not_found"}:
            raise
        return None


def find_store(ha):
    for service in ("hacs", "marketplace"):
        try:
            result = ha.call(service + "/info")
        except CommandError as exc:
            print("LIQUID_STORE_PROBE", service, exc.code)
            continue
        if isinstance(result, dict) and "plugin" in (result.get("categories") or []):
            if service == "marketplace":
                check(result.get("github_connected"), "Marketplace requires its GitHub account connection.")
                check(result.get("warning_accepted"), "Marketplace first-run notice requires account owner acceptance.")
            print("LIQUID_STORE_READY", service)
            return service
    raise DeploymentError("Neither HACS nor its built-in successor reported an active Dashboard category.")


def repository(ha, service):
    rows = ha.call(service + "/repositories/list", categories=["plugin"])
    matches = [r for r in rows if r.get("full_name", "").casefold() == REPO.casefold()]
    check(len(matches) <= 1, "More than one matching custom repository; stopping.")
    return matches[0] if matches else None


def asset_matches(ha, resource, expected):
    url = resource.get("url", "")
    parsed = urllib.parse.urlsplit(url)
    check(not parsed.netloc and not parsed.scheme and not parsed.fragment
          and parsed.path.casefold() in RESOURCE_PATHS and not url.startswith("//"),
          "HACS did not return the expected local exact bundle URL.")
    check(resource.get("type") == "module", "The HACS resource is not loaded as a module.")
    try:
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query.append(("liquid_verify", expected[:16]))
        fresh = urllib.parse.urlunsplit(("", "", parsed.path, urllib.parse.urlencode(query), ""))
        actual = digest(fetch(ha.origin + fresh, token=ha.token))
        if actual != expected:
            print("LIQUID_ASSET_HASH", actual[:16], "expected", expected[:16])
        return actual == expected
    except urllib.error.HTTPError:
        return False


def protected_state(ha, dashboards, resources, panels):
    """Persist readback snapshots for old views, resources, and panel registrations."""
    return (
        sorted((x for x in dashboards if x.get("url_path") != SLUG),
               key=lambda r: r.get("url_path") or ""),
        sorted((x for x in resources if not same_prefix(x)), key=lambda r: r["id"]),
        {k: v for k, v in panels.items() if k != SLUG},
        revisions(ha, dashboards),
    )


def check_target(ha, dashboards, resources, panels, allow_placeholder=False):
    targets = [x for x in dashboards if x.get("url_path") == SLUG]
    check(len(targets) <= 1, "Liquid dashboard URL appears more than once.")
    entries = [r for r in resources if same_prefix(r)]
    check(len(entries) <= 1, "More than one resource under the Liquid namespace; stopping.")
    if entries:
        parsed = urllib.parse.urlsplit(entries[0].get("url", ""))
        check(not parsed.netloc and not parsed.scheme
              and parsed.path.casefold() in RESOURCE_PATHS,
              "A different Liquid resource already uses this namespace; stopping.")
    if not targets:
        check(SLUG not in panels, "Liquid URL is registered by a different existing panel.")
        return None, None
    target = targets[0]
    check(all(target.get(k) == DASH[k] for k in CORE_GUARD_FIELDS),
          "Existing dashboard at this URL does not match the expected Liquid dashboard.")
    config = read_target(ha)
    check(config == CONFIG or (allow_placeholder and config in (None, {"views": []})),
          "An existing Liquid dashboard has its own customizations; no overwrite was attempted.")
    return target, config


def deploy(ha, plan, apply):
    dashboards, resources, panels = reload_lists(ha)
    target, initial_config = check_target(ha, dashboards, resources, panels)
    old = protected_state(ha, dashboards, resources, panels)
    service = find_store(ha)
    rec = repository(ha, service)
    installed = bool(rec and rec.get("installed"))
    entries = [r for r in resources if same_prefix(r)]
    check(not entries or installed,
          "An existing Liquid resource is not owned by the exact installed HACS package; stopping.")
    matching = bool(entries and asset_matches(ha, entries[0], plan["sha256"]))
    if plan.get("operation") == "update":
        check(installed and len(entries) == 1 and target is not None and initial_config == CONFIG,
              "Update requires the previously verified Liquid repository, single module and dashboard.")
    if not apply:
        print("LIQUID_PLAN_OK hacs_repository=%s bundle_matches=%s dashboard_ready=%s" %
              (bool(rec), matching, bool(target and initial_config == CONFIG)))
        return

    if rec is None:
        ha.call(service + "/repositories/add", repository=REPO, category="plugin")
        rec = repository(ha, service)
        check(rec is not None, "HACS did not accept the public repository; no dashboard created.")
    check(rec.get("category") == "plugin", "The registered HACS repository is not a Dashboard plugin.")
    if not (installed and matching):
        repo_id = str(rec["id"])
        if installed:
            # Main-only packages do not always force a metadata refresh during
            # install. Refresh only the exact installed Liquid repository.
            ha.call(service + "/repository/refresh", repository=repo_id)
            rec = repository(ha, service)
            check(rec and str(rec["id"]) == repo_id and rec.get("installed")
                  and rec.get("category") == "plugin",
                  "The exact installed Liquid repository did not read back after refresh.")
        check(bool(rec.get("can_download", rec.get("can_install"))),
              "The store says this public Dashboard package cannot be downloaded.")
        # Recheck the pin immediately before any asset bytes are downloaded.
        verify_public_release(plan)
        ha.call("hacs/repository/download" if service == "hacs" else "marketplace/repository/install",
                repository=repo_id, version=plan["version"])
    rec = repository(ha, service)
    check(rec and rec.get("installed"), "HACS did not report the exact repository installed.")
    entries = [r for r in ha.call("lovelace/resources") if same_prefix(r)]
    check(len(entries) == 1, "HACS hasn't registered exactly one local module. No manual fallback.")
    check(asset_matches(ha, entries[0], plan["sha256"]),
          "The installed HACS module did not match the reviewed hash. No dashboard was created.")
    print("LIQUID_HACS_OK installed=true bundle_sha256_matches=true")

    if target is None:
        ha.call("lovelace/dashboards/create", **DASH)
        # URL collision is checked by HA core. Refuse to overwrite a
        # user-supplied view even if it appeared during the installation.
        fresh, fresh_cfg = check_target(ha, *reload_lists(ha), allow_placeholder=True)
        check(fresh is not None, "HA did not register the new Liquid dashboard.")
        if fresh_cfg != CONFIG:
            ha.call("lovelace/config/save", url_path=SLUG, config=CONFIG)
    check(read_target(ha) == CONFIG, "The exact new Liquid configuration did not read back.")
    dash2, resources2, panels2 = reload_lists(ha)
    check_target(ha, dash2, resources2, panels2)
    check(protected_state(ha, dash2, resources2, panels2) == old,
          "An unrelated dashboard or resource changed during this run. Review concurrent edits.")
    check(SLUG in panels2, "Home Assistant panel registry does not contain the new Liquid dashboard.")
    print("LIQUID_PANEL_OK path=/dwain-more-liquid/home existing_panels_and_resources_unchanged=true")


def browser_liquid_regression(card, page):
    """Verify the navigation repaint and grouped room status, not device actions."""
    card.locator('#slide-0 .dwain-insights').wait_for(state="attached", timeout=30000)
    insights = card.locator('#slide-0 dwain-liquid-insights[data-provider="dwains"][data-energy="ready"]')
    try:
        insights.wait_for(state="visible", timeout=35000)
    except Exception:
        state = card.locator("#slide-0 .dwain-insights").evaluate("""node => {
            const el = node.querySelector('dwain-liquid-insights');
            return {mounted: !!el, provider: el?.dataset.provider || '', energy: el?.dataset.energy || ''};
        }""")
        print("LIQUID_INSIGHTS_DIAGNOSTIC", json.dumps(state, sort_keys=True))
        raise
    check(insights.locator(".meter-row").count() == 4, "Expected four original energy rows.")
    insights.locator("button.summary").click(timeout=12000)
    detail = insights.locator("dialog[open]")
    detail.wait_for(state="visible", timeout=12000)
    check(detail.locator('[data-period="day"]').count() == 1
          and detail.locator('[data-period="month"]').count() == 1,
          "Expected the original daily and monthly views.")
    page.keyboard.press("Escape")
    detail.wait_for(state="hidden", timeout=12000)
    print("LIQUID_INSIGHTS_OK dwains_provider=true meters=4 details=true")
    card.locator('.nav [role="tab"][aria-selected="true"]').wait_for(
        state="visible", timeout=30000
    )
    before = card.evaluate("""(element) => {
        const root = element.shadowRoot, nav = root.querySelector('.nav');
        const selected = nav.querySelector('[role=tab][aria-selected=true]')?.dataset.room;
        nav.scrollTo({left: nav.scrollWidth, behavior: 'instant'});
        return {selected, left: nav.scrollLeft, max: nav.scrollWidth - nav.clientWidth};
    }""")
    check(before["max"] > 4 and before["left"] >= before["max"] - 2,
          "Portrait room-strip viewport was not actually scrolled right.")
    check(card.evaluate("""(element) => {
        const hass = element.hass ?? element.h;
        if (!hass?.connection) return false;
        // Re-render locally with the current state; do not call an HA service.
        element.hass = {...hass};
        return true;
    }"""), "No current authenticated HA state available for the repaint regression check.")
    page.wait_for_timeout(450)
    after = card.evaluate("""(element) => {
        const nav = element.shadowRoot.querySelector('.nav');
        const selected = nav.querySelector('[role=tab][aria-selected=true]')?.dataset.room;
        return {selected, left: nav.scrollLeft, max: nav.scrollWidth - nav.clientWidth};
    }""")
    check(after["selected"] == before["selected"] and after["max"] > 4
          and after["left"] >= after["max"] - 2,
          "A render following unchanged HA state moved or reselected the room strip.")
    room = card.evaluate(r"""(element) => {
        const root = element.shadowRoot;
        const candidates = Array.from(root.querySelectorAll('.nav [role=tab][data-room]'))
            .filter(button => button.dataset.room !== '0' &&
                 root.querySelector('#slide-' + button.dataset.room + ' .groups .group'));
        const tab = candidates.find(button => /메인\s*침실|안방/.test(button.textContent))
            ?? candidates.find(button => element.rooms?.[Number(button.dataset.room)]?.entities
                ?.some(entry => ['temperature','humidity','occupancy','presence'].includes(entry.state?.attributes?.device_class)))
            ?? candidates[0];
        return tab?.dataset.room ?? null;
    }""")
    check(room and room.isdigit(), "No room with grouped entities was rendered.")
    # Click a navigation-only tab, never tiles/devices.
    card.locator('.nav [role="tab"][data-room="' + room + '"]').click(timeout=15000)
    card.locator('.nav [role="tab"][data-room="' + room
                 + '"][aria-selected="true"]').wait_for(state="visible", timeout=10000)
    card.locator('#slide-' + room + ' .groups .group').first.wait_for(
        state="visible", timeout=10000
    )
    card.locator(".status:not([hidden]) .chip").first.wait_for(state="visible", timeout=12000)
    check(card.evaluate("""el => {
        const room = el.rooms?.[el.mode];
        const bar = el.shadowRoot.querySelector('.status');
        return !!room && !!bar && [...bar.querySelectorAll('.chip')].every(
            chip => chip.textContent.trim() !== room.label.trim());
    }"""), "Room title duplicated in the grouped status.")
    print("LIQUID_BROWSER_REGRESSION_OK nav_scroll_stable=true "
          "room_group_and_status=true home_insights_container=true")


def browser_verify(ha, regression=False):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as runner:
        browser = runner.chromium.launch(headless=True)
        try:
            for kind, size, mobile in [
                ("portrait", {"width": 412, "height": 915}, True),
                ("landscape", {"width": 1280, "height": 800}, False),
            ]:
                context = browser.new_context(viewport=size, is_mobile=mobile, has_touch=True)
                try:
                    # This isolated ephemeral context follows prior private HA QA.
                    # No screenshot/state/trace is printed or exported.
                    context.add_init_script(
                        "(() => { if (location.origin !== " + json.dumps(ha.origin)
                        + ") return; localStorage.setItem('hassTokens',"
                        + "JSON.stringify({access_token:" + json.dumps(ha.token)
                        + ",refresh_token:'',expires:Date.now()+1e11,expires_in:1e11,"
                        + "hassUrl:location.origin,clientId:location.origin+'/'})); })()"
                    )
                    page = context.new_page()
                    page.goto(ha.origin + "/" + SLUG + "/home",
                              wait_until="domcontentloaded", timeout=60000)
                    card = page.locator(TAG)
                    try:
                        card.wait_for(state="visible", timeout=35000)
                    except Exception:
                        state = page.evaluate("""() => ({
                            on_target: location.pathname.startsWith('/dwain-more-liquid'),
                            app_host: !!document.querySelector('home-assistant'),
                            login: !!document.querySelector('ha-auth-flow') || /authorize|login/.test(location.pathname),
                            defined: !!customElements.get('dwain-more-liquid'),
                            bundle_requested: performance.getEntriesByType('resource').some(e => e.name.includes('dwain-more-liquid.js'))
                        })""")
                        print("LIQUID_BROWSER_DIAGNOSTIC", kind, json.dumps(state, sort_keys=True))
                        raise
                    page.wait_for_function(
                        "(tag) => customElements.get(tag) !== undefined", arg=TAG, timeout=30000
                    )
                    box = card.bounding_box()
                    check(box and box["width"] > 200 and box["height"] > 180,
                          "Liquid custom element had an empty or unusable viewport.")
                    check(box["x"] >= -1 and box["x"] + box["width"] <= size["width"] + 1,
                          "Liquid overflowed the actual " + kind + " viewport.")
                    if regression and kind == "portrait":
                        browser_liquid_regression(card, page)
                    print("LIQUID_BROWSER_OK orientation=" + kind
                          + " loaded=true interactive_devices_untouched=true")
                finally:
                    context.close()
        finally:
            browser.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", default="deploy/dwain-liquid-plan.json")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--browser", action="store_true")
    args = parser.parse_args()
    plan = active_plan(args.plan)
    if plan is None:
        print("LIQUID_PLAN_DISABLED")
        return
    verify_public_release(plan)
    ha = HA()
    try:
        deploy(ha, plan, apply=args.apply)
        if args.browser:
            check(args.apply, "Browser verification requires explicit --apply.")
            browser_verify(ha, regression=plan.get("browser_qa", False))
    finally:
        ha.close()


if __name__ == "__main__":
    try:
        main()
    except DeploymentError as exc:
        print("LIQUID_FAILURE " + str(exc), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        # Exception strings may contain a private origin or a response body.
        # Report class only rather than publish a credential or household view.
        print("LIQUID_FAILURE " + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
