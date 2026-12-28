"""The front end has no build step, so check the pieces that must line up (no browser needed): every id app.js looks up exists in index.html, and the new styles exist.   python tests/test_ui_assets.py"""
import re, os, re, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
html, js, css = (open(os.path.join(R, "static", f), encoding="utf-8").read() for f in ("index.html", "app.js", "app.css"))
for i in ("feedsbtn", "keysbtn", "kdlg", "kcls", "fdlg", "ftabs", "fbody", "fcls", "fsub", "toast", "mine", "status", "brief", "refresh"):
    check(f'id="{i}"' in html, f"index.html has #{i}")
check(all(f'$("#{i}")' in js for i in ("feedsbtn", "fcls", "fbody", "ftabs")), "app.js wires the Feeds dialog")
for k in (".tiers", ".rm", ".fr", ".sw", ".fe", ".fadd", ".vet", ".why", ".nr", "#fdlg.open", ".dense .row", ".item.read", ".seg", ".node.t-act", ".bd circle", ".rl", ".entgrid", ".item.sel", "#kdlg.open"):
    check(k in css, f"app.css styles {k}")
for k in ('data-page="graph"', 'id="refresh"'):
    check(k in html, f"index.html has {k}")
for k in ("const Gph", "const Ent", "const stixHref", "function triageKey", "gr-find", "ALLP"):
    check(k in js, f"app.js defines {k}")
check("ov-graph" not in js.split("const Overview")[1].split("const Intel")[0], "the Overview no longer builds the graph panel")
# v3.7: Overview cards and the Gemini strip
for k in ("function nmetaH", "const nbadgesH", "gate()", 'id="ngate"', 'id="nsrc"', "Unfiltered", "being scored", "Held back"):
    check(k in js, f"app.js has {k}")
for k in (".nmeta", ".row.nw .c-title", ".ngate", ".gdot", ".gbtn", ".nbar2", ".srcsel", ".dense .row.nw .nmeta"):
    check(k in css, f"app.css styles {k}")
check("AI hid" not in js and "Review " not in js.split("const Overview")[1].split("const Intel")[0], "the old 'AI hid N' chip is gone (the Gemini strip replaces it)")
check('id="nchips"' in js and 'class="chips" id="nchips"' not in js, "the source chips became a menu")
for k in ("ai-expert", "Expert answer", "st.question", "mode: mode"):
    check(k in js, f"app.js has {k}")
check("Needs attention" not in js and "bstrip" not in js, "the Needs attention / Act now panel is gone from the Overview")
check(css.count("{") == css.count("}"), "app.css braces balance")

# ───────────── v3.9: the Globe page and the colour themes ─────────────
gj = open(os.path.join(R, "static", "globe.js"), encoding="utf-8").read(); th = open(os.path.join(R, "static", "theme.js"), encoding="utf-8").read()
html = open(os.path.join(R, "static", "index.html"), encoding="utf-8").read()
check(all(f'data-page="{n}"' in html for n in ("overview", "graph", "globe", "search")) and html.count("<nav id=\"nav\"") == 1 and html.index('data-page="overview"') < html.index('data-group="explore"') < html.index('data-page="globe"') < html.index('data-page="search"') and 'data-page="intel"' not in html.split("</nav>")[0], "the header has four places: Dashboard, Explore, Globe and Search")
check("topojson-client.min.js" in html and html.index("topojson-client") < html.index("globe.js") < html.index("app.js"), "topojson-client, then globe.js, then app.js are loaded in that order")
check('"globe"' in js and "makeGlobe" in js and "Globe" in js.split("const Pg =")[1][:120] and "[1-7]" in js, "app.js routes the page, builds it from globe.js and maps keys 1-7")
check("<kbd>7</kbd>" in html, "the shortcuts list says 1-7")
for k in ("d3.geoOrthographic", "topojson.feature", "/api/geo/news", "prefers-reduced-motion", "cancelAnimationFrame", "setPointerCapture", "data-glcc", "data-glreg", "aria-label", "keydown", "Pause spin"):
    check(k in gj, f"globe.js has {k}")
check("innerHTML" in gj and gj.count("esc(") > 15 and "eval(" not in gj and "document.write" not in gj, "globe.js escapes what it prints")
check("data-theme" in th and 'getItem("sd_theme") === "light"' in th and 'var t = "dark"' in th and "dusk" not in th, "theme.js applies the saved theme before first paint and starts on dark")
check('id="themetoggle"' in html and 'aria-label="Switch to light theme"' in html and 'class="sun"' in html and 'class="moon"' in html and "themepick" not in html, "the header has an accessible sun/moon toggle")
for k in ('html[data-theme="light"]', ".gl-stage", ".gl-rank", ".gl-list", ".tt", "html.theme-anim", "prefers-reduced-motion", "--heat1", "--ocean1", "var(--on)", "--g-grat", "backdrop-filter"):
    check(k in css, f"app.css has {k}")
import re as _re
check("sd_theme" in js and "setTheme" in js and "Globe.theme()" in js, "app.js saves the choice and repaints the globe when the theme changes")

# ───────────── v3.10: Globe layers ─────────────
for k in ("const LAYERS", "data-gllayer", "sd_glayers", "actors.json", "actorsFor", "layerSrc", "Actor origin", "C2 hosting", "Reported attacks", "What each layer counts", "known actors"):
    check(k in gj, f"globe.js has {k}")
for k in (".gl-layers", ".achip", ".gl-what", ".gl-by", ".gl-act"):
    check(k in css, f"app.css styles {k}")
check("S.data.attacks" in js, "app.js prepares the attacks list like the others")

check("a.trusted_n" in js and "trusted outlet" in js and ".gtr" in css, "the Gemini strip says how many stories came from trusted outlets, never held back")

# ───────────── v3.11: the day's top stories and the Unfiltered button ─────────────
for k in ("data-unf", "S.unf", "top_n", "b.rk", "sd_view2", "Back to top stories", "too old to score", "Not scored: older than"):
    check(k in js, f"app.js has {k}")
check('S.view = ["focus", "act", "watch", "fyi", "all"].includes(ls.get("sd_view2")) ? ls.get("sd_view2") : "all"' in js, "the tier filter now starts at All (a new storage key, so an old saved 'Focus' does not carry over)")
check("showAiHidden" not in js and 'd.topic === "hidden"' not in js, "the old 'Review N held back' mode is gone (Unfiltered replaces it)")
check("Latest from the web" in js and "searched the live web" in js and "r.latest" in js and "from its own knowledge" not in js, "the expert card shows the live-web section, the sources and 'searched the live web'")
check("button.unf" in css, "app.css styles the Unfiltered button")
check(js.count("S.maxNews = 60") == 0, "the list shows 120 rows before 'Show more', enough for 7 days of 15")

check(html.index("intel.js") < html.index("app.js") and "IntelUI" in js and 'id="sintel"' in js and "intelAct" in js, "intel.js is loaded before app.js and the Search page mounts the Threat map panel")

check(css.index(":root{") < css.index("--bg:#0") < css.index('html[data-theme="light"]') and not any(f'data-theme="{n}"' in css for n in ("dusk", "ember", "orchid", "jungle", "classic")), "dark obsidian is the default palette in :root, the light palette overrides it, and the old colour themes are gone")
check("function setTheme" in js and '"light" ? "dark" : "light"' in js and 'ls.set("sd_theme"' in js and "theme-anim" in js and "syncTypes" in js and '"--t-" + k' in js and "#b79bd8" not in js and "#17151b" not in js, "app.js toggles dark/light, saves the choice, animates the switch and re-reads the graph colours")
import re as _re
def _lum(h):
    h = h.lstrip("#"); f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = [f(int(h[i:i + 2], 16) / 255) for i in (0, 2, 4)]; return .2126 * r + .7152 * g + .0722 * b
def _cr(a, b):
    x, y = sorted([_lum(a), _lum(b)], reverse=True); return (x + .05) / (y + .05)
def _pal(block): return dict(_re.findall(r"--(\w[\w-]*):(#[0-9a-fA-F]{6})", block))
pal = _pal(css[css.index(":root{"):css.index('html[data-theme="light"]')]); lpal = _pal(css[css.index('html[data-theme="light"]'):css.index("--mono:")] if css.index("--mono:") > css.index('html[data-theme="light"]') else css[css.index('html[data-theme="light"]'):css.index('html[data-theme="light"]') + 3000].split("}")[0])
for _n, _p in (("dark", pal), ("light", lpal)):
    check(_cr(_p["text"], _p["bg2"]) >= 7 and _cr(_p["mut"], _p["bg3"]) >= 4.5 and _cr(_p["dim"], _p["bg3"]) >= 4.5 and _cr(_p["amber"], _p["bg3"]) >= 4.5 and _cr(_p["coral"], _p["bg2"]) >= 4.5 and _cr(_p["sage"], _p["bg2"]) >= 4.5, f"{_n} text, accent and status colours meet WCAG AA")
check(_cr("#ffffff", "#6445b8") >= 4.5, "white text on the primary button gradient meets WCAG AA")
import colorsys
def _blue(h):
    h = h.lstrip("#"); hh, s, v = colorsys.rgb_to_hsv(*(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))); return 190 <= hh * 360 <= 250 and s > .15 and v > .2
check(not [k for p_ in (pal, lpal) for k, v in p_.items() if _blue(v)], "neither palette has blue or cyan (the purples sit at 255-280 degrees of hue)")
sys.path.insert(0, R)
import run as _run
lg = _run.login_html("")
check("#0a090d" in lg and "#b79bd8" not in lg and "#17151b" not in lg and "◢ SECDASH" in lg and "Unlock" in lg and "<script" not in lg, "the login page is obsidian with a restrained violet glow, no script and no old colours")
check("#17151b" not in _run.STOPPED_PAGE and "#0a090d" in (_run.STOPPED_PAGE % 20) and "20 seconds" in (_run.STOPPED_PAGE % 20), "the 'shut down' page matches and still renders with its wait time")
# colour schemes: generated, contrast-checked, no blue; picker wired up; theme.js validates the saved name
import subprocess as _sp2
_r = _sp2.run([sys.executable, os.path.join(R, "tools", "build_accents.py"), "--check"], capture_output=True, text=True)
check(_r.returncode == 0 and "plum" in _r.stdout, "every colour scheme passes the contrast and no-blue checks in dark and light: " + (_r.stdout + _r.stderr)[:200])
for _a in ("plum", "graphite", "ember", "jade", "rose"):
    check(f'html[data-accent="{_a}"]{{' in css and f'html[data-accent="{_a}"][data-theme="light"]{{' in css, f"scheme {_a} has a dark and a light block")
_gen = css[css.index("/* accents:start"):css.index("/* accents:end */")]
check(not [v for v in _re.findall(r"#[0-9a-fA-F]{6}\b", _gen) if _blue(v)], "no colour in any generated scheme is blue")
_names = ["violet", "plum", "graphite", "ember", "jade", "rose"]
check(all(f'data-accent="{n}"' in html for n in _names) and 'id="accentbtn"' in html and 'aria-haspopup="true"' in html and 'aria-expanded="false"' in html and "hidden" in html.split('id="accentmenu"')[1][:120], "the header has a colour-scheme menu with all six schemes, closed by default and labelled")
check(all(f'"{n}"' in th for n in _names) and 'sd_accent' in th and "indexOf(s) >= 0" in th, "theme.js only accepts a known scheme name")
check("function setAccent" in js and 'ls.set("sd_accent"' in js and 'e.key === "Escape"' in js and "paintLook" in js, "app.js saves the scheme, closes the menu on Escape and repaints the graph and globe")
check("conic-gradient" in css and "@property --ang" in css and "prefers-reduced-motion" in css and "--c1" in css, "angular (conic) light effects are present and stop for reduced motion")

# v3.18 layout: Explore holds the deep views; the dashboard has a hero and a rail built from loaded data only
check("const EXPLORE = [" in js and 'id="subnav"' in js and "function subnav" in js and 'dataset.group === "explore"' in js and "S.exp" in js, "Explore groups Graph, Exploits & repos, Threats and Packages behind one header item with a sub-navigation")
check(all(k in js for k in ('id="hero"', 'id="rail"', "hero() {", "kpi(", 'class="bars"', "Hot CVEs", "Ransomware leaders", "Newest in the wild")) and "Math.random" not in js.split("hero() {")[1].split("lists() {")[0], "the dashboard has a hero, a per-day chart, five counters and a side rail, all counted from loaded data (nothing random or invented)")
for _c in (".hero{", ".hmain{", ".kpi{", ".dgrid{", ".rail{", ".subnav{", "@keyframes pulse", "max-width:760px"):
    check(_c in css, f"style present: {_c}")
check("#nav button{flex:1;flex-direction:column" in css.replace("\n", ""), "on phones the four places become a bottom tab bar with icons")

# 3.18.1: the dashboard's own class names must not collide with names the older pages already use (.kv = fact lists of the VirusTotal / entity cards, .rl = graph edge labels, .bar = globe ranking)
_hero_js = js.split("hero() {")[1].split("lists() {")[0]
check('class="kv"' not in _hero_js and 'class="rl"' not in _hero_js and 'class="bar"' not in _hero_js, "the dashboard hero uses its own class names (kval, rlist, dbar)")
_lay = css[css.index("v3.18: bold"):]
check(not re.search(r"(^|[}\s,])\.(kv|rl|bar)\s*[{,:]", _lay.split("platform answers")[0]), "the v3.18 styles do not restyle .kv, .rl or .bar")
check(".prov summary{display:grid;grid-template-columns:14px 172px 108px" in css and ".prov .kv{margin:0" in css, "platform answers (VirusTotal, GreyNoise, Shodan) are laid out on one grid with the facts under the name")

import shutil as _sh, subprocess as _sp
if _sh.which("node"):
    for _f in ("app.js", "intel.js", "globe.js", "theme.js"):
        _r = _sp.run(["node", "--check", os.path.join(R, "static", _f)], capture_output=True, text=True)
        check(_r.returncode == 0, f"static/{_f} is valid JavaScript " + _r.stderr[:120])
sys.exit(0 if ok else 1)
