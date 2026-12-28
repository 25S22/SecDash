"""Generates the accent colour schemes of the dashboard and writes them into static/app.css
between the markers  /* accents:start */  and  /* accents:end */.

Every scheme comes in a dark and a light form, so the sun/moon switch and the colour picker are independent.
The default scheme (Violet) lives in :root and html[data-theme="light"] and is not generated here.
The script also checks contrast (WCAG) for every token pair that carries text and exits non-zero if one fails.
No scheme may contain blue: the surfaces and accents stay outside 190-250 degrees of hue.

    python tools/build_accents.py          # rewrite the block in static/app.css
    python tools/build_accents.py --check  # only verify
"""
import colorsys
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CSS = os.path.join(HERE, "..", "static", "app.css")


def hsl(h, s, l):
    r, g, b = colorsys.hls_to_rgb(h / 360.0, l, s)
    return "#%02x%02x%02x" % (round(r * 255), round(g * 255), round(b * 255))


def rgb(x):
    return [int(x[i:i + 2], 16) / 255 for i in (1, 3, 5)]


def lum(x):
    f = lambda c: c / 12.92 if c <= .03928 else ((c + .055) / 1.055) ** 2.4
    r, g, b = map(f, rgb(x))
    return .2126 * r + .7152 * g + .0722 * b


def cr(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + .05) / (lb + .05)


def is_blue(x):
    h, s, v = colorsys.rgb_to_hsv(*rgb(x))
    return 190 <= h * 360 <= 250 and s > .15 and v > .2


# name, label, hue of the neutrals, saturation of dark surfaces, dark spec, light spec
# A spec lists only what differs by scheme; everything else is derived below.
SCHEMES = [
    dict(id="violet", label="Violet", h=262, ds=.08, ls=.28, inplace=True,
         dark=dict(amber="#b794ff", hi="#d9c6ff", acc2="#8b5cf6", g1="#c4a8ff", g2="#9a6bff", btn="#0d0818",
                   act_bg="#271a4d", act_line="#6a45d6", act_text="#dccaff",
                   heat=["#1d1038", "#4a2a99", "#8b5cf6", "#c2a4ff", "#f1e8ff"], c1="#a47bff", c2="#e07bf0", c3="#5b2fd0"),
         light=dict(amber="#6d3fe0", hi="#5a2fc4", acc2="#7c4df0", g1="#8458f0", g2="#5b30d0", btn="#ffffff",
                    act_bg="#efe8ff", act_line="#cdb8ff", act_text="#4f27b5",
                    heat=["#efe6ff", "#c8b0ff", "#9a6bff", "#6d3fe0", "#341a80"], c1="#7c4df0", c2="#c13ad8", c3="#5b30d0")),
    dict(id="plum", label="Plum", h=285, ds=.36, ls=.34,
         dark=dict(amber="#e29bff", hi="#f0c8ff", acc2="#b04fe0", g1="#e6a6ff", g2="#bb62e8", btn="#14081c",
                   act_bg="#3a1458", act_line="#8a36c0", act_text="#f0c8ff",
                   heat=["#2a0f3d", "#6a2a9a", "#b04fe0", "#e29bff", "#f9e4ff"], c1="#c05cf0", c2="#ff7ac0", c3="#6a1f9a"),
         light=dict(amber="#7b2fa8", hi="#62208a", acc2="#9047bf", g1="#9253bd", g2="#6d2c99", btn="#ffffff",
                    act_bg="#f1e4f8", act_line="#d8b8ec", act_text="#62208a",
                    heat=["#f1e2f8", "#d3a8ea", "#a866d0", "#7a2fa8", "#451466"], c1="#9a52c4", c2="#c46aa6", c3="#7a2fa8")),
    dict(id="graphite", label="Graphite", h=300, ds=.04, ls=.06,
         dark=dict(amber="#e4e0ee", hi="#f6f3fb", acc2="#a8a1b8", g1="#f0ecf8", g2="#bdb6cc", btn="#0e0c12",
                   act_bg="#2c2a33", act_line="#5c5868", act_text="#f3f0fa",
                   heat=["#2b2933", "#524e5f", "#8a8499", "#c2bdd0", "#f4f1fa"], c1="#d0cada", c2="#9b82e0", c3="#6a6478"),
         light=dict(amber="#4b4658", hi="#34303f", acc2="#6c667c", g1="#6c667c", g2="#4b4658", btn="#ffffff",
                    act_bg="#ebe9ee", act_line="#cdc9d6", act_text="#34303f",
                    heat=["#e8e5ee", "#c0bbcb", "#8d879c", "#5f596f", "#2e2a38"], c1="#6c667c", c2="#8a6fc9", c3="#4b4658")),
    dict(id="ember", label="Ember", h=25, ds=.10, ls=.30,
         dark=dict(amber="#ffab6b", hi="#ffd0a6", acc2="#f27d2c", g1="#ffc08a", g2="#f58a3a", btn="#160a02",
                   act_bg="#3a1d0b", act_line="#a8500f", act_text="#ffd0a6",
                   heat=["#2e1405", "#8a3b0b", "#f27d2c", "#ffb36e", "#fff0dc"], c1="#ff9340", c2="#ff5f7a", c3="#a83a08"),
         light=dict(amber="#a14a14", hi="#7f3608", acc2="#c2652f", g1="#b85a22", g2="#8f3d12", btn="#ffffff",
                    act_bg="#fbeadd", act_line="#eac3a3", act_text="#7f3608",
                    heat=["#fbe6d4", "#f0b88a", "#d9823f", "#a14a14", "#5e2608"], c1="#c2652f", c2="#c24468", c3="#a14a14")),
    dict(id="jade", label="Jade", h=160, ds=.12, ls=.20,
         dark=dict(amber="#62e3b0", hi="#aef5d8", acc2="#1fb97f", g1="#8cf0c8", g2="#33cc92", btn="#03140d",
                   act_bg="#0e3326", act_line="#1d8a63", act_text="#aef5d8",
                   heat=["#0b2a1f", "#14634a", "#1fb97f", "#62e3b0", "#e0fff1"], c1="#3fd6a0", c2="#d4ea60", c3="#12805a"),
         light=dict(amber="#17705a", hi="#0f5744", acc2="#2f9a73", g1="#1f7d5e", g2="#14674f", btn="#ffffff",
                    act_bg="#def3ea", act_line="#a9dcc6", act_text="#0f5744",
                    heat=["#dcf2e8", "#9fdcc1", "#4cb28a", "#17705a", "#0a3d2f"], c1="#2f9a73", c2="#8a9f1c", c3="#17705a")),
    dict(id="rose", label="Rose", h=345, ds=.12, ls=.28,
         dark=dict(amber="#ff8fae", hi="#ffc2d3", acc2="#e8396b", g1="#ffa3bd", g2="#f0587f", btn="#18050c",
                   act_bg="#3a1020", act_line="#a82a52", act_text="#ffc2d3",
                   heat=["#2e0c17", "#8a1d44", "#e8396b", "#ff8fae", "#ffe6ee"], c1="#ff5c88", c2="#c77bff", c3="#8a1d44"),
         light=dict(amber="#a8284f", hi="#861c3d", acc2="#b53a60", g1="#bb3a60", g2="#8f2548", btn="#ffffff",
                    act_bg="#fbe6ec", act_line="#efbccb", act_text="#861c3d",
                    heat=["#fbe3ea", "#f0aabd", "#d4587a", "#a8284f", "#5c1228"], c1="#c24468", c2="#8f56c0", c3="#a8284f")),
]


def mix(a, b, t):
    ra, rb = rgb(a), rgb(b)
    return "#" + "".join("%02x" % round((x * (1 - t) + y * t) * 255) for x, y in zip(ra, rb))


def tokens(s, mode):
    sp = s[mode]
    h = s["h"]
    t = {}
    if mode == "dark":
        sat = s["ds"]
        t["bg"], t["bg2"], t["bg3"] = hsl(h, sat, .036), hsl(h, sat, .064), hsl(h, sat, .095)
        t["line"], t["line2"] = hsl(h, sat, .14), hsl(h, sat * .9, .215)
        t["text"], t["text2"] = hsl(h, min(sat + .1, .3), .94), hsl(h, min(sat + .08, .26), .84)
        t["mut"], t["dim"] = hsl(h, .1 + sat * .3, .68), hsl(h, .08 + sat * .3, .59)
        t["on"] = hsl(h, .4, .08)
        t["panel"] = "linear-gradient(180deg,%s99,%scc)" % (mix(t["bg2"], t["bg3"], .7), mix(t["bg"], t["bg2"], .6))
        t["glass-line"] = "#ffffff0f"
        t["input-bg"] = hsl(h, sat, .022)
        t["hover"] = sp["acc2"] + "12"
        t["top-bg"], t["nav-bg"], t["tip-bg"] = t["bg"] + "cc", t["bg2"] + "b3", t["bg3"] + "f2"
        t["scroll"], t["scroll-hi"] = hsl(h, sat * .8, .22), hsl(h, sat * .8, .32)
        t["shadow"] = "0 26px 50px -34px #000"
        t["pop"] = "0 24px 60px -16px #000"
        t["ocean1"], t["ocean2"], t["land"] = mix(t["bg2"], t["bg3"], .5), t["bg"], hsl(h, sat * .9, .17)
        a1, a2, a3, a4 = "4a", "3a", "26", "4d"
    else:
        sat = s["ls"]
        t["bg"], t["bg2"], t["bg3"] = hsl(h, sat, .965), "#ffffff", hsl(h, sat, .94)
        t["line"], t["line2"] = hsl(h, sat * .8, .91), hsl(h, sat * .7, .83)
        t["text"], t["text2"] = hsl(h, .25, .09), hsl(h, .2, .18)
        t["mut"], t["dim"] = hsl(h, .1, .34), hsl(h, .08, .41)
        t["on"] = "#ffffff"
        t["panel"] = "#ffffff"
        t["glass-line"] = t["line"]
        t["input-bg"] = "#ffffff"
        t["hover"] = sp["acc2"] + "0d"
        t["top-bg"], t["nav-bg"], t["tip-bg"] = t["bg"] + "d9", "#ffffffcc", "#ffffff"
        t["scroll"], t["scroll-hi"] = hsl(h, sat * .6, .82), hsl(h, sat * .6, .7)
        t["shadow"] = "0 14px 30px -22px %s59" % sp["acc2"]
        t["pop"] = "0 22px 50px -18px %s66" % sp["acc2"]
        t["ocean1"], t["ocean2"], t["land"] = hsl(h, sat, .92), hsl(h, sat, .975), hsl(h, sat * .9, .86)
        a1, a2, a3, a4 = "30", "20", "18", "30"
    t["amber"], t["amber-hi"], t["acc2"], t["glow"] = sp["amber"], sp["hi"], sp["acc2"], sp["acc2"]
    t["act-bg"], t["act-line"], t["act-text"] = sp["act_bg"], sp["act_line"], sp["act_text"]
    t["btn-grad"] = "linear-gradient(135deg,%s,%s)" % (sp["g1"], sp["g2"])
    t["btn-text"] = sp["btn"]
    t["btn-glow"] = "0 10px 26px -12px " + sp["acc2"]
    for i, hv in enumerate(sp["heat"], 1):
        t["heat%d" % i] = hv
    t["c1"], t["c2"], t["c3"] = sp["c1"], sp["c2"], sp["c3"]
    t["amb1"], t["amb2"], t["amb3"], t["beam"] = sp["acc2"] + a1, sp["c3"] + a2, sp["c2"] + a3, sp["c1"] + a4
    return t


ORDER = ["bg", "bg2", "bg3", "line", "line2", "text", "text2", "mut", "dim", "amber", "amber-hi", "acc2", "glow", "on",
         "heat1", "heat2", "heat3", "heat4", "heat5", "ocean1", "ocean2", "land", "panel", "glass-line", "shadow", "pop",
         "input-bg", "hover", "act-bg", "act-line", "act-text", "btn-grad", "btn-text", "btn-glow",
         "top-bg", "nav-bg", "tip-bg", "scroll", "scroll-hi", "c1", "c2", "c3", "amb1", "amb2", "amb3", "beam"]


def block(sel, t):
    return sel + "{\n  " + ";".join("--%s:%s" % (k, t[k]) for k in ORDER) + ";\n}\n"


def check(sid, mode, t, base):
    bad = []

    def need(name, a, b, n):
        c = cr(a, b)
        if c < n:
            bad.append("%s/%s %s %.2f < %s" % (sid, mode, name, c, n))
    need("text on bg2", t["text"], t["bg2"], 7)
    need("text2 on bg3", t["text2"], t["bg3"], 7)
    need("mut on bg3", t["mut"], t["bg3"], 4.5)
    need("dim on bg3", t["dim"], t["bg3"], 4.5)
    need("amber on bg3", t["amber"], t["bg3"], 4.5)
    need("amber on bg2", t["amber"], t["bg2"], 4.5)
    need("act-text on act-bg", t["act-text"], t["act-bg"], 4.5)
    need("amber on act-bg", t["amber"], t["act-bg"], 4.5)
    need("on on amber", t["on"], t["amber"], 4.5)
    for k in ("g1", "g2"):
        need("button text on " + k, t["btn-text"], re.search(r"#[0-9a-f]{6}", t["btn-grad"].split(",")[1 if k == "g1" else 2]).group(0), 4.5)
    for k, v in base.items():   # status colours sit on these surfaces too
        need("status " + k + " on bg3", v, t["bg3"], 4.5)
    for k in ("bg", "bg2", "bg3", "line", "line2", "text", "text2", "mut", "dim", "amber", "amber-hi", "acc2", "act-bg", "act-line", "c1", "c2", "c3"):
        if is_blue(t[k]):
            bad.append("%s/%s %s is blue (%s)" % (sid, mode, k, t[k]))
    return bad


def base_status(css, mode):
    sel = ':root{' if mode == "dark" else 'html[data-theme="light"]{'
    blk = css[css.index(sel):]
    blk = blk[:blk.index("}")]
    return {k: v for k, v in re.findall(r"--(coral|sage|sand|rose|orchid|lime|copper|mint):(#[0-9a-f]{6})", blk)}


def put_inplace(css, head, t):
    """The default scheme lives in :root and html[data-theme="light"]: rewrite its tokens there (add any that are missing)."""
    i = css.index(head)
    j = css.index("\n}", i) if False else css.index("}", i)
    blk = css[i:j]
    for k in ORDER:
        pat = re.compile(r"--%s:[^;]*;" % re.escape(k))
        val = "--%s:%s;" % (k, t[k])
        if pat.search(blk):
            blk = pat.sub(lambda m: val, blk, count=1)
        else:
            blk += val
    return css[:i] + blk + css[j:]


def main():
    css = open(CSS).read()
    out, bad = [], []
    for s in SCHEMES:
        for mode in ("dark", "light"):
            t = tokens(s, mode)
            bad += check(s["id"], mode, t, base_status(css, mode))
            if s.get("inplace"):
                if "--check" not in sys.argv:
                    css = put_inplace(css, ":root{" if mode == "dark" else 'html[data-theme="light"]{', t)
                continue
            sel = 'html[data-accent="%s"]' % s["id"] + ('[data-theme="light"]' if mode == "light" else "")
            out.append(block(sel, t))
    if bad:
        print("\n".join(bad))
        return 1
    if "--check" in sys.argv:
        print("accents ok:", ", ".join(s["id"] for s in SCHEMES))
        return 0
    gen = "/* accents:start (generated by tools/build_accents.py, do not edit by hand) */\n" + "".join(out) + "/* accents:end */\n"
    if "/* accents:start" in css:
        css = re.sub(r"/\* accents:start.*?/\* accents:end \*/\n", lambda m: gen, css, flags=re.S)
    else:
        i = css.index("*{box-sizing:border-box}")
        css = css[:i] + gen + css[i:]
    open(CSS, "w").write(css)
    print("wrote %d blocks" % len(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
