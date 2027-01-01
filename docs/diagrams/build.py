#!/usr/bin/env python3
"""Build the tvgw figures.

    python3 docs/diagrams/build.py            inline, render every figure in both themes, check each one
    python3 docs/diagrams/build.py --inline   only refresh the inlined copies and the generated blocks
    python3 docs/diagrams/build.py --check    only check the figures for overlaps, rendering nothing
    python3 docs/diagrams/build.py fig-1-gateway   one figure
    python3 docs/diagrams/build.py --preview OUT.html   also write a page with every figure inline

Each fig-*.html is self-contained: between <!-- inline:NAME --> and <!-- /inline:NAME --> it carries a
copy of diagram.css, wires.js, icons.svg or art.svg, and between <!-- data:NAME --> and
<!-- /data:NAME --> the block GENERATORS[NAME] builds from the code. Edit the shared files and the
generators, never the copies. The stage's data-size="WxH" sets the render window; PNGs are written at
2x beside the HTML as NAME.light.png and NAME.dark.png. Embed them in Markdown with <picture> (see
STYLE.md). fig-1 is also written at 1280 x 640 as social-preview.png, the repository's social preview.
The fonts are vendored in fonts/, so a build needs no network.

A build fails when wires.js counts an overlap in either theme: two labels, cards, terminals or tables
that intersect, or a wire or cable through one of them. TVGW_CHROME names the Chrome or Chromium
binary; every run uses a fresh profile in a temporary directory, so an open browser does not matter.
"""

import math
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FONTS = HERE / "fonts"  # diagram.css loads them by a URL relative to the figure: url("fonts/...")
CHROME = os.environ.get("TVGW_CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
SHARED = {"diagram.css": "style", "wires.js": "script", "icons.svg": None, "art.svg": None}
THEMES = ("light", "dark")
TRIES = 3  # headless Chrome now and then exits without a word; a fault of the figure fails every time
SOCIAL = {"fig-1-gateway": ("social-preview.png", 1280, 640)}  # figure: (file, width, height)


def shared(name):
    text = (HERE / name).read_text(encoding="utf-8")
    tag = SHARED[name]
    return f"<{tag}>\n{text}</{tag}>" if tag else text


# ---------- Generated blocks ----------

# Each .timer in deploy/systemd: its lane in the day figure, (what the job does, a note after its time),
# in plain words, or None for what the figure leaves out. A timer missing here stops the build, so a new
# one is placed.
TIMER_LANES = {
    "tvgw-verify": ("Checks itself", ""),
    "tvgw-analyze": ("Files the hour's record", ""),
    "tvgw-pause-fallback": ("Ends a pause that ran over", ""),  # (pause)
    "tvgw-doh-update": ("Updates its DNS server list", ""),
    "tvgw-backup": ("Backs up its record", ""),
    "tvgw-analyst": ("Asks the analyst", "if it has a key"),
    "tvgw-analyst-weekly": ("Asks about the week", "if it has a key"),
    # (updates) a new gateway has it on, and it installs only while the TV is quiet (design decision 77)
    "tvgw-update": ("Updates itself", "if the TV is quiet"),
    # (ports) it looks each night and acts once or twice in a gateway's life (design decisions 160 and 161)
    "tvgw-walls": ("Looks for ports to close", ""),
    "tvgw-prune": None,  # trims the packet capture to its limits: housekeeping
    # (home) once after a start or an install, so at no time of the day (design decision 163)
    "tvgw-home-refresh": None,
    "tvgw-cast": None,  # (cast) enabled only with CAST=airplay (design decision 126)
}
DAY_REPORT = ("Writes yesterday's report", "once the day has settled")  # tvgw-analyze, after SETTLE
ALL_THE_TIME = ("Records what the TV does", "all the time, as it happens")  # services, so no timer says it
# The day figure is two sheets of 912 px: the whole day, and under it the night, where every daily job is.
LANE_LEFT, AXIS_X, AXIS_W = 24, 280, 600
DAY_TOP, DAY_PITCH, DAY_ROOM = 16, 42, 4  # the first lane of the day, and how many fit above its clock
NIGHT_TOP, NIGHT_PITCH, NIGHT_ROOM = 48, 32, 7  # the same under the night's clock
NIGHT_HOURS = 5
WEEKDAYS = {
    "Mon": "Mondays",
    "Tue": "Tuesdays",
    "Wed": "Wednesdays",
    "Thu": "Thursdays",
    "Fri": "Fridays",
    "Sat": "Saturdays",
    "Sun": "Sundays",
}


def timer_keys(path):
    """The key=value lines of a .timer file, as a dict."""
    keys = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"(\w+)=(.*)$", line.strip())
        if m:
            keys[m.group(1)] = m.group(2).strip()
    return keys


def seconds(span):
    """A systemd time span of one unit ("3min", "10min", "1h", "30s") in seconds."""
    m = re.fullmatch(r"(\d+)\s*(s|sec|min|h)", span)
    if not m:
        raise ValueError(f"time span {span!r} is not one this generator reads")
    return int(m.group(1)) * {"s": 1, "sec": 1, "min": 60, "h": 3600}[m.group(2)]


def schedule(keys):
    """(kind, minute, plain words) for a timer's keys.

    kind is "every" (minute is the interval), "hourly" (minute past every hour), "daily" or "weekly"
    (minute of the day). Only the forms the gateway's timers use are read; any other stops the build
    rather than draw a wrong time.
    """
    if "OnUnitActiveSec" in keys:
        every = seconds(keys["OnUnitActiveSec"]) // 60
        return "every", every, f"every {every} min"
    cal = keys.get("OnCalendar", "")
    delay = seconds(keys["RandomizedDelaySec"]) if "RandomizedDelaySec" in keys else 0
    if cal == "hourly" and not delay:
        return "hourly", 0, "every hour"
    if cal == "daily" and delay == 3600:
        return "daily", 0, "daily, at a random time in its first hour"
    m = re.fullmatch(r"\*-\*-\* \*:(\d\d):00", cal)
    if m and not delay:
        return "hourly", int(m.group(1)), f"every hour at :{m.group(1)}"
    m = re.fullmatch(r"(?:(\w{3}) )?\*-\*-\* (\d\d):(\d\d):00", cal)
    if m:
        day, hh, mm = m.groups()
        minute = int(hh) * 60 + int(mm)
        if day is None and not delay:
            return "daily", minute, f"daily at {hh}:{mm}"
        if day is None and delay >= 3600:  # a shorter window would be drawn narrower than its own mark
            end = minute + delay // 60
            return "daily", minute, f"daily, between {hh}:{mm} and {end // 60:02d}:{end % 60:02d}"
        if day in WEEKDAYS and not delay:
            return "weekly", minute, f"{WEEKDAYS[day]} at {hh}:{mm}"
    raise ValueError(f"timer schedule {keys!r} is not one this generator reads")


def day_report_minute(root, analyze_minute):
    """The minute of the day tvgw-analyze writes the day before: its first hourly run at least SETTLE
    seconds after midnight (deploy/bin/tvgw-analyze)."""
    text = (root / "deploy" / "bin" / "tvgw-analyze").read_text(encoding="utf-8")
    settle = int(re.search(r"^SETTLE=(\d+)$", text, re.M).group(1))
    return analyze_minute + 60 * math.ceil((settle / 60 - analyze_minute) / 60)


def mark(cls, left, top, extra="", text=""):
    return f'<div class="{cls}" style="left:{left:g}px;top:{top:g}px{extra}">{text}</div>'


def clock(hours, step, top, tick_top, tick="tl-tick"):
    """A sheet's axis over its hours, with a tick every step hours."""
    out = [mark("tl-axis", AXIS_X, top, f";width:{AXIS_W}px")]
    for h in range(0, hours + 1, step):
        out.append(mark(tick, AXIS_X + AXIS_W * h / hours, tick_top, text=f"{h:02d}:00"))
    return out


def day_lane(i, title, words, marks):
    """One lane of the whole day: its name, its plain words, and its marks, centred on the name's middle."""
    top = DAY_TOP + i * DAY_PITCH
    name = f'<div class="title">{title}</div><div class="sub">{words}</div>'
    return [mark("art-caption left", LANE_LEFT, top, ";width:240px", name), *marks(top + 20)]


def day_marks(kind, minute):
    """What draws the marks of a job that runs all day, every few minutes or once an hour."""
    if kind == "every":
        every = AXIS_W / 24 * minute / 60
        return lambda y: [mark("tl-comb", AXIS_X, y, f";width:{AXIS_W}px;--every:{every:g}px")]
    return lambda y: [mark("tl-mark", AXIS_X + AXIS_W / 24 * (h + minute / 60), y) for h in range(24)]


def night_lane(i, kind, minute, title, words, span):
    """One lane of the night: its name, its dot or the window it runs in, and when, on the side with room."""
    y = NIGHT_TOP + i * NIGHT_PITCH + NIGHT_PITCH // 2
    x = AXIS_X + AXIS_W / NIGHT_HOURS * minute / 60
    width = AXIS_W / NIGHT_HOURS * span / 60
    out = [mark("art-caption left", LANE_LEFT, y - 11, ";width:240px", f'<div class="title">{title}</div>')]
    if span:
        out.append(mark("tl-span", x, y, f";width:{width:g}px"))
    else:
        out.append(mark("tl-dot muted" if kind == "weekly" else "tl-dot", x, y))
    if minute < NIGHT_HOURS * 30:
        out.append(mark("tl-time", x + width + 14, y, text=words))
    else:
        out.append(mark("tl-time before", x - (10 if span else 20), y, text=words))
    return out


def gen_timers(root):
    """The day figure's two sheets: the lanes of the whole day, ordered by how often each runs, and the
    lanes of the night, one per daily or weekly timer in deploy/systemd and one for the day's report,
    ordered by time."""
    day, night = [], []
    analyze = None
    for path in sorted((root / "deploy" / "systemd").glob("*.timer")):
        unit = path.stem
        if unit not in TIMER_LANES:
            raise ValueError(f"{path.name} has no lane in build.py's TIMER_LANES")
        if TIMER_LANES[unit] is None:  # no lane, so its schedule is not drawn and need not be read
            continue
        keys = timer_keys(path)
        kind, minute, words = schedule(keys)
        if unit == "tvgw-analyze":
            analyze = minute
        title, note = TIMER_LANES[unit]
        if kind in ("every", "hourly"):
            day.append((kind, minute, title, words))
            continue
        span = seconds(keys["RandomizedDelaySec"]) // 60 if "RandomizedDelaySec" in keys else 0
        if minute + span > NIGHT_HOURS * 60:
            raise ValueError(f"{path.name} runs after {NIGHT_HOURS:02d}:00, off the day figure's night")
        words = re.sub(r"^daily(, | at )", "", words).replace("its first hour", "the first hour")
        night.append((minute, kind, title, f"{words}, {note}" if note else words, span))
    if analyze is None:
        raise ValueError("deploy/systemd has no tvgw-analyze.timer, which writes the day's report")
    report = day_report_minute(root, analyze)
    title, note = DAY_REPORT
    night.append((report, "daily", title, f"{report // 60:02d}:{report % 60:02d}, {note}", 0))
    day.sort(key=lambda lane: (lane[0] != "every", lane[1]))
    night.sort(key=lambda lane: lane[0])
    for name, lanes, room in (("day", len(day) + 1, DAY_ROOM), ("night", len(night), NIGHT_ROOM)):
        if lanes > room:
            raise ValueError(
                f"the {name} of the day figure has room for {room} lanes and the timers need {lanes}: make "
                "its sheet and the stage of fig-20-day.html higher, and its room in build.py with them"
            )

    always = [mark("tl-line", AXIS_X, DAY_TOP + 20, f";width:{AXIS_W}px")]
    out = ['<div class="card sheet" style="left:24px;top:216px;width:912px;height:228px">']
    out.append(mark("zoom", AXIS_X, 8, f";width:{AXIS_W / 24 * NIGHT_HOURS:g}px;height:220px"))
    out += day_lane(0, *ALL_THE_TIME, lambda y: always)
    for i, (kind, minute, title, words) in enumerate(day, 1):
        out += day_lane(i, title, words, day_marks(kind, minute))
    axis = DAY_TOP + DAY_ROOM * DAY_PITCH + 8
    out += [*clock(24, 3, axis, axis + 12), "</div>"]
    out.append('<div class="card sheet night" style="left:24px;top:484px;width:912px;height:288px">')
    out.append(mark("list-title", LANE_LEFT, 14, text="At night"))
    out += clock(NIGHT_HOURS, 1, 40, 14, "tl-tick over")
    for i, (minute, kind, title, words, span) in enumerate(night):
        out += night_lane(i, kind, minute, title, words, span)
    return "\n".join([*out, "</div>"])


def gen_checks(root):
    """How often the gateway checks itself in a day, from tvgw-verify.timer."""
    kind, minute, _ = schedule(timer_keys(root / "deploy" / "systemd" / "tvgw-verify.timer"))
    if kind != "every":
        raise ValueError("tvgw-verify.timer no longer runs every few minutes")
    return f"{24 * 60 // minute}"


GENERATORS = {"timers": gen_timers, "checks": gen_checks}


def generated(name, root=ROOT):
    if name not in GENERATORS:
        raise ValueError(f"no generator for <!-- data:{name} -->")
    return GENERATORS[name](root)


# ---------- Inline, render, check ----------


def inline_text(html, root=ROOT):
    """html with every inlined copy and generated block brought up to date."""
    for name in SHARED:
        pat = re.compile(rf"(<!-- inline:{re.escape(name)} -->).*?(<!-- /inline:{re.escape(name)} -->)", re.S)
        body = shared(name)
        html = pat.sub(lambda m, body=body: f"{m.group(1)}\n{body}\n{m.group(2)}", html)
    pat = re.compile(r"(<!-- data:([\w-]+) -->).*?(<!-- /data:\2 -->)", re.S)
    return pat.sub(lambda m: f"{m.group(1)}\n{generated(m.group(2), root)}\n{m.group(3)}", html)


def inline(path):
    html = inline_text(path.read_text(encoding="utf-8"))
    path.write_text(html, encoding="utf-8")
    return html


def size(path):
    m = re.search(r'data-size="(\d+)x(\d+)"', path.read_text(encoding="utf-8"))
    return int(m.group(1)), int(m.group(2))


def chrome(profile, width, height, theme, scale="2"):
    """Chrome's arguments for one headless load of a figure in a theme."""
    args = [
        CHROME,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--no-first-run",
        "--no-default-browser-check",
        f"--user-data-dir={profile}",
        f"--force-device-scale-factor={scale}",
        f"--window-size={width},{height}",
        "--virtual-time-budget=8000",
        "--default-background-color=00000000",  # outside the panel's round corners the PNG is transparent
    ]
    if theme == "dark":
        args.append("--force-dark-mode")
    return args


def run_chrome(args):
    """Run Chrome with args, up to TRIES times before its failure is the build's."""
    for left in reversed(range(TRIES)):
        try:
            return subprocess.run(args, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError:
            if not left:
                raise


def render(path, profile):
    w, h = size(path)
    for theme in THEMES:
        out = path.with_name(f"{path.stem}.{theme}.png")
        args = [*chrome(profile, w, h, theme), f"--screenshot={out}", f"file://{path}#render-{theme}"]
        run_chrome(args)
        print("wrote", out.relative_to(HERE))
    if path.stem in SOCIAL:
        name, width, height = SOCIAL[path.stem]
        out = HERE / name
        # the panel's height fills the image's, and the scene runs on at its sides
        window, scale = round(h * width / height), f"{height / h:.10f}"
        page = f"file://{path}#render-light-social"
        args = [*chrome(profile, window, h, "light", scale), f"--screenshot={out}", page]
        run_chrome(args)
        print("wrote", out.relative_to(HERE))


def overlaps_in(dom):
    """(count, what) from a dumped DOM's <html data-overlaps>, or None when wires.js never finished."""
    tag = re.search(r"<html\b[^>]*>", dom)
    count = re.search(r'\sdata-overlaps="(\d+)"', tag.group(0)) if tag else None
    if not count:
        return None
    what = re.search(r'\sdata-overlap-list="([^"]*)"', tag.group(0))
    return int(count.group(1)), what.group(1) if what else ""


def check(path, profile):
    """The overlaps wires.js counts in each theme, as messages; empty when the figure is clean."""
    w, h = size(path)
    problems = []
    for theme in THEMES:
        args = [*chrome(profile, w, h, theme), "--dump-dom", f"file://{path}#render-{theme}"]
        dom = run_chrome(args).stdout
        got = overlaps_in(dom)
        if got is None:
            problems.append(f"{path.name} ({theme}): wires.js did not finish, so nothing was checked")
        elif got[0]:
            problems.append(f"{path.name} ({theme}): {got[0]} overlaps: {got[1]}")
    return problems


def figure_markup(path):
    html = path.read_text(encoding="utf-8")
    m = re.search(r"<!-- figure -->(.*?)<!-- /figure -->", html, re.S)
    return m.group(1).strip()


def preview(out):
    figs = figures()
    tpl = (HERE / "preview.template.html").read_text(encoding="utf-8")
    parts = []
    for n, f in enumerate(figs, 1):
        fig = figure_markup(f)
        cap = re.search(r"<figcaption[^>]*>(.*?)</figcaption>", fig, re.S).group(1)
        fig = re.sub(r"\s*<figcaption.*?</figcaption>", "", fig, flags=re.S)
        parts.append(
            f'<section class="pv-fig"><p class="pv-eyebrow">Figure {n}</p>'
            f'<div class="pv-scroll">{fig}</div>'
            f'<p class="pv-hint">Scroll the figure sideways to see all of it.</p>'
            f'<p class="fig-caption">{cap}</p></section>'
        )
    body = "\n".join(parts)
    page = tpl.replace("<!-- FIGURES -->", body)
    for name in SHARED:
        page = page.replace(f"<!-- inline:{name} -->", shared(name))
    out = pathlib.Path(out)
    fonts = pathlib.Path(os.path.relpath(FONTS, out.resolve().parent)).as_posix()
    page = page.replace('url("fonts/', f'url("{fonts}/')  # the preview may be written anywhere
    out.write_text(page, encoding="utf-8")
    print("wrote", out)


def figures():
    """Every fig-N-*.html, in figure-number order (fig-10 after fig-9)."""
    return sorted(HERE.glob("fig-*.html"), key=lambda p: int(p.name.split("-")[1]))


def main(argv):
    pv = None
    if "--preview" in argv:
        i = argv.index("--preview")
        pv = argv[i + 1]
        del argv[i : i + 2]
    only_inline = "--inline" in argv
    only_check = "--check" in argv
    names = [a for a in argv if not a.startswith("--")]
    figs = [HERE / f"{n}.html" for n in names] if names else figures()
    problems = []
    with tempfile.TemporaryDirectory(prefix="tvgw-figures-") as profile:
        for f in figs:
            if not only_check:
                inline(f)
            if not only_inline and not only_check:
                render(f, profile)
            if not only_inline:
                problems += check(f, profile)
    if pv:
        preview(pv)
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
