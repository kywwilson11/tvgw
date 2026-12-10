"""`tvgw privacy`: the switches in each streaming service's own account, for the apps the TV used (design
decision 133).

The gateway cannot touch what an app sends to its own company's servers: that traffic is the service. What
limits its use is in the account: the service's own privacy switches and the opt-outs the law gives. The
list is `tvgw.profiles/services.toml`, every row read on the service's own page on the date it carries, and
this module says which of its services the TV's apps were in front for, which switches are ticked off as
done, and which rows are old enough to have moved.

It is a list the owner acts on. It never opens a service's page, signs in anywhere or sends a request, and
it reads the store only for the sessions of the app in front (the live reading's, as `tvgw receipt` reads
them). What the owner has done is in `privacy.json` beside the store, kept through `durable`, and is
outside the store, so `tvgw forget` keeps it: it is policy, not viewing.
"""

from __future__ import annotations

import grp
import json
import os
import sqlite3
import tomllib
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime
from importlib import resources

from tvgw import appfront, durable
from tvgw.didit import SYSTEM_APPS

SERVICES = "services.toml"  # in tvgw.profiles
DONE = "privacy.json"  # under STATE_DIR
RECENT_DAYS = 30  # an app in front within this many days puts its service on the list
LONG_SECONDS = 3600  # an app in front longer than this in those days, with no service row, is named
STALE_DAYS = 180  # a row read longer ago than this may have moved
KINDS = ("account", "legal")
FIELDS = ("what", "where", "kind", "checked", "source")  # of a switch row
NONE_RECORDED = "No privacy switches are recorded for {app}."
NOT_DONE = "{n} account privacy switches for apps this TV uses are not marked done: sudo tvgw privacy"


@dataclass(frozen=True)
class Switch:
    what: str
    where: str
    kind: str
    checked: date
    source: str


@dataclass(frozen=True)
class Service:
    id: str
    company: str
    apps: tuple[str, ...]
    switches: tuple[Switch, ...]


def parse(text: str) -> tuple[Service, ...]:
    """The services of a `services.toml`. ValueError, naming the row, for a missing field, a kind that is
    neither `account` nor `legal`, a date that is not a date, a source that is not https or an id twice."""
    out: list[Service] = []
    for row in tomllib.loads(text).get("service", []):
        switches = []
        for sw in row.get("switch", []):
            missing = [f for f in FIELDS if f not in sw]
            if missing or sw["kind"] not in KINDS or not isinstance(sw["checked"], date):
                raise ValueError(
                    f"service {row.get('id')}: a switch needs {', '.join(FIELDS)} (kind {KINDS})"
                )
            if not sw["source"].startswith("https://"):
                raise ValueError(f"service {row.get('id')}: a source is the service's own https page")
            switches.append(Switch(*(sw[f] for f in FIELDS)))
        out.append(Service(row["id"], row["company"], tuple(row["apps"]), tuple(switches)))
    if len({s.id for s in out}) != len(out):
        raise ValueError("services.toml: an id is used twice")
    return tuple(out)


def services() -> tuple[Service, ...]:
    return parse((resources.files("tvgw.profiles") / SERVICES).read_text(encoding="utf-8"))


# ---- what the owner has done -----------------------------------------------------------------------------
def read_done(path: str) -> dict[str, list[int]]:
    """service id -> the switch numbers marked done. A file that is missing or not what this module wrote
    says nothing is done, which only makes the list longer."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return {
            k: sorted({n for n in v if isinstance(n, int)})
            for k, v in data["done"].items()
            if isinstance(v, list) and v
        }
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def mark(path: str, service: str, n: int, done: bool) -> None:
    """Mark switch `n` (from 1) of `service` done, or not: 640, root:adm, whole (durable.replace). Raises
    OSError."""
    marks = read_done(path)
    kept = set(marks.get(service, []))
    kept = kept | {n} if done else kept - {n}
    marks = {**marks, service: sorted(kept)}
    try:
        owner = (0, grp.getgrnam("adm").gr_gid)
    except KeyError:  # a machine with no adm group: the file stays the writer's
        owner = None
    durable.replace(path, json.dumps({"done": {k: v for k, v in marks.items() if v}}, indent=1), 0o640, owner)


def find(listed: tuple[Service, ...], service: str, n: int) -> Switch | str:
    """The switch, or the usage error that says why there is none."""
    row = next((s for s in listed if s.id == service), None)
    if row is None:
        return f"no service {service!r}; tvgw privacy --all lists them"
    if not 1 <= n <= len(row.switches):
        return f"{service} has switches 1 to {len(row.switches)}"
    return row.switches[n - 1]


# ---- the apps in front -----------------------------------------------------------------------------------
def in_front(conn: sqlite3.Connection, now: float) -> Counter:
    """App id -> seconds in front in the last RECENT_DAYS, over the sessions the timeline holds. Only an app
    a person opened counts: the home screen, an input, a cast receiver and the TV maker's own screens are
    nobody's service."""
    a = now - RECENT_DAYS * 86400
    events = appfront.stored_events(conn, a, now)
    tl = appfront.timeline(events, appfront.readings(conn, a, now), a, now)
    seconds: Counter = Counter()
    for s in tl.sessions:
        if s.kind == appfront.APP and s.app not in SYSTEM_APPS:
            seconds[s.app] += s.seconds
    return seconds


def report(
    conn: sqlite3.Connection, done: dict[str, list[int]], now: float, everything: bool = False
) -> dict:
    """The services to show with each switch's number, state and age, and the apps in front for over
    LONG_SECONDS that no service row names."""
    listed = services()
    seconds = in_front(conn, now)
    today = datetime.fromtimestamp(now).date()
    out = []
    for svc in listed:
        if not everything and not any(seconds[a] for a in svc.apps):
            continue
        out.append(
            {
                "id": svc.id,
                "company": svc.company,
                "apps": list(svc.apps),
                "switches": [
                    {
                        "n": n,
                        "what": sw.what,
                        "where": sw.where,
                        "kind": sw.kind,
                        "checked": sw.checked.isoformat(),
                        "source": sw.source,
                        "done": n in done.get(svc.id, []),
                        "may_have_moved": (today - sw.checked).days > STALE_DAYS,
                    }
                    for n, sw in enumerate(svc.switches, 1)
                ],
            }
        )
    known = {a for svc in listed for a in svc.apps}
    unrecorded = sorted(a for a, t in seconds.items() if t > LONG_SECONDS and a not in known)
    return {"everything": everything, "services": out, "unrecorded": unrecorded}


def not_done(conn: sqlite3.Connection, done: dict[str, list[int]], now: float) -> int:
    """How many switches of the services the TV's apps were in front for are not marked done."""
    return sum(not sw["done"] for svc in report(conn, done, now)["services"] for sw in svc["switches"])


def render(rep: dict) -> list[str]:
    lines = [
        "Every service in the list:"
        if rep["everything"]
        else f"Apps in front in the last {RECENT_DAYS} days:"
    ]
    if not rep["services"]:
        lines.append("  None with privacy switches recorded." if not rep["everything"] else "  None.")
    for svc in rep["services"]:
        lines += ["", f"{svc['company']} ({svc['id']})"]
        for sw in svc["switches"]:
            moved = (
                f" (checked {datetime.fromisoformat(sw['checked']):%B %Y}: may have moved)"
                if sw["may_have_moved"]
                else ""
            )
            lines += [
                f"  {sw['n']}. [{'done' if sw['done'] else 'not done'}] {sw['what']}",
                f"     Where: {sw['where']}",
                f"     {sw['kind'].capitalize()} switch, checked {sw['checked']}{moved}.",
                f"     Source: {sw['source']}",
            ]
    lines += ["", *(NONE_RECORDED.format(app=a) for a in rep["unrecorded"])] if rep["unrecorded"] else []
    lines += [
        "",
        "Mark one done with: sudo tvgw privacy --done SERVICE N (and --undone to take it back)."
        " The gateway cannot change any of these for you.",
    ]
    return lines


def done_path(state_dir: str) -> str:
    return os.path.join(state_dir, DONE)
