"""(adbreaks) Ad breaks read from the lookups an ad makes (design decision 89): the rule on cases worked
by hand, on a stand-in evening (adbreak_synth.py) and on anything at all; the timers; how long a TV
holds a refusal; the shipped list of advertising firms; and the report's numbers and words. Then the
breaks a service marks with one-time names of its own (design decision 119): their rule at each bound,
an evening of a live event with made-up names, and their words."""

import itertools
import random
import statistics

import adbreak_synth as synth
import pytest
from appfront_store import DAY, H0, HDMI, HOUR, NF, PV, YT, Store, power, watched
from hypothesis import given, settings
from hypothesis import strategies as st

from tvgw import adbreaks, appfront, companies, experiments
from tvgw.adbreaks import CHAIN, NEED, TAIL, UNBROKEN, WINDOW, Break, Mark

# four firms; the first has a second domain
FIRMS = {"a.test": "A", "a-cdn.test": "A", "b.test": "B", "c.test": "C", "d.test": "D"}


def refusals(*at: tuple[float, str]) -> list[tuple[float, str]]:
    return sorted(at)


def breaks_of(*at: tuple[float, str], regular: frozenset[str] = frozenset()) -> list[Break]:
    return adbreaks.breaks(adbreaks.labels(refusals(*at), FIRMS, regular))


# ---- the rule ---------------------------------------------------------------------------------------
def test_the_rule_is_the_one_set_before_any_break_was_marked():
    """Three firms in ten seconds open a break, a label within 65 seconds extends it (longer than the
    minute a refusal is held), and it ends 20 seconds after its last. No break lasts ten minutes, so a
    name is a timer when over seven tenths of its lookups come in stretches longer than that with no gap
    over 160 seconds. A slower timer keeps a steady beat (seven tenths of its time in gaps up to three times the
    usual one of their run, a run ending at 45 minutes' absence) and comes alone (under half its
    lookups with two other firms within the ten seconds), judged from 20 gaps and half an hour of them.
    These were fixed before any break was marked by hand. Change one and the report's figures are no
    longer of the rule design decision 89 records: number a new decision first."""
    assert (WINDOW, NEED, CHAIN, TAIL, adbreaks.MERGE) == (10.0, 3, 65.0, 20.0, 5.0)
    assert (UNBROKEN, adbreaks.UNBROKEN_SHARE) == (160.0, 0.7)
    assert (adbreaks.TIMER_GAPS, adbreaks.TIMER_SPAN, adbreaks.TIMER_PAUSE) == (20, 1800.0, 2700.0)
    assert (adbreaks.STEADY, adbreaks.STEADY_SHARE, adbreaks.ALONE, adbreaks.LONG_BREAK) == (
        3.0,
        0.70,
        0.5,
        600.0,
    )


@pytest.mark.parametrize(
    ("at", "breaks"),
    [
        ([(0, "x.a.test"), (4, "b.test"), (WINDOW, "c.test")], [Break(0, WINDOW, 3, 3)]),
        ([(0, "a.test"), (4, "b.test"), (WINDOW + 0.01, "c.test")], []),
        ([(0, "a.test"), (1, "b.test"), (2, "c.test"), (2 + CHAIN, "a.test")], [Break(0, 2 + CHAIN, 3, 4)]),
        ([(0, "a.test"), (1, "b.test"), (2, "c.test"), (2.01 + CHAIN, "d.test")], [Break(0, 2, 3, 3)]),
        ([(0, "x.a.test"), (6, "y.a.test"), (8, "z.a.test"), (9, "b.test")], []),
        ([(0, "a.test"), (6, "a-cdn.test"), (8, "b.test")], []),
        ([(0, "a.test"), (3, "a-cdn.test"), (6, "b.test"), (7, "c.test")], [Break(0, 7, 3, 3)]),
        ([(0, "a.test"), (1, "a.test"), (2, "b.test"), (3, "c.test"), (9, "a.test")], [Break(0, 9, 3, 4)]),
        (
            [(0, "a.test"), (4, "a.test"), (8, "a.test"), (9, "b.test"), (9.5, "c.test")],
            [Break(0, 9.5, 3, 3)],
        ),
        ([(0, "a.test"), (adbreaks.MERGE, "a.test"), (6, "b.test"), (7, "c.test")], [Break(0, 7, 3, 3)]),
        ([(60 * k + d, name) for k in range(6) for d, name in ((0, "a.test"), (0.5, "b.test"))], []),
        ([(0, "a.test"), (1, "b.test"), (2, "other.test"), (3, "sub.c.test")], [Break(0, 3, 3, 3)]),
        (
            [(t0 + d, name) for t0 in (0, 500) for d, name in ((0, "a.test"), (1, "b.test"), (2, "c.test"))],
            [Break(0, 2, 3, 3), Break(500, 502, 3, 3)],
        ),
    ],
    ids=[
        "three firms within the window",
        "the third a moment late",
        "a label at the chain's end extends it",
        "a label a moment later does not, and cannot open one alone",
        "three hosts of one firm are one firm",
        "and so are two domains of one firm",
        "which are one label while the firm is not quiet for five seconds",
        "a firm asked again within five seconds is one label",
        "and stays one while it is asked every four",
        "and at five seconds exactly",
        "two firms asked again every minute, six times",
        "a name no firm owns counts for nothing",
        "two breaks",
    ],
)
def test_a_break_opens_on_three_firms_and_lasts_while_more_follow(at, breaks):
    assert breaks_of(*at) == breaks


def test_a_break_runs_on_for_the_tail_and_a_timer_is_no_label():
    (only,) = breaks_of((0, "a.test"), (1, "b.test"), (2, "c.test"), (30, "d.test"))
    assert only == Break(0, 30, 4, 4) and only.seconds == 30 + TAIL  # a firm that joins later is counted
    assert breaks_of((0, "a.test"), (1, "b.test"), (2, "c.test"), regular=frozenset({"c.test"})) == []


steps = st.lists(
    st.tuples(st.floats(0, 120), st.sampled_from([*FIRMS, "x.a.test", "other.test"])), max_size=60
)


@given(steps)
@settings(max_examples=300, deadline=None, derandomize=True)
def test_whatever_is_refused_the_breaks_are_in_order_apart_and_each_of_three_firms_or_more(gaps):
    at, t = [], 0.0
    for gap, name in gaps:
        t += gap
        at.append((t, name))
    breaks = breaks_of(*at)
    assert all(b.firms >= NEED and b.labels >= b.firms and b.last >= b.start for b in breaks)
    assert all(later.start - earlier.last > CHAIN for earlier, later in itertools.pairwise(breaks))
    # a quiet stretch longer than the chain cuts the record in two that are judged alone
    cut = next((i for i in range(1, len(at)) if at[i][0] - at[i - 1][0] > CHAIN + adbreaks.MERGE), None)
    if cut is not None:
        assert breaks == breaks_of(*at[:cut]) + breaks_of(*at[cut:])


# ---- the stand-in evening ---------------------------------------------------------------------------
def overlap(a: tuple[float, float], b: tuple[float, float]) -> float:
    return max(0.0, min(a[1], b[1]) - max(a[0], b[0]))


def hits(a: tuple[float, float], b: tuple[float, float]) -> bool:
    """Two spans are one break when they share half of the longer: one long "all of it is ads" hits
    nothing."""
    return overlap(a, b) >= 0.5 * max(a[1] - a[0], b[1] - b[0])


def evenings_of(rng: random.Random, n: int, hold: float, called: float = 1.0):
    """`n` stand-in evenings, each beginning at some minute of its eight o'clock hour: (its refused
    lookups, what was shown)."""
    for k in range(n):
        yield synth.evening(rng, H0 + k * DAY + 20 * HOUR + rng.uniform(0, HOUR), hold, called)


def judged(
    hold: float, called: float = 1.0, evenings: int = 100, firms=synth.FIRMS, more=()
) -> dict[str, float]:
    """The rule over stand-in evenings against what was shown, the timers judged over all of them at
    once, as the report judges a window. `more` is refused beside what the evenings hold."""
    nights = list(evenings_of(random.Random(6), evenings, hold, called))
    if more:  # each evening takes the lookups of its own day
        by_day: dict[int, list[tuple[float, str]]] = {}
        for t, name in more:
            by_day.setdefault(int((t - H0) // DAY), []).append((t, name))
        nights = [
            (sorted([*refused, *by_day.get(int((refused[0][0] - H0) // DAY), [])]), shown)
            for refused, shown in nights
        ]
    regular = adbreaks.timers(sorted(lookup for refused, _shown in nights for lookup in refused), firms)
    shown_n = called_n = found_n = shown_hit = called_hit = found_hit = 0
    found_s = shown_s = longest = 0.0
    late = []
    for refused, shown in nights:
        got = adbreaks.breaks(adbreaks.labels(refused, firms, regular))
        longest = max([longest, *(b.seconds for b in got)])
        spans = [(b.start, b.start + b.seconds) for b in got]
        truth = [(s.start, s.end) for s in shown]
        caught = [any(hits(span, t) for span in spans) for t in truth]
        right = [[t for t in truth if hits(span, t)] for span in spans]
        shown_n, shown_hit = shown_n + len(shown), shown_hit + sum(caught)
        called_n += sum(s.called for s in shown)
        called_hit += sum(c for c, s in zip(caught, shown, strict=True) if s.called)
        found_n, found_hit = found_n + len(got), found_hit + sum(map(bool, right))
        late += [min(abs(span[0] - t[0]) for t in ts) for span, ts in zip(spans, right, strict=True) if ts]
        found_s, shown_s = found_s + sum(e - s for s, e in spans), shown_s + sum(e - s for s, e in truth)
    return {
        "of all": shown_hit / shown_n,
        "of called": called_hit / called_n,
        "are breaks": found_hit / found_n,
        "start": statistics.median(late) if late else float("nan"),
        "minutes": found_s / shown_s,
        "timers": len(regular),
        "longest": longest,
    }


AD_TIMERS = synth.FAST_TIMERS // 2  # the stand-in's timers that are advertising firms' names


@pytest.mark.parametrize(
    ("evenings", "at_least"), [(100, 0.95), (1, 0.85)], ids=["a hundred evenings", "one evening alone"]
)
def test_on_a_tv_that_holds_a_refusal_a_minute_the_rule_finds_the_breaks_the_tv_itself_reports(
    evenings, at_least
):
    """Measured over the hundred evenings, which begin at any minute of an hour: 97% of breaks found, 98%
    of found breaks are breaks, the start 0.07 seconds off at the median, found minutes over shown 1.03.
    One evening alone is enough to know the timers: 10 of its 11 breaks found, and 10 of 11 found are
    breaks."""
    got = judged(hold=60.0, evenings=evenings)
    assert got["of all"] >= at_least and got["are breaks"] >= at_least and got["timers"] == AD_TIMERS
    assert got["start"] < 1.0 and 0.94 <= got["minutes"] <= 1.09


def test_a_break_the_services_own_servers_report_is_not_seen_so_there_may_be_more():
    got = judged(hold=60.0, called=0.5)
    assert got["of called"] >= 0.95 and 0.40 <= got["of all"] <= 0.60 and got["minutes"] < 0.6


@pytest.mark.parametrize(
    ("hold", "found", "minutes"),
    [
        (0.0, 0.96, (1.10, 1.22)),
        (10.0, 0.92, (1.16, 1.29)),
        (120.0, 0.93, (0.91, 1.01)),
        (300.0, 0.89, (0.86, 0.97)),
    ],
    ids=["no hold", "ten seconds", "two minutes", "five minutes"],
)
def test_on_a_tv_that_holds_a_refusal_for_another_time_the_breaks_are_found_and_the_minutes_drift(
    hold, found, minutes
):
    """Measured: with no hold 98% found and minutes 1.16 of shown; at ten seconds 94% and 1.22; at two
    minutes 95% and 0.96; at five minutes 92% and 0.91. Under HOLD_SHORT the report says the minutes may
    run about a quarter long."""
    got = judged(hold=hold)
    assert (
        got["of all"] >= found and minutes[0] <= got["minutes"] <= minutes[1] and got["timers"] == AD_TIMERS
    )


def test_a_service_that_breaks_every_few_minutes_is_read_as_well(monkeypatch):
    """A break every four to seven minutes puts an ad's firms in most five-minute bins, which a count of
    bins would take for timers. Their gaps are a minute inside a break and minutes between, and they come
    together: no timer. Measured: 98% found."""
    monkeypatch.setattr(synth, "BREAK_EVERY", (120.0, 300.0))
    got = judged(hold=60.0)
    assert got["of all"] >= 0.96 and got["are breaks"] >= 0.96 and got["timers"] == AD_TIMERS


def crowded(
    timers: int, together: int = 1, beat: tuple[float, float] = (60.0, 75.0)
) -> tuple[dict[str, str], list[tuple[float, str]]]:
    """(the stand-in's firms and `timers` more, each on a beat of its own within `beat` seconds that
    `together` firms keep at once, from a moment of its own each evening; their refusals through the
    hundred evenings `judged` reads)."""
    names = {f"beat.crowd{i}x{j}.test": f"Crowd {i}.{j}" for i in range(timers) for j in range(together)}
    firms = synth.FIRMS | {name.partition(".")[2]: firm for name, firm in names.items()}
    rng = random.Random("the crowd")
    periods = [rng.uniform(*beat) for _ in range(timers)]
    refused = []
    for k in range(100):
        t0 = H0 + k * DAY + 20 * HOUR
        for i, period in enumerate(periods):
            first = t0 + rng.uniform(0, period)
            for n in range(int((synth.SESSION + HOUR) / period)):
                refused += [
                    (first + n * period + 0.3 * j, f"beat.crowd{i}x{j}.test") for j in range(together)
                ]
    return firms, refused


@pytest.fixture(scope="module")
def uncrowded() -> dict[str, float]:
    return judged(hold=60.0)


@pytest.mark.parametrize(
    ("timers", "together", "beat"),
    [(3, 1, (60.0, 75.0)), (16, 1, (60.0, 150.0)), (1, 3, (60.0, 75.0))],
    ids=["three more", "sixteen more, on beats up to two and a half minutes", "three firms on one beat"],
)
def test_however_many_names_beat_every_minute_or_two_each_is_known_and_no_break_is_read_otherwise(
    uncrowded, timers, together, beat
):
    """A name asked every minute or two through an evening goes on for longer than any break lasts, so
    it is known for a timer whoever is refused beside it, and it is no company to the slower timers.
    What is found is then what is found without them, to the last figure. Before that test, four such
    names were enough to make labels of the stand-in's own timers: 36% found, 29% of found are breaks."""
    firms, more = crowded(timers, together, beat)
    got = judged(hold=60.0, firms=firms, more=more)
    assert got == uncrowded | {"timers": AD_TIMERS + timers * together}


def in_spells(refused: list[tuple[float, str]], on: float, off: float) -> list[tuple[float, str]]:
    """`refused` as it would be were its names asked only for `on` seconds in every `on + off`."""
    return [(t, name) for t, name in refused if (t - H0) % (on + off) < on]


@pytest.mark.parametrize(
    ("timers", "together", "beat", "spells", "found", "are_breaks", "longest"),
    [
        (12, 1, (180.0, 300.0), None, (0.30, 0.42), (0.22, 0.35), (adbreaks.LONG_BREAK, HOUR)),
        (16, 1, (180.0, 300.0), None, (0.0, 0.02), (0.0, 0.02), (HOUR, 4 * HOUR)),
        (1, 3, (200.0, 240.0), None, (0.80, 0.92), (0.10, 0.25), (0, adbreaks.LONG_BREAK)),
        (4, 1, (60.0, 75.0), (480.0, 1200.0), (0.55, 0.72), (0.48, 0.65), (adbreaks.LONG_BREAK, HOUR)),
    ],
    ids=[
        "a dozen slower timers",
        "sixteen",
        "three firms on one slower beat",
        "four fast names in spells of eight minutes",
    ],
)
def test_the_timers_neither_test_knows_are_limits_the_pages_state(
    timers, together, beat, spells, found, are_breaks, longest
):
    """A name asked every few minutes pauses as an ad's name does, so it must come alone to be known,
    and enough of them are one another's company. A dozen on beats of three to five minutes leave the
    stand-in's own slower timers in company: 35% found, 28% of found are breaks, and only the
    stretches past ten minutes are set aside (LONG_BREAK). Sixteen read as one stretch of three hours,
    all of it set aside. Three firms on one such beat read as a short break at each turn: 85% found,
    17% of found are breaks. And a fast name that beats only in spells shorter than a break can be is
    neither kind of timer: four in step, eight minutes in every twenty-eight, 64% found and 57%."""
    firms, more = crowded(timers, together, beat)
    got = judged(hold=60.0, firms=firms, more=in_spells(more, *spells) if spells else more)
    assert found[0] <= got["of all"] <= found[1] and are_breaks[0] <= got["are breaks"] <= are_breaks[1]
    assert longest[0] < got["longest"] <= longest[1]


def test_a_rare_break_of_a_quarter_of_an_hour_makes_no_timers_of_its_firms(monkeypatch):
    """One evening in ten has breaks of twelve to fourteen one-minute ads, whose firms are asked every
    minute for longer than ten. That is a tenth of their lookups, not most: none is a timer, and the
    other evenings' breaks are found as before. (Were one such stretch enough, 54% would be found.)"""
    plain, evenings = synth.evening, itertools.count()

    def evening(*args, **kwargs):
        with pytest.MonkeyPatch.context() as long_pods:
            if next(evenings) % 10 == 0:
                long_pods.setattr(synth, "POD_ADS", (12, 14))
                long_pods.setattr(synth, "SPOTS", ((60, 1.0),))
            return plain(*args, **kwargs)

    monkeypatch.setattr(synth, "evening", evening)
    got = judged(hold=60.0)
    assert got["timers"] == AD_TIMERS and got["of all"] >= 0.95 and got["are breaks"] >= 0.95


def test_an_ad_that_calls_only_three_firms_is_still_read(monkeypatch):
    """The app's own server and two others. Once the TV holds the app's server, the two others are
    refused seconds apart from it, not at the same moment: within the ten seconds they are in company,
    and no timers. Measured: 91% found (with company counted within two seconds, 7%)."""
    monkeypatch.setattr(synth, "AD_VENDORS", (2, 2))
    got = judged(hold=60.0)
    assert got["of all"] >= 0.87 and got["are breaks"] >= 0.90 and got["timers"] == AD_TIMERS


def test_what_is_found_rests_on_the_apps_own_ad_server_being_a_refused_firm():
    """Where it is not, an ad that calls only two measurement firms opens nothing. Measured: 79% found."""
    others = {domain: firm for domain, firm in synth.FIRMS.items() if "appads" not in domain}
    got = judged(hold=60.0, firms=others)
    assert 0.70 <= got["of all"] <= 0.86 and got["are breaks"] >= 0.80


# ---- timers -----------------------------------------------------------------------------------------
def by_rate(refused: list[tuple[float, str]], hours: float) -> frozenset[str]:
    """The test this module does not use: a timer is a name refused ten times an hour or more."""
    return frozenset(
        n for n in {n for _t, n in refused} if sum(1 for _t, m in refused if m == n) >= 10 * hours
    )


@pytest.mark.parametrize("hold", [0.0, 10.0, 60.0])
def test_the_stand_ins_timers_are_told_from_the_apps_own_ad_hosts_which_a_rate_would_drop(hold):
    """The timers are the advertising firms' names on a beat, all of them and no other. Counting lookups
    an hour instead also drops the app's own ad hosts on a TV that holds a refusal for less than a
    minute, and with them most of the label."""
    nights = [refused for refused, _shown in evenings_of(random.Random(8), 5, hold)]
    regular = adbreaks.timers(sorted(lookup for refused in nights for lookup in refused), synth.FIRMS)
    assert regular == {synth.timer(i) for i in range(0, synth.FAST_TIMERS, 2)}
    dropped = sum(
        host in by_rate(refused, synth.SESSION / HOUR) for refused in nights for host in synth.APP_AD_HOSTS
    )
    assert (dropped == 10) == (hold < 60)  # every host of every evening, unless the TV holds a minute


TICK = "tick.a.test"  # a name of firm A


def at(gaps: list[float], name: str = TICK) -> list[tuple[float, str]]:
    """A name refused at H0 and then after each of `gaps`."""
    times = list(itertools.accumulate(gaps, initial=H0))
    return [(t, name) for t in times]


def beside(lookups: list[tuple[float, str]], *names: str, after: float = 1.0) -> list[tuple[float, str]]:
    """`lookups`, and each of `names` refused `after` seconds after each of them."""
    return sorted([*lookups, *((t + after, name) for t, _n in lookups for name in names)])


SLOW = 200.0  # a beat slower than UNBROKEN: such a name pauses, as an ad's name does between breaks
BURSTS = [60.0, 60.0, 480.0] * 24  # three lookups a minute apart, every ten minutes, for four hours
# a beat of a minute whose every fifth gap is long: twenty gaps, 1,640 seconds
SKIPS = [60.0, 60.0, 60.0, 60.0, 170.0] * 4


@pytest.mark.parametrize(
    ("gaps", "is_timer"),
    [
        ([120.0] * 6, True),
        ([120.0] * 5, False),
        ([UNBROKEN] * 5, True),
        ([UNBROKEN + 0.01] * 5, False),
        ([120.0] * 4 + [UNBROKEN + 0.01] + [120.0] * 4, False),
        ([120.0] * 6 + [900.0] * 2, True),
        ([120.0] * 6 + [900.0] * 3, False),
        ([900.0] * 2 + [120.0] * 6, True),
    ],
    ids=[
        "every two minutes for twelve",
        "for ten: a break can be that long",
        "a gap of 160 seconds is no pause",
        "a moment more is one",
        "eight minutes, a pause, and eight more",
        "seven of its nine lookups in such a stretch",
        "seven of ten: not over seven tenths",
        "the stretch at the end of what it was asked",
    ],
)
def test_a_name_asked_without_a_pause_for_longer_than_a_break_lasts_is_a_timer(gaps, is_timer):
    """Whoever is refused beside it: two other firms every time, here, which are timers by the same
    test. A handful of lookups is enough, where a slower timer is judged from twenty gaps."""
    refused = beside(at(gaps), "b.test", "c.test")
    assert adbreaks.timers(refused, FIRMS) == (
        frozenset({TICK, "b.test", "c.test"}) if is_timer else frozenset()
    )


def test_a_name_known_by_its_unbroken_stretches_is_no_ones_company():
    """A name asked every 200 seconds, each time within a second of two firms' names that are asked
    every 100. With them for company it would be an ad's name. They are timers, so it comes alone."""
    fast = beside(at([100.0] * 80, "b.test"), "c.test", after=0.5)
    assert adbreaks.timers(sorted([*at([SLOW] * 40), *fast]), FIRMS) == {TICK, "b.test", "c.test"}


@pytest.mark.parametrize(
    ("refused", "is_timer"),
    [
        (at([SLOW] * 20), True),
        (at([SLOW] * 19), False),
        (at([*SKIPS, 160.0]), True),
        (at([*SKIPS, 159.0]), False),
        (at(BURSTS), False),
        (at([SLOW] * 21 + [900.0] * 2), True),
        (at([SLOW] * 20 + [900.0] * 2), False),
        (at([SLOW] * 30 + [3 * SLOW] * 29), True),
        (at([SLOW] * 30 + [3 * SLOW + 1] * 29), False),
        (at([SLOW] * 40 + [3000.0] + [800.0] * 10), True),
        (at([SLOW] * 40 + [2700.0] + [800.0] * 10), False),
        (at([2700.0] * 20), True),
        (at([2701.0] * 40), False),
        (at([SLOW] * 20, "tick.other.test"), False),
        (sorted([*at([SLOW] * 20), *((t + 0.01, n) for t, n in at([SLOW] * 20))]), True),
        (at([4.0, 4.0, SLOW - 8] * 20), True),
        (at([4.0] * 900), False),
    ],
    ids=[
        "twenty gaps",
        "nineteen",
        "half an hour of gaps",
        "a second under",
        "a minute apart in bursts, ten minutes between: not steady",
        "seven tenths of its time in its usual gap",
        "a little under",
        "gaps of three times the usual one are steady",
        "a second more are not",
        "two runs on two beats, an absence between: each steady by its own",
        "the same with a gap of 45 minutes between: one run, and not steady",
        "every 45 minutes",
        "longer absences are no gaps at all",
        "no advertising firm's name",
        "asked for A and AAAA at once",
        "asked three times in eight seconds each beat: one lookup, as a label is one",
        "asked every four seconds for an hour: one lookup with no gap, as it is one label",
    ],
)
def test_a_slower_timer_keeps_a_steady_beat(refused, is_timer):
    assert adbreaks.timers(refused, FIRMS) == (frozenset({refused[0][1]}) if is_timer else frozenset())


@pytest.mark.parametrize(
    ("refused", "is_timer"),
    [
        (beside(at([SLOW] * 119), "b.test", "c.test"), False),
        (beside(at([SLOW] * 119), "b.test", "c.test", after=WINDOW), False),
        (beside(at([SLOW] * 119), "b.test", "c.test", after=-WINDOW), False),
        (beside(at([SLOW] * 119), "b.test", "c.test", after=WINDOW + 0.01), True),
        (beside(at([SLOW] * 119), "b.test", "c.test", after=-WINDOW - 0.01), True),
        (beside(at([SLOW] * 119), "b.test"), True),
        (beside(at([SLOW] * 119), "b.test", "a-cdn.test"), True),
        (sorted([*at([SLOW] * 119), *beside(at([SLOW] * 59), "b.test", "c.test")]), False),
        (sorted([*at([SLOW] * 119), *beside(at([SLOW] * 58), "b.test", "c.test")]), True),
    ],
    ids=[
        "two other firms beside it every time",
        "ten seconds after it",
        "ten seconds before it",
        "a moment more than ten seconds after is no company",
        "nor a moment more before",
        "one other firm",
        "one other firm and its own second domain",
        "two others beside half of its lookups",
        "beside one fewer than half",
    ],
)
def test_and_a_slower_timer_comes_alone(refused, is_timer):
    """A steady name refused together with two other firms is an ad's name at breaks that come evenly."""
    assert (TICK in adbreaks.timers(refused, FIRMS)) == is_timer


# ---- the hold ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("gaps", "names", "seconds"),
    [
        ([60.0] * 20, 1, 60.0),
        ([60.0] * 19, 0, None),
        ([0.3, 60.0] * 20, 1, 60.0),
        ([4.0, 60.0] * 20, 1, 60.0),
        ([adbreaks.HOLD_OVER, 60.0] * 20, 1, 60.0),
        ([60.0] * 10 + [4000.0] + [60.0] * 10, 1, 60.0),
        ([adbreaks.HOLD_UNDER] * 20, 0, None),
        ([30.0] + [61.0] * 30, 1, 61.0),
        ([30.0] * 3 + [61.0] * 37, 1, 30.0),
    ],
    ids=[
        "asked again every minute",
        "too few repeats to say",
        "a lookup's own repeat is no gap",
        "nor is one four seconds on",
        "nor one five seconds on exactly",
        "another evening is no gap",
        "a name refused once an hour has none",
        "one early repeat in thirty is not the usual",
        "three in forty are",
    ],
)
def test_the_hold_is_the_shortest_usual_gap_between_a_names_refusals(gaps, names, seconds):
    at, t = [(0.0, "n.test")], 0.0
    for gap in gaps:
        t += gap
        at.append((t, "n.test"))
    assert adbreaks.hold(at) == (names, pytest.approx(seconds))


def test_the_hold_is_the_median_over_names():
    at = [(k * period, name) for name, period in (("a", 50.0), ("b", 60.0), ("c", 300.0)) for k in range(30)]
    assert adbreaks.hold(sorted(at)) == (3, 60.0)


# ---- the shipped list -------------------------------------------------------------------------------
def test_the_shipped_list_is_the_advertising_rows_of_the_shipped_companies():
    header, firms = companies.snapshot(companies.ADFIRMS)
    assert companies.trouble(companies.ADFIRMS) is None and len(firms) > 2000
    assert firms.items() <= companies.snapshot()[1].items()
    assert header["Source"] == companies.snapshot()[0]["Source"]
    # firms an ad on a TV calls are in it; so is a search engine, which is why only refusals are labels
    assert {"doubleclick.net", "adnxs.com", "innovid.com", "google.com"} <= set(firms)
    # a firm that measures audiences is in the first file and not in this one
    assert companies.company("b.scorecardresearch.com") and not companies.company(
        "b.scorecardresearch.com", firms
    )
    assert len(firms) < len(companies.snapshot()[1])
    assert companies.company("s.innovid.com", firms) == firms["innovid.com"]
    assert companies.company("peacocktv.com", firms) is None


# ---- the report -------------------------------------------------------------------------------------
PEACOCK = "com.peacock.tv"
AD = ("s.innovid.com", "ad.doubleclick.net", "ib.adnxs.com")  # three firms of the shipped list


TIMER_BEATS = 48  # four hours of one lookup every five minutes
LONG, SHORT = 2 * 30 + 0.6 + TAIL, 0.6 + TAIL  # a break of three ads, and of one: seconds, at least
NO_OWN = {"own_stretches": 0, "own_minutes": 0.0}  # an app's row with no stretch marked by its own names


def ad_break(store: Store, t: float, ads: int = 1) -> None:
    """`ads` ads from `t`, 30 seconds apart, each calling the three firms within a second."""
    for k in range(ads):
        for i, name in enumerate(AD):
            store.lookup(t + 30 * k + 0.3 * i, name, blocked=1)


@pytest.fixture()
def fortnight(tmp_path):
    """Evenings of four hours: three on Peacock with two breaks each, three on YouTube and one on Netflix
    with none the lookups hold, and one on an input, with a break. Netflix sits behind the screen saver
    for an hour, Prime Video is opened for half an hour, and through two of YouTube's evenings an
    advertising firm's name is refused every five minutes, on a timer."""
    store = Store(tmp_path / "tvgw.db")
    events = []
    for day, app in enumerate([PEACOCK, NF, YT, PEACOCK, YT, PEACOCK, YT, HDMI]):
        t0 = H0 + day * DAY + 20 * HOUR
        events += watched(t0, t0 + 4 * HOUR, (t0, app))
        if app == NF:
            events += [power(t0 + HOUR, "Screen Saver"), power(t0 + 2 * HOUR, "Active")]
        if app == HDMI:
            events += watched(t0 - HOUR, t0 - HOUR / 2, (t0 - HOUR, PV))
        if app in (PEACOCK, HDMI):
            ad_break(store, t0 + 600, ads=3)
        if app == PEACOCK:
            ad_break(store, t0 + 2 * HOUR)
        if app == YT and day < 5:
            for beat in range(TIMER_BEATS):
                store.lookup(t0 + 300 * beat, "beat.criteo.com", blocked=1)
        store.lookup(t0 + 700, "www.google.com", blocked=0)  # a listed name, answered: no label
        store.lookup(t0 + 900, "telemetry.example.test", blocked=1)  # refused, and no firm's
    store.conn.executemany(
        "INSERT INTO tv_events(t, kind, value, detail) VALUES (?, ?, ?, ?)",
        [(e.t, e.kind, e.value, e.detail) for e in events],
    )
    store.conn.commit()
    yield store
    store.conn.close()


def first_day(store: Store) -> dict:
    """The report of the store's first day and the hour after it, in which the evening's session ends."""
    a, b = H0 + HOUR, H0 + DAY + HOUR
    return adbreaks.report(store.conn, experiments.timeline(store.conn, a, b), a, b)


def test_the_report_counts_breaks_by_the_app_in_front_and_says_what_it_cannot_see(fortnight):
    r = experiments.run("adbreaks", fortnight.conn, None, H0 + 9 * DAY, 9, "10.10.10.1")
    assert r["apps"] == [
        {"app": PEACOCK, "hours": 12.0, "breaks": 6, "minutes": pytest.approx(3 * (LONG + SHORT) / 60)}
        | NO_OWN,
        {"app": appfront.app_label(YT), "hours": 12.0, "breaks": 0, "minutes": 0.0} | NO_OWN,
        {"app": appfront.app_label(NF), "hours": 3.0, "breaks": 0, "minutes": 0.0}
        | NO_OWN,  # less its idle hour
    ]  # most breaks first, then most hours; and no row for the half hour of Prime Video
    assert r["families"] == []  # so the lines below are, byte for byte, what they were before them
    assert r["unknown"] == {"breaks": 1, "minutes": pytest.approx(LONG / 60)}
    ads = 3 * (3 + 1) + 3  # Peacock's three evenings, and the input's one break
    assert (r["breaks"], r["firms"], r["labels"], r["timers"]) == (7, 3, 3 * ads, 1)  # three firms an ad
    assert r["refused"] == r["labels"] + 8 + 2 * TIMER_BEATS  # a telemetry name an evening, and the timer
    assert r["hold"] == {"names": 1, "seconds": 300.0}
    assert r["list"] == {"domains": len(companies.snapshot(companies.ADFIRMS)[1]), "trouble": None}
    assert experiments.RENDER["adbreaks"](r) == [
        "Ad breaks, read from the lookups an ad makes: the last 9 days.",
        "A break is 3 or more advertising firms refused within 10 seconds; it lasts while more follow.",
        "",
        "  com.peacock.tv: 12.0 hours in front, 6 breaks, 0.5 an hour, about 5 minutes of ads",
        "  YouTube (youtube.leanback.v4): 12.0 hours in front, no break seen: if it shows ads, they cannot be"
        " seen this way",
        "  Netflix (netflix): 3.0 hours in front, no break seen (under 10 hours is too few to say)",
        "  With no app known in front: 1 break, about 1 minute of ads",
        "",
        "There may be more: an ad that calls fewer than 3 refused firms is not counted, nor one the service"
        " reports from its own servers.",
        "The minutes are an estimate: a break's start is known to the second, its end to within one ad.",
        "It has not been checked against breaks marked by hand.",
        "This TV asks a refused name again after about 300 seconds (1 name).",
    ]


def test_no_name_the_tv_looked_up_leaves_the_report(fortnight):
    r = experiments.run("adbreaks", fortnight.conn, None, H0 + 9 * DAY, 9, "10.10.10.1")
    said = "\n".join(adbreaks.render(r)) + repr(r)
    assert not any(name in said for name in (*AD, "innovid", "criteo", "telemetry.example.test"))


def test_a_break_is_the_apps_that_was_in_front_when_it_began_and_an_hour_in_front_lists_an_app(tmp_path):
    """A break of three ads begins a minute before the TV changes app: it is the first app's. Each app
    was in front for one hour exactly, which is enough to be listed."""
    store = Store(tmp_path / "tvgw.db")
    t0 = H0 + 20 * HOUR
    store.conn.executemany(
        "INSERT INTO tv_events(t, kind, value, detail) VALUES (?, ?, ?, ?)",
        [
            (e.t, e.kind, e.value, e.detail)
            for e in watched(t0, t0 + 2 * HOUR, (t0, PEACOCK), (t0 + HOUR, YT))
        ],
    )
    ad_break(store, t0 + HOUR - 60, ads=3)
    a, b = H0, H0 + 2 * DAY
    r = adbreaks.report(store.conn, experiments.timeline(store.conn, a, b), a, b)
    store.conn.close()
    assert [(row["app"], row["hours"], row["breaks"]) for row in r["apps"]] == [
        (PEACOCK, 1.0, 1),
        (appfront.app_label(YT), 1.0, 0),
    ]


def test_the_window_takes_a_refusal_at_its_first_second_and_none_at_its_last(tmp_path):
    store = Store(tmp_path / "tvgw.db")
    a, b = H0, H0 + DAY
    for at in (a, b - 2):  # a break in the window's first seconds, and one its end cuts to two labels
        for i, name in enumerate(AD):
            store.lookup(at + i, name, blocked=1)
    r = adbreaks.report(store.conn, experiments.timeline(store.conn, a, b), a, b)
    store.conn.close()
    assert (r["labels"], r["breaks"]) == (3 + 2, 1)


def test_an_apps_hours_leave_out_the_screen_saver_only_where_the_window_holds_it():
    """A session's idle spans are the whole session's. An hour behind the screen saver before the window
    began takes nothing from the hours inside it, and the home screen is no app."""
    session = appfront.Session(
        YT, H0, H0 + 6 * HOUR, appfront.LIVE, idle=[(H0, H0 + HOUR), (H0 + 3 * HOUR, H0 + 3.5 * HOUR)]
    )
    home = appfront.Session("com.webos.app.home", H0 + 6 * HOUR, H0 + 7 * HOUR, appfront.LIVE)
    pieces = [
        appfront.Piece(H0 + 2 * HOUR, H0 + 6 * HOUR, appfront.SESSION, session),
        appfront.Piece(H0 + 6 * HOUR, H0 + 7 * HOUR, appfront.SESSION, home),
    ]
    assert adbreaks.app_seconds(appfront.Timeline(H0 + 2 * HOUR, H0 + 7 * HOUR, pieces)) == {YT: 3.5 * HOUR}


def a_report(**changed) -> dict:
    """A report as `adbreaks.report` hands it over, for the words alone."""
    return {
        "window": [H0, H0 + 14 * DAY],
        "refused": 10,
        "apps": [],
        "unknown": {"breaks": 0, "minutes": 0.0},
        "hold": {"names": 31, "seconds": 60.2},
        "list": {"domains": 2416, "trouble": None},
        "long": {"stretches": 0, "minutes": 0.0},
        "families": [],
    } | changed


def app_row(hours: float, breaks: int, minutes: float, own: int = 0, own_minutes: float = 0.0) -> dict:
    """App A's row as `adbreaks.report` hands it over."""
    row = {"app": "A", "hours": hours, "breaks": breaks, "minutes": minutes}
    return row | {"own_stretches": own, "own_minutes": own_minutes}


@pytest.mark.parametrize(
    ("row", "line"),
    [
        ((1.0, 2, 3.4), "  A: 1.0 hours in front, 2 breaks, 2.0 an hour, about 3 minutes of ads"),
        ((0.5, 1, 1.2), "  A: 0.5 hours in front, 1 break, about 1 minute of ads"),
        ((2.0, 1, 0.99), "  A: 2.0 hours in front, 1 break, 0.5 an hour, under a minute of ads"),
        (
            (10.0, 0, 0.0),
            "  A: 10.0 hours in front, no break seen: if it shows ads, they cannot be seen this way",
        ),
        ((9.9, 0, 0.0), "  A: 9.9 hours in front, no break seen (under 10 hours is too few to say)"),
    ],
    ids=[
        "a rate from one hour in front",
        "no rate under an hour",
        "never about no minutes",
        "blind at ten hours",
        "too few under ten",
    ],
)
def test_an_apps_line_says_its_hours_its_breaks_and_what_they_allow(row, line):
    lines = adbreaks.render(a_report(apps=[app_row(*row)]))
    assert lines[3:5] == [line, ""]  # and no line of breaks with no app known, when there was none
    assert lines[-1] == "This TV asks a refused name again after about 60 seconds (31 names)."


@pytest.mark.parametrize(
    ("stretches", "said"),
    [
        (0, None),
        (1, "  Not counted: 1 stretch of such lookups that ran past 10 minutes, 121 minutes in all."),
        (2, "  Not counted: 2 stretches of such lookups that ran past 10 minutes, 121 minutes in all."),
    ],
    ids=["none", "one", "two"],
)
def test_a_stretch_past_ten_minutes_is_said_and_said_to_be_no_break(stretches, said):
    lines = adbreaks.render(
        a_report(apps=[app_row(2.0, 3, 4.0)], long={"stretches": stretches, "minutes": 120.6})
    )
    if said is None:
        assert lines[4] == "" and len(lines) == 9
    else:
        assert lines[4] == said + (
            " A break is not that long as a rule: most likely these are names asked on timers."
        )
        assert lines[5] == "" and len(lines) == 10


def test_a_stretch_carried_on_past_ten_minutes_is_set_aside_and_one_of_ten_minutes_is_a_break(tmp_path):
    """Three firms open a break, and three more firms' names follow it by turns, one every 64 seconds
    for 25 minutes: each is asked too seldom to have gone on without a pause, and too few times to be
    known for a slower timer. The stretch runs as long as they do. It is no break: it is counted under
    `long` and nowhere else. A break of ten minutes exactly is still one."""
    store = Store(tmp_path / "tvgw.db")
    later = H0 + 6 * HOUR
    by_turns = ("beat.criteo.com", "beat.pubmatic.com", "beat.taboola.com")
    for start, beats, names in ((H0, 25, by_turns), (later, 9, ("beat.adform.net",))):
        for i, firm in enumerate(AD):
            store.lookup(start + i, firm, blocked=1)
        for beat in range(beats):
            store.lookup(start + 2 + 64 * (beat + 1), names[beat % len(names)], blocked=1)
    store.lookup(later + adbreaks.LONG_BREAK - TAIL, "ad.doubleclick.net", blocked=1)  # its last label
    a, b = H0, H0 + DAY
    r = adbreaks.report(store.conn, experiments.timeline(store.conn, a, b), a, b)
    store.conn.close()
    assert (r["timers"], r["breaks"]) == (0, 1)
    assert r["unknown"] == {"breaks": 1, "minutes": adbreaks.LONG_BREAK / 60}
    assert r["long"] == {"stretches": 1, "minutes": pytest.approx((2 + 64 * 25 + TAIL) / 60)}


@pytest.mark.parametrize(
    ("seconds", "warned"), [(44.9, True), (adbreaks.HOLD_SHORT, False)], ids=["sooner", "from 45 seconds"]
)
def test_a_tv_that_asks_again_sooner_than_the_rule_is_set_for_is_told_its_minutes_run_long(seconds, warned):
    last = adbreaks.render(a_report(hold={"names": 4, "seconds": seconds}))[-1]
    assert last.startswith(f"This TV asks a refused name again after about {seconds:.0f} seconds (4 names).")
    assert last.endswith("on this TV the minutes may run about a quarter long.") == warned


def test_a_tv_that_asks_again_every_minute_is_said_to_and_a_short_window_is_one_day(fortnight):
    for k in range(30):
        fortnight.lookup(H0 + 20 * HOUR + 60 * k, "beat.example.test", blocked=1)
    r = first_day(fortnight)
    lines = adbreaks.render(r)
    assert lines[0].endswith("the last 1 day.") and r["hold"] == {"names": 1, "seconds": 60.0}
    assert (r["breaks"], r["unknown"]["breaks"]) == (2, 0)  # the later evenings' are outside the window
    assert lines[-1] == "This TV asks a refused name again after about 60 seconds (1 name)."
    assert lines[3] == "  com.peacock.tv: 4.0 hours in front, 2 breaks, 0.5 an hour, about 2 minutes of ads"


@pytest.mark.parametrize(
    ("spoiled", "last"),
    [
        ({"list"}, "The list of advertising firms could not be read: adfirms.txt: gone"),
        ({"refusals"}, "The filter refused nothing in this window, so there is nothing to read."),
        ({"list", "refusals"}, "The list of advertising firms could not be read: adfirms.txt: gone"),
    ],
    ids=["no list", "nothing refused", "neither: the list first"],
)
def test_a_report_with_nothing_to_read_says_which_nothing(fortnight, monkeypatch, spoiled, last):
    if "list" in spoiled:
        monkeypatch.setattr(companies, "_load", lambda data: ({}, {}, f"{data}: gone"))
    if "refusals" in spoiled:
        fortnight.conn.execute("UPDATE dns SET blocked = 0")
    r = first_day(fortnight)
    assert r["breaks"] == 0 and adbreaks.render(r)[-1] == last and len(adbreaks.render(r)) == 3


def test_with_no_app_in_front_for_an_hour_the_report_says_so(tmp_path):
    store = Store(tmp_path / "tvgw.db")
    store.lookup(H0 + 5, "x.example.test", blocked=1)
    r = adbreaks.report(store.conn, experiments.timeline(store.conn, H0, H0 + DAY), H0, H0 + DAY)
    assert adbreaks.render(r)[3] == "  No app was in front for 1 hour or more."
    store.conn.close()


# ---- one-time names ---------------------------------------------------------------------------------
def test_the_rule_of_one_time_names_is_the_one_set_before_any_break_was_marked():
    """A one-time name is refused 3 times or more, all within ten minutes, and never again in a record
    that runs a day past its last lookup. Five of them under one parent, on one viewing day or more, are
    a family, counting only first labels of 16 characters or more of letters, digits and hyphens. These
    were fixed before any break was marked by hand. Change one and the report's figures are no longer of
    the rule design decision 119 records: number a new decision first."""
    assert (adbreaks.ONCE_MIN, adbreaks.ONCE_SPAN, adbreaks.ONCE_AFTER) == (3, 600.0, 86400.0)
    assert (adbreaks.FAMILY_MIN, adbreaks.FAMILY_DAYS, adbreaks.LABEL_MIN) == (5, 1, 16)


def token(i: int) -> str:
    """The `i`th made-up label of 32 hex digits, as a service makes one for a break."""
    return f"{random.Random(f'token {i}').getrandbits(128):032x}"


def asked(name: str, first: float, times: int, over: float) -> list[tuple[float, str]]:
    """`name` refused `times` times, evenly from `first` over `over` seconds."""
    return [(first + over * i / (times - 1), name) for i in range(times)]


ONCE = f"{token(0)}.breaks.example"


@pytest.mark.parametrize(
    ("refused", "end", "mark"),
    [
        (asked(ONCE, H0, 3, 600.0), H0 + 600.0 + DAY, Mark(H0, H0 + 600.0, 3)),
        (asked(ONCE, H0, 2, 60.0), H0 + 2 * DAY, None),
        (asked(ONCE, H0, 3, 600.01), H0 + 2 * DAY, None),
        (asked(ONCE, H0, 3, 600.0), H0 + 600.0 + DAY - 0.01, None),
        ([*asked(ONCE, H0, 10, 245.0), (H0 + 2 * DAY, ONCE)], H0 + 4 * DAY, None),
        (asked(ONCE, H0, 10, 245.0), H0 + 245.0 + 3 * HOUR, None),
        (asked(f"{token(0)}.a.test", H0, 10, 245.0), H0 + 2 * DAY, None),
    ],
    ids=[
        "three lookups in ten minutes, the record a day past the last",
        "two are any name's",
        "a moment over ten minutes",
        "a record a moment short of a day past it: too young to tell",
        "asked again two days later",
        "its last lookup 3 hours before the record ends: not judged",
        "an advertising firm's name is a label, never a one-time name",
    ],
)
def test_a_one_time_name_is_refused_a_few_times_within_ten_minutes_and_not_again_for_a_day(
    refused, end, mark
):
    assert adbreaks.one_time(refused, FIRMS, end) == ({refused[0][1]: mark} if mark else {})


def under(parent: str, labels: list[str]) -> dict[str, Mark]:
    """One-time names under `parent` with the first labels `labels`, ten minutes apart."""
    t0 = H0 + 20 * HOUR
    return {f"{label}.{parent}": Mark(t0 + 600 * i, t0 + 600 * i + 245, 9) for i, label in enumerate(labels)}


TOKENS = [token(i) for i in range(5)]
HOSTS = ["www", "cdn", "img"]


@pytest.mark.parametrize(
    ("once", "names"),
    [
        (under("breaks.example", TOKENS), 5),
        (dict(reversed(under("breaks.example", TOKENS).items())), 5),
        (under("breaks.example", TOKENS[:4]), None),
        (under("breaks.example", [label[:16] for label in TOKENS]), 5),
        (under("breaks.example", [label[:15] for label in TOKENS]), None),
        (under("breaks.example", [label[:8] for label in TOKENS]), None),
        (under("breaks.example", [f"{label[:8].upper()}-{label[8:16]}" for label in TOKENS]), 5),
        (under("breaks.example", [f"{label[:15]}_" for label in TOKENS]), None),
        (under("breaks.example", [*TOKENS, *HOSTS]), 5),
        (under("breaks.example", [*TOKENS[:4], *HOSTS]), None),
        (under("one.example", TOKENS[:3]) | under("two.example", TOKENS[3:]), None),
        ({label: Mark(H0, H0 + 245, 9) for label in TOKENS}, None),
    ],
    ids=[
        "five under one parent",
        "and in time order, however they come",
        "four: no family",
        "labels of 16 characters",
        "of 15",
        "of 8: host names",
        "capitals and a hyphen are machine-made too",
        "an underscore is not",
        "host names beside five tokens leave them a family",
        "and do not make a family of four",
        "five under two parents",
        "a name of one label has no parent",
    ],
)
def test_five_one_time_names_with_machine_made_labels_under_one_parent_are_a_family(once, names):
    got = adbreaks.families(once)
    assert {parent: len(marks) for parent, marks in got.items()} == (
        {"breaks.example": names} if names else {}
    )
    assert all(marks == sorted(marks) for marks in got.values())


@pytest.mark.parametrize(
    ("marks", "stretches"),
    [
        ([Mark(0, 245, 9)], [Break(0, 245, 1, 1)]),
        ([Mark(0, 245, 9), Mark(245 + CHAIN, 490 + CHAIN, 9)], [Break(0, 490 + CHAIN, 1, 2)]),
        (
            [Mark(0, 245, 9), Mark(245.01 + CHAIN, 490, 9)],
            [Break(0, 245, 1, 1), Break(245.01 + CHAIN, 490, 1, 1)],
        ),
        (
            [Mark(30, 100, 3), Mark(0, 245, 9), Mark(245 + CHAIN, 300 + CHAIN, 3)],
            [Break(0, 300 + CHAIN, 1, 3)],
        ),
    ],
    ids=[
        "a mark alone",
        "one that begins at the chain's end of the last is in the stretch",
        "one a moment later begins another",
        "in any order, the chain running from the stretch's last lookup and not its last mark's",
    ],
)
def test_a_familys_marks_within_the_chain_of_one_another_are_one_stretch(marks, stretches):
    assert adbreaks.stretches(marks) == stretches


LIVE, SHORT_APP = "com.example.live", "com.example.short"  # made-up apps that call no outside firm
GROUPS, PER_GROUP, SPREAD = 7, 4, 245.0  # the evening's breaks, the names each asks, a name's seconds
EVENING = H0 + 20 * HOUR


def refuse(store: Store, lookups: list[tuple[float, str]]) -> None:
    """Each of `lookups`, (when, name), refused."""
    store.conn.executemany("INSERT INTO dns(t, qname, qtype, blocked) VALUES (?, ?, 'A', 1)", lookups)
    store.conn.commit()


def sessions(store: Store, *watch: tuple[float, float, str]) -> None:
    """The TV on with one app in front for each (from, to, app) of `watch`."""
    events = [e for t0, t1, app in watch for e in watched(t0, t1, (t0, app))]
    store.conn.executemany(
        "INSERT INTO tv_events(t, kind, value, detail) VALUES (?, ?, ?, ?)",
        [(e.t, e.kind, e.value, e.detail) for e in events],
    )
    store.conn.commit()


def first_days(store: Store, days: int) -> dict:
    """The report of the store's first `days` days: an evening's names have a day of record after them."""
    a, b = H0, H0 + days * DAY
    return adbreaks.report(store.conn, experiments.timeline(store.conn, a, b), a, b)


@pytest.fixture()
def live_event(tmp_path):
    """The reference's evening of a live event with ads, with made-up names: four hours of an app that
    calls no outside firm. At each of 7 breaks, half an hour apart, it asks 4 one-time names under a
    name of its own, 30 seconds apart, each 9 or 10 times over 245 seconds; and 4 names under the same
    parent are asked every five minutes all evening."""
    store = Store(tmp_path / "tvgw.db")
    once = [
        lookup
        for i in range(GROUPS * PER_GROUP)
        for lookup in asked(
            f"{token(i)}.breaks.example",
            EVENING + 600 + 1800 * (i // PER_GROUP) + 30 * (i % PER_GROUP),
            9 + (i % 3 == 0),
            SPREAD,
        )
    ]
    all_evening = [
        (EVENING + 300 * beat + k, f"{token(100 + k)}.breaks.example") for k in range(4) for beat in range(48)
    ]
    refuse(store, [*once, *all_evening])
    sessions(store, (EVENING, EVENING + 4 * HOUR, LIVE))
    yield store
    store.conn.close()


def test_a_service_that_marks_each_break_with_one_time_names_of_its_own_is_read_by_them(live_event):
    """What was missing: four hours of a live event with ads read "no break seen", since its app calls no
    outside firm. Its 28 one-time names are 28 marks, the 4 names asked all evening are none, and each
    break's marks are one stretch."""
    refused = live_event.conn.execute("SELECT t, qname FROM dns ORDER BY t").fetchall()
    once = adbreaks.one_time(refused, companies.snapshot(companies.ADFIRMS)[1], H0 + 2 * DAY)
    assert sorted(once) == sorted(f"{token(i)}.breaks.example" for i in range(GROUPS * PER_GROUP))
    family = adbreaks.families(once)
    assert family == {"breaks.example": sorted(once.values())}
    last = 30 * (PER_GROUP - 1) + SPREAD  # the break's last name, asked from 90 seconds in
    starts = [EVENING + 600 + 1800 * group for group in range(GROUPS)]
    assert adbreaks.stretches(family["breaks.example"]) == [Break(s, s + last, 1, PER_GROUP) for s in starts]
    r = first_days(live_event, 2)
    assert r["apps"] == [
        {"app": LIVE, "hours": 4.0, "breaks": 0, "minutes": 0.0}
        | {"own_stretches": GROUPS, "own_minutes": pytest.approx(GROUPS * (last + TAIL) / 60)}
    ]
    assert r["families"] == [{"parent": "breaks.example", "names": 28, "lookups": 9, "seconds": SPREAD}]
    assert (r["breaks"], r["labels"]) == (0, 0)  # the first kind reads nothing here, as before
    assert adbreaks.render(r) == [
        "Ad breaks, read from the lookups an ad makes: the last 2 days.",
        "A break is 3 or more advertising firms refused within 10 seconds; it lasts while more follow.",
        "",
        "  com.example.live: 4.0 hours in front",
        "  by one-time names under a name of its own: 7 stretches, about 41 minutes",
        "",
        "There may be more: an ad that calls fewer than 3 refused firms is not counted, nor one the service"
        " reports from its own servers.",
        "The minutes are an estimate: a break's start is known to the second, its end to within one ad.",
        "It has not been checked against breaks marked by hand.",
        "This TV asks a refused name again after about 300 seconds (4 names).",
        "One-time names: under breaks.example the TV asked for 28 names once each, about 9 times over about"
        " 4 minutes, and never again. A service that marks each ad break with a new name does that. This has"
        " not been checked against breaks marked by hand.",
    ]


def test_a_stretch_is_the_apps_in_front_when_it_began_and_past_ten_minutes_or_with_no_app_no_ones(tmp_path):
    """Five families, their names 100 seconds apart. One's stretch is ten minutes exactly, in an app's
    four hours; another's, of six names, runs past ten minutes; a third's begins in another app's half
    hour, which lists that app; the fourth's has nothing in front, and the fifth's an input. Every
    family is said, by its parent alone, with the medians of its names' lookups and seconds."""
    store = Store(tmp_path / "tvgw.db")
    families = {  # parent: (its first lookup, (lookups, seconds) of each name)
        "one.example": (EVENING + 600, [(3, 180.0)] * 5),
        "two.example": (EVENING + 2 * HOUR, [(3, 180.0)] * 6),
        "three.example": (
            EVENING + 5 * HOUR + 60,
            [(3, 100.0), (4, 150.0), (5, 180.0), (3, 120.0), (3, 60.0)],
        ),
        "four.example": (EVENING + 6 * HOUR, [(3, 180.0)] * 5),
        "five.example": (EVENING + 7 * HOUR + 60, [(3, 180.0)] * 5),
    }
    refuse(
        store,
        [
            lookup
            for parent, (t0, names) in families.items()
            for i, (times, over) in enumerate(names)
            for lookup in asked(f"{token(i)}.{parent}", t0 + 100 * i, times, over)
        ],
    )
    sessions(
        store,
        (EVENING, EVENING + 4 * HOUR, LIVE),
        (EVENING + 5 * HOUR, EVENING + 5.5 * HOUR, SHORT_APP),
        (EVENING + 7 * HOUR, EVENING + 7.5 * HOUR, HDMI),
    )
    r = first_days(store, 3)
    store.conn.close()
    assert r["apps"] == [
        {"app": LIVE, "hours": 4.0, "breaks": 0, "minutes": 0.0, "own_stretches": 1, "own_minutes": 10.0},
        {"app": SHORT_APP, "hours": 0.5, "breaks": 0, "minutes": 0.0, "own_stretches": 1, "own_minutes": 8.0},
    ]
    assert r["families"] == [
        {"parent": parent, "names": names, "lookups": 3, "seconds": seconds}
        for parent, names, seconds in (
            ("two.example", 6, 180.0),
            ("five.example", 5, 180.0),
            ("four.example", 5, 180.0),
            ("one.example", 5, 180.0),
            ("three.example", 5, 120.0),
        )
    ]  # most names first, then by name


def test_an_advertising_firms_one_time_names_are_labels_of_the_first_kind_alone(tmp_path):
    """Five ads, 30 seconds apart, each calling three firms of the shipped list, the first by a name made
    for that ad alone: one break of the first kind, and no family."""
    store = Store(tmp_path / "tvgw.db")
    ads = [(f"{token(i)}.innovid.com", *AD[1:]) for i in range(5)]
    refuse(
        store,
        [
            (EVENING + 30 * i + 0.3 * k + 2 * n, ad[k])
            for i, ad in enumerate(ads)
            for k in range(3)
            for n in range(3)
        ],
    )
    r = first_days(store, 2)
    store.conn.close()
    assert (r["breaks"], r["unknown"]["breaks"], r["families"]) == (1, 1, [])


@pytest.mark.parametrize(
    ("row", "lines"),
    [
        (
            app_row(12.0, 0, 0.0, 7, 41.4),
            [
                "  A: 12.0 hours in front",
                "  by one-time names under a name of its own: 7 stretches, about 41 minutes",
            ],
        ),
        (
            app_row(0.5, 0, 0.0, 1, 0.99),
            [
                "  A: 0.5 hours in front",
                "  by one-time names under a name of its own: 1 stretch, under a minute",
            ],
        ),
        (
            app_row(2.0, 1, 3.4, 2, 1.0),
            [
                "  A: 2.0 hours in front, 1 break, 0.5 an hour, about 3 minutes of ads",
                "  by one-time names under a name of its own: 2 stretches, about 1 minute",
            ],
        ),
    ],
    ids=["no longer told no break seen", "one stretch, under a minute", "after the first kind's breaks"],
)
def test_an_apps_stretches_marked_by_its_own_names_are_said_after_its_line(row, lines):
    assert adbreaks.render(a_report(apps=[row]))[3:6] == [*lines, ""]


HOLD = "This TV asks a refused name again after about 60 seconds (31 names)."


def family(parent: str, names: int, lookups: float, seconds: float) -> dict:
    return {"parent": parent, "names": names, "lookups": lookups, "seconds": seconds}


@pytest.mark.parametrize(
    ("families", "said"),
    [
        ([], None),
        (
            [family("p.example", 5, 3, 59.9)],
            "under p.example the TV asked for 5 names once each, about 3 times within a minute, and never again",
        ),
        (
            [family("p.example", 5, 3, 60.0)],
            "under p.example the TV asked for 5 names once each, about 3 times over about 1 minute, and never"
            " again",
        ),
        (
            [family("p.example", 6, 4, 300.0), family("q.example", 5, 3, 120.0)],
            "under p.example the TV asked for 6 names once each, about 4 times over about 5 minutes, and never"
            " again; under q.example the TV asked for 5 names once each, about 3 times over about 2 minutes,"
            " and never again",
        ),
    ],
    ids=["none: nothing", "within a minute", "from a minute", "two families in one line"],
)
def test_the_families_are_said_once_at_the_end_by_their_parent_alone(families, said):
    lines = adbreaks.render(a_report(families=families))
    assert lines[lines.index(HOLD) + 1 :] == (
        [
            f"One-time names: {said}. A service that marks each ad break with a new name does that. This has"
            " not been checked against breaks marked by hand."
        ]
        if said
        else []
    )
