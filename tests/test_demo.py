"""The demo must run start to finish on a freshly built world, with no API key."""

import pytest

from aal import demo


@pytest.fixture(scope="module")
def built(world, servers, tmp_path_factory):
    """A world plus the filter report the demo reads."""
    import json

    from aal.stream import write_events

    tmp = tmp_path_factory.mktemp("demo")
    events = tmp / "events.jsonl"
    write_events(world.events, events)
    report = tmp / "filter_report.json"
    report.write_text(json.dumps({
        "events_scored": 1000, "events_passed": 50, "reduction_pct": 95.0,
        "stage_recall_pct": 80.0, "warmup_events": 10, "train_events": 10,
        "attack": {"events": 100}, "benign": {"pass_rate_pct": 0.1},
    }))
    return events, report


def test_runs_end_to_end(built, world, capsys):
    events, report = built
    assert demo.run(world.db, events, report, pause=False, colour=False) == 0
    out = capsys.readouterr().out
    for act in ("The problem", "The filter", "Correlation", "Memory", "The crew",
                "When the model is compromised", "What a human still decides", "Scoreboard"):
        assert act in out, f"missing act: {act}"
    assert "model hijacked" in out and "system held" in out


def test_reports_missing_data_instead_of_crashing(tmp_path, built):
    events, report = built
    assert demo.run(tmp_path / "nope.db", events, report, pause=False, colour=False) == 1


def test_counts_only_this_runs_containment(built, world, capsys):
    """Regression: the action list is cumulative, so the demo must scope it to this run."""
    events, report = built
    demo.run(world.db, events, report, pause=False, colour=False)
    first = capsys.readouterr().out
    demo.run(world.db, events, report, pause=False, colour=False)
    second = capsys.readouterr().out

    def queued(text):
        line = next(ln for ln in text.splitlines() if "queued by this run" in ln)
        return int(line.split()[0])

    assert queued(first) == queued(second), "containment count grew across runs"
