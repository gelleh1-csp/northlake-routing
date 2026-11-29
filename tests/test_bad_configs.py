"""Prove the linter catches every planted problem (see data/planted_problems.md),
and that the fixed configs in configs/ pass cleanly.

tests/bad_configs/ holds frozen copies of the four configs as they were before
they were fixed. Do not fix these files: they are the test fixtures."""

from pathlib import Path

import pytest

from lint_configs import lint_file

ROOT = Path(__file__).resolve().parent.parent
BAD = ROOT / "tests" / "bad_configs"
GOOD = ROOT / "configs"

# (file, rule, exact text of the offending line, word expected in the message)
PLANTED = [
    ("edge-02.cfg", "R1", "interface GigabitEthernet0/0/2", "no uRPF"),
    ("edge-04.cfg", "R1", "interface GigabitEthernet0/0/1", "no uRPF"),
    ("edge-05.cfg", "R4", "transport input telnet ssh", "transport input ssh"),
    ("edge-06.cfg", "R1", "ip verify unicast source reachable-via any", "loose uRPF"),
]


@pytest.mark.parametrize("filename, rule, line_text, keyword", PLANTED,
                         ids=[f"{p[0]}-{p[1]}" for p in PLANTED])
def test_planted_problem_is_caught(filename, rule, line_text, keyword):
    path = BAD / filename
    lines = path.read_text().splitlines()
    failures = lint_file(path)

    # Exactly one failure per bad file: the planted one, nothing else.
    assert len(failures) == 1, failures
    line, got_rule, message = failures[0]
    assert got_rule == rule
    assert lines[line - 1].strip() == line_text
    assert keyword in message


def test_every_fixture_has_a_planted_problem():
    assert sorted(p.name for p in BAD.glob("*.cfg")) == sorted(p[0] for p in PLANTED)


@pytest.mark.parametrize("path", sorted(GOOD.glob("*.cfg")), ids=lambda p: p.name)
def test_fixed_configs_pass(path):
    assert lint_file(path) == []


def test_all_six_configs_present():
    assert len(list(GOOD.glob("*.cfg"))) == 6
