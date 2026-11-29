"""Tests for validate_rov.py, driven by the hand-written cases in data/test_cases.csv."""

import csv
import ipaddress
from pathlib import Path

import pytest

from validate_rov import classify, make_roa

TEST_CASES = Path(__file__).resolve().parent.parent / "data" / "test_cases.csv"


def load_test_cases():
    with open(TEST_CASES, newline="") as f:
        rows = list(csv.DictReader(f))
    roas = [make_roa(r["prefix"], r["max_length"], r["origin_asn"])
            for r in rows if r["type"] == "roa"]
    cases = [r for r in rows if r["type"] == "announcement"]
    return roas, cases


ROAS, CASES = load_test_cases()


def test_file_has_roas_and_cases():
    assert ROAS, "no ROA rows found in test_cases.csv"
    assert CASES, "no announcement rows found in test_cases.csv"


@pytest.mark.parametrize(
    "case", CASES, ids=[f"{c['prefix']}-AS{c['origin_asn']}" for c in CASES]
)
def test_expected_state(case):
    state, _reason = classify(ipaddress.ip_network(case["prefix"]), int(case["origin_asn"]), ROAS)
    assert state == case["expected_state"]
