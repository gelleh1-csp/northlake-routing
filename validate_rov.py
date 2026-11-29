"""
validate_rov.py - Route Origin Validation (RFC 6811) for Northlake Fiber test data.

Reads:   data/roas.csv, data/announcements.csv, data/generator_intent.csv
Writes:  data/rov_results.csv
Prints:  a summary of states, and how the results compare with the generator's intent.

Options:
  --drop-invalid   also show how many routes would be kept if every Invalid route
                   were dropped, and list the dropped ones.

Exit code is 0 when every result matches the intent, 1 otherwise.
"""

import argparse
import csv
import ipaddress
import sys
from collections import Counter
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

VALID = "Valid"
INVALID = "Invalid"
NOT_FOUND = "NotFound"

WRONG_ORIGIN = "wrong_origin"
TOO_LONG = "too_long"


# ---------------------------------------------------------------------------
# Core logic
# ---------------------------------------------------------------------------

def covers(roa, route_prefix):
    """A ROA covers a route if the ROA prefix is the same as, or less specific
    than, the route prefix and contains it."""
    roa_prefix = roa["prefix"]
    if roa_prefix.version != route_prefix.version:   # IPv4 ROA never covers IPv6 route
        return False
    return route_prefix.subnet_of(roa_prefix)        # True for equal or contained prefixes


def matches(roa, route_prefix, origin_asn):
    """A ROA matches if it covers the route, the route is not longer than
    max_length, and the origin AS is the same."""
    return (covers(roa, route_prefix)
            and route_prefix.prefixlen <= roa["max_length"]
            and origin_asn == roa["origin_asn"])


def classify(route_prefix, origin_asn, roas):
    """Return (state, reason). reason is only set for Invalid results.

    Invalid reasons:
      too_long     - some covering ROA has our origin AS, but the route is
                     longer than its max_length
      wrong_origin - no covering ROA has our origin AS at all
    """
    covering = [r for r in roas if covers(r, route_prefix)]
    if not covering:
        return NOT_FOUND, ""
    if any(matches(r, route_prefix, origin_asn) for r in covering):
        return VALID, ""
    if any(r["origin_asn"] == origin_asn for r in covering):
        return INVALID, TOO_LONG
    return INVALID, WRONG_ORIGIN


# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------

def make_roa(prefix, max_length, origin_asn):
    roa = {"prefix": ipaddress.ip_network(prefix),
           "max_length": int(max_length),
           "origin_asn": int(origin_asn)}
    if not roa["prefix"].prefixlen <= roa["max_length"] <= roa["prefix"].max_prefixlen:
        raise ValueError(f"bad max_length {max_length} for ROA {prefix}")
    return roa


def load_roas(path):
    with open(path, newline="") as f:
        return [make_roa(r["prefix"], r["max_length"], r["origin_asn"]) for r in csv.DictReader(f)]


def load_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


# Turns (state, reason) into the category names generate_data.py uses.
INTENT_NAME = {
    (VALID, ""): "valid",
    (INVALID, WRONG_ORIGIN): "invalid_origin",
    (INVALID, TOO_LONG): "invalid_length",
    (NOT_FOUND, ""): "not_found",
}


def print_drop_invalid(results):
    """Show what the routing table would look like if every Invalid route were dropped.
    Valid and NotFound routes are both kept (the standard 'drop invalid' policy)."""
    dropped = [r for r in results if r["state"] == INVALID]
    kept = [r for r in results if r["state"] != INVALID]
    kept_counts = Counter(r["state"] for r in kept)

    print("\n--drop-invalid: policy = drop Invalid, keep Valid and NotFound\n")
    print(f"  Received  {len(results):>4}")
    print(f"  Dropped   {len(dropped):>4}  (Invalid)")
    print(f"  Kept      {len(kept):>4}  ({kept_counts[VALID]} Valid + {kept_counts[NOT_FOUND]} NotFound)")

    print(f"\nDropped routes ({len(dropped)}):")
    print(f"  {'Prefix':<18} {'Origin':<8} {'Peer':<8} Reason")
    for r in sorted(dropped, key=lambda r: (ipaddress.ip_network(r["prefix"]), r["peer"])):
        print(f"  {r['prefix']:<18} AS{r['origin_asn']:<6} AS{r['peer']:<6} {r['reason']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="RFC 6811 route origin validation")
    parser.add_argument("--drop-invalid", action="store_true",
                        help="show what would be kept if every Invalid route were dropped, "
                             "and list the dropped routes")
    args = parser.parse_args(argv)

    roas = load_roas(DATA_DIR / "roas.csv")
    announcements = load_rows(DATA_DIR / "announcements.csv")

    results = []
    for a in announcements:
        state, reason = classify(ipaddress.ip_network(a["prefix"]), int(a["origin_asn"]), roas)
        results.append({**a, "state": state, "reason": reason})

    with open(DATA_DIR / "rov_results.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["prefix", "origin_asn", "peer", "state", "reason"])
        writer.writeheader()
        writer.writerows(results)

    # --- Summary table ---
    counts = Counter((r["state"], r["reason"]) for r in results)
    total = len(results)
    print(f"Validated {total} announcements against {len(roas)} ROAs\n")
    print(f"  {'State':<10} {'Reason':<14} {'Count':>5} {'Share':>6}")
    print(f"  {'-' * 10} {'-' * 14} {'-' * 5} {'-' * 6}")
    for state, reason in INTENT_NAME:
        n = counts[(state, reason)]
        print(f"  {state:<10} {reason or '-':<14} {n:>5} {n / total:>6.0%}")
    print(f"  {'Total':<25} {total:>5}")
    print(f"\nWrote {DATA_DIR / 'rov_results.csv'}\n")

    # --- Compare with the generator's answer key ---
    intent_by_key = {(r["prefix"], r["origin_asn"], r["peer"]): r["intent"]
                     for r in load_rows(DATA_DIR / "generator_intent.csv")}
    mismatches = []
    for r in results:
        key = (r["prefix"], r["origin_asn"], r["peer"])
        expected = intent_by_key.get(key, "<missing from intent file>")
        got = INTENT_NAME[(r["state"], r["reason"])]
        if got != expected:
            mismatches.append((key, expected, got))

    print(f"Comparison with generator_intent.csv: "
          f"{total - len(mismatches)} of {total} match, {len(mismatches)} mismatch")
    for (prefix, origin, peer), expected, got in mismatches:
        print(f"  MISMATCH {prefix} AS{origin} via AS{peer}: intent={expected} result={got}")

    if args.drop_invalid:
        print_drop_invalid(results)

    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
