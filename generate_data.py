"""
generate_data.py - build a fake but realistic RPKI test dataset for Northlake Fiber.

Writes three CSV files into the "data" folder next to this script:
  data/roas.csv              - 20 ROAs (which AS may originate which prefix, and how specific)
  data/announcements.csv     - 200 BGP announcements seen from our peers
  data/generator_intent.csv  - the category each announcement was built to be (the "answer key")

Everything uses documentation / private space only, so nothing here is real:
  IPv4:  10.0.0.0/8 and the RFC 5737 ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
  ASNs:  64496-64511 (reserved for documentation by RFC 5398)
"""

import csv
import ipaddress
import random
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

SEED = 42                      # fixed seed -> identical output on every run
OUR_ASN = 64500                # Northlake Fiber
ALL_ASNS = list(range(64496, 64512))          # 64496..64511
CUSTOMER_ASNS = [64505, 64506, 64507, 64508, 64509, 64510, 64511]
PEER_ASNS = [64496, 64497, 64498, 64499]      # neighbours we receive routes from

TOTAL_ANNOUNCEMENTS = 200
COUNT_INVALID_ORIGIN = 20      # 10% - right prefix, wrong origin AS
COUNT_INVALID_LENGTH = 20      # 10% - right origin, but more specific than max_length allows
COUNT_NOT_FOUND = 20           # 10% - no ROA covers the prefix at all
COUNT_VALID = TOTAL_ANNOUNCEMENTS - COUNT_INVALID_ORIGIN - COUNT_INVALID_LENGTH - COUNT_NOT_FOUND

# Address space that has ROAs: 18 x 10.N.0.0/16 plus two RFC 5737 /24s = 20 ROAs.
ROA_PREFIXES = [f"10.{n}.0.0/16" for n in range(1, 19)] + ["192.0.2.0/24", "198.51.100.0/24"]

# Address space with NO ROAs. It must not overlap any ROA prefix above.
NO_ROA_SPACE = ["203.0.113.0/24"] + [f"10.{n}.0.0/16" for n in range(200, 208)]

DATA_DIR = Path(__file__).resolve().parent / "data"

rng = random.Random(SEED)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def random_subnet(network, new_length):
    """Pick a random subnet of the given length inside network.
    Example: random_subnet(10.1.0.0/16, 24) might return 10.1.137.0/24."""
    how_many = 2 ** (new_length - network.prefixlen)
    index = rng.randrange(how_many)
    size = 2 ** (32 - new_length)
    start = int(network.network_address) + index * size
    return ipaddress.ip_network(f"{ipaddress.ip_address(start)}/{new_length}")


def build_roas():
    """Create the ROA list. Most are ours (AS64500), a few belong to customers."""
    roas = []
    for i, text in enumerate(ROA_PREFIXES):
        prefix = ipaddress.ip_network(text)
        origin = OUR_ASN if i < 12 else rng.choice(CUSTOMER_ASNS)
        if prefix.prefixlen == 16:
            max_length = rng.choice([16, 20, 22, 24])
        else:
            max_length = 24
        roas.append({"prefix": prefix, "max_length": max_length, "origin_asn": origin})
    return roas


def make_valid(roa):
    length = rng.randint(roa["prefix"].prefixlen, roa["max_length"])
    return random_subnet(roa["prefix"], length), roa["origin_asn"]


def make_invalid_origin(roa):
    # Length is allowed, but the origin AS is anyone except the ROA's owner.
    length = rng.randint(roa["prefix"].prefixlen, roa["max_length"])
    wrong_asn = rng.choice([a for a in ALL_ASNS if a != roa["origin_asn"]])
    return random_subnet(roa["prefix"], length), wrong_asn


def make_invalid_length(roa):
    # Origin is correct, but the prefix is longer (more specific) than max_length.
    length = rng.randint(roa["max_length"] + 1, min(roa["max_length"] + 4, 32))
    return random_subnet(roa["prefix"], length), roa["origin_asn"]


def make_not_found(_roa_unused):
    space = ipaddress.ip_network(rng.choice(NO_ROA_SPACE))
    length = rng.randint(space.prefixlen, 24)
    return random_subnet(space, length), rng.choice(ALL_ASNS)


def rov_state(prefix, origin, roas):
    """Route Origin Validation (RFC 6811), with 'invalid' split into two reasons.
    Used only as a self-check that every row really is what we say it is."""
    covering = [r for r in roas if prefix.subnet_of(r["prefix"])]
    if not covering:
        return "not_found"
    for r in covering:
        if r["origin_asn"] == origin and prefix.prefixlen <= r["max_length"]:
            return "valid"
    if any(r["origin_asn"] == origin for r in covering):
        return "invalid_length"
    return "invalid_origin"


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    DATA_DIR.mkdir(exist_ok=True)
    roas = build_roas()

    plan = [
        ("valid", COUNT_VALID, make_valid),
        ("invalid_origin", COUNT_INVALID_ORIGIN, make_invalid_origin),
        ("invalid_length", COUNT_INVALID_LENGTH, make_invalid_length),
        ("not_found", COUNT_NOT_FOUND, make_not_found),
    ]

    announcements = []   # each item: (prefix, origin_asn, peer, intent)
    seen = set()         # stops the same (prefix, origin, peer) appearing twice
    for intent, count, maker in plan:
        made = 0
        while made < count:
            prefix, origin = maker(rng.choice(roas))
            peer = rng.choice(PEER_ASNS)
            key = (prefix, origin, peer)
            if key in seen:
                continue
            seen.add(key)
            announcements.append((prefix, origin, peer, intent))
            made += 1

    rng.shuffle(announcements)   # mix the categories together

    # Self-check: the label must match what a real validator would conclude.
    for prefix, origin, peer, intent in announcements:
        actual = rov_state(prefix, origin, roas)
        assert actual == intent, f"{prefix} AS{origin}: built as {intent} but validates as {actual}"

    write_csv(DATA_DIR / "roas.csv",
              ["prefix", "max_length", "origin_asn"],
              [(r["prefix"], r["max_length"], r["origin_asn"]) for r in roas])
    write_csv(DATA_DIR / "announcements.csv",
              ["prefix", "origin_asn", "peer"],
              [(p, o, peer) for p, o, peer, _ in announcements])
    write_csv(DATA_DIR / "generator_intent.csv",
              ["prefix", "origin_asn", "peer", "intent"],
              announcements)

    print(f"Wrote {len(roas)} ROAs to {DATA_DIR / 'roas.csv'}")
    print(f"Wrote {len(announcements)} announcements to {DATA_DIR / 'announcements.csv'}")
    print(f"Wrote answer key to {DATA_DIR / 'generator_intent.csv'}")
    print("Self-check passed: every announcement validates as its intended category.\n")
    print("Announcements per category:")
    counts = Counter(intent for *_, intent in announcements)
    for intent, _, _ in plan:
        print(f"  {intent:<15} {counts[intent]:>4}  ({counts[intent] / len(announcements):.0%})")
    print(f"  {'total':<15} {len(announcements):>4}")


if __name__ == "__main__":
    main()
