"""
lint_configs.py - check Northlake Fiber IOS-style configs against our edge rules.

Usage:   python3 lint_configs.py [config_dir]        (default: configs/)
Output:  one line per failure:  file:line RULE message
Exit:    0 if every rule passes, 1 if anything fails.

Rules
  R1  Single-homed CUSTOMER interfaces must have strict uRPF
      ("ip verify unicast source reachable-via rx"). Loose mode does not count.
  R2  MULTIHOMED CUSTOMER interfaces must NOT use strict uRPF and must have an
      inbound "ip access-group".
  R3  TRANSIT and PEER interfaces must NOT use strict uRPF.
  R4  vty lines must use "transport input ssh" only, and "ip http server"
      must not be enabled.
  R5  Every BGP neighbor whose description starts with CUSTOMER must have an
      inbound prefix-list, and that prefix-list must not permit the routes
      10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16.
"""

import ipaddress
import re
import sys
from pathlib import Path

STRICT_URPF = "ip verify unicast source reachable-via rx"
LOOSE_URPF = "ip verify unicast source reachable-via any"
RFC1918 = [ipaddress.ip_network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
# IOS configs are indented: a line with no leading space starts a section
# ("interface ...", "router bgp ...", "line vty ..."), and the indented lines
# below it belong to that section. We keep the line numbers for reporting.

class Line:
    def __init__(self, number, text):
        self.number = number
        self.text = text.strip()


class Section:
    def __init__(self, header):
        self.header = header      # a Line
        self.children = []        # list of Line

    def find(self, prefix):
        """Return the first child line starting with prefix, or None."""
        return next((c for c in self.children if c.text.startswith(prefix)), None)

    def has(self, text):
        return any(c.text == text for c in self.children)


def parse(path):
    sections = []
    current = None
    for number, raw in enumerate(path.read_text().splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("!"):
            continue
        if raw[0].isspace() and current is not None:
            current.children.append(Line(number, raw))
        else:
            current = Section(Line(number, raw))
            sections.append(current)
    return sections


# ---------------------------------------------------------------------------
# Prefix-lists
# ---------------------------------------------------------------------------
PREFIX_LIST_RE = re.compile(
    r"^ip prefix-list (?P<name>\S+)(?: seq (?P<seq>\d+))? (?P<action>permit|deny) "
    r"(?P<prefix>\S+)(?: ge (?P<ge>\d+))?(?: le (?P<le>\d+))?$"
)


def load_prefix_lists(sections):
    """Return {name: [entry, ...]} sorted by sequence number."""
    lists = {}
    for s in sections:
        m = PREFIX_LIST_RE.match(s.header.text)
        if not m:
            continue
        entries = lists.setdefault(m["name"], [])
        seq = int(m["seq"]) if m["seq"] else (entries[-1]["seq"] + 5 if entries else 5)
        entries.append({
            "seq": seq,
            "action": m["action"],
            "prefix": ipaddress.ip_network(m["prefix"]),
            "ge": int(m["ge"]) if m["ge"] else None,
            "le": int(m["le"]) if m["le"] else None,
            "line": s.header,
        })
    for entries in lists.values():
        entries.sort(key=lambda e: e["seq"])
    return lists


def entry_matches(entry, route):
    """IOS prefix-list matching: the route must sit inside the entry prefix, and
    its length must equal the entry length, or fall in the ge/le range if given."""
    p = entry["prefix"]
    if route.version != p.version or not route.subnet_of(p):
        return False
    if entry["ge"] is None and entry["le"] is None:
        return route.prefixlen == p.prefixlen
    low = entry["ge"] if entry["ge"] is not None else p.prefixlen
    high = entry["le"] if entry["le"] is not None else p.max_prefixlen
    return low <= route.prefixlen <= high


def first_match(entries, route):
    """First matching entry decides; no match means implicit deny (None)."""
    return next((e for e in entries if entry_matches(e, route)), None)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def check_interfaces(sections, report):
    for s in sections:
        if not s.header.text.startswith("interface "):
            continue
        name = s.header.text.split(None, 1)[1]
        desc_line = s.find("description ")
        desc = desc_line.text[len("description "):] if desc_line else ""
        words = desc.split()
        strict = s.find(STRICT_URPF)
        loose = s.find(LOOSE_URPF)
        where = f"{name} ({desc})"

        if desc.startswith("CUSTOMER") and "MULTIHOMED" not in words:
            if loose and not strict:
                report(loose.number, "R1", f"{where} uses loose uRPF; single-homed customers need '{STRICT_URPF}'")
            elif not strict:
                report(s.header.number, "R1", f"{where} has no uRPF; single-homed customers need '{STRICT_URPF}'")

        elif desc.startswith("CUSTOMER"):  # MULTIHOMED
            if strict:
                report(strict.number, "R2", f"{where} is multihomed and must not use strict uRPF")
            if not any(re.fullmatch(r"ip access-group \S+ in", c.text) for c in s.children):
                report(s.header.number, "R2", f"{where} is multihomed and has no inbound 'ip access-group'")

        elif desc.startswith(("TRANSIT", "PEER")):
            if strict:
                report(strict.number, "R3", f"{where} must not use strict uRPF")


def check_management(sections, report):
    for s in sections:
        if s.header.text == "ip http server":
            report(s.header.number, "R4", "'ip http server' is enabled; use 'no ip http server'")
        if s.header.text.startswith("line vty"):
            transport = s.find("transport input")
            if transport is None:
                report(s.header.number, "R4", f"'{s.header.text}' has no 'transport input ssh'")
            elif transport.text != "transport input ssh":
                report(transport.number, "R4",
                       f"'{s.header.text}' has '{transport.text}'; only 'transport input ssh' is allowed")


def check_bgp(sections, prefix_lists, report):
    for s in sections:
        if not s.header.text.startswith("router bgp"):
            continue
        descriptions, inbound = {}, {}
        for c in s.children:
            m = re.fullmatch(r"neighbor (\S+) description (.*)", c.text)
            if m:
                descriptions[m[1]] = (m[2], c)
            m = re.fullmatch(r"neighbor (\S+) prefix-list (\S+) in", c.text)
            if m:
                inbound[m[1]] = (m[2], c)

        for ip, (desc, desc_line) in descriptions.items():
            if not desc.startswith("CUSTOMER"):
                continue
            who = f"neighbor {ip} ({desc})"
            if ip not in inbound:
                report(desc_line.number, "R5", f"{who} has no inbound prefix-list")
                continue
            pl_name, pl_line = inbound[ip]
            if pl_name not in prefix_lists:
                # IOS treats a missing prefix-list as "permit everything".
                report(pl_line.number, "R5", f"{who} uses prefix-list {pl_name}, which is not defined (permits everything)")
                continue
            for route in RFC1918:
                hit = first_match(prefix_lists[pl_name], route)
                if hit and hit["action"] == "permit":
                    report(hit["line"].number, "R5", f"prefix-list {pl_name} (used by {who}) permits {route}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def lint_file(path):
    failures = []

    def report(line, rule, message):
        failures.append((line, rule, message))

    sections = parse(path)
    check_interfaces(sections, report)
    check_management(sections, report)
    check_bgp(sections, load_prefix_lists(sections), report)
    return sorted(failures)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    config_dir = Path(argv[0]) if argv else Path(__file__).resolve().parent / "configs"
    files = sorted(config_dir.glob("*.cfg"))
    if not files:
        print(f"No .cfg files found in {config_dir}")
        return 1

    total = 0
    for path in files:
        shown = path.relative_to(Path.cwd()) if path.is_relative_to(Path.cwd()) else path
        for line, rule, message in lint_file(path):
            print(f"{shown}:{line} {rule} {message}")
            total += 1

    print(f"\n{total} failure(s) in {len(files)} file(s)")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
