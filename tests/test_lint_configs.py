"""Tests for lint_configs.py rule R1 (strict uRPF on single-homed customer ports)."""

from pathlib import Path

from lint_configs import lint_file

BAD_CONFIGS = Path(__file__).resolve().parent / "bad_configs"


def customer_port(urpf_line):
    """A minimal config with one single-homed customer interface."""
    lines = [
        "hostname test",
        "interface GigabitEthernet0/0/0",
        " description CUSTOMER AS64509 Test Customer 10.18.0.0/16",
        " ip address 10.255.9.1 255.255.255.252",
    ]
    if urpf_line:
        lines.append(f" {urpf_line}")
    lines += [" no shutdown", "end"]
    return "\n".join(lines) + "\n"


def r1_failures(tmp_path, text):
    path = tmp_path / "test.cfg"
    path.write_text(text)
    return [f for f in lint_file(path) if f[1] == "R1"]


def test_loose_urpf_fails_r1(tmp_path):
    failures = r1_failures(tmp_path, customer_port("ip verify unicast source reachable-via any"))
    assert len(failures) == 1
    line, _rule, message = failures[0]
    assert line == 5                      # points at the loose uRPF line itself
    assert "loose uRPF" in message


def test_missing_urpf_fails_r1(tmp_path):
    failures = r1_failures(tmp_path, customer_port(None))
    assert len(failures) == 1
    assert "no uRPF" in failures[0][2]


def test_strict_urpf_passes_r1(tmp_path):
    # Control case: proves the tests above fail because of loose/missing uRPF,
    # not because R1 flags every customer port.
    assert r1_failures(tmp_path, customer_port("ip verify unicast source reachable-via rx")) == []


def test_edge06_loose_urpf_is_flagged():
    path = BAD_CONFIGS / "edge-06.cfg"   # the unfixed copy
    lines = path.read_text().splitlines()
    failures = [f for f in lint_file(path) if f[1] == "R1"]
    assert len(failures) == 1
    line, _rule, message = failures[0]
    assert lines[line - 1].strip() == "ip verify unicast source reachable-via any"
    assert "loose uRPF" in message
