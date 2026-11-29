# Planted problems in the edge router configs

These configs are synthetic. The problems below were put in on purpose so that an
audit script has something to find. Anything not listed here is meant to be correct.

**Where they live now:** the broken versions are kept as test fixtures in
`tests/bad_configs/` (edge-02, 04, 05, 06), and `tests/test_bad_configs.py` checks that
`lint_configs.py` catches each one. The copies in `configs/` have been fixed and pass
every rule.

| # | Router  | Location                                  | Problem                                   | Expected setting                                   |
|---|---------|-------------------------------------------|-------------------------------------------|----------------------------------------------------|
| 1 | edge-02 | GigabitEthernet0/0/2 (CUSTOMER AS64510 Ridgeview Storage) | No uRPF on a single-homed customer port   | `ip verify unicast source reachable-via rx`        |
| 2 | edge-04 | GigabitEthernet0/0/1 (CUSTOMER AS64506 Birchwood Clinic Site 2) | No uRPF on a single-homed customer port   | `ip verify unicast source reachable-via rx`        |
| 3 | edge-05 | `line vty 0 4`                            | `transport input telnet ssh` allows clear-text Telnet | `transport input ssh`                   |
| 4 | edge-06 | GigabitEthernet0/0/2 (CUSTOMER AS64509 Lakeshore Credit Union) | Loose uRPF (`reachable-via any`) on a single-homed customer port | `ip verify unicast source reachable-via rx` |

Total: 4 problems (3 anti-spoofing, 1 management access).

## Correct on purpose (should NOT be flagged)

- **edge-03 GigabitEthernet0/0/1 (CUSTOMER MULTIHOMED AS64511 Harbor Logistics)** has no
  uRPF. This is correct: the customer is multihomed, so its return traffic may legitimately
  arrive on a different path and strict uRPF could drop good packets. It is protected by
  the inbound access list `CUST-AS64511-SRC-IN`, which only allows the customer's own
  source addresses (192.0.2.0/24 and its link address).
- edge-02 GigabitEthernet0/0/1 (AS64509 Maple Street Library) has strict uRPF. Only the
  *other* customer on edge-02 is a planted problem.
- Every customer BGP neighbor, including the ones on problem ports, has an inbound
  `CUST-AS<asn>-IN` prefix-list permitting exactly that customer's prefix.

## Out of scope (simplified, not planted)

- TRANSIT and PEER neighbors only have an outbound prefix-list (`NORTHLAKE-OUT`) and a
  `maximum-prefix` limit. There is no inbound policy (bogon filtering, RPKI route-map).
  This keeps the lab configs short and is not one of the planted problems.
