# Live service demo

Real UNSW-NB15 test flows; simulated clients, ordering and step-up behaviour.

| # | client | flow (truth) | HTTP | action | risk | eff. risk | trust | note |
|---|---|---|---|---|---|---|---|---|
| 1 | alice | Normal | 200 | ALLOW | 0.070 |  | 0.746 |  |
| 2 | alice | Normal | 401 | CHALLENGE | 0.626 | 0.514 | 0.672 | step-up passed -> HTTP 200 |
| 3 | alice | Normal | 200 | ALLOW | 0.095 |  | 0.826 |  |
| 4 | alice | Normal | 200 | ALLOW | 0.130 |  | 0.835 |  |
| 5 | alice | Normal | 401 | CHALLENGE | 0.520 | 0.413 | 0.764 | step-up passed -> HTTP 200 |
| 6 | alice | Normal | 200 | ALLOW | 0.088 |  | 0.865 |  |
| 7 | mallory | Normal | 200 | ALLOW | 0.092 |  | 0.742 |  |
| 8 | mallory | Normal | 200 | ALLOW | 0.112 |  | 0.771 |  |
| 9 | mallory | Normal | 403 | BLOCK | 0.995 | 0.765 | 0.618 |  |
| 10 | mallory | Normal | 401 | CHALLENGE | 0.509 | 0.471 | 0.592 | step-up failed (attacker lacks 2nd factor) |
| 11 | mallory | Exploits | 403 | BLOCK | 0.645 | 0.663 | 0.296 |  |
| 12 | mallory | Exploits | 403 | BLOCK | 0.980 | 0.897 | 0.241 |  |
| 13 | mallory | Exploits | 403 | BLOCK | 0.896 | 0.855 | 0.213 |  |
| 14 | mallory | Exploits | 401 | CHALLENGE | 0.462 | 0.559 | 0.279 | step-up failed (attacker lacks 2nd factor) |
| 15 | mallory | Exploits | 403 | BLOCK | 0.868 | 0.866 | 0.138 | entity quarantined |
| 16 | mallory | Exploits | 403 | BLOCK | 0.633 | 0.702 | 0.138 | entity quarantined |
| 17 | mallory | DoS | 403 | BLOCK | 0.692 | 0.743 | 0.138 | entity quarantined |
| 18 | mallory | DoS | 403 | BLOCK | 0.939 | 0.916 | 0.122 | entity quarantined |
| 19 | mallory | DoS | 403 | BLOCK | 0.958 | 0.933 | 0.106 | entity quarantined |
| 20 | mallory | DoS | 403 | BLOCK | 0.926 | 0.916 | 0.100 | entity quarantined |
| 21 | alice | Normal | 401 | CHALLENGE | 0.434 | 0.345 | 0.805 | step-up passed -> HTTP 200 |
| 22 | alice | Normal | 200 | ALLOW | 0.089 |  | 0.885 |  |

Final service stats:

```json
{
  "decisions": {
    "ALLOW": 10,
    "CHALLENGE": 5,
    "BLOCK": 10
  },
  "entities": 2,
  "thresholds": {
    "low": 0.3,
    "high": 0.6
  },
  "threat_level": 0.7200000000000001
}
```

Entity state:

```json
{
  "alice": {
    "trust": 0.8850646283910699,
    "last_seen": 1795840076.6712444,
    "flows": 11,
    "challenges": 6,
    "failures": 0,
    "quarantined_until": 0.0,
    "quarantines": 0,
    "first_quarantine": null
  },
  "mallory": {
    "trust": 0.10004364890652909,
    "last_seen": 1795840076.6080387,
    "flows": 14,
    "challenges": 2,
    "failures": 2,
    "quarantined_until": 1795840376.5459487,
    "quarantines": 1,
    "first_quarantine": 1795840076.5459487
  }
}
```
