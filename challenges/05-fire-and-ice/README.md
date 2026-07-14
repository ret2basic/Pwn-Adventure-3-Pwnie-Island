# 05 — Fire and Ice

## What we observed

Magmarok's `Healing` state turns fire damage into increasing health. The
interesting transition is not ordinary signed addition overflow. The game
computes the next healing amount as a floating-point expression and converts it
to a signed 32-bit integer. Once the positive float is out of range, the x86
conversion yields `INT_MIN`; negating `INT_MIN` still leaves a negative value,
which drives the boss into the death path.

## How the observation led to the solution

Live health telemetry showed growth that matched the float32 calculation until
the conversion boundary. IDA then explained the discontinuity with the
`cvttss2si` conversion behavior. That gave a testable route: keep applying the
normal fire skill while watching health, then separately verify boss death,
quest completion, active chest use, and the flag reward.

## Tool map

- `analyze_magmarok_health.py` summarizes a LiveLogger text log and checks
  the complete event chain.
- `../04-egg-hunter/sync_teleport_proxy.py` contains the read-only
  Fire/Ice boss telemetry mode used during the original experiment.
- `../../tools/01-network-protocol/live_gameplay_logger.py` records the
  relevant C→S activate/use and S→C health/quest/item events.

## Minimal analysis

Use a new, unique log for every run:

```bash
python3 challenges/05-fire-and-ice/analyze_magmarok_health.py \
  logs/<RUN>-livelogger.log
```

For an unambiguous complete run, the analyzer should report:

```text
conversion_overflow_observed=true
boss_dead=true
quest_completed=true
chest_used=true
flag_awarded=true
chest_picked=true
verdict=complete
```

Install/run the regression tests:

```bash
python3 -m unittest tests.test_analyze_magmarok_health -v
```

## Private/local inputs

- a routed CTF gameplay connection if the legacy telemetry proxy is used;
- the selected tshark interface;
- a fresh LiveLogger/proxy log and optional gameplay video.

The proxy must report a connected client/session before gameplay begins, and
direct hostname routing must be restored afterward.

## Evidence boundary

An overflow sample alone is not challenge completion. Boss death and quest
completion are also not the same as receiving the flag: in the saved route,
the player actively used the chest later. The analyzer therefore keeps the
conversion, death, quest, chest-use, reward, and pickup predicates separate.
