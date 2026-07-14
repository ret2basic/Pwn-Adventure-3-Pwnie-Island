# 03 — Unbearable Revenge

## What we observed

The BearChest countdown and armed-bear phase are server-authoritative, but the
server accepts the position sent in the normal 22-byte client-to-server
`mv` message. The useful experiment was to keep the visible client running
normally while changing only the three position floats seen by the server.

## How the observation led to the solution

Standing at four sides of the tree and throwing a visible projectile gave
multiple approximate sight rays. Their intersection produced a tree-interior
candidate. Rewriting only `mv.xyz` to that candidate was enough to test the
line-of-sight hypothesis without changing movement flags, rotation, unrelated
commands, or server-to-client traffic.

## Tool map

| Tool | Purpose |
| --- | --- |
| `bear_mv_proxy.py` | Narrow TCP proxy that rewrites only C→S `mv.xyz` |
| `analyze_tree_scout.py` | Estimate a tree center from stable player samples |
| `analyze_tree_throws.py` | Fit a center from player/projectile sight rays |
| `extract_mv_positions.py` | Extract client and rewritten server coordinates from logs |
| `generate_bear_tree_candidates.py` | Generate auditable candidate sweeps/control commands |
| `plan_bear_experiment.py` | Produce per-run proxy/logger/analyzer commands |
| `analyze_bear_run.py` | Summarize countdown, armed phase, quest, chest, and reward events |
| `write_bear_experiment_note.py` | Turn a completed run into a Markdown evidence note |

## Minimal reproduction

First list the tshark interface and use a unique run slug:

```bash
python3 challenges/03-unbearable-revenge/plan_bear_experiment.py \
  --slug bear-$(date +%Y%m%d-%H%M%S) \
  --center <X> <Y> <Z> \
  --interface <INTERFACE> \
  --out notes/bear-plan.md
```

The generated plan contains the exact proxy and LiveLogger commands. Route
only the gameplay connection through the proxy; keep the master/login route
direct. Do not continue until the proxy reports an accepted client and a
session.

During the run:

```text
!bear tree
... complete the countdown while the server-side position is pinned ...
!bear off
... return/reconnect as needed, then use BearChest for the reward ...
```

Disabling the rewrite after quest completion is essential; otherwise the
server continues to see the tree-interior coordinate while the player tries
to return to the chest.

Analyze the new logs:

```bash
python3 challenges/03-unbearable-revenge/analyze_bear_run.py \
  logs/<RUN>-proxy.log logs/<RUN>-livelogger.log --events
```

Run the 35 offline cross-tool smoke cases:

```bash
python3 tests/smoke_bear_tools.py
```

## Private/local inputs

- a way to route the CTF client's gameplay hostname to the local proxy;
- the selected tshark interface;
- per-run logs and optional gameplay video.

Restore direct hostname routing after the experiment. Never append a new run
to a historical canonical evidence log.

## Evidence boundary

The final saved route showed the quest completing and the server later
awarding `FlagOfTheBear` after the rewrite was disabled and the chest was
used. The tools can prove what they parsed or rewrote; they do not independently
isolate which server subsystem—pathfinding, line of sight, or hit testing—was
decisive.
