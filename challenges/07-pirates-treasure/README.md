# 07 — Pirate's Treasure

## What we observed

Typing random text in the Pirate DLC chest did not reveal a new reusable
network primitive. The client first validates the formatted key locally.
`GameLogic.dll` and its PDB expose the verifier path, constants, and byte
layout needed to reproduce that validation.

## How the observation led to the solution

Mirroring `KeyVerifier::VerifyKey` made it possible to generate a key that
the unmodified UI accepts. The preferred solve remains normal gameplay:
generate a valid key, enter it in the DLC chest UI, open the chest, and preserve
the server reward event/video.

The protocol submitter is a diagnostic fallback, not the canonical article
route.

## Tool map

| Tool | Purpose |
| --- | --- |
| `pirate_dlc_keygen.py` | Generate, decode, verify, and self-test DLC keys |
| `analyze_pirate_dlc_log.py` | Correlate submit, quest, chest, and flag evidence |
| `pirate_dlc_scan_logs.py` | Find candidate local evidence logs |
| `pirate_dlc_live_verify.py` | Start one/more LiveLoggers and watch a fresh UI run |
| `pirate_dlc_latest_status.py` | Summarize the latest wrapper/child logs |
| `pirate_dlc_submit.py` | Diagnostic protocol-level key submission |
| `pirate_dlc_wait_session.py` | Wait for a fresh private token-bearing session |

## Generate and verify keys

```bash
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --self-test
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py --count 3
python3 challenges/07-pirates-treasure/pirate_dlc_keygen.py \
  --verify VPREJ-EJQF3-81TBD-0LN6F-ZANAF --details
```

Use a fresh character/account state if you need a clean chest/reward recording;
an already redeemed chest may not repeat the complete reward sequence.

## Watch the normal UI route

```bash
python3 challenges/07-pirates-treasure/pirate_dlc_live_verify.py \
  --interfaces auto \
  --server-ip <SERVER_IP> \
  --game-port <GAME_PORT> \
  --watch-only
```

Watch-only mode leaves session tokens redacted and waits for the real client's
`submit_dlc_key` and `FlagOfThePirate` events. Use unique log paths for
every run.

## Diagnostic protocol submitter

The submitter requires a fresh gameplay session token. LiveLogger hides that
credential by default. Only if this private diagnostic path is necessary:

1. start LiveLogger with the explicit unsafe `--show-session-token` opt-in;
2. keep the resulting log private and short-lived;
3. use `pirate_dlc_wait_session.py` or `pirate_dlc_submit.py --from-log`;
4. delete/secure the token-bearing artifact after the test.

The submitter's dry-run output also redacts the session packet unless the
separate unsafe `--show-session-packet` flag is supplied.

## Evidence boundary

A key passing the local mirror proves only local verifier compatibility.
`submit_dlc_key` proves the command was observed. The strongest completion
chain includes the normal UI action, chest interaction, server-side
`FlagOfThePirate` reward, and gameplay video. The saved canonical solve used
the normal UI route; diagnostic tooling must not be described as if it produced
that historical proof.
