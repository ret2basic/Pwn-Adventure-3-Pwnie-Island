# 01 — Until the Cows Come Home

## What we observed

The Cow Level route is gated by the Pwnie Express fast-travel destination
lookup in `GameLogic.dll`. The useful primitive is a minimal data/code patch in
the local 32-bit game DLL, followed by normal interaction with the game and
normal server-side quest/reward handling.

## How the observation led to the solution

The destination did not require a new gameplay packet format. The client was
choosing from a destination table and branch path. That made a narrow,
version-checked binary patch safer and easier to audit than a broad runtime
trainer.

## Tool

`patch_cow_fast_travel.py`:

- checks every managed byte range before changing anything;
- refuses an unexpected DLL instead of blindly patching it;
- creates a pre-operation `.bak` only when appropriate;
- replaces only the known Cow ranges atomically;
- restores only those ranges and preserves unrelated modifications;
- supports a read-only status check.

## Minimal reproduction

Close the game before changing `GameLogic.dll`.

```bash
python3 challenges/01-until-the-cows-come-home/patch_cow_fast_travel.py \
  --check /path/to/GameLogic.dll

python3 challenges/01-until-the-cows-come-home/patch_cow_fast_travel.py \
  /path/to/GameLogic.dll
```

After the gameplay run, restore the known Cow ranges:

```bash
python3 challenges/01-until-the-cows-come-home/patch_cow_fast_travel.py \
  --restore /path/to/GameLogic.dll
```

Run the patcher regressions with:

```bash
python3 -m unittest tests.test_patch_cow_fast_travel -v
```

## Private/local inputs

- the matching local `GameLogic.dll`;
- a normal game account/session;
- optional pcap, LiveLogger log, and video used to preserve the entry and
  server-reward evidence.

The DLL and evidence artifacts are intentionally not committed.

## Evidence boundary

The patcher's status proves only that the expected local byte ranges were
recognized and changed. It does not prove that the player selected the
destination, entered the Cow Level, completed the quest, or received
`FlagOfTheCow`. Preserve those runtime events separately.
