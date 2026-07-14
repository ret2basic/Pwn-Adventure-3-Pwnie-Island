# 02 — Overachiever

## Why this directory contains no exploit script

Overachiever is a meta-achievement gate, not a separate protocol or binary
primitive. The server awards `FlagOfTheOverachiever` after the account has
completed the ten actual achievements created by the game:

1. `Goodness Gracious` — obtain Great Balls of Fire.
2. `Now You're Thinking with Portals` — use Pwnie Express.
3. `Chamber of Secrets` — find a Golden Egg.
4. `I am Legend` — find a legendary weapon.
5. `First Blood` — kill another player in PvP.
6. `Killing Spree` — kill ten players in PvP.
7. `Monster Kill` — kill an elite enemy.
8. `The Right to Arm Bears` — be killed by the armed bear.
9. `Chill Out` — obtain an ice spell.
10. `It is Quite Logical` — reach the final Fort Blox puzzle.

`Egg Finder` is a quest/objective string, not an eleventh entry in the
achievement array.

## What we observed

Completing the two PvP achievements alone does not award the flag. A visible
achievement toast is also not the same protocol event as receiving the flag
item.

## How the observation led to the solution

The correct workflow is to treat the challenge as a checklist, inspect which
of the ten states the current account is missing, and complete only the gaps.
Different accounts can have a different final missing achievement.

Several other challenge routes naturally satisfy entries on this list, so
Overachiever is most efficiently finished after reaching Blocky's final room.

## Evidence boundary

The strongest completion signal is a server-to-client item event for
`FlagOfTheOverachiever` immediately after the last missing achievement. A
PvP kill, achievement toast, OCR string, or checklist alone is not equivalent
to the reward item.
