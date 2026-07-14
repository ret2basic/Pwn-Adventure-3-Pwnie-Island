# Binary-Reversing Helpers

This directory contains small, reviewable helpers used while reversing the
2015 Pwn Adventure 3 client and its UE4 assets.

## Tool map

| Tool | Purpose |
| --- | --- |
| `ida_probe_readonly.py` | Read-only IDAPython health, string, function, and xref probe |
| `extract_ue4_pak.py` | Locate and extract the local UE4 pak using an external unpacker |
| `inspect_ue4_uasset.py` | Inspect UE4 asset name/export metadata for research |

The game binaries, PDBs, IDA databases, extracted paks, uassets, and umaps are
not distributed in this repository.

## IDAPython read-only probe

Load the matching `GameLogic.dll` and PDB in IDA, wait for auto-analysis, then
run the public helper from IDA's Python console:

```python
exec(
    open(
        r"<REPO>/tools/02-binary-reversing/ida_probe_readonly.py",
        "r",
        encoding="utf-8",
    ).read()
)
```

It reports:

- root input, IDB path, image base, and analysis readiness;
- whether Hex-Rays is available;
- regex matches in the Strings view;
- regex matches in function names;
- xrefs from matching strings into analyzed functions.

It does not rename symbols, patch bytes, create functions, change types, or
write the input binary.

The default searches are examples (`mv`, `mk`, `jp`, `GoldenEgg`,
`GameServer`, `Chat`, `Move`). Edit the regex lists in a local working copy for
the specific question you are investigating.

## UE4 helpers

Inspect their exact command-line options before use:

```bash
python3 tools/02-binary-reversing/extract_ue4_pak.py --help
python3 tools/02-binary-reversing/inspect_ue4_uasset.py --help
```

Keep extracted output under an ignored directory such as `extracted/`.

## Manual and AI-assisted route

A reliable loop for this project is:

1. observe a game or protocol event;
2. search the related string/tag in IDA;
3. follow xrefs into the handler;
4. verify field reads and state transitions manually;
5. use automation or an AI assistant to enumerate or summarize candidates;
6. confirm the hypothesis with a controlled capture, a local parser, or a
   gameplay experiment.

AI can propose a route and IDA can explain static code. Neither replaces
runtime evidence for a server-side reward claim.
