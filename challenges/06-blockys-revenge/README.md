# 06 — Blocky's Revenge

## What we observed

The final Fort Blox room exchanges a 32-bit state and a packed 174-bit circuit
output through the gameplay protocol, but the large final evaluator is native
code in `PwnAdventure3-Win32-Shipping.exe` rather than ordinary
`GameLogic.dll` gameplay code.

## How the observation led to the solution

The native circuit object stores 32 input bytes and 174 output bytes. Its update
method is mostly straight-line x86 with small conditional diamonds. Instead of
copying a public answer or manually transcribing hundreds of gates, the
extractor symbolically executes the supported x86 subset, emits all output
expressions, validates them against captured server traces, and asks Z3 for an
input that makes the statically selected pass output true.

The checked-in final solver returns:

```text
state=0x698fabfa
second=unsat
unique=true
```

The second query excludes the first 32-bit assignment; `unsat` is the
uniqueness check for the modeled target condition.

## Tool map

| Tool | Purpose |
| --- | --- |
| `blocky_circuit_proxy.py` | Relay/log circuit traffic and inject controlled `01` inputs |
| `analyze_blocky_trace.py` | Correlate TX/RX states, marks, and success events |
| `analyze_blocky_livelogger.py` | Summarize FinalStage LiveLogger entries |
| `blocky_learn_circuit.py` | Experimental trace-derived candidate netlist learner |
| `extract_blocky_native_circuit.py` | Symbolically extract the native evaluator |
| `extract_blocky_umap_positions.py` | Extract auditable room positions from local map assets |
| `generated/blocky_native_finalstage_model.py` | Small generated evaluator |
| `generated/blocky-native-finalstage-o0-z3.py` | Final standalone Z3 solver |

## Reproduce the offline solve

```bash
python3 -m pip install -r requirements.txt

python3 challenges/06-blockys-revenge/generated/blocky-native-finalstage-o0-z3.py
```

To rebuild the model from the matching private shipping executable:

```bash
python3 challenges/06-blockys-revenge/extract_blocky_native_circuit.py \
  --exe /path/to/PwnAdventure3-Win32-Shipping.exe \
  --json-out scratch/<RUN>-model.json \
  --py-out scratch/<RUN>-model.py \
  --z3-out scratch/<RUN>-solver.py \
  --validate-trace /path/to/private-finalstage.trace.tsv
```

Use run-specific outputs. Do not overwrite the checked-in generated solver
until the executable hash, object layout, output selector, validation shape,
and uniqueness result have all been reviewed.

## Online replay

The proxy can inject the solved state after a normal client connection reaches
`FinalStage`:

```bash
python3 challenges/06-blockys-revenge/blocky_circuit_proxy.py --help
```

Route only the gameplay connection through it, wait for an accepted client and
an observed FinalStage exchange, then use the proxy's documented control
command. Restore direct routing after the experiment.

## Validation and private inputs

The retained model was validated against 4,066 trace samples × 174 outputs with
zero mismatches. Rebuilding that claim requires:

- the exact private shipping executable and its SHA-256;
- private FinalStage trace samples;
- Capstone and Z3;
- the static proof that output bit 0 is the final door/pass selector.

Those binaries and traces are intentionally excluded.

## Evidence boundary

Static extraction, zero-mismatch validation, solver uniqueness, online state
echo, door opening, quest completion, and flag reward are different claims.
The tools preserve those boundaries; an echoed candidate alone is explicitly
not treated as challenge completion.
