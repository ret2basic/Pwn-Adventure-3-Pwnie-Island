# Gameplay Protocol Tools

These tools cover the progression from packet-level triage to a reconstructed
application stream and finally to a read-only live protocol logger.

They are intentionally scoped to the 2015 Pwn Adventure 3 CTF. The repository
does not contain packet captures, session tokens, credentials, or private
runtime logs.

## Tool map

| Tool | Use it when | Output boundary |
| --- | --- | --- |
| `triage_gameplay_protocol.py` | You have a raw pcap/pcapng and do not yet know which payload shapes matter | Packet-level candidates, printable strings, previews, JSON and Markdown |
| `parse_controlled_captures.py` | You recorded one-action-at-a-time captures and want application messages | Per-direction TCP reassembly, parsed messages, JSON and Markdown |
| `live_gameplay_logger.py` | You want a read-only instrument while playing | Human text or JSONL derived from live TCP stream reassembly |

The triage report is exploratory. A TCP payload is not necessarily one game
message. Claims about field layouts should be checked with controlled captures,
the stream parser, IDA, and—where relevant—server-side reward events.

## Install

From the repository root:

```bash
python3 -m pip install -r requirements.txt
```

Live capture additionally needs Wireshark/tshark. List capture interfaces before
starting a run:

```bash
python3 tools/01-network-protocol/live_gameplay_logger.py --list-interfaces
```

## 1. Packet-level triage

```bash
python3 tools/01-network-protocol/triage_gameplay_protocol.py \
  --pcap capture.pcapng \
  --server-ip <SERVER_IP> \
  --json-out out/triage.json \
  --md-out out/triage.md
```

This is useful for finding likely `mv`, `mk`, `jp`, chat, use, and other
records before the complete framing is understood.

## 2. Controlled-capture stream parsing

```bash
python3 tools/01-network-protocol/parse_controlled_captures.py \
  captures/idle.pcapng \
  captures/forward.pcapng \
  captures/jump.pcapng \
  --server-ip <SERVER_IP> \
  --json-out out/controlled.json \
  --md-out out/controlled.md
```

The parser reassembles each TCP direction by sequence number before splitting
application messages. Capture one deliberate action at a time so that byte
differences can be tied to an observed action.

## 3. LiveLogger

```bash
python3 tools/01-network-protocol/live_gameplay_logger.py \
  --interface <INTERFACE> \
  --server-ip <SERVER_IP> \
  --game-port <GAME_PORT> \
  --show-move-every 30 \
  --show-spawn \
  --log-file logs/run-$(date +%Y%m%d-%H%M%S).log
```

LiveLogger keeps separate parser state for each TCP connection and direction.
It also accounts for retransmissions, overlap, out-of-order segments, and
32-bit TCP sequence wraparound. Fast travel can create a new connection, so
connection identity matters.

## Session-token handling

All three reporting paths redact gameplay session tokens by default:

- the parsed `fields.token`;
- packet/stream hex previews;
- ASCII previews and printable-string lists;
- JSON, JSONL, text, and Markdown reports;
- token-overlapping retransmissions and fragmented TCP segments.

The `--show-session-token` option is an explicit unsafe diagnostic opt-in. Use
it only when a private, short-lived token-bearing log is required by the Pirate
protocol submitter. Never publish such a capture or report.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite includes TCP reassembly and token-redaction regressions, including a
token split across TCP segments.

## Evidence boundary

- A pcap is raw network evidence.
- A JSON/Markdown report is parser-derived evidence.
- A LiveLogger line is parser-derived live text, not a substitute for the raw
  capture.
- A parsed command shows that bytes matching the command were observed; it
  does not by itself prove that a quest completed or a flag was awarded.
- For a challenge completion claim, preserve the relevant server event,
  reward item, quest transition, and/or gameplay video in the private research
  corpus.
