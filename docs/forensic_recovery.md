# Forensic record recovery

`Evtx.records()` walks the declared record region of each chunk by reading
one record's length field and jumping to the next record. A single corrupt
length ends the walk for that chunk: every later record — even perfectly
intact ones — disappears from the output. Chunk slack space (the bytes
between `next_record_offset` and the end of the 65536-byte chunk) is never
examined at all, although it routinely contains complete older records.

`Evtx.recover_records()` is the forensic alternative. It scans each
locatable chunk — declared record region *and* slack tail — for the record
signature, and makes every candidate prove itself before it is yielded.
Everything it cannot fully validate is reported as a rejected candidate
with a reason, never silently dropped and never yielded as an event.

## Quick start

Library:

```python
import Evtx.Evtx as evtx

with evtx.Evtx("corrupt.evtx") as log:
    report = log.recover_records()

for event in report:                      # iterate the recovered events
    print(hex(event.offset), event.record_num, event.region)
    print(event.xml)

for rejected in report.rejected:          # rejected candidates, separately
    print(hex(rejected.offset), rejected.reason)

for chunk in report.chunks:               # per-chunk diagnostics
    print(chunk.index, chunk.data_checksum_ok, len(chunk.records))
```

Command line (same engine, same results, as newline-delimited JSON):

```console
$ evtx_dump --recover-jsonl corrupt.evtx > report.jsonl
```

`evtx_dump` without `--recover-jsonl` is unchanged.

## What corruption is recovered from

All of these are covered by the test suite (`tests/test_recovery.py`),
which corrupts temporary copies of the repository fixtures and compares
against the original files' decode:

| Corruption | `records()` | `recover_records()` |
|---|---|---|
| corrupt record length in the middle of a chunk | stops the chunk at the bad record | rejects the bad record, recovers the intact records behind it |
| record with mismatching trailing length | (same) | rejects it (`record size mismatch`) |
| complete records in chunk slack (beyond `next_record_offset`) | never visited | recovered, marked `"region": "tail"` |
| chunk whose data checksum no longer matches | (not checked) | still scanned; checksum state reported per chunk and per event |
| record signature with garbage BinXML | n/a | rejected (`BinXML does not start with a StartOfStream token`, `invalid string data`, ...) |
| template/name references pointing into another chunk | n/a | rejected (`... is outside its owning chunk ...`) |
| template reference cycles (A references B references A) | would recurse forever | rejected (`template reference cycle ...`), scan continues |
| truncated file (partial last chunk) | raises/stops early | intact records before the cut recovered; the cut record rejected |
| missing/empty chunk slots | skipped | reported as `magic_ok: false` chunk lines, not scanned |
| missing file header signature | — | `ParseException` (chunks cannot be located, recovery refuses to guess) |

Not attempted: chunks whose signature is gone are not carved (their
`next_record_offset` and checksums cannot be trusted to classify finds),
and records whose shared names/templates were destroyed are reported as
rejected rather than guessed — a recovered event is always one that
decodes completely through the standard parser.

## When is a candidate an event?

A signature sighting becomes a recovered event only if all of these hold:

1. the declared size is sane (`0x1c..0x10000`, 8-byte aligned) and the
   record fits inside its chunk (and the file);
2. the trailing size field equals the leading size field;
3. the BinXML starts with a StartOfStream token and parses completely
   through the real node parsers (`RootNode`, `TemplateNode`,
   `NameStringNode`, substitution variants);
4. the parsed BinXML length fills the record payload up to the 0–8
   alignment padding bytes real records carry before the trailing size;
5. the record renders to XML through the standard view
   (`Evtx.Views.render_root_node`), which resolves every shared name and
   template it references.

While a candidate is parsed, a `ParseGuard` (installed per candidate)
enforces the format's sharing rules: every BinXML node must live inside
the 65536-byte chunk that owns the candidate — shared names and templates
may reference anywhere in the same chunk, never another chunk — shared
name/template structures may not span the chunk boundary, template
references may not form a cycle, and a per-candidate node budget caps the
work one corrupt candidate can cause. The guard is only installed during
recovery; the classic parsing path is byte-for-byte unaffected.

## The report

`recover_records()` returns a `RecoveryReport`:

- iterating it yields `RecoveredRecord` objects in file order
  (`report.records` is the same list);
- `report.rejected` holds the `RejectedCandidate` objects, separately;
- `report.chunks` holds per-chunk `ChunkRecoveryInfo` diagnostics.

Each event carries: absolute file `offset`, `length`, `record_num`,
`timestamp`, rendered `xml`, the owning chunk's checksum state
(`chunk_header_checksum_ok`, `chunk_data_checksum_ok`), and `region` —
`"records"` if the record starts below its chunk's `next_record_offset`,
`"tail"` otherwise. The scalar fields are captured eagerly and stay
usable after the `with` block; `event.record` is the classic lazy
`Record` view over the mapped file for going back to the raw bytes.

Each event also carries `timestamp_ticks`: the raw record-header
FILETIME as an unsigned integer (100-nanosecond ticks since
1601-01-01 UTC), captured eagerly so it stays readable after the `with`
block closes the memory map. `to_dict()` (and the JSONL output) renders
the same value as the decimal-string field `timestamp_ticks`, which
never loses precision.

`--recover-jsonl` prints the same report, one JSON object per line:
a `"file"` line, then per chunk a `"chunk"` line, its `"event"` lines,
and its `"rejected"` lines. Library and CLI are guaranteed to agree
because the CLI simply serializes `log.recover_records()`.

### Exact FILETIME mode

`recover_records(exact_filetime=True)` (CLI: `--recover-jsonl
--exact-filetime`) renders each recovered event's XML with
full-precision FILETIME values (`YYYY-MM-DDTHH:MM:SS.fffffffZ`),
identical to `Record.xml(exact_filetime=True)` on the same bytes; see
[exact_filetime.md](exact_filetime.md). In this mode a body FILETIME
outside the four-digit year range fails the candidate it belongs to —
the event is reported as a rejected candidate with the `ValueError`
reason — and the scan continues with every later record. Default
recovery never rejects on FILETIME range, because the classic renderer
clamps unrepresentable values instead of raising.

## Design notes

**Finding the next candidate.** Each chunk is scanned for the 4-byte
record signature with `bytes.find`. After a *successful* candidate the
scan resumes after the validated record body — a validated record owns
its span, so no other record can start inside it, and this also makes
yielding the same file offset twice impossible. After a *failed*
candidate the scan resumes one byte later: the signature may have been
coincidental, and the next real record can start anywhere after it.
Walking declared lengths instead (what `records()` does) is exactly the
failure mode being fixed, and restricting the scan to aligned offsets
would be a micro-optimization on an assumption corrupt files may violate;
the signature scan costs one `find` per chunk and one cheap structural
check per sighting.

**Avoiding false events.** The structural checks (sizes, alignment,
StartOfStream) reject almost all coincidental signatures for a few
integer reads each. The expensive checks — full BinXML parse and render —
run only for structurally plausible candidates, and they are the real
decoder, not a second implementation: if the standard parser cannot
decode the bytes completely, the candidate is not an event. This is why
cross-chunk references, truncated records, and half-decodable content
are rejected even when their signature and sizes look right.

**Cache handling after a failed candidate.** Shared name/template
resolution caches live on the `ChunkHeader` and are shared by all
candidates in a chunk — that is what makes normal shared templates work
at full speed. A candidate that fails midway, however, may have
registered names or templates parsed from corrupt data. Therefore each
candidate starts with a snapshot of the chunk caches, and a failure
restores the snapshot: the failed parse leaves no trace. Successful
candidates keep their cache entries, so later records in the same chunk
resolve shared structures exactly as the classic parser does (and their
XML matches the undamaged file's decode of the same bytes).

**Cycle and runaway protection.** Template references are followed with
an explicit resolution stack; re-entering a template offset raises
`TemplateCycleException`, which rejects the candidate instead of hanging
the scan. A node budget per candidate bounds total parse work. Both live
in the `ParseGuard`, which is inert unless installed, so the classic path
keeps its exact behavior (and its exact exceptions).

## Reproducing

Everything runs offline with pip-installed dependencies; no Windows
services are involved:

```console
$ pip install -e ".[test]"     # hexdump (+ pytest, lxml for the tests)
$ python -m pytest tests/ -q   # 35 passed
```

The recovery tests corrupt temporary copies of `tests/data/system.evtx`
and `tests/data/security.evtx`; the fixtures themselves are untouched.
Ground truth (offsets, record numbers, XML) is always computed from the
original fixture through the classic parser, never through the recovery
code under test.

A minimal end-to-end demo:

```console
$ python - <<'EOF'
import struct
with open("tests/data/system.evtx", "rb") as f:
    data = bytearray(f.read())
struct.pack_into("<I", data, 0x2260 + 4, 0xFFFFFFFF)  # corrupt one record's length
with open("/tmp/corrupt.evtx", "wb") as f:
    f.write(bytes(data))
EOF
$ evtx_dump --recover-jsonl /tmp/corrupt.evtx | grep '"type": "rejected"'
{"chunk_offset": 4096, "offset": 8800, "reason": "record size 0xffffffff too large", "type": "rejected"}
```
