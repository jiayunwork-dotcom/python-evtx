# Full-precision FILETIME values

A Windows FILETIME is an unsigned 64-bit count of 100-nanosecond intervals
since `1601-01-01 00:00:00 UTC` — ten million ticks per second, so every
timestamp carries up to seven fractional digits.

## Why the default output loses precision

The classic rendering path converts the tick count to a Python
`datetime` through a floating-point epoch offset
(`float(qword) * 1e-7 - 11644473600`). A `datetime` only stores
microseconds (six digits), and the float conversion rounds the seventh
digit. For example, the ticks `129761722633545627` render as
`2012-03-14 04:17:43.354563+00:00` — the true value is
`2012-03-14T04:17:43.3545627Z`. Once rounded away, the last digit cannot
be recovered from the exported XML, so date filters that round-trip the
exported text cannot distinguish events whose timestamps differ by a
single tick.

## Exact mode

Pass `exact_filetime=True` to render every FILETIME in the record body
(inline values, template substitutions, and FILETIME values nested
inside BXml substitution bodies) at full precision as
`YYYY-MM-DDTHH:MM:SS.fffffffZ`, using integer arithmetic only:

```python
import Evtx.Evtx as evtx

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        print(record.timestamp_ticks())     # raw unsigned int from the record header
        print(record.xml(exact_filetime=True))
```

Notes on the contract:

- `Record.timestamp_ticks()` returns the raw unsigned integer read from
  the **record header's** own bytes. It never converts through a
  `datetime`, so no precision is lost and the value does not depend on
  how the body is rendered.
- `Record.xml(exact_filetime=True)` renders FILETIME values found in the
  **record body**. The header and the body are separate byte ranges and
  are read independently; a header/body mismatch is preserved faithfully.
- A zero tick count is the FILETIME epoch itself:
  `1601-01-01T00:00:00.0000000Z`.
- A body FILETIME whose ticks resolve outside the four-digit year range
  (before year 0001 or after year 9999) raises `ValueError` from
  `filetime_ticks_to_string` / `Record.xml(exact_filetime=True)`. Every
  other variant type renders exactly as before, and default
  (`exact_filetime=False`) output is byte-for-byte unchanged.
- The mode is scoped with a `ContextVar`, so interleaving exact and
  default renders of the same record — even concurrently across threads —
  cannot influence one another.

## Forensic recovery

`Evtx.recover_records(exact_filetime=True)` captures the same exact XML
that a direct `Record.xml(exact_filetime=True)` produces for the same
bytes. Each `RecoveredRecord` also exposes the header ticks as an
integer (`timestamp_ticks`), captured eagerly so it remains readable
after the `Evtx` context (and its memory map) is closed;
`to_dict()` carries the same value as a decimal string field named
`timestamp_ticks`:

```python
with evtx.Evtx("corrupt.evtx") as log:
    report = log.recover_records(exact_filetime=True)

for event in report:
    print(event.timestamp_ticks, event.to_dict()["timestamp_ticks"])
```

If a candidate's body contains an out-of-range FILETIME, exact recovery
rejects that candidate and records it as a parse failure, then continues
recovering every later record.

## Command line

```console
$ evtx_dump Security.evtx --exact-filetime
$ evtx_dump Security.evtx --recover-jsonl --exact-filetime
```

The first prints exact XML; the second prints the recovery report with
exact XML in each event line. Without `--exact-filetime` both keep their
original output.

## Filtering at full precision

`evtx_scripts.evtx_dates.matching_records(FILE, start, end,
exact_filetime=True)` renders the log in exact mode and compares the
`System/TimeCreated` `SystemTime` of each event on the raw tick count.
The range is **start-inclusive and end-exclusive**, boundaries use the
same `YYYY-MM-DDTHH:MM:SS.fffffffZ` UTC format, and events one tick
apart are distinguished:

```python
from evtx_scripts.evtx_dates import matching_records

for node in matching_records(
    "Security.evtx",
    "2012-03-14T04:17:43.3545627Z",
    "2012-03-14T04:17:43.3545628Z",   # excludes the end: a one-tick window
    exact_filetime=True,
):
    ...
```

Events whose `TimeCreated` element or `SystemTime` attribute is missing,
or whose `SystemTime` text is not a valid exact FILETIME, are skipped.
Malformed boundaries, or an end that is not strictly later than the
start, raise `ValueError`. The CLI mirrors this and exits with status 2
on parameter errors:

```console
$ python -m evtx_scripts.evtx_dates Security.evtx \
      2012-03-14T04:17:43.3545627Z -e 2012-03-14T04:17:43.3545628Z \
      --exact-filetime
```

Without `--exact-filetime`, `evtx_dates` keeps its original
space-separated, inclusive-range behavior.
