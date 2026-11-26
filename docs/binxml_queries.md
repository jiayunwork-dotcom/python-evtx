# BinXML field queries

Classically, searching an EVTX file means rendering **every** record to
XML and then searching the rendered text. This module adds a query layer
that works directly on the BinXML structures: the record's template is
walked and its substitution values are resolved in their native types,
so a record that does not match the query is never expanded to XML. The
same query engine drives both the normal record walk and forensic
recovery (`Evtx.recover_records`).

## Field references

Two sections are selectable:

| Reference | Selects |
|---|---|
| `System.<Element>` | a direct child element of `System`, e.g. `System.EventID`, `System.EventRecordID`, `System.Channel` |
| `EventData.<Name>` | every `EventData/Data` element whose `Name` attribute equals `<Name>`, e.g. `EventData.SubjectUserName` |

Values keep the type they have in BinXML:

- integer variants (signed/unsigned byte, word, dword, qword) are Python
  `int` and support integer comparisons;
- STRING/WSTRING variants are Python `str` and support string equality;
- a NULL substitution is an explicit **null** value — not an empty
  string — and only supports the existence test;
- all other variants (boolean, float, binary, GUID, filetime, SID,
  hex32/hex64, nested BinXML, arrays) are exposed as opaque values and
  likewise only support the existence test.

When several `Data` elements share a `Name`, all of their values are
kept (they never overwrite each other); a comparison against that field
is true when **any** of its values satisfies it.

## Expression language

Case-insensitive keywords, parentheses allowed:

```
expr     := or_expr
or_expr  := and_expr (OR and_expr)*
and_expr := not_expr (AND not_expr)*
not_expr := NOT not_expr | primary
primary  := "(" expr ")" | comparison | existence
comparison: field OP value
OP       := "=" | "!=" | "<" | "<=" | ">" | ">="
value    := integer-literal | "quoted string"
```

Integer literals are decimal or `0x`-prefixed hexadecimal (e.g.
`0x1210`); string literals use single or double quotes.

Examples:

```text
System.EventID
System.EventID = 4624
System.EventRecordID >= 1000 AND System.EventRecordID < 2000
EventData.SubjectUserName = 'alice' OR EventData.SubjectUserName = 'bob'
NOT EventData.SubjectUserName
(System.Level = 2 OR System.Level = 1) AND System.Channel = 'Security'
```

Semantics:

- a bare field is an **existence** test: true when the field occurs at
  least once; an explicit NULL value still counts as present;
- a missing field makes every single-item comparison **false**, and
  `NOT` then negates that result (`NOT EventData.X = 1` is true when the
  field is missing);
- strings are never converted to integers or vice versa; comparisons
  between incompatible kinds, and any comparison against null/opaque
  values, evaluate to **false** rather than coercing;
- ordering operators (`<`, `<=`, `>`, `>=`) require integer operands on
  both sides and are rejected at parse time otherwise.

## Library use

```python
from Evtx.Evtx import Evtx
from Evtx.Query import parse_query, extract_event_fields, TypedValue

with Evtx("Security.evtx") as log:
    # streamed filtering: non-matching records are never rendered
    for record in log.filter_records("System.EventID = 4624"):
        print(hex(record.offset()), record.xml())   # XML only for hits

    # field access without a query, still without rendering XML
    query = parse_query("EventData.TargetUserName = 'alice'")
    for record in log.records():
        fields = extract_event_fields(record)
        if query.evaluate(fields):
            for value in fields.get("EventData.TargetUserName"):
                assert isinstance(value, TypedValue)
                print(value.kind, value.type_id, value.value)
```

`Evtx.Query.Query` objects are reusable and stateless; the same parsed
query can be evaluated against any number of records and files.

## Forensic recovery

`recover_records(query=...)` applies the same query while keeping the
complete recovery validation. Each signature sighting still has to pass
every structural and BinXML check (sizes, alignment, StartOfStream, full
guarded parse, payload fill); a non-matching but valid record is parsed
and discarded without rendering XML; a corrupt candidate is rejected
with its usual diagnostic even when it would have matched the query.

```python
with Evtx("corrupt.evtx") as log:
    report = log.recover_records(query="System.EventID = 4624")
for event in report:                 # only matching, fully valid events
    print(hex(event.offset), event.xml)
for rejected in report.rejected:     # validation diagnostics unchanged
    print(hex(rejected.offset), rejected.reason)
```

## Command line

`evtx_filter_records` gains `--query`/`-q`, `--recover`, `--jsonl` and
`--show-offset`; the legacy positional EID form is unchanged and keeps
its original lxml-based output:

```console
$ evtx_filter_records Security.evtx 4624                       # legacy EID
$ evtx_filter_records Security.evtx -q "System.EventID = 4624"
$ evtx_filter_records Security.evtx -q "EventData.TargetUserName = 'alice'" --jsonl
$ evtx_filter_records corrupt.evtx --recover -q "System.EventID" --show-offset
$ evtx_dump --query "System.EventID = 4624" Security.evtx
$ evtx_dump --recover-jsonl --query "System.EventID = 4624" corrupt.evtx
```

In `--jsonl` mode each hit is one JSON object carrying the record's
absolute `offset`, its `record_num`, and the XML rendered from that same
raw record.

## Design: where the template association lives, and what is reused

An EVTX record is a template instance plus a list of substitution
values. Which field each value belongs to is described by the
**template**, while the values themselves are per-record. The extractor
exploits that split:

- per template (parsed once, cached on the owning `ChunkHeader`): a
  *field schema* — for each selectable field, the structural locators
  (substitution indices, or inline constant nodes) that back it. This is
  the only cached state, and it contains no record data;
- per record (streamed, discarded when the record is consumed): the
  substitution list is resolved through the existing variant parsers and
  combined with the cached schema into an `EventFields` instance, which
  the query evaluates.

Consequences:

- **query cost:** the template tree is walked once per distinct
  template, not once per record; repeated records sharing a template pay
  only substitution resolution (a few integer/string reads per
  referenced field) plus the query evaluation;
- **memory:** the cache holds small structural tuples keyed by
  chunk-relative template offset and dies with its `ChunkHeader`;
  record values, `EventFields`, and query results are not accumulated, so
  consumption stays streaming and the Python heap does not grow with the
  number of records (see `tests/test_query_memory.py`);
- **isolation between records:** because no substitution value is ever
  written into the shared cache, two records referencing one template
  can only ever see their own values, and one query's conditions cannot
  carry over into the next record or the next query. The same reasoning
  underlies recovery's existing cache-rollback: a failed candidate's
  structural additions are reverted, so it cannot influence later
  candidates.
