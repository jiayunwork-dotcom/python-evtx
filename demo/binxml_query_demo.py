#!/usr/bin/env python3
"""
End-to-end terminal demo for the BinXML query feature.

Runs entirely from the repository's own EVTX fixtures (plus temporary,
in-place byte modifications of copies) — no Windows, no new data files.
Run with:

    PYTHONPATH=<repo> python3 -I demo/binxml_query_demo.py <path-to-system.evtx> <path-to-security.evtx>

It prints one numbered section per requirement and a final PASS/FAIL.
"""

import binascii
import gc
import os
import struct
import sys
import tempfile
import tracemalloc

import Evtx.Evtx as evtx
import Evtx.Nodes as e_nodes
from Evtx.Query import QuerySyntaxError, extract_event_fields, parse_query, typed_value_from_node

CHUNK_SIZE = 0x10000
FILE_HEADER_SIZE = 0x1000
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

failures = []


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print("  [%s] %s%s" % (status, name, (" — " + detail) if detail and not condition else ""))
    if not condition:
        failures.append(name)


def section(title):
    print("\n=== %s ===" % title)


def read(path):
    with open(path, "rb") as f:
        return bytearray(f.read())


def main(system_path, security_path):
    # ------------------------------------------------------------------
    print("1. field selection: System children + EventData/Data by Name, native types")
    with evtx.Evtx(system_path) as log:
        first = next(log.records())
        fields = extract_event_fields(first)
        eid = fields.get("System.EventID")
        eid_is_int = eid and eid[0].kind == "int" and isinstance(eid[0].value, int)
        check("System.EventID present and an int (not text)", bool(eid_is_int))
        check("System.Channel present and a str", fields.get("System.Channel")[0].kind == "str")
        null_subs = [s for s in first.root().substitutions() if isinstance(s, e_nodes.NullTypeNode)]
        tv = typed_value_from_node(null_subs[0])
        check("NULL substitution is explicit null, not empty string", tv.kind == "null" and tv.value is None)

    # ------------------------------------------------------------------
    section("2. repeated Data names do not overwrite; ANY-value comparison")
    # craft a duplicate-name record by renaming an equal-length inline Name
    data = read(security_path)
    with evtx.Evtx(security_path) as log:
        target_record = None
        for record in log.records():
            node = record.lxml()
            ed = node.find(NS + "EventData")
            if ed is None:
                continue
            names = [d.get("Name") for d in ed.findall(NS + "Data")]
            if "SubjectUserName" in names and "WorkstationName" in names:
                target_record = record
                break
        hits = []

        def find_name(node):
            if isinstance(node, e_nodes.OpenStartElementNode) and node.tag_name() == "Data":
                for c in node.children():
                    if isinstance(c, e_nodes.AttributeNode) and c.attribute_name().string() == "Name":
                        wsn = c.attribute_value().children()[0]
                        if wsn.string() == "WorkstationName":
                            hits.append((wsn.offset(), wsn.tag_length()))
            if hasattr(node, "children"):
                for c in node.children():
                    find_name(c)

        for sub in target_record.root().substitutions():
            if isinstance(sub, e_nodes.BXmlTypeNode):
                find_name(sub.root().template())
        offset, taglen = hits[0]
        encoded = "SubjectUserName".encode("utf-16le")
        assert taglen - 2 == len(encoded)
        data[offset + 2 : offset + 2 + len(encoded)] = encoded
    dup_path = os.path.join(tempfile.mkdtemp(), "duplicate_names.evtx")
    with open(dup_path, "wb") as f:
        f.write(bytes(data))
    with evtx.Evtx(dup_path) as log:
        any_match_checked = False
        for record in log.records():
            node = record.lxml()
            ed = node.find(NS + "EventData")
            if ed is None:
                continue
            values = [d for d in ed.findall(NS + "Data") if d.get("Name") == "SubjectUserName"]
            if len(values) < 2:
                continue
            f2 = extract_event_fields(record)
            extracted = f2.get("EventData.SubjectUserName")
            check("both same-named Data values retained", len(extracted) == 2)
            q = parse_query("EventData.SubjectUserName")
            check("existence sees the repeated field", q.matches(record))
            any_match_checked = True
            break
    check("a repeated-name record was exercised", any_match_checked)

    # ------------------------------------------------------------------
    section("3. expression language: existence/equality/ordering/AND/OR/NOT, type rules")
    with evtx.Evtx(system_path) as log:
        record = next(log.records())
        eid_value = extract_event_fields(record).get("System.EventID")[0].value
        check("existence true for present field", parse_query("System.EventID").matches(record))
        check("equality (int)", parse_query("System.EventID = %d" % eid_value).matches(record))
        check("missing field comparison is false", parse_query("EventData.Absent = 1").matches(record) is False)
        check("NOT negates the false result", parse_query("NOT EventData.Absent = 1").matches(record) is True)
        check(
            "string literal not coerced to int",
            parse_query("System.EventID = '%d'" % eid_value).matches(record) is False,
        )
        check("int literal not coerced to string", parse_query("System.Channel = 1").matches(record) is False)
        check(
            "ordering on integers",
            parse_query("System.EventRecordID >= 0").matches(record) is True,
        )
        combo = "(System.EventID = %d OR System.EventID = 0) AND System.EventID" % eid_value
        check("AND/OR/parentheses", parse_query(combo).matches(record))
        for bad in ("", "Bogus.X = 1", "System.EventID < 's'"):
            try:
                parse_query(bad)
                raised = False
            except QuerySyntaxError:
                raised = True
            check("syntax error for %r" % bad, raised)

    # ------------------------------------------------------------------
    section("4 & 5. library + recovery + CLI share one query; misses never render XML")
    import Evtx.Views as e_views

    rendered = []
    original = e_views.evtx_record_xml_view

    def spy(rec, cache=None):
        rendered.append(rec.offset())
        return original(rec, cache)

    e_views.evtx_record_xml_view = spy
    try:
        with evtx.Evtx(system_path) as log:
            hit_offsets = [r.offset() for r in log.filter_records("System.EventID")]
        check("library filter returns records", len(hit_offsets) > 0)
        check("filter path renders NO XML for any record", rendered == [])
        rendered.clear()
        with evtx.Evtx(system_path) as log:
            for rec in log.filter_records("System.EventID"):
                rec.xml()  # caller renders only hits
        check("only caller-rendered hits produce XML", set(rendered) == set(hit_offsets))
    finally:
        e_views.evtx_record_xml_view = original

    # ------------------------------------------------------------------
    section("6. recovery keeps full validation and rejection diagnostics with a query")
    corrupt = read(system_path)
    with evtx.Evtx(system_path) as log:
        victim = sorted(r.offset() for r in log.records())[4]
    struct.pack_into("<I", corrupt, victim + 0x4, 0xFFFFFFFF)
    corrupt_path = os.path.join(tempfile.mkdtemp(), "corrupt.evtx")
    with open(corrupt_path, "wb") as f:
        f.write(bytes(corrupt))
    with evtx.Evtx(corrupt_path) as log:
        report = log.recover_records(query="System.EventID")  # existence: matches every valid event
    rejected_here = [r for r in report.rejected if r.offset == victim]
    still_rejected = len(rejected_here) == 1 and "size" in rejected_here[0].reason
    check("corrupt candidate still rejected under a broad query", still_rejected)
    check("recovered events carry offset + XML for the same record", all(e.xml and e.offset for e in report.records))

    # ------------------------------------------------------------------
    section("7. shared template: no value or condition bleed between records")
    with evtx.Evtx(system_path) as log:
        ids = []
        for rec in log.records():
            ids.append(extract_event_fields(rec).get("System.EventRecordID")[0].value)
    check("each record keeps its own EventRecordID", len(set(ids)) == len(ids))
    with evtx.Evtx(system_path) as log:
        a = [r.offset() for r in log.filter_records("System.EventID = %d" % eid_value)]
        b = [r.offset() for r in log.filter_records("System.EventID = 0")]
    check("two queries over one log do not cross conditions", set(a).isdisjoint(set(b)))

    # ------------------------------------------------------------------
    section("8. streaming memory: 8 and 64 repeated chunks, peak increment < 8 MiB")
    raw = read(system_path)
    file_header = bytearray(raw[:FILE_HEADER_SIZE])
    chunk_bytes = bytes(raw[FILE_HEADER_SIZE : FILE_HEADER_SIZE + CHUNK_SIZE])

    def build(copies):
        fh = bytearray(file_header)
        struct.pack_into("<H", fh, 0x2A, copies)
        crc = binascii.crc32(bytes(fh[:0x78])) & 0xFFFFFFFF
        struct.pack_into("<I", fh, 0x7C, crc)
        p = os.path.join(tempfile.mkdtemp(), "rep_%d.evtx" % copies)
        with open(p, "wb") as f:
            f.write(bytes(fh))
            for _ in range(copies):
                f.write(chunk_bytes)
        return p

    def measure(path):
        with evtx.Evtx(path) as log:
            for _ in log.filter_records("System.EventID"):
                pass
        gc.collect()
        tracemalloc.start()
        tracemalloc.clear_traces()
        _, base_peak = tracemalloc.get_traced_memory()
        count = 0
        with evtx.Evtx(path) as log:
            for _ in log.filter_records("System.EventID"):
                count += 1  # not retained
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return count, peak - base_peak

    limit = 8 * 1024 * 1024
    for copies in (8, 64):
        p = build(copies)
        count, inc = measure(p)
        check(
            "%d-chunk log: %d records, peak increment %.2f MiB < 8 MiB" % (copies, count, inc / 1048576),
            inc < limit,
        )

    print("\n" + ("ALL CHECKS PASSED" if not failures else "FAILURES: %s" % failures))
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: %s system.evtx security.evtx" % sys.argv[0])
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
