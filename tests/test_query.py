# Copyright (C) 2026 Mandiant, Inc. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
# You may obtain a copy of the License at: [package root]/LICENSE.txt
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Tests for BinXML-level field extraction and querying (Evtx.Query).

Ground truth for every query result is computed independently from the
rendered XML via lxml: the BinXML query must select exactly the same
records as an XML-based selection, while (verified separately) never
rendering the non-matching records to XML.
"""

import contextlib

import pytest

import Evtx.Evtx as evtx
import Evtx.Nodes as e_nodes
from Evtx.Query import (
    QuerySyntaxError,
    TypedValue,
    extract_event_fields,
    parse_query,
    typed_value_from_node,
)
from fixtures import security_path, system_path

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


@contextlib.contextmanager
def first_record_ctx(path):
    """yield the first record of a log while its mmap is still open."""
    with evtx.Evtx(path) as log:
        for record in log.records():
            yield record
            return


def xml_ground_truth(path):
    """
    parse every record through the classic XML view and index the
    lxml elements by record offset.
    """
    truth = {}
    with evtx.Evtx(path) as log:
        for record in log.records():
            truth[record.offset()] = record.lxml()
    return truth


def xml_system_text(node, name):
    system = node.find(NS + "System")
    child = system.find(NS + name)
    if child is None or child.text is None:
        return None
    return child.text


def _render(typed):
    """the text a TypedValue would have in the standard XML view."""
    if typed.kind == "null":
        return ""
    if typed.kind in ("str", "int"):
        return str(typed.value)
    # "other": the originating variant node renders through .string()
    return typed.value.string()


def _norm(text):
    """lxml normalizes CR/CRLF to LF per the XML spec."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


@pytest.fixture(scope="module")
def system_truth():
    return xml_ground_truth(system_path())


@pytest.fixture(scope="module")
def security_truth():
    return xml_ground_truth(security_path())


# ---------------------------------------------------------------------------
# field extraction and type preservation (requirement 1)
# ---------------------------------------------------------------------------


def test_system_fields_present_and_typed(system_truth):
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)

        eid = fields.get("System.EventID")
        assert len(eid) == 1
        # EventID is an unsigned word/dword in BinXML: it must stay an int.
        assert eid[0].kind == "int"
        assert isinstance(eid[0].value, int)
        assert eid[0].value == int(xml_system_text(system_truth[record.offset()], "EventID"))

        channel = fields.get("System.Channel")
        assert channel and channel[0].kind == "str"
        assert channel[0].value == xml_system_text(system_truth[record.offset()], "Channel")


def test_all_system_text_fields_agree_with_xml(system_truth, security_truth):
    for path, truth in ((system_path(), system_truth), (security_path(), security_truth)):
        with evtx.Evtx(path) as log:
            for record in log.records():
                fields = extract_event_fields(record)
                system_node = truth[record.offset()].find(NS + "System")
                for child in system_node:
                    if not child.tag.startswith(NS):
                        continue
                    name = child.tag[len(NS) :]
                    if child.text is None:
                        continue
                    values = fields.get("System." + name)
                    assert values, "missing System field %s at %#x" % (name, record.offset())
                    # every XML-rendered text value must be reachable as
                    # a typed value whose rendered form matches.
                    assert _norm(child.text) in [_norm(_render(v)) for v in values]


def test_null_substitution_is_explicit_null_not_empty_string():
    """
    the first system.evtx record carries NULL substitutions (e.g. the
    Qualifiers attribute and several fields). A NULL substitution must
    surface as kind 'null', not as "".
    """
    with first_record_ctx(system_path()) as record:
        root = record.root()
        null_subs = [sub for sub in root.substitutions() if isinstance(sub, e_nodes.NullTypeNode)]
        assert null_subs
        typed = typed_value_from_node(null_subs[0])
        assert typed.kind == "null"
        assert typed.value is None
        assert typed.type_id == e_nodes.NODE_TYPES.NULL


def test_event_data_fields_present(security_truth):
    """security.evtx contains EventData; every Data Name must be extractable."""
    found_event_data = False
    with evtx.Evtx(security_path()) as log:
        for record in log.records():
            node = security_truth[record.offset()]
            event_data = node.find(NS + "EventData")
            if event_data is None:
                continue
            found_event_data = True
            fields = extract_event_fields(record)
            for data in event_data.findall(NS + "Data"):
                name = data.get("Name")
                if data.text is None:
                    continue
                values = fields.get("EventData." + name)
                assert values, "missing EventData field %r" % name
                # the raw BinXML value (of whatever variant type) renders
                # to the same text the XML view produced; lxml normalizes
                # CRLF line endings per the XML spec, so compare
                # normalized forms.
                rendered = [_norm(_render(v)) for v in values]
                assert _norm(data.text) in rendered
    assert found_event_data, "fixture changed: security.evtx should contain EventData"


def test_missing_field_returns_empty_list():
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)
        assert fields.get("EventData.DoesNotExist") == []
        assert fields.get("System.DoesNotExist") == []
        assert fields.get("BogusSection.X") == []


def test_unknown_field_section_is_empty():
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)
        assert fields.get("UserData.Thing") == []


# ---------------------------------------------------------------------------
# repeated Data names (requirement 2)
# ---------------------------------------------------------------------------


def _find_data_name_node(record, wanted):
    """
    find the inline WstringTypeNode holding the Name attribute text
    `wanted` inside a record's nested BXML EventData fragment template.
    Returns (absolute offset, length in bytes).
    """
    root = record.root()
    hits = []
    for sub in root.substitutions():
        if not isinstance(sub, e_nodes.BXmlTypeNode):
            continue

        def walk(node):
            if isinstance(node, e_nodes.OpenStartElementNode) and node.tag_name() == "Data":
                for child in node.children():
                    if (
                        isinstance(child, e_nodes.AttributeNode)
                        and child.attribute_name().string() == "Name"
                    ):
                        wsn = child.attribute_value().children()[0]
                        if wsn.string() == wanted:
                            hits.append((wsn.offset(), wsn.tag_length()))
            if hasattr(node, "children"):
                for child in node.children():
                    walk(child)

        walk(sub.root().template())
    return hits


def _patched_duplicate_name_log(tmp_path):
    """
    produce a temporary copy of security.evtx in which one EventData
    Data Name ('WorkstationName', 15 chars, WSTRING content) is renamed
    in-place to 'SubjectUserName' (also 15 chars), so records sharing
    that fragment template carry two Data elements named
    SubjectUserName with *different* values. No byte positions shift,
    so all records remain structurally valid.
    """
    path = security_path()
    with open(path, "rb") as f:
        data = bytearray(f.read())

    with evtx.Evtx(path) as log:
        target = None
        for record in log.records():
            node = record.lxml()
            ed = node.find(NS + "EventData")
            if ed is None:
                continue
            names = [d.get("Name") for d in ed.findall(NS + "Data")]
            if "SubjectUserName" in names and "WorkstationName" in names:
                target = record
                break
        assert target is not None
        hits = _find_data_name_node(target, "WorkstationName")
        assert hits
        offset, length = hits[0]
        encoded = "SubjectUserName".encode("utf-16le")
        # tag_length = 2-byte string_length prefix + UTF-16 content
        assert length - 2 == len(encoded)
        data[offset + 2 : offset + 2 + len(encoded)] = encoded

    out = str(tmp_path / "duplicate_names.evtx")
    with open(out, "wb") as f:
        f.write(bytes(data))
    return out


def test_repeated_data_names_are_not_overwritten(tmp_path):
    """
    a crafted temporary fixture has two Data elements named
    SubjectUserName. The extractor must keep both values under one
    field name (no overwriting).
    """
    path = _patched_duplicate_name_log(tmp_path)
    with evtx.Evtx(path) as log:
        found = False
        for record in log.records():
            node = record.lxml()
            ed = node.find(NS + "EventData")
            if ed is None:
                continue
            names = [d.get("Name") for d in ed.findall(NS + "Data")]
            if names.count("SubjectUserName") < 2:
                continue
            found = True
            expected = [
                ("" if d.text is None else _norm(d.text))
                for d in ed.findall(NS + "Data")
                if d.get("Name") == "SubjectUserName"
            ]
            fields = extract_event_fields(record)
            actual = [_norm(_render(v)) for v in fields.get("EventData.SubjectUserName")]
            # both occurrences survive, in document order
            assert len(actual) == len(expected) == 2
            assert actual == expected
            # two distinct locators are retained (not collapsed into one):
            # verify directly against the raw extracted TypedValue list
            assert len(fields.get("EventData.SubjectUserName")) == 2
        assert found, "patched fixture should contain a duplicated Data name"


def test_any_value_semantics_for_repeated_field(tmp_path):
    """a single-item comparison against a repeated field is ANY-match."""
    path = _patched_duplicate_name_log(tmp_path)
    with evtx.Evtx(path) as log:
        checked = 0
        for record in log.records():
            node = record.lxml()
            ed = node.find(NS + "EventData")
            if ed is None:
                continue
            values = [
                ("" if d.text is None else _norm(d.text))
                for d in ed.findall(NS + "Data")
                if d.get("Name") == "SubjectUserName"
            ]
            if len(values) < 2:
                continue
            checked += 1
            first, second = values
            # matching either value hits; matching neither misses
            assert parse_query("EventData.SubjectUserName = '%s'" % first).matches(record) is True
            assert parse_query("EventData.SubjectUserName = '%s'" % second).matches(record) is True
            assert parse_query("EventData.SubjectUserName = 'no-such-value-xyz'").matches(record) is False
            # existence still works and counts both
            assert parse_query("EventData.SubjectUserName").matches(record) is True
        assert checked > 0


# ---------------------------------------------------------------------------
# expression semantics (requirement 3)
# ---------------------------------------------------------------------------


def test_existence_semantics():
    with evtx.Evtx(system_path()) as log:
        count = 0
        every = 0
        missing = 0
        present = 0
        for record in log.records():
            count += 1
            if parse_query("System.EventID").matches(record):
                every += 1
            if parse_query("NOT EventData.NoSuchField").matches(record):
                missing += 1
            if parse_query("EventData.NoSuchField").matches(record):
                present += 1
    assert every == count
    assert missing == count  # System fields exist on every event
    assert present == 0


def test_equality_matches_xml_ground_truth(system_truth):
    eids = {int(xml_system_text(node, "EventID")) for node in system_truth.values()}
    target = sorted(eids)[0]
    with evtx.Evtx(system_path()) as log:
        hits = {r.offset() for r in log.filter_records("System.EventID = %d" % target)}
    expected = {offset for offset, node in system_truth.items() if int(xml_system_text(node, "EventID")) == target}
    assert hits == expected


def test_not_equal_matches_xml_ground_truth(system_truth):
    eids = {int(xml_system_text(node, "EventID")) for node in system_truth.values()}
    target = sorted(eids)[0]
    with evtx.Evtx(system_path()) as log:
        hits = {r.offset() for r in log.filter_records("System.EventID != %d" % target)}
    expected = {offset for offset, node in system_truth.items() if int(xml_system_text(node, "EventID")) != target}
    assert hits == expected


def test_integer_ordering_matches_xml_ground_truth(system_truth):
    values = sorted({int(xml_system_text(node, "EventRecordID")) for node in system_truth.values()})
    pivot = values[len(values) // 2]
    cases = {
        "System.EventRecordID < %d" % pivot: lambda v: v < pivot,
        "System.EventRecordID <= %d" % pivot: lambda v: v <= pivot,
        "System.EventRecordID > %d" % pivot: lambda v: v > pivot,
        "System.EventRecordID >= %d" % pivot: lambda v: v >= pivot,
    }
    for text, predicate in cases.items():
        with evtx.Evtx(system_path()) as log:
            hits = {r.offset() for r in log.filter_records(text)}
        expected = {
            offset
            for offset, node in system_truth.items()
            if predicate(int(xml_system_text(node, "EventRecordID")))
        }
        assert hits == expected, text


def test_hex_integer_literal():
    with first_record_ctx(system_path()) as record:
        eid = extract_event_fields(record).get("System.EventID")[0].value
        assert parse_query("System.EventID = 0x%x" % eid).matches(record)


def test_negative_integer_literal():
    with first_record_ctx(system_path()) as record:
        # every field is >= some value, so a far-negative lower bound hits.
        assert parse_query("System.EventRecordID > -1").matches(record) is True
        assert parse_query("System.EventRecordID < -1").matches(record) is False


def test_string_vs_integer_not_coerced():
    with first_record_ctx(system_path()) as record:
        eid = extract_event_fields(record).get("System.EventID")[0].value
        # integer field compared to a string literal: incompatible -> false
        assert parse_query("System.EventID = '%d'" % eid).matches(record) is False
        # string field compared to an integer literal: incompatible -> false
        assert parse_query("System.Channel = 1").matches(record) is False


def test_missing_field_comparison_is_false_not_raises():
    with first_record_ctx(system_path()) as record:
        assert parse_query("EventData.Missing = 1").matches(record) is False
        assert parse_query("EventData.Missing < 1").matches(record) is False
        assert parse_query("EventData.Missing != 1").matches(record) is False


def test_not_negates_missing_field():
    with first_record_ctx(system_path()) as record:
        # missing field makes = false; NOT must make it true.
        assert parse_query("NOT EventData.Missing = 1").matches(record) is True
        assert parse_query("NOT (EventData.Missing = 1)").matches(record) is True


def test_incompatible_kind_comparison_is_false():
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)
        # null/other kinds never satisfy equality even against their
        # rendered text form; existence is the only test they support.
        other_fields = []
        for name in fields.names():
            for value in fields.get(name):
                if value.kind in ("null", "other"):
                    other_fields.append((name, value))
        assert other_fields, "fixture should contain at least one null/other field"
        for name, _ in other_fields:
            assert parse_query("%s = 'whatever'" % name).evaluate(fields) is False
            assert parse_query("%s" % name).evaluate(fields) is True


def test_and_or_not_combinations(system_truth):
    eids = sorted({int(xml_system_text(node, "EventID")) for node in system_truth.values()})
    a, b = eids[0], eids[1]
    with evtx.Evtx(system_path()) as log:
        or_hits = {r.offset() for r in log.filter_records("System.EventID = %d OR System.EventID = %d" % (a, b))}
        and_hits = {r.offset() for r in log.filter_records("System.EventID = %d AND System.EventID = %d" % (a, b))}
        paren_hits = {
            r.offset()
            for r in log.filter_records("NOT (System.EventID = %d OR System.EventID = %d)" % (a, b))
        }
    expected_or = {
        offset
        for offset, node in system_truth.items()
        if int(xml_system_text(node, "EventID")) in (a, b)
    }
    assert or_hits == expected_or
    assert and_hits == set()  # one record has one EventID
    assert paren_hits == set(system_truth) - expected_or


def test_query_syntax_errors():
    for bad in ("", "   ", "Bogus.EventID = 1", "System.EventID = ", "System.EventID < 'x'", "(System.EventID"):
        with pytest.raises(QuerySyntaxError):
            parse_query(bad)


def test_evaluate_on_event_fields_object():
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)
        query = parse_query("System.EventID")
        assert query.evaluate(fields) is query.matches(fields)
        assert isinstance(fields.get("System.EventID")[0], TypedValue)


# ---------------------------------------------------------------------------
# streaming / isolation (requirements 5, 7)
# ---------------------------------------------------------------------------


def test_non_matching_records_are_never_rendered(monkeypatch):
    """
    requirement 5: while filtering, records that do not match must never
    be rendered to XML (no render-first-then-discard). Monkeypatch the
    XML renderer and count invocations.
    """
    import Evtx.Views as e_views

    rendered = []
    original = e_views.evtx_record_xml_view

    def spy(record, cache=None):
        rendered.append(record.offset())
        return original(record, cache)

    monkeypatch.setattr(e_views, "evtx_record_xml_view", spy)
    with evtx.Evtx(system_path()) as log:
        all_offsets = [r.offset() for r in log.records()]
        eids = set()
        for node in xml_ground_truth(system_path()).values():
            eids.add(int(xml_system_text(node, "EventID")))
    rare_eid = sorted(eids)[-1]

    rendered.clear()
    with evtx.Evtx(system_path()) as log:
        hits = [r.offset() for r in log.filter_records("System.EventID = %d" % rare_eid)]
    assert hits
    # the library filter itself never renders any record.
    assert rendered == []

    # when the caller renders only the hits, the rendered set is exactly
    # the hit set.
    rendered.clear()
    with evtx.Evtx(system_path()) as log:
        for record in log.filter_records("System.EventID = %d" % rare_eid):
            record.xml()
    assert set(rendered) == set(hits)
    assert len(rendered) < len(all_offsets)


def test_shared_template_does_not_leak_between_records(system_truth):
    """
    requirement 7: records sharing a template must see only their own
    substitution values. Compare every extracted field against the
    record's own XML ground truth, across the whole fixture (its first
    chunk is dominated by one shared template).
    """
    seen_ids = []
    with evtx.Evtx(system_path()) as log:
        for record in log.records():
            value = extract_event_fields(record).get("System.EventRecordID")[0]
            assert value.kind == "int"
            expected = int(xml_system_text(system_truth[record.offset()], "EventRecordID"))
            assert value.value == expected
            seen_ids.append(value.value)
    # EventRecordID differs per record and must never be carried over.
    assert len(set(seen_ids)) == len(seen_ids)


def test_repeated_queries_are_independent(system_truth):
    """running two different queries over one Evtx must not cross conditions."""
    eids = sorted({int(xml_system_text(node, "EventID")) for node in system_truth.values()})
    a, b = eids[0], eids[1]
    with evtx.Evtx(system_path()) as log:
        first = [r.offset() for r in log.filter_records("System.EventID = %d" % a)]
        second = [r.offset() for r in log.filter_records("System.EventID = %d" % b)]
        third = [r.offset() for r in log.filter_records("System.EventID = %d" % a)]
    assert set(first).isdisjoint(set(second))
    assert first == third


def test_event_fields_isolation_helper():
    """EventFields never mutates when a query evaluates against it."""
    with first_record_ctx(system_path()) as record:
        fields = extract_event_fields(record)
        snapshot = {name: list(fields.get(name)) for name in fields.names()}
        parse_query("NOT (System.EventID = 1 OR EventData.X = 'y')").evaluate(fields)
        for name, values in snapshot.items():
            assert fields.get(name) == values
