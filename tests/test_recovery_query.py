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
Tests for BinXML queries combined with forensic recovery.

A query may narrow the recovered events, but it must never relax the
recovery validation: a corrupt candidate is still rejected with its
diagnostic even when it would have matched, and a valid non-matching
record is parsed but never rendered.
"""

import struct

import pytest

import Evtx.Evtx as evtx
import Evtx.Views as e_views
from Evtx.Query import parse_query
from fixtures import system_path

from test_recovery import ground_truth, read_bytes, write_tmp, RECORD_SIZE_FIELD

CHUNK_SIZE = 0x10000
FILE_HEADER_SIZE = 0x1000


def eid_of_xml(xml_text):
    import re

    match = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml_text)
    return int(match.group(1))


@pytest.fixture(scope="module")
def system_gt():
    return ground_truth(system_path())


def test_recover_with_query_matches_xml_filtering(system_gt):
    """query + recovery yields exactly the matching ground-truth records."""
    eids = sorted({eid_of_xml(xml) for _, (_, xml) in system_gt.items()})
    target = eids[0]
    with evtx.Evtx(system_path()) as log:
        report = log.recover_records(query="System.EventID = %d" % target)

    expected = {offset for offset, (_, xml) in system_gt.items() if eid_of_xml(xml) == target}
    assert {rec.offset for rec in report.records} == expected
    for rec in report.records:
        # the offset and the rendered XML describe the same original record
        assert rec.xml == system_gt[rec.offset][1]
        assert rec.record_num == system_gt[rec.offset][0]
    # an undamaged fixture still rejects nothing
    assert report.rejected == []


def test_recover_query_does_not_render_non_matching(monkeypatch, system_gt):
    """
    requirement 5 (recovery): valid records excluded by the query are
    never rendered to XML.
    """
    rendered_roots = []
    original_with_subs = e_views.render_root_node_with_subs

    def spy_with_subs(root_node, subs):
        # record roots and nested BXML fragment roots both pass through
        # here; record their absolute offsets.
        rendered_roots.append(root_node.offset())
        return original_with_subs(root_node, subs)

    monkeypatch.setattr(e_views, "render_root_node_with_subs", spy_with_subs)

    eids = sorted({eid_of_xml(xml) for _, (_, xml) in system_gt.items()})
    target = eids[-1]  # the least frequent EID
    with evtx.Evtx(system_path()) as log:
        report = log.recover_records(query=parse_query("System.EventID = %d" % target))

    expected_offsets = {offset for offset, (_, xml) in system_gt.items() if eid_of_xml(xml) == target}
    assert {rec.offset for rec in report.records} == expected_offsets

    # every rendered top-level record root belongs to a matching record
    # (record root offset == record offset + 0x18). Nested fragment roots
    # have other offsets and are legitimate sub-renders of a hit.
    record_root_offsets = {offset + 0x18 for offset in expected_offsets}
    rendered_top_level = {r for r in rendered_roots if (r - 0x18) in expected_offsets}
    assert rendered_top_level == record_root_offsets
    # no non-matching record root was rendered
    all_record_roots = {offset + 0x18 for offset in system_gt}
    non_matching_roots = all_record_roots - record_root_offsets
    assert not (set(rendered_roots) & non_matching_roots)
    assert len(expected_offsets) < len(system_gt)


def test_recover_query_still_rejects_corrupt_candidate(tmp_path, system_gt):
    """
    requirement 6: corrupting a record's length still rejects it (with the
    same diagnostic) even though every record would match the query.
    """
    offsets = sorted(system_gt)
    victim = offsets[4]
    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, victim + RECORD_SIZE_FIELD, 0xFFFFFFFF)
    path = write_tmp(tmp_path, "recover_query_corrupt.evtx", bytes(data))

    # existence query matches every structurally valid event
    with evtx.Evtx(path) as log:
        report = log.recover_records(query="System.EventID")

    (rejected,) = [rej for rej in report.rejected if rej.offset == victim]
    assert "size" in rejected.reason
    assert victim not in {rec.offset for rec in report.records}
    # every other ground-truth record is still recovered
    assert {rec.offset for rec in report.records} == set(system_gt) - {victim}


def test_recover_query_with_corrupt_substitution_still_rejects(tmp_path, system_gt):
    """
    a record whose BinXML tree parses but whose substitutions are corrupt
    must be rejected even when the query only looks at unrelated fields:
    querying few fields cannot make a corrupt event valid.
    """
    offsets = sorted(system_gt)
    victim = offsets[5]
    with evtx.Evtx(system_path()) as log:
        fh = log.get_file_header()
        chunk = evtx.ChunkHeader(fh._buf, FILE_HEADER_SIZE)
        record = evtx.Record(fh._buf, victim, chunk)
        root = record.root()
        type_byte = root.offset() + root.tag_and_children_length() + 0x4 + 0x2

    data = bytearray(read_bytes(system_path()))
    data[type_byte] = 0xFF
    path = write_tmp(tmp_path, "recover_query_bad_sub.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        report = log.recover_records(query="System.EventID")
    assert any(rej.offset == victim and "not implemented" in rej.reason for rej in report.rejected)
    assert victim not in {rec.offset for rec in report.records}


def test_recover_query_without_query_unchanged(system_gt):
    """with no query, recovery behaves exactly as before."""
    with evtx.Evtx(system_path()) as log:
        report = log.recover_records()
    assert len(report.records) == len(system_gt)
    for rec in report.records:
        assert rec.xml == system_gt[rec.offset][1]


def test_recover_query_accepts_string_or_query_object(system_gt):
    eids = sorted({eid_of_xml(xml) for _, (_, xml) in system_gt.items()})
    target = eids[0]
    with evtx.Evtx(system_path()) as log:
        from_string = log.recover_records(query="System.EventID = %d" % target)
        from_object = log.recover_records(query=parse_query("System.EventID = %d" % target))
    assert [r.offset for r in from_string.records] == [r.offset for r in from_object.records]


def test_recover_query_reports_rejected_even_when_nothing_matches(system_gt):
    """an impossible query yields zero events but keeps all diagnostics."""
    with evtx.Evtx(system_path()) as log:
        report = log.recover_records(query="System.EventID = 99999999")
    assert report.records == []
    assert len(report.chunks) > 0


def test_failed_candidate_query_schema_is_rolled_back(tmp_path, system_gt):
    """
    requirement 7 (recovery): a candidate that fails its validation
    *after* a full BinXML parse (so the query field-schema cache was
    populated) must roll the schema cache back to its pre-candidate
    snapshot, mirroring the string/template cache rollback.
    """
    from Evtx.Recovery import _try_candidate

    offsets = sorted(system_gt)
    victim = offsets[5]

    # inflate the declared size (both leading and trailing) past the
    # payload-fill tolerance: the BinXML still parses completely and the
    # schema is built, then the trailing-bytes check rejects it.
    data = bytearray(read_bytes(system_path()))
    original_size = struct.unpack_from("<I", data, victim + 0x4)[0]
    inflated = original_size + 0x40
    assert inflated % 8 == 0
    struct.pack_into("<I", data, victim + 0x4, inflated)
    struct.pack_into("<I", data, victim + inflated - 0x4, inflated)
    path = write_tmp(tmp_path, "schema_rollback.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        fh = log.get_file_header()
        chunk = next(fh.chunks())
        scan_end = chunk._offset + 0x10000

        # snapshot the schema cache exactly as _try_candidate does, then
        # run the failing candidate directly.
        before = dict(getattr(chunk, "_evtx_query_schemas", {}) or {})
        record, reason = _try_candidate(fh._buf, chunk, victim, scan_end, 100000, parse_query("System.EventID"))
        assert record is None
        after = getattr(chunk, "_evtx_query_schemas", {}) or {}
        # rollback leaves the cache identical to the pre-candidate state
        assert set(after) == set(before)
        for key in before:
            assert after[key] == before[key]
