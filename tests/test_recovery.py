# Copyright (C) 2026 Mandiant, Inc. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
# You may obtain a copy of the License at: [package root]/LICENSE.txt
# Unless required by applicable law or agreed to in writing, software distributed under the License
#  is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.
"""
Tests for forensic record recovery (Evtx.recover_records / evtx_dump --recover-jsonl).

Every corruption is applied to a temporary copy of a repository fixture.
Ground truth (record offsets, record numbers, and rendered XML) is always
computed from the *original* fixture through the classic parser
(FileHeader/ChunkHeader/Record and record.xml()), never through the
recovery code under test.
"""

import os
import sys
import json
import struct
import subprocess

import pytest
from fixtures import system_path, security_path

import Evtx.Evtx as evtx
import Evtx.Views as e_views
from Evtx.BinaryParser import ParseException

CHUNK_SIZE = 0x10000
CHUNK_HEADER_SIZE = 0x200
FILE_HEADER_SIZE = 0x1000

# record signature and the field offsets within a record header
RECORD_MAGIC = 0x00002A2A
RECORD_SIZE_FIELD = 0x4


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_tmp(tmp_path, name, data):
    path = str(tmp_path / name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def ground_truth(path):
    """
    parse the given *unmodified* file with the classic record walk and
    index every record by absolute file offset.

    Returns:
      dict[int, tuple[int, str]]: offset -> (record number, rendered XML)
    """
    with evtx.Evtx(path) as log:
        return {record.offset(): (record.record_num(), record.xml()) for record in log.records()}


def recover(path):
    with evtx.Evtx(path) as log:
        return log.recover_records()


@pytest.fixture(scope="module")
def system_gt():
    """ground truth for the unmodified system.evtx fixture."""
    return ground_truth(system_path())


@pytest.fixture(scope="module")
def security_gt():
    """ground truth for the unmodified security.evtx fixture."""
    return ground_truth(security_path())


def test_recover_undamaged_system_matches_records(system_gt):
    """
    on an undamaged file, recovery must find exactly the records that
    records() finds, with identical record numbers and XML, and must
    reject nothing (system.evtx has no stale fragments in its slack).
    """
    report = recover(system_path())
    assert len(report.rejected) == 0
    assert len(report.records) == len(system_gt)
    for rec in report.records:
        assert rec.region == "records"
        assert rec.record_num == system_gt[rec.offset][0]
        assert rec.xml == system_gt[rec.offset][1]
    # every event sits inside its chunk's declared record region
    for chunk in report.chunks:
        if not chunk.magic_ok:
            # empty chunk slots carry no signature and are not scanned
            assert not chunk.records
            continue
        if not chunk.records:
            continue
        boundary = chunk.offset + chunk.next_record_offset
        assert all(rec.offset < boundary for rec in chunk.records)


def test_recover_undamaged_security_matches_records(security_gt):
    """
    security.evtx carries stale record fragments in one chunk's slack:
    recovery must still find every classic record with identical XML,
    and must report the stale fragments as rejected candidates (in the
    tail, never overlapping a recovered record).
    """
    report = recover(security_path())
    assert len(report.records) == len(security_gt)
    for rec in report.records:
        assert rec.record_num == security_gt[rec.offset][0]
        assert rec.xml == security_gt[rec.offset][1]
    assert len(report.rejected) > 0
    spans = [(rec.offset, rec.offset + rec.length) for rec in report.records]
    for rej in report.rejected:
        boundary = rej.chunk.offset + rej.chunk.next_record_offset
        assert rej.offset >= boundary, "stale fragment must lie in the slack tail"
        assert not any(start <= rej.offset < end for start, end in spans)


def test_recover_after_corrupt_length(tmp_path, system_gt):
    """
    corrupt the size field of one record in the middle of a chunk.

    records() trusts that length and loses every later record in the
    chunk; recovery must skip the corrupt record and still find the
    intact records behind it, byte-identical to the original decode.
    """
    offsets = sorted(system_gt)
    victim = offsets[4]  # 0x2260 in system.evtx, chunk 0
    following = offsets[5:8]

    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, victim + RECORD_SIZE_FIELD, 0xFFFFFFFF)
    path = write_tmp(tmp_path, "corrupt_length.evtx", bytes(data))

    # the classic walk stops at the corrupt record (its contract: it
    # cannot resynchronize), so it sees fewer records than the original.
    with evtx.Evtx(path) as log:
        walked = list(log.records())
    assert len(walked) < len(system_gt)

    report = recover(path)
    recovered = {rec.offset: rec for rec in report.records}

    # the corrupt record itself is rejected, at its offset, with a reason.
    (rejected,) = [rej for rej in report.rejected if rej.offset == victim]
    assert "size" in rejected.reason
    assert victim not in recovered

    # the intact records behind the corrupt one are recovered, and their
    # XML is identical to the original fixture's decode of the same bytes.
    for offset in following:
        assert offset in recovered
        assert recovered[offset].record_num == system_gt[offset][0]
        assert recovered[offset].xml == system_gt[offset][1]
        assert recovered[offset].region == "records"

    # everything except the corrupt record is recovered.
    assert set(recovered) == set(system_gt) - {victim}

    # the chunk's data checksum no longer matches, and the report says so;
    # the chunk is still scanned.
    chunk0 = report.chunks[0]
    assert chunk0.header_checksum_ok
    assert not chunk0.data_checksum_ok
    assert len(chunk0.records) > 0
    event = recovered[following[0]].to_dict()
    assert event["chunk_data_checksum_ok"] is False
    assert event["chunk_header_checksum_ok"] is True


def test_recover_record_from_chunk_tail(tmp_path, system_gt):
    """
    copy an intact record (one that references a shared template) into
    the slack tail of its own chunk, beyond next_record_offset. Recovery
    must find it there, mark it as a tail record, and decode it exactly
    as the original bytes decode.
    """
    original = read_bytes(system_path())

    # choose, via the classic parser, a chunk with enough slack and a
    # record whose root template is shared (not resident), so the copy
    # is self-consistent anywhere in the chunk.
    with evtx.Evtx(system_path()) as log:
        fh = log.get_file_header()
        donor = None
        for index, chunk in enumerate(fh.chunks()):
            tail = CHUNK_SIZE - chunk.next_record_offset()
            for record in chunk.records():
                instance = record.root().template_instance()
                if not instance.is_resident_template() and record.length() <= tail:
                    donor = (
                        index,
                        chunk.next_record_offset(),
                        record.offset(),
                        record.length(),
                        record.record_num(),
                        record.xml(),
                    )
                    break
            if donor:
                break
    assert donor is not None
    index, nro, donor_offset, donor_length, donor_num, donor_xml = donor
    chunk_offset = FILE_HEADER_SIZE + index * CHUNK_SIZE
    implant_rel = nro
    implant_abs = chunk_offset + implant_rel

    data = bytearray(original)
    data[implant_abs : implant_abs + donor_length] = original[donor_offset : donor_offset + donor_length]
    path = write_tmp(tmp_path, "tail_record.evtx", bytes(data))

    report = recover(path)
    recovered = {rec.offset: rec for rec in report.records}

    assert implant_abs in recovered
    implanted = recovered[implant_abs]
    assert implanted.region == "tail"
    assert implanted.record_num == donor_num
    assert implanted.xml == donor_xml

    # the original record is still reported from the declared region,
    # and no file offset is yielded twice.
    assert recovered[donor_offset].region == "records"
    offsets = [rec.offset for rec in report.records]
    assert len(offsets) == len(set(offsets))
    # the chunk checksums still match: the tail is not covered by them.
    assert report.chunks[index].data_checksum_ok


def test_reject_magic_only_candidates(tmp_path, system_gt):
    """
    plant record signatures with various structural flaws in a zeroed
    chunk tail. None of them may be yielded as events; each must show
    up as a rejected candidate with a specific reason.
    """
    data = bytearray(read_bytes(system_path()))
    chunk0 = FILE_HEADER_SIZE
    nro = struct.unpack_from("<I", data, chunk0 + 0x30)[0]
    tail = chunk0 + nro
    data[tail : chunk0 + CHUNK_SIZE] = b"\x00" * (CHUNK_SIZE - nro)

    # fake 1: signature and matching sizes, but zeroed BinXML.
    struct.pack_into("<II", data, tail, RECORD_MAGIC, 0x40)
    struct.pack_into("<I", data, tail + 0x40 - 4, 0x40)
    # fake 2: trailing size does not match the leading size.
    struct.pack_into("<II", data, tail + 0x40, RECORD_MAGIC, 0x48)
    struct.pack_into("<I", data, tail + 0x40 + 0x48 - 4, 0x49)
    # fake 3: size runs past the end of the chunk.
    struct.pack_into("<II", data, tail + 0x90, RECORD_MAGIC, 0x1000)
    # fake 4: size is not 8-byte aligned.
    struct.pack_into("<II", data, tail + 0xA0, RECORD_MAGIC, 0x41)

    path = write_tmp(tmp_path, "fakes.evtx", bytes(data))
    report = recover(path)
    rejected = {rej.offset: rej.reason for rej in report.rejected}

    assert tail in rejected
    assert "StartOfStream" in rejected[tail]
    assert tail + 0x40 in rejected
    assert "size mismatch" in rejected[tail + 0x40]
    assert tail + 0x90 in rejected
    assert "beyond its chunk" in rejected[tail + 0x90]
    assert tail + 0xA0 in rejected
    assert "aligned" in rejected[tail + 0xA0]

    # no fake became an event, and all real records are still recovered.
    recovered_offsets = {rec.offset for rec in report.records}
    assert not ({tail, tail + 0x40, tail + 0x90, tail + 0xA0} & recovered_offsets)
    assert recovered_offsets == set(system_gt)


def test_reject_cross_chunk_template_reference(tmp_path, system_gt):
    """
    patch a record's template instance so its template offset points
    into the next chunk. Shared templates may live anywhere in the
    owning 65536-byte chunk, but never outside it: the candidate must
    be rejected, and the scan must continue with the next records.
    """
    offsets = sorted(system_gt)
    victim = offsets[0]  # 0x1200 in system.evtx, chunk 0

    # locate the template_offset field through the classic parser.
    with evtx.Evtx(system_path()) as log:
        fh = log.get_file_header()
        chunk = evtx.ChunkHeader(fh._buf, FILE_HEADER_SIZE)
        record = evtx.Record(fh._buf, victim, chunk)
        instance = record.root().template_instance()
        template_offset_field = instance.offset() + 0x6

    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, template_offset_field, 0x00018000)
    path = write_tmp(tmp_path, "cross_chunk.evtx", bytes(data))

    report = recover(path)
    recovered = {rec.offset: rec for rec in report.records}

    (rejected,) = [rej for rej in report.rejected if rej.offset == victim]
    assert "outside its owning chunk" in rejected.reason
    assert victim not in recovered

    # every other record is recovered, identical to the original decode.
    assert set(recovered) == set(system_gt) - {victim}
    for offset, rec in recovered.items():
        assert rec.xml == system_gt[offset][1]


def test_template_cycle_terminates(tmp_path, system_gt):
    """
    plant two templates in a chunk tail that reference each other, plus
    a synthetic record referencing the first. The cyclic candidate must
    be rejected (not hang the scan), its cache entries must be rolled
    back, and all real records must still be recovered.
    """
    data = bytearray(read_bytes(system_path()))
    chunk0 = FILE_HEADER_SIZE
    nro = struct.unpack_from("<I", data, chunk0 + 0x30)[0]
    tail_rel = nro
    data[chunk0 + tail_rel : chunk0 + CHUNK_SIZE] = b"\x00" * (CHUNK_SIZE - tail_rel)

    # layout (chunk-relative): record R at tail, template A inline right
    # after R's template instance, template B inline inside A.
    #   R: header | StreamStart | TemplateInstance -> A | A | EOS | subs(0) | pad | size2
    #   A: header | StreamStart | TemplateInstance -> B | B | EOS
    #   B: header | StreamStart | TemplateInstance -> A | EOS
    r_rel = tail_rel
    a_rel = r_rel + 0x26
    b_rel = a_rel + 0x26
    r_size = 0x80

    def put(rel, blob):
        data[chunk0 + rel : chunk0 + rel + len(blob)] = blob

    # record R: magic, size, record number, zero timestamp.
    put(r_rel, struct.pack("<IIQ", RECORD_MAGIC, r_size, 999999) + b"\x00" * 8)
    put(r_rel + 0x18, b"\x0f\x01\x01\x00")  # StartOfStream
    put(r_rel + 0x1C, struct.pack("<HII", 0x010C, 0xAAAA, a_rel))  # template instance -> A
    # template A (0x4e bytes): header, then BinXML with an instance of B.
    put(a_rel, struct.pack("<II", 0, 0xAAAA) + b"\x00" * 12 + struct.pack("<I", 0x36))
    put(a_rel + 0x18, b"\x0f\x01\x01\x00")
    put(a_rel + 0x1C, struct.pack("<HII", 0x010C, 0xBBBB, b_rel))
    # template B (0x27 bytes): header, then BinXML with an instance of A.
    put(b_rel, struct.pack("<II", 0, 0xBBBB) + b"\x00" * 12 + struct.pack("<I", 0x0F))
    put(b_rel + 0x18, b"\x0f\x01\x01\x00")
    put(b_rel + 0x1C, struct.pack("<HII", 0x010C, 0xAAAA, a_rel))
    put(b_rel + 0x26, b"\x00")  # B: EndOfStream
    put(a_rel + 0x18 + 0x35, b"\x00")  # A: EndOfStream
    put(r_rel + 0x74, b"\x00")  # R: EndOfStream
    put(r_rel + 0x75, struct.pack("<I", 0))  # R: zero substitutions
    put(r_rel + 0x7C, struct.pack("<I", r_size))  # R: trailing size

    path = write_tmp(tmp_path, "cycle.evtx", bytes(data))
    report = recover(path)

    (rejected,) = [rej for rej in report.rejected if rej.offset == chunk0 + r_rel]
    assert "cycle" in rejected.reason

    # the scan was not derailed: every real record is still recovered.
    assert {rec.offset for rec in report.records} == set(system_gt)

    # the failed candidate's templates were rolled back from the chunk cache.
    chunk = report.chunks[0].records[0].record._chunk
    assert a_rel not in chunk.templates()
    assert b_rel not in chunk.templates()


def test_failed_candidate_does_not_pollute_shared_state(tmp_path, system_gt):
    """
    corrupt one substitution type byte so the candidate parses its
    BinXML tree (registering shared names/templates in the chunk caches)
    and only then fails. The failure must not affect later candidates:
    subsequent records that rely on shared templates must decode exactly
    as the original fixture decodes the same bytes.
    """
    offsets = sorted(system_gt)
    victim = offsets[5]  # 0x23c0 in system.evtx, chunk 0
    following = offsets[6]

    # find the first substitution type byte via the classic parser.
    with evtx.Evtx(system_path()) as log:
        fh = log.get_file_header()
        chunk = evtx.ChunkHeader(fh._buf, FILE_HEADER_SIZE)
        record = evtx.Record(fh._buf, victim, chunk)
        root = record.root()
        sub_decls = root.offset() + root.tag_and_children_length() + 0x4
        type_byte = sub_decls + 0x2

    data = bytearray(read_bytes(system_path()))
    data[type_byte] = 0xFF
    path = write_tmp(tmp_path, "pollution.evtx", bytes(data))

    report = recover(path)
    recovered = {rec.offset: rec for rec in report.records}

    (rejected,) = [rej for rej in report.rejected if rej.offset == victim]
    assert "not implemented" in rejected.reason

    # the very next record uses the chunk's shared templates; it (and
    # every other record) must decode identically to the original.
    assert following in recovered
    assert recovered[following].xml == system_gt[following][1]
    assert set(recovered) == set(system_gt) - {victim}
    for offset, rec in recovered.items():
        assert rec.xml == system_gt[offset][1]


def test_recover_report_matches_cli_jsonl(tmp_path, system_gt):
    """
    the library report and `evtx_dump --recover-jsonl` must produce the
    same events and the same diagnostics for the same input.
    """
    offsets = sorted(system_gt)
    victim = offsets[4]
    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, victim + RECORD_SIZE_FIELD, 0xFFFFFFFF)
    path = write_tmp(tmp_path, "cli_consistency.evtx", bytes(data))

    report = recover(path)
    expected = [json.loads(line) for line in report.to_jsonl_lines()]

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.run(
        [sys.executable, "-m", "evtx_scripts.evtx_dump", "--recover-jsonl", path],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    actual = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert actual == expected

    # spot-check the required event fields.
    events = [obj for obj in actual if obj["type"] == "event"]
    assert events
    for event in events:
        for key in (
            "offset",
            "length",
            "record_num",
            "xml",
            "region",
            "chunk_offset",
            "chunk_header_checksum_ok",
            "chunk_data_checksum_ok",
        ):
            assert key in event
    rejected = [obj for obj in actual if obj["type"] == "rejected"]
    assert any(obj["offset"] == victim for obj in rejected)


def test_recover_requires_file_header(tmp_path):
    """without a locatable file header, recovery refuses to guess."""
    path = write_tmp(tmp_path, "not_evtx.bin", b"\x00" * 0x2000 + b"ElfChnk\x00")
    with evtx.Evtx(path) as log, pytest.raises(ParseException):
        log.recover_records()


def test_recover_records_requires_context():
    """recover_records, like records(), must be used in a with-statement."""
    log = evtx.Evtx(system_path())
    with pytest.raises(TypeError):
        log.recover_records()


def test_records_contract_unchanged_on_corrupt_file(tmp_path, system_gt):
    """
    records() keeps its existing contract on corrupt files: it walks
    declared lengths and quietly stops a chunk at the first invalid
    record. It must not raise, and must not gain recovery behavior.
    """
    offsets = sorted(system_gt)
    victim = offsets[4]
    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, victim + RECORD_SIZE_FIELD, 0xFFFFFFFF)
    path = write_tmp(tmp_path, "records_contract.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        walked = list(log.records())
    walked_offsets = {record.offset() for record in walked}
    assert victim not in walked_offsets
    # the records after the corrupt one in the same chunk are lost to
    # the classic walk (this is the gap recovery exists to fill).
    assert offsets[5] not in walked_offsets
    assert len(walked) < len(system_gt)


def test_evtx_dump_default_output_unchanged(tmp_path):
    """
    evtx_dump without --recover-jsonl keeps its exact output contract:
    the XML header, an <Events> wrapper, and record.xml() per record.
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    proc = subprocess.run(
        [sys.executable, "-m", "evtx_scripts.evtx_dump", system_path()],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr

    with evtx.Evtx(system_path()) as log:
        expected_lines = [e_views.XML_HEADER, "<Events>"]
        expected_lines.extend(record.xml() for record in log.records())
        expected_lines.append("</Events>")
    expected = "\n".join(expected_lines) + "\n"
    assert proc.stdout == expected
