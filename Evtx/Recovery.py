#!/usr/bin/python
#    This file is part of python-evtx.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
"""
Forensic record recovery for EVTX files.

The classic `Evtx.records()` walk trusts each record's length field to
find the next record, so one corrupt length hides every later record in
that chunk. This module takes the opposite approach: it scans each
locatable chunk (the declared record region *and* the slack tail beyond
`next_record_offset`) for the record signature, then makes every
candidate prove itself before it is yielded:

  - the record starts with the 0x00002A2A signature,
  - the declared size is sane and the record fits in its chunk,
  - the trailing size field matches the leading one,
  - the BinXML stream starts with a StartOfStream token, parses
    completely (through the real node/template/name parsers), and
    fills the record payload up to the small alignment padding real
    records carry before the trailing size field,
  - the record renders to XML through the standard view.

While a candidate is parsed, a ParseGuard (see BinaryParser.py) keeps
all BinXML nodes inside the owning 65536-byte chunk, detects template
reference cycles, and caps the amount of work a single corrupt
candidate can cause. Shared name/template cache entries added to the
chunk while a candidate is parsed are rolled back if that candidate
fails, so a failed parse cannot influence later candidates.
"""

from __future__ import absolute_import

import json
import struct
import logging

from . import Views as e_views
from .Evtx import Record, ChunkHeader, InvalidRecordException
from .BinaryParser import ParseGuard, ParseException, parsing_guard

logger = logging.getLogger(__name__)

CHUNK_SIZE = 0x10000
CHUNK_HEADER_SIZE = 0x200
CHUNK_MAGIC = b"ElfChnk\x00"

RECORD_MAGIC = b"\x2a\x2a\x00\x00"
RECORD_HEADER_SIZE = 0x18
RECORD_TRAILER_SIZE = 0x4
MIN_RECORD_SIZE = RECORD_HEADER_SIZE + RECORD_TRAILER_SIZE

# region classifiers for recovered records
REGION_RECORDS = "records"
REGION_TAIL = "tail"


class RecoveredRecord(object):
    """
    A record that was recovered and fully validated.

    The scalar facts (offset, length, record number, timestamp, XML) are
      captured eagerly, so they remain usable after the Evtx context is
      closed. The underlying `record` is a lazy view over the mapped
      file, like the records yielded by `Evtx.records()`: use it while
      the context is still open.

    Attributes:
      record (Record): the parsed record (bound to the original file),
      xml (str): the rendered XML document,
      region (str): REGION_RECORDS if the record starts below the owning
        chunk's next_record_offset, REGION_TAIL otherwise,
      chunk (ChunkRecoveryInfo): diagnostics of the owning chunk.
    """

    def __init__(self, record, xml, region, chunk):
        self.record = record
        self.xml = xml
        self.region = region
        self.chunk = chunk
        self._offset = record.offset()
        self._length = record.length()
        self._record_num = record.record_num()
        self._timestamp = record.timestamp()
        # capture the raw header ticks eagerly as an int: it is a plain
        # scalar read from the record's own bytes, so it stays readable
        # after the Evtx context (and the mmap) is closed.
        self._timestamp_ticks = record.timestamp_ticks()

    @property
    def offset(self):
        """absolute file offset of the record."""
        return self._offset

    @property
    def length(self):
        return self._length

    @property
    def record_num(self):
        return self._record_num

    @property
    def timestamp(self):
        return self._timestamp

    @property
    def timestamp_ticks(self):
        """raw record-header FILETIME, in 100-nanosecond ticks."""
        return self._timestamp_ticks

    def to_dict(self):
        return {
            "type": "event",
            "offset": self.offset,
            "length": self.length,
            "record_num": self.record_num,
            "timestamp": self.timestamp.isoformat(" ") if self.timestamp is not None else None,
            "timestamp_ticks": str(self.timestamp_ticks),
            "region": self.region,
            "chunk_offset": self.chunk.offset,
            "chunk_header_checksum_ok": self.chunk.header_checksum_ok,
            "chunk_data_checksum_ok": self.chunk.data_checksum_ok,
            "xml": self.xml,
        }

    def __repr__(self):
        return "RecoveredRecord(offset={:#x}, length={:#x}, record_num={}, region={})".format(
            self.offset, self.length, self.record_num, self.region
        )


class RejectedCandidate(object):
    """
    A record-signature sighting that failed validation.

    Attributes:
      offset (int): absolute file offset of the candidate,
      chunk (ChunkRecoveryInfo): diagnostics of the owning chunk,
      reason (str): why the candidate was rejected.
    """

    def __init__(self, offset, chunk, reason):
        self.offset = offset
        self.chunk = chunk
        self.reason = reason

    def to_dict(self):
        return {
            "type": "rejected",
            "offset": self.offset,
            "chunk_offset": self.chunk.offset,
            "reason": self.reason,
        }

    def __repr__(self):
        return "RejectedCandidate(offset={:#x}, reason={!r})".format(self.offset, self.reason)


class ChunkRecoveryInfo(object):
    """
    Diagnostics for one 65536-byte chunk slot of the file.

    Attributes:
      index (int): chunk slot number, counted from the file header,
      offset (int): absolute file offset of the chunk,
      magic_ok (bool): whether the chunk signature was found,
      header_checksum_ok (bool or None): stored vs computed header CRC,
      data_checksum_ok (bool or None): stored vs computed record-region CRC,
      next_record_offset (int or None): declared end of the record region,
      records (list of RecoveredRecord): events recovered from this chunk,
      rejected (list of RejectedCandidate): candidates rejected in this chunk.
    """

    def __init__(self, index, offset):
        self.index = index
        self.offset = offset
        self.magic_ok = False
        self.header_checksum_ok = None
        self.data_checksum_ok = None
        self.next_record_offset = None
        self.records = []
        self.rejected = []

    def to_dict(self):
        return {
            "type": "chunk",
            "index": self.index,
            "offset": self.offset,
            "magic_ok": self.magic_ok,
            "header_checksum_ok": self.header_checksum_ok,
            "data_checksum_ok": self.data_checksum_ok,
            "next_record_offset": self.next_record_offset,
            "recovered_count": len(self.records),
            "rejected_count": len(self.rejected),
        }


class RecoveryReport(object):
    """
    The result of a forensic recovery pass over an EVTX file.

    Iterating the report yields the recovered events (RecoveredRecord),
    in file order. Rejected candidates and per-chunk diagnostics are
    kept separately.
    """

    def __init__(self):
        self.file_header_ok = None
        self.chunks = []

    @property
    def records(self):
        """all recovered events, in file order."""
        return [record for chunk in self.chunks for record in chunk.records]

    @property
    def rejected(self):
        """all rejected candidates, in file order."""
        return [rejected for chunk in self.chunks for rejected in chunk.rejected]

    def __iter__(self):
        return iter(self.records)

    def __len__(self):
        return len(self.records)

    def to_jsonl_lines(self):
        """
        Render the report as newline-delimited JSON: one file line, then
          per chunk a chunk line, its event lines, and its rejected lines.
        """
        yield json.dumps({"type": "file", "file_header_ok": self.file_header_ok}, sort_keys=True)
        for chunk in self.chunks:
            yield json.dumps(chunk.to_dict(), sort_keys=True)
            for record in chunk.records:
                yield json.dumps(record.to_dict(), sort_keys=True)
            for rejected in chunk.rejected:
                yield json.dumps(rejected.to_dict(), sort_keys=True)


def _describe_failure(exc):
    """
    Map an exception raised while parsing a candidate to a stable,
      human-readable rejection reason.
    """
    if isinstance(exc, KeyError):
        key = exc.args[0] if exc.args else None
        if isinstance(key, int):
            return "shared name or template not found at chunk-relative offset {:#x}".format(key)
        return "shared name or template not found: {!r}".format(key)
    if isinstance(exc, UnicodeDecodeError):
        return "invalid string data: {}".format(exc)
    if isinstance(exc, RecursionError):
        return "nesting too deep (possible reference cycle)"
    return "{}: {}".format(type(exc).__name__, exc)


def _try_candidate(buf, chunk, offset, scan_end, node_budget, exact_filetime=False):
    """
    Validate one record-signature sighting.

    @return (record, xml) on success, or (None, reason) on rejection.
    """
    if offset + MIN_RECORD_SIZE > scan_end:
        return None, "truncated record header"
    (size,) = struct.unpack_from("<I", buf, offset + 0x4)
    if size < MIN_RECORD_SIZE:
        return None, "record size {:#x} too small".format(size)
    if size > CHUNK_SIZE:
        return None, "record size {:#x} too large".format(size)
    if size % 8 != 0:
        return None, "record size {:#x} is not 8-byte aligned".format(size)
    if offset + size > scan_end:
        return None, "record of {:#x} bytes extends beyond its chunk or the file end".format(size)
    (size2,) = struct.unpack_from("<I", buf, offset + size - 0x4)
    if size2 != size:
        return None, "record size mismatch: start {:#x} != end {:#x}".format(size, size2)
    if struct.unpack_from("<B", buf, offset + RECORD_HEADER_SIZE)[0] & 0x0F != 0x0F:
        return None, "BinXML does not start with a StartOfStream token"

    try:
        record = Record(buf, offset, chunk)
    except InvalidRecordException as exc:
        return None, "invalid record structure: {}".format(exc)

    # snapshot the chunk's shared name/template caches so that anything
    # this candidate adds can be rolled back if it fails.
    strings_before = dict(chunk._strings) if chunk._strings is not None else None
    templates_before = dict(chunk._templates) if chunk._templates is not None else None

    xml = None
    failure = None
    guard = ParseGuard(chunk._offset, chunk_size=CHUNK_SIZE, node_budget=node_budget)
    try:
        with parsing_guard(guard):
            root = record.root()
            root_length = root.length()
            payload_length = size - RECORD_HEADER_SIZE - RECORD_TRAILER_SIZE
            # the BinXML stream must fill the record payload, leaving only
            # alignment padding before the trailing size field. Real
            # records carry 1-8 bytes of (often non-zero, stale) padding
            # here; accept 0-8 so the check never rejects a sound record.
            if not (0 <= payload_length - root_length <= 8):
                failure = "BinXML length {:#x} leaves {:#x} trailing bytes in record payload {:#x}".format(
                    root_length, payload_length - root_length, payload_length
                )
            else:
                # in exact mode an out-of-range body FILETIME raises
                # ValueError, which rejects only this candidate; the
                # scan continues with the next one.
                xml = e_views.render_root_node(root, exact_filetime=exact_filetime)
    except Exception as exc:  # noqa: BLE001 - any parse failure rejects only this candidate
        failure = _describe_failure(exc)

    if failure is not None:
        chunk._strings = strings_before
        chunk._templates = templates_before
        return None, failure
    return record, xml


def _recover_chunk(buf, chunk_offset, index, node_budget, exact_filetime=False):
    """
    Scan one chunk slot for recoverable records.
    """
    info = ChunkRecoveryInfo(index, chunk_offset)
    chunk_end = min(chunk_offset + CHUNK_SIZE, len(buf))

    if bytes(buf[chunk_offset : chunk_offset + 0x8]) != CHUNK_MAGIC:
        return info
    info.magic_ok = True

    chunk = ChunkHeader(buf, chunk_offset)
    try:
        info.header_checksum_ok = chunk.calculate_header_checksum() == chunk.header_checksum()
    except Exception:  # noqa: BLE001 - a corrupt header must not stop the scan
        info.header_checksum_ok = False
    try:
        info.data_checksum_ok = chunk.calculate_data_checksum() == chunk.data_checksum()
    except Exception:  # noqa: BLE001 - a corrupt header must not stop the scan
        info.data_checksum_ok = False
    try:
        info.next_record_offset = chunk.next_record_offset()
    except Exception:  # noqa: BLE001 - a corrupt header must not stop the scan
        info.next_record_offset = None

    # the boundary between the declared record region and the slack tail,
    # clamped to the chunk so a corrupt next_record_offset cannot
    # misclassify every record.
    if info.next_record_offset is None:
        boundary = chunk_offset + CHUNK_SIZE
    else:
        boundary = chunk_offset + min(max(info.next_record_offset, CHUNK_HEADER_SIZE), CHUNK_SIZE)

    scan_start = chunk_offset + CHUNK_HEADER_SIZE
    data = bytes(buf[scan_start:chunk_end])

    cursor = 0
    while True:
        i = data.find(RECORD_MAGIC, cursor)
        if i < 0:
            break
        candidate_offset = scan_start + i
        record, xml_or_reason = _try_candidate(
            buf, chunk, candidate_offset, chunk_end, node_budget, exact_filetime=exact_filetime
        )
        if record is not None:
            region = REGION_RECORDS if candidate_offset < boundary else REGION_TAIL
            info.records.append(RecoveredRecord(record, xml_or_reason, region, info))
            # a validated record owns its span: the next record can only
            # start after it, so skip the whole body.
            cursor = i + record.length()
        else:
            info.rejected.append(RejectedCandidate(candidate_offset, info, xml_or_reason))
            # the signature may be coincidental; resume right after it so
            # a real record starting anywhere later is still found.
            cursor = i + 1
    return info


def recover_records(buf, file_header, node_budget=100000, exact_filetime=False):
    """
    Forensically recover records from an EVTX file.

    @type buf: bytes-like
    @param buf: the contents of the EVTX file.
    @type file_header: FileHeader
    @param file_header: the parsed file header.
    @type node_budget: int
    @param node_budget: maximum number of BinXML nodes parsed per candidate.
    @type exact_filetime: bool
    @param exact_filetime: when True, render each recovered record's XML
      with full-precision FILETIME values; a body FILETIME outside the
      four-digit year range fails that candidate (reported as a rejected
      candidate) without stopping the rest of the scan.

    @rtype RecoveryReport
    @return The recovery report (iterable over RecoveredRecord).

    @raises ParseException: if the file header signature is missing, in
      which case chunks cannot be located at all.
    """
    if not file_header.check_magic():
        raise ParseException("cannot recover records: EVTX file header signature not found")

    report = RecoveryReport()
    try:
        report.file_header_ok = file_header.verify()
    except Exception:  # noqa: BLE001 - a corrupt header must not stop the scan
        report.file_header_ok = False

    chunk_offset = file_header._offset + file_header.header_chunk_size()
    index = 0
    while chunk_offset + CHUNK_HEADER_SIZE <= len(buf):
        info = _recover_chunk(buf, chunk_offset, index, node_budget, exact_filetime=exact_filetime)
        report.chunks.append(info)
        chunk_offset += CHUNK_SIZE
        index += 1
    return report
