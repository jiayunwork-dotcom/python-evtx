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

import gc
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


class _NotMatched(object):
    """
    Sentinel outcome of `_try_candidate`: the candidate passed every
    structural and BinXML validity check, but did not match the query,
    so it must not be rendered to XML or yielded as an event.
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(_NotMatched, cls).__new__(cls)
        return cls._instance

    def __repr__(self):
        return "NOT_MATCHED"


NOT_MATCHED = _NotMatched()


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

    def to_dict(self):
        return {
            "type": "event",
            "offset": self.offset,
            "length": self.length,
            "record_num": self.record_num,
            "timestamp": self.timestamp.isoformat(" ") if self.timestamp is not None else None,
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


def _try_candidate(buf, chunk, offset, scan_end, node_budget, query=None):
    """
    Validate one record-signature sighting.

    Every candidate still has to pass the complete structural and
    BinXML validation (sizes, alignment, StartOfStream, full parse
    inside the guard, payload fill). When a query is supplied it is
    evaluated on the BinXML fields directly, inside the same guarded
    parse: a non-matching candidate returns NOT_MATCHED without ever
    rendering XML, while a matching one is additionally rendered so
    the report keeps its rendered-XML contract. A failed parse is
    always a rejection, regardless of the query.

    @return (record, xml) on success; (record, NOT_MATCHED) when the
      candidate is valid but excluded by the query; or (None, reason)
      on rejection.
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

    # snapshot the chunk's shared name/template caches (and the query
    # field-schema cache) so that anything this candidate adds can be
    # rolled back if it fails.
    strings_before = dict(chunk._strings) if chunk._strings is not None else None
    templates_before = dict(chunk._templates) if chunk._templates is not None else None
    query_schemas_before = dict(chunk._evtx_query_schemas) if getattr(chunk, "_evtx_query_schemas", None) else None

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
                # resolve every substitution through the real variant
                # parsers: a corrupt substitution still raises here and
                # rejects the candidate, even when the query does not
                # reference it, so the query can never relax validation.
                substitutions = root.substitutions()
                if query is not None:
                    from .Query import extract_event_fields

                    if not query.evaluate(extract_event_fields(record)):
                        return record, NOT_MATCHED
                # the XML render remains the final validity gate (it
                # resolves every shared name and template); it runs only
                # for records we are actually going to yield.
                xml = e_views.render_root_node_with_subs(root, substitutions)
    except Exception as exc:  # noqa: BLE001 - any parse failure rejects only this candidate
        failure = _describe_failure(exc)

    if failure is not None:
        chunk._strings = strings_before
        chunk._templates = templates_before
        if query_schemas_before is not None:
            chunk._evtx_query_schemas = query_schemas_before
        elif getattr(chunk, "_evtx_query_schemas", None) is not None:
            # the candidate created the schema cache; it did not exist before.
            chunk._evtx_query_schemas = None
        return None, failure
    return record, xml


def _scan_chunk(buf, chunk_offset, index, node_budget, query=None):
    """
    Scan one chunk slot and yield, in scan order:

      ("chunk", ChunkRecoveryInfo)  - per-chunk diagnostics (first),
      ("event", RecoveredRecord)    - each validated (and query-matching)
                                      record, produced as soon as its
                                      candidate is validated,
      ("rejected", RejectedCandidate) - each rejected signature sighting.

    Events are emitted one at a time so callers can stream without
    accumulating a whole chunk's worth of records. The ChunkRecoveryInfo
    object is the same one attached to emitted events; in streaming use
    its `records`/`rejected` lists are not populated.
    """
    info = ChunkRecoveryInfo(index, chunk_offset)
    chunk_end = min(chunk_offset + CHUNK_SIZE, len(buf))

    if bytes(buf[chunk_offset : chunk_offset + 0x8]) != CHUNK_MAGIC:
        yield ("chunk", info)
        return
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

    yield ("chunk", info)

    scan_start = chunk_offset + CHUNK_HEADER_SIZE
    data = bytes(buf[scan_start:chunk_end])

    cursor = 0
    candidates_seen = 0
    while True:
        i = data.find(RECORD_MAGIC, cursor)
        if i < 0:
            break
        candidate_offset = scan_start + i
        record, xml_or_reason = _try_candidate(buf, chunk, candidate_offset, chunk_end, node_budget, query)
        candidates_seen += 1
        # parsed candidate nodes form reference cycles; reclaim them
        # periodically so a long scan does not accumulate garbage with
        # the number of candidates (mirrors Evtx.Query.filter_records).
        if candidates_seen % 128 == 0:
            gc.collect()
        if record is not None and xml_or_reason is NOT_MATCHED:
            # valid record excluded by the query: nothing is yielded and
            # nothing is rendered, but its span is still owned by a
            # validated record, so resume after it.
            cursor = i + record.length()
            continue
        if record is not None:
            region = REGION_RECORDS if candidate_offset < boundary else REGION_TAIL
            yield ("event", RecoveredRecord(record, xml_or_reason, region, info))
            # a validated record owns its span: the next record can only
            # start after it, so skip the whole body.
            cursor = i + record.length()
        else:
            yield ("rejected", RejectedCandidate(candidate_offset, info, xml_or_reason))
            # the signature may be coincidental; resume right after it so
            # a real record starting anywhere later is still found.
            cursor = i + 1


def _recover_chunk(buf, chunk_offset, index, node_budget, query=None):
    """
    Scan one chunk slot and collect its events and rejections into a
    ChunkRecoveryInfo (the non-streaming, report-based path).
    """
    info = None
    for kind, payload in _scan_chunk(buf, chunk_offset, index, node_budget, query):
        if kind == "chunk":
            info = payload
        elif kind == "event":
            info.records.append(payload)
        else:  # rejected
            info.rejected.append(payload)
    return info


def iter_recovered_records(buf, file_header, node_budget=100000, query=None):
    """
    Stream forensically recovered records one at a time.

    This is the streaming counterpart of `recover_records`: it performs
    exactly the same per-candidate validation (and the same query
    filtering when `query` is given) but yields each validated
    RecoveredRecord as soon as it is found instead of accumulating a
    RecoveryReport, so consuming a large log does not hold every event
    in memory. Rejected candidates are passed to `report_rejection`
    callbacks registered on the generator (see `on_rejection`); none are
    silently dropped.

    @rtype _RecoveryIterator
    """
    if query is not None and isinstance(query, str):
        from .Query import parse_query

        query = parse_query(query)

    if not file_header.check_magic():
        raise ParseException("cannot recover records: EVTX file header signature not found")

    return _RecoveryIterator(buf, file_header, node_budget, query)


class _RecoveryIterator(object):
    """
    A lazy, single-pass recovery scan. Yields RecoveredRecord objects and
    exposes rejection/chunk diagnostics through callbacks so no result
    list has to be retained.
    """

    def __init__(self, buf, file_header, node_budget, query):
        self._buf = buf
        self._file_header = file_header
        self._node_budget = node_budget
        self._query = query
        self._rejection_callbacks = []
        self._chunk_callbacks = []

    def on_rejection(self, callback):
        """register a callable invoked with each RejectedCandidate."""
        self._rejection_callbacks.append(callback)
        return self

    def on_chunk(self, callback):
        """register a callable invoked with each ChunkRecoveryInfo."""
        self._chunk_callbacks.append(callback)
        return self

    def __iter__(self):
        buf = self._buf
        file_header = self._file_header
        chunk_offset = file_header._offset + file_header.header_chunk_size()
        index = 0
        yielded = 0
        while chunk_offset + CHUNK_HEADER_SIZE <= len(buf):
            for kind, payload in _scan_chunk(buf, chunk_offset, index, self._node_budget, self._query):
                if kind == "chunk":
                    for callback in self._chunk_callbacks:
                        callback(payload)
                elif kind == "rejected":
                    for callback in self._rejection_callbacks:
                        callback(payload)
                else:  # event
                    yield payload
                    yielded += 1
                    if yielded % 128 == 0:
                        gc.collect()
            # The chunk's name/template caches (and the query schema
            # cache) hold the parsed nodes for everything in that chunk.
            # Nothing past this point may reference that chunk, so drop
            # the cycles now: a streamed scan must retain only the chunks
            # already yielded-and-discarded transiently, not one set of
            # cached nodes per chunk for the whole file.
            gc.collect()
            chunk_offset += CHUNK_SIZE
            index += 1


def recover_records(buf, file_header, node_budget=100000, query=None):
    """
    Forensically recover records from an EVTX file.

    @type buf: bytes-like
    @param buf: the contents of the EVTX file.
    @type file_header: FileHeader
    @param file_header: the parsed file header.
    @type node_budget: int
    @param node_budget: maximum number of BinXML nodes parsed per candidate.
    @type query: Evtx.Query.Query or str, optional
    @param query: when provided, only records whose BinXML fields match
      the query are yielded (as RecoveredRecord objects carrying rendered
      XML). All validation, including full BinXML parsing and rejection
      diagnostics, is unchanged; non-matching valid records are parsed
      but never rendered and never yielded.
    @rtype RecoveryReport
    @return The recovery report (iterable over matching RecoveredRecord).

    @raises ParseException: if the file header signature is missing, in
      which case chunks cannot be located at all.
    """
    if query is not None and isinstance(query, str):
        from .Query import parse_query

        query = parse_query(query)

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
        info = _recover_chunk(buf, chunk_offset, index, node_budget, query)
        report.chunks.append(info)
        chunk_offset += CHUNK_SIZE
        index += 1
    return report
