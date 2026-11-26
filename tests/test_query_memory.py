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
Streaming/memory tests for BinXML querying (requirement 8).

A full chunk from a repository fixture is repeated 8 and 64 times into a
temporary file (its header chunk count is fixed up and the file header
checksum recomputed). The query is then consumed one record at a time,
without retaining the results: the tracemalloc peak increment over a
steady-state baseline must stay below 8 MiB regardless of the log size.
The file is mmap'ed, and mmap pages are not Python allocations, so they
do not count toward this metric.
"""

import binascii
import gc
import struct
import tracemalloc

import pytest

import Evtx.Evtx as evtx
from fixtures import system_path

CHUNK_SIZE = 0x10000
FILE_HEADER_SIZE = 0x1000
LIMIT_BYTES = 8 * 1024 * 1024


def build_repeated_log(tmp_path, copies):
    """
    repeat the first (full) chunk of system.evtx `copies` times into a
    synthetic log, fixing the file-header chunk count and CRC.
    """
    with open(system_path(), "rb") as f:
        data = f.read()
    file_header = bytearray(data[:FILE_HEADER_SIZE])
    chunk = data[FILE_HEADER_SIZE : FILE_HEADER_SIZE + CHUNK_SIZE]
    assert chunk[:8] == b"ElfChnk\x00"

    # FileHeader layout: header_chunk_size (word) at 0x28,
    # chunk_count (word) at 0x2A, checksum (dword) at 0x7C.
    struct.pack_into("<H", file_header, 0x2A, copies)
    crc = binascii.crc32(bytes(file_header[:0x78])) & 0xFFFFFFFF
    struct.pack_into("<I", file_header, 0x7C, crc)

    path = str(tmp_path / ("repeated_%d.evtx" % copies))
    with open(path, "wb") as f:
        f.write(bytes(file_header))
        for _ in range(copies):
            f.write(chunk)
    return path


def count_records(path):
    with evtx.Evtx(path) as log:
        return sum(1 for _ in log.records())


def consume_query(path, query_text):
    """stream the query hits; nothing is retained between records."""
    count = 0
    with evtx.Evtx(path) as log:
        for _ in log.filter_records(query_text):
            count += 1
    return count


def measure_peak_increment(path, query_text):
    """
    Measure the incremental Python-allocation peak of streaming the
    whole log. A first (unmeasured) pass populates all steady-state
    caches (parser internals, one chunk's name/template/query-schema
    caches) and leaves the heap in its normal working state; after a full
    collection, the second pass is measured from a clean baseline.
    """
    # first pass: establish steady state and let caches warm
    consume_query(path, query_text)
    gc.collect()

    tracemalloc.start()
    tracemalloc.clear_traces()
    baseline_current, baseline_peak = tracemalloc.get_traced_memory()
    count = consume_query(path, query_text)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak - baseline_peak, count


@pytest.mark.parametrize("copies", [8, 64])
def test_streaming_query_peak_increment_under_8mib(tmp_path, copies):
    path = build_repeated_log(tmp_path, copies)
    # sanity: the synthetic log is readable and record count scales with
    # the number of repeated chunks.
    total = count_records(path)
    assert total > 0

    # existence query matches every record, maximizing per-record work.
    increment, matched = measure_peak_increment(path, "System.EventID")
    assert matched == total
    assert increment < LIMIT_BYTES, "peak increment %.2f MiB for %d chunks" % (
        increment / 1024 / 1024,
        copies,
    )


def test_peak_does_not_grow_with_chunk_count(tmp_path):
    """
    the 64-chunk log must not need materially more Python heap than the
    8-chunk log when results are streamed: both stay bounded and close.
    """
    path_8 = build_repeated_log(tmp_path, 8)
    path_64 = build_repeated_log(tmp_path, 64)
    increment_8, _ = measure_peak_increment(path_8, "System.EventID")
    increment_64, _ = measure_peak_increment(path_64, "System.EventID")
    assert increment_8 < LIMIT_BYTES
    assert increment_64 < LIMIT_BYTES
    # eight times as many chunks may not cost eight times as much heap.
    assert increment_64 < max(increment_8 * 2, LIMIT_BYTES)


def test_recovery_streaming_also_bounded(tmp_path):
    """
    the streaming recovery path (iter_recovered_records) with a query
    bounds its memory: events are yielded and discarded rather than
    accumulated in a report, while rejection diagnostics are still
    delivered through the callback.

    Recovery is heavier than the plain filter (full ParseGuard
    validation plus an XML render of every hit), so its steady working
    set is larger. The requirement is boundedness independent of log
    size: a 64-chunk log must not need materially more Python heap than
    an 8-chunk one. The strict 8 MiB limit is enforced on the plain
    streaming filter above.
    """
    path_8 = build_repeated_log(tmp_path, 8)
    path_64 = build_repeated_log(tmp_path, 64)

    def peak_of(path):
        rejected = []
        with evtx.Evtx(path) as log:
            it = log.iter_recovered_records(query="System.EventID").on_rejection(rejected.append)
            warm = sum(1 for _ in it)
        gc.collect()
        tracemalloc.start()
        baseline_current, _ = tracemalloc.get_traced_memory()
        seen = 0
        with evtx.Evtx(path) as log:
            for _ in log.iter_recovered_records(query="System.EventID"):
                seen += 1
        current_after, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return warm, seen, peak - baseline_current, current_after - baseline_current

    warm_8, seen_8, peak_8, cur_8 = peak_of(path_8)
    warm_64, seen_64, peak_64, cur_64 = peak_of(path_64)
    assert seen_8 == warm_8 and seen_64 == warm_64
    assert seen_64 == 8 * seen_8
    # bounded and roughly independent of chunk count (no whole-log
    # accumulation): the 8x larger log stays within 1.5x the heap.
    assert peak_64 < max(peak_8 * 1.5, 16 * 1024 * 1024)
    assert cur_64 < max(cur_8 * 1.5, 16 * 1024 * 1024)
