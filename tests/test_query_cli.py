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
End-to-end CLI tests for the BinXML query options.
"""

import json
import os
import struct
import subprocess
import sys

import Evtx.Evtx as evtx
from fixtures import security_path, system_path

from test_recovery import read_bytes, write_tmp, RECORD_SIZE_FIELD

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args):
    proc = subprocess.run(
        [sys.executable, "-m", "evtx_scripts.evtx_filter_records", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    return proc


def eids_in_file(path):
    import re

    eids = set()
    with evtx.Evtx(path) as log:
        for record in log.records():
            match = re.search(r"<EventID[^>]*>(\d+)</EventID>", record.xml())
            eids.add(int(match.group(1)))
    return sorted(eids)


def eid_in_xml_line(line):
    import re

    match = re.search(r"<EventID[^>]*>(\d+)</EventID>", line)
    return int(match.group(1)) if match else None


def test_legacy_eid_still_works():
    """the old positional EID invocation keeps working."""
    target = eids_in_file(system_path())[0]
    proc = run(system_path(), str(target))
    assert proc.returncode == 0, proc.stderr
    # legacy output is lxml pretty-printed XML and every emitted record
    # really has the target EID
    assert "<Event" in proc.stdout
    emitted = {eid_in_xml_line(line) for line in proc.stdout.splitlines() if eid_in_xml_line(line) is not None}
    assert emitted == {target}


def test_query_option_filters():
    target = eids_in_file(system_path())[0]
    proc = run(system_path(), "--query", "System.EventID = %d" % target)
    assert proc.returncode == 0, proc.stderr
    expected_count = 0
    with evtx.Evtx(system_path()) as log:
        for record in log.records():
            import re

            if int(re.search(r"<EventID[^>]*>(\d+)</EventID>", record.xml()).group(1)) == target:
                expected_count += 1
    # one raw XML document per hit
    assert proc.stdout.count("<Event ") == expected_count


def test_query_jsonl_carries_offset_and_xml_for_same_record():
    """requirement 4: hit offset and XML describe the same raw record."""
    target = eids_in_file(system_path())[0]
    proc = run(system_path(), "--query", "System.EventID = %d" % target, "--jsonl")
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert lines
    with evtx.Evtx(system_path()) as log:
        by_offset = {record.offset(): record.xml() for record in log.records()}
    for obj in lines:
        assert set(obj) == {"offset", "record_num", "xml"}
        assert obj["xml"] == by_offset[obj["offset"]]


def test_show_offset_option():
    target = eids_in_file(system_path())[0]
    proc = run(system_path(), "-q", "System.EventID = %d" % target, "--show-offset")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("# offset=")


def test_invalid_query_is_argparse_error():
    proc = run(system_path(), "--query", "Bogus.EventID = 1")
    assert proc.returncode != 0
    assert "invalid query" in proc.stderr


def test_eid_and_query_are_mutually_exclusive():
    proc = run(system_path(), "1", "--query", "System.EventID = 1")
    assert proc.returncode != 0


def test_recover_mode_on_corrupt_file(tmp_path, system_gt=None):
    """
    recovery mode + query still finds records behind a corrupt length,
    and prints rejection diagnostics on stderr.
    """
    from test_recovery import ground_truth

    gt = ground_truth(system_path())
    victim = sorted(gt)[4]
    data = bytearray(read_bytes(system_path()))
    struct.pack_into("<I", data, victim + RECORD_SIZE_FIELD, 0xFFFFFFFF)
    path = write_tmp(tmp_path, "cli_recover.evtx", bytes(data))

    proc = run(path, "--recover", "--query", "System.EventID", "--jsonl")
    assert proc.returncode == 0, proc.stderr
    events = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(events) == len(gt) - 1
    # rejection diagnostic preserved (requirement 6)
    assert "rejected candidate" in proc.stderr
    assert hex(victim) in proc.stderr


def test_evtx_dump_query_filter():
    target = eids_in_file(system_path())[0]
    proc = subprocess.run(
        [sys.executable, "-m", "evtx_scripts.evtx_dump", "--query", "System.EventID = %d" % target, system_path()],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith('<?xml version="1.1"')
    assert "<Events>" in proc.stdout
    emitted = {eid_in_xml_line(line) for line in proc.stdout.splitlines() if eid_in_xml_line(line) is not None}
    assert emitted == {target}


def test_evtx_dump_recover_jsonl_with_query(tmp_path):
    target = eids_in_file(system_path())[0]
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "evtx_scripts.evtx_dump",
            "--recover-jsonl",
            "--query",
            "System.EventID = %d" % target,
            system_path(),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    objs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    events = [obj for obj in objs if obj["type"] == "event"]
    assert events
    # all event lines match the query; chunk/file/rejected lines remain
    for event in events:
        import re

        assert int(re.search(r"<EventID[^>]*>(\d+)</EventID>", event["xml"]).group(1)) == target
    assert any(obj["type"] == "file" for obj in objs)
    assert any(obj["type"] == "chunk" for obj in objs)


def test_security_event_data_query():
    proc = run(security_path(), "--query", "EventData.SubjectUserName", "--jsonl")
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert lines  # security.evtx has events carrying this field
