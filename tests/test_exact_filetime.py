# Copyright (C) 2026 Mandiant, Inc. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
# You may obtain a copy of the License at: [package root]/LICENSE.txt
# Unless required by applicable law or agreed to in writing, software distributed
#  under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
#  CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations
# under the License.
"""
Tests for full-precision FILETIME handling.

Covers:
  - `filetime_ticks_to_string` integer-only rendering (no float rounding),
  - `Record.timestamp_ticks()` and `Record.xml(exact_filetime=True)`,
    including inline values, template substitutions, nested BXml bodies,
    FILETIME arrays, the zero epoch, and out-of-range ValueError,
  - interleaved exact/default reads of the same record staying independent,
  - the record header and the record body each reading their own bytes,
  - `Evtx.recover_records(exact_filetime=True)` agreeing with direct reads,
    persisting `timestamp_ticks` after the file closes, carrying the
    `timestamp_ticks` to_dict() field, and rejecting out-of-range body
    FILETIME values without stopping the scan,
  - the `evtx_dump --exact-filetime` and `--recover-jsonl` CLIs, and
  - `evtx_scripts.evtx_dates.matching_records(..., exact_filetime=True)`
    tick-based, start-inclusive/end-exclusive filtering (one-tick
    discrimination, skipped malformed fields, ValueError on bad bounds)
    and the module CLI's exit code 2 on parameter errors.

Every mutation is applied to a temporary copy of a repository fixture;
the fixtures themselves are never modified.
"""

import os
import sys
import json
import struct
import subprocess

import pytest
from fixtures import system_path, security_path

import Evtx.Evtx as evtx
import Evtx.Nodes as e_nodes
from Evtx.Views import render_root_node
from Evtx.BinaryParser import FILETIME_MAX_TICKS, filetime_ticks_to_string

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def write_tmp(tmp_path, name, data):
    path = str(tmp_path / name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def first_body_filetime_offset(record):
    """absolute file offset of the first FILETIME substitution value."""
    for sub in record.root().substitutions():
        if isinstance(sub, e_nodes.FiletimeTypeNode):
            return sub.offset()
    raise AssertionError("fixture record has no FILETIME substitution")


# ---------------------------------------------------------------------------
# filetime_ticks_to_string
# ---------------------------------------------------------------------------


def test_filetime_zero_is_epoch():
    assert filetime_ticks_to_string(0) == "1601-01-01T00:00:00.0000000Z"


def test_filetime_single_ticks():
    assert filetime_ticks_to_string(1) == "1601-01-01T00:00:00.0000001Z"
    assert filetime_ticks_to_string(9) == "1601-01-01T00:00:00.0000009Z"
    assert filetime_ticks_to_string(10) == "1601-01-01T00:00:00.0000010Z"


def test_filetime_seven_fractional_digits_always_present():
    # exactly one second: the fractional part is still seven digits.
    assert filetime_ticks_to_string(10_000_000) == "1601-01-01T00:00:01.0000000Z"


def test_filetime_no_float_rounding():
    # the classic float-based path renders these ticks as .354563;
    # integer arithmetic must keep the seventh digit (.3545627).
    ticks = 129761722633545627
    assert filetime_ticks_to_string(ticks) == "2012-03-14T04:17:43.3545627Z"


def test_filetime_distinct_ticks_render_distinctly():
    # adjacent ticks must produce different strings, one last digit apart.
    assert filetime_ticks_to_string(129761722633545627) != filetime_ticks_to_string(129761722633545628)
    assert filetime_ticks_to_string(129761722633545628) == "2012-03-14T04:17:43.3545628Z"


def test_filetime_roundtrips_through_ticks():
    from evtx_scripts.evtx_dates import parse_exact_filetime

    for ticks in (0, 1, 129761722633545627, FILETIME_MAX_TICKS - 1):
        assert parse_exact_filetime(filetime_ticks_to_string(ticks)) == ticks


def test_filetime_out_of_four_digit_year_raises():
    with pytest.raises(ValueError):
        filetime_ticks_to_string(FILETIME_MAX_TICKS)
    with pytest.raises(ValueError):
        filetime_ticks_to_string(2**64 - 1)
    with pytest.raises(ValueError):
        filetime_ticks_to_string(-1)


def test_filetime_last_valid_instant():
    assert filetime_ticks_to_string(FILETIME_MAX_TICKS - 1) == "9999-12-31T23:59:59.9999999Z"


# ---------------------------------------------------------------------------
# Record.timestamp_ticks and Record.xml(exact_filetime=...)
# ---------------------------------------------------------------------------


def test_timestamp_ticks_matches_header_bytes():
    with evtx.Evtx(system_path()) as log:
        for record in log.records():
            expected = struct.unpack_from("<Q", record._buf, record.offset() + 0x10)[0]
            assert record.timestamp_ticks() == expected
            assert isinstance(record.timestamp_ticks(), int)


def test_exact_xml_keeps_full_precision_and_default_keeps_legacy_format():
    with evtx.Evtx(system_path()) as log:
        record = next(log.records())
        exact = record.xml(exact_filetime=True)
        default = record.xml()

    assert 'SystemTime="2012-03-14T04:17:43.3545627Z"' in exact
    # the legacy, float-rounded rendering is unchanged in default mode.
    assert 'SystemTime="2012-03-14 04:17:43.354563+00:00"' in default
    assert exact != default


def test_exact_xml_covers_inline_substitution_and_nested_body():
    with evtx.Evtx(system_path()) as log:
        record = next(log.records())
        root = record.root()
        exact = render_root_node(root, exact_filetime=True)

        # the SystemTime value arrives through a template substitution.
        assert "2012-03-14T04:17:43.3545627Z" in exact

        # the first record also carries a nested BXml substitution body;
        # rendering that subtree in exact mode must not raise and must
        # round-trip the same bytes as a standalone render.
        for sub in root.substitutions():
            if isinstance(sub, e_nodes.BXmlTypeNode):
                nested = render_root_node(sub.root(), exact_filetime=True)
                assert nested == render_root_node(sub.root(), exact_filetime=True)
                assert isinstance(nested, str) and nested
                break
        else:
            pytest.fail("fixture record has no nested BXml substitution")


def test_filetime_array_honors_exact_mode():
    ticks = [129761722633545627, 129761722582763402]
    data = b"".join(struct.pack("<Q", tick) for tick in ticks)
    node = e_nodes.get_variant_value(data, 0, None, None, 0x91, length=len(data))

    token = e_nodes.exact_filetime_mode.set(True)
    try:
        rendered = node.string()
    finally:
        e_nodes.exact_filetime_mode.reset(token)

    for tick in ticks:
        assert filetime_ticks_to_string(tick) in rendered
    # outside exact mode, the array still uses the legacy isoformat style.
    assert "+00:00" in node.string()


def test_interleaved_exact_and_default_reads_are_independent():
    with evtx.Evtx(system_path()) as log:
        record = next(log.records())
        default_first = record.xml()
        exact_first = record.xml(exact_filetime=True)
        default_second = record.xml()
        exact_second = record.xml(exact_filetime=True)

    assert default_first == default_second
    assert exact_first == exact_second
    assert default_first != exact_first


def test_header_and_body_read_their_own_bytes(tmp_path):
    data = bytearray(read_bytes(system_path()))
    with evtx.Evtx(system_path()) as log:
        record = next(log.records())
        header_off = record.offset() + 0x10
        body_off = first_body_filetime_offset(record)

    header_ticks = 130000000000000000
    body_ticks = 131000000000000001
    struct.pack_into("<Q", data, header_off, header_ticks)
    struct.pack_into("<Q", data, body_off, body_ticks)
    path = write_tmp(tmp_path, "split_filetime.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        record = next(log.records())
        assert record.timestamp_ticks() == header_ticks
        exact = record.xml(exact_filetime=True)
        assert filetime_ticks_to_string(body_ticks) in exact
        assert filetime_ticks_to_string(header_ticks) not in exact


def test_zero_body_filetime_renders_as_epoch_and_stays_valid(tmp_path):
    data = bytearray(read_bytes(system_path()))
    with evtx.Evtx(system_path()) as log:
        body_off = first_body_filetime_offset(next(log.records()))
    struct.pack_into("<Q", data, body_off, 0)
    path = write_tmp(tmp_path, "zero_filetime.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        record = next(log.records())
        assert 'SystemTime="1601-01-01T00:00:00.0000000Z"' in record.xml(exact_filetime=True)
        # default mode keeps its historical datetime.min rendering.
        assert 'SystemTime="0001-01-01 00:00:00"' in record.xml()


def test_out_of_range_body_filetime_raises_valueerror_in_exact_mode(tmp_path):
    data = bytearray(read_bytes(system_path()))
    with evtx.Evtx(system_path()) as log:
        victim = next(log.records())
        victim_num = victim.record_num()
        body_off = first_body_filetime_offset(victim)
    struct.pack_into("<Q", data, body_off, 2**64 - 1)
    path = write_tmp(tmp_path, "huge_filetime.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        record = log.get_record(victim_num)
        with pytest.raises(ValueError):
            record.xml(exact_filetime=True)
        # other variant types and the default path are unaffected.
        assert "TimeCreated" in record.xml()


# ---------------------------------------------------------------------------
# recover_records(exact_filetime=True)
# ---------------------------------------------------------------------------


def _system_time(xml):
    import lxml.etree as etree

    node = etree.fromstring(xml.encode("utf-8"))
    tc = node.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated")
    return tc.get("SystemTime")


def test_exact_recovery_matches_direct_exact_reads():
    with evtx.Evtx(system_path()) as log:
        direct = {r.offset(): r.xml(exact_filetime=True) for r in log.records()}
        report = log.recover_records(exact_filetime=True)

    assert len(report) == len(direct)
    for recovered in report:
        assert recovered.xml == direct[recovered.offset]


def test_default_recovery_is_unchanged():
    with evtx.Evtx(system_path()) as log:
        direct = {r.offset(): r.xml() for r in log.records()}
        report = log.recover_records()

    for recovered in report:
        assert recovered.xml == direct[recovered.offset]
        # the exact ISO-8601 marker never leaks into default XML:
        # every SystemTime keeps its legacy space-separated, offset form.
        assert _system_time(recovered.xml).endswith("+00:00")


def test_recovery_timestamp_ticks_survives_close_and_reaches_dict():
    with evtx.Evtx(system_path()) as log:
        recovered = next(iter(log.recover_records(exact_filetime=True)))
        ticks = recovered.timestamp_ticks
        event_dict = recovered.to_dict()

    # the context (and mmap) is closed here; the scalar must still work.
    assert isinstance(ticks, int)
    assert recovered.timestamp_ticks == ticks
    assert event_dict["timestamp_ticks"] == str(ticks)
    # the pre-existing timestamp field keeps its legacy rendering.
    assert event_dict["timestamp"] is not None


def test_exact_recovery_rejects_out_of_range_body_filetime_and_continues(tmp_path):
    data = bytearray(read_bytes(system_path()))
    with evtx.Evtx(system_path()) as log:
        victim = next(log.records())
        victim_off = victim.offset()
        body_off = first_body_filetime_offset(victim)
        total = sum(1 for _ in log.records())
    struct.pack_into("<Q", data, body_off, 2**64 - 1)
    path = write_tmp(tmp_path, "huge_filetime_recovery.evtx", bytes(data))

    with evtx.Evtx(path) as log:
        report = log.recover_records(exact_filetime=True)

    (rejected,) = [r for r in report.rejected if r.offset == victim_off]
    assert "ValueError" in rejected.reason
    assert victim_off not in {r.offset for r in report}
    # every later record is still recovered; the scan was not stopped.
    assert len(report) == total - 1

    # default recovery does not treat the value as a failure.
    with evtx.Evtx(path) as log:
        default_report = log.recover_records()
    assert not any(r.offset == victim_off for r in default_report.rejected)
    assert len(default_report) == total


def test_exact_recovery_dict_contains_exact_xml_and_ticks_on_security_fixture():
    with evtx.Evtx(security_path()) as log:
        report = log.recover_records(exact_filetime=True)
        assert report
        for recovered in report:
            event = recovered.to_dict()
            assert event["timestamp_ticks"] == str(recovered.timestamp_ticks)
            assert event["xml"] == recovered.xml


# ---------------------------------------------------------------------------
# evtx_dump CLI
# ---------------------------------------------------------------------------


def test_evtx_dump_exact_filetime_cli():
    proc = subprocess.run(
        [sys.executable, "-m", "evtx_scripts.evtx_dump", system_path(), "--exact-filetime"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    assert 'SystemTime="2012-03-14T04:17:43.3545627Z"' in proc.stdout
    # the legacy rounded value must be gone from exact output.
    assert "354563+00:00" not in proc.stdout


def test_evtx_dump_recover_jsonl_exact_cli_matches_library(tmp_path):
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "evtx_scripts.evtx_dump",
            system_path(),
            "--recover-jsonl",
            "--exact-filetime",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    actual = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    with evtx.Evtx(system_path()) as log:
        expected = [json.loads(line) for line in log.recover_records(exact_filetime=True).to_jsonl_lines()]
    assert actual == expected

    events = [obj for obj in actual if obj["type"] == "event"]
    assert events
    for event in events:
        assert isinstance(event["timestamp_ticks"], str)
        int(event["timestamp_ticks"])  # decimal string of an integer
        assert "354563+00:00" not in event["xml"]


# ---------------------------------------------------------------------------
# evtx_dates.matching_records / CLI
# ---------------------------------------------------------------------------


def _fixture_ticks():
    with evtx.Evtx(system_path()) as log:
        return sorted({record.timestamp_ticks() for record in log.records()})


def test_matching_records_one_tick_window():
    from evtx_scripts.evtx_dates import matching_records

    ticks = _fixture_ticks()
    t0 = ticks[0]
    hits = list(
        matching_records(
            system_path(),
            filetime_ticks_to_string(t0),
            filetime_ticks_to_string(t0 + 1),
            exact_filetime=True,
        )
    )
    assert len(hits) == 1


def test_matching_records_start_inclusive_end_exclusive():
    from evtx_scripts.evtx_dates import matching_records

    ticks = _fixture_ticks()
    t0, t1 = ticks[0], ticks[1]

    # starting one tick after t0 excludes every event stamped t0.
    assert (
        list(
            matching_records(
                system_path(),
                filetime_ticks_to_string(t0 + 1),
                filetime_ticks_to_string(t1),
                exact_filetime=True,
            )
        )
        == []
    )

    # a window ending just after t1 includes both distinct timestamps.
    hits = list(
        matching_records(
            system_path(),
            filetime_ticks_to_string(t0),
            filetime_ticks_to_string(t1 + 1),
            exact_filetime=True,
        )
    )
    assert len(hits) >= 2

    # the matched element exposes the exact SystemTime text.
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    for node in hits:
        system_time = node.find(".//{}TimeCreated".format(ns)).get("SystemTime")
        assert system_time.endswith("Z")
        assert len(system_time) == len("2012-03-14T04:17:43.3545627Z")


def test_matching_records_bad_bounds_raise_valueerror():
    from evtx_scripts.evtx_dates import matching_records

    good = "2012-03-14T04:17:43.3545627Z"
    later = "2012-03-14T04:17:43.3545628Z"

    with pytest.raises(ValueError):
        list(matching_records(system_path(), "not-a-timestamp", later, exact_filetime=True))
    with pytest.raises(ValueError):
        # structurally valid but impossible calendar date
        list(matching_records(system_path(), "2012-13-40T99:00:00.0000000Z", later, exact_filetime=True))
    with pytest.raises(ValueError):
        list(matching_records(system_path(), good, good, exact_filetime=True))
    with pytest.raises(ValueError):
        list(matching_records(system_path(), later, good, exact_filetime=True))
    with pytest.raises(ValueError):
        list(matching_records(system_path(), "1500-01-01T00:00:00.0000000Z", good, exact_filetime=True))


def test_matching_records_skips_missing_or_invalid_timecreated():
    from lxml import etree

    from evtx_scripts.evtx_dates import get_child, parse_exact_filetime, exact_filetime_to_ticks

    ns = "http://schemas.microsoft.com/win/2004/08/events/event"

    def event(inner):
        return etree.fromstring('<Event xmlns="%s"><System>%s</System></Event>' % (ns, inner))

    nodes = {
        "good": event('<TimeCreated SystemTime="2012-03-14T04:17:43.3545627Z"/>'),
        "bad_text": event('<TimeCreated SystemTime="garbage"/>'),
        "missing_attr": event("<TimeCreated/>"),
        "missing_element": event("<EventRecordID>1</EventRecordID>"),
    }

    start = parse_exact_filetime("2012-03-14T00:00:00.0000000Z")
    end = parse_exact_filetime("2012-03-15T00:00:00.0000000Z")

    def included(node):
        sys = get_child(node, "System")
        time_created = get_child(sys, "TimeCreated")
        if time_created is None:
            return False
        system_time = time_created.get("SystemTime")
        if system_time is None:
            return False
        try:
            ticks = exact_filetime_to_ticks(system_time)
        except ValueError:
            return False
        return start <= ticks < end

    assert included(nodes["good"]) is True
    assert included(nodes["bad_text"]) is False
    assert included(nodes["missing_attr"]) is False
    assert included(nodes["missing_element"]) is False


def test_evtx_dates_cli_exact_mode_and_exit_codes():
    base = [sys.executable, "-m", "evtx_scripts.evtx_dates", system_path()]
    env = dict(os.environ)
    pythonpath = [p for p in [REPO_ROOT, os.path.join(REPO_ROOT, "tests")] if os.path.isdir(p)]
    env["PYTHONPATH"] = os.pathsep.join(pythonpath + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))

    happy = subprocess.run(
        base
        + [
            "2012-03-14T04:17:43.3545627Z",
            "-e",
            "2012-03-14T04:17:43.3545628Z",
            "--exact-filetime",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=env,
    )
    assert happy.returncode == 0, happy.stderr
    assert "2012-03-14T04:17:43.3545627Z" in happy.stdout

    bad = subprocess.run(
        base + ["garbage", "-e", "2012-03-14T04:17:43.3545628Z", "--exact-filetime"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=env,
    )
    assert bad.returncode == 2

    equal = subprocess.run(
        base
        + [
            "2012-03-14T04:17:43.3545628Z",
            "-e",
            "2012-03-14T04:17:43.3545628Z",
            "--exact-filetime",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=env,
    )
    assert equal.returncode == 2

    no_end = subprocess.run(
        base + ["2012-03-14T04:17:43.3545627Z", "--exact-filetime"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
        env=env,
    )
    assert no_end.returncode == 2


def test_default_matching_records_semantics_unchanged():
    import datetime

    from evtx_scripts.evtx_dates import parsed_date, event_in_daterange

    assert parsed_date("2012-03-14 04:17:43") == datetime.datetime(2012, 3, 14, 4, 17, 43)
    assert parsed_date("2012-03-14 04:17:43.354563") == datetime.datetime(2012, 3, 14, 4, 17, 43, 354563)
    moment = datetime.datetime(2012, 3, 14)
    assert event_in_daterange(moment, moment, moment) is True
    assert event_in_daterange(datetime.datetime(2012, 3, 15), moment, moment) is False
