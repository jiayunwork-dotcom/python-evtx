#!/usr/bin/env python

import re
import datetime

from lxml import etree

from Evtx.Evtx import Evtx
from Evtx.Views import evtx_file_xml_view

# Windows FILETIME epoch and the number of 100-nanosecond ticks per second.
_FILETIME_EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
_TICKS_PER_SECOND = 10_000_000
# strptime's %f accepts at most six fractional digits, while exact
# FILETIME strings always carry seven (one per 100-nanosecond tick),
# so the format is validated and split with an explicit regex.
_EXACT_FILETIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{7})Z$")
_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def get_child(node, tag, ns=_EVENT_NS):
    return node.find("%s%s" % (ns, tag))


def to_lxml(record_xml):
    return etree.fromstring(('<?xml version="1.0" encoding="utf-8" standalone="yes" ?>%s' % record_xml).encode("utf-8"))


def xml_records(filename, exact_filetime=False):
    with Evtx(filename) as evtx:
        for xml, record in evtx_file_xml_view(evtx.get_file_header(), exact_filetime=exact_filetime):
            try:
                yield to_lxml(xml), None
            except etree.XMLSyntaxError as e:
                yield xml, e


def parsed_date(dstr):
    ts = None
    try:
        ts = datetime.datetime.strptime(dstr, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        ts = datetime.datetime.strptime(dstr, "%Y-%m-%d %H:%M:%S.%f")
    return ts


def parse_exact_filetime(dstr):
    """
    Parse an exact-mode boundary string,
      `YYYY-MM-DDTHH:MM:SS.fffffffZ` (UTC, seven fractional digits), into
      unsigned FILETIME ticks (100-nanosecond intervals since
      1601-01-01 UTC).

    Raises:
      ValueError: if the string is not a valid exact FILETIME string.
    """
    if not isinstance(dstr, str):
        raise ValueError("exact filetime boundary must be a string, got {!r}".format(dstr))
    match = _EXACT_FILETIME_RE.match(dstr)
    if match is None:
        raise ValueError("invalid exact FILETIME string {!r}; expected YYYY-MM-DDTHH:MM:SS.fffffffZ".format(dstr))
    year, month, day, hour, minute, second, fraction = match.groups()
    try:
        when = datetime.datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=datetime.timezone.utc
        )
    except ValueError as exc:
        raise ValueError("invalid exact FILETIME string {!r}: {}".format(dstr, exc))
    delta = when - _FILETIME_EPOCH
    if delta.days < 0:
        raise ValueError("exact FILETIME string {!r} is before the 1601-01-01 epoch".format(dstr))
    return (delta.days * 86400 + delta.seconds) * _TICKS_PER_SECOND + int(fraction)


def exact_filetime_to_ticks(dstr):
    """
    Convert a SystemTime string rendered in exact mode
      (YYYY-MM-DDTHH:MM:SS.fffffffZ) to FILETIME ticks.

    Raises:
      ValueError: if the text is not a valid exact FILETIME string.
    """
    return parse_exact_filetime(dstr)


def event_in_daterange(d, start, end):
    is_in_range = True
    if d < start:
        is_in_range = False
    if d > end:
        is_in_range = False
    return is_in_range


def matching_records(evtfile, sdatetime, edatetime, exact_filetime=False):
    """
    Yield the lxml elements of the events whose System/TimeCreated
      SystemTime falls in the requested range.

    In exact mode (`exact_filetime=True`) the EVTX is rendered with
      full-precision FILETIME values and the boundaries are given as
      `YYYY-MM-DDTHH:MM:SS.fffffffZ` UTC strings. Comparison works on the
      raw 100-nanosecond ticks, so the range is start-inclusive and
      end-exclusive and events one tick apart are distinguished. Events
      whose TimeCreated element or SystemTime text is missing, or whose
      SystemTime text is not a valid exact FILETIME, are skipped.

    In default mode the behavior is unchanged: boundaries are naive
      datetimes parsed by `parsed_date`, and both ends are inclusive.

    Raises:
      ValueError: in exact mode, if a boundary is malformed or if the
        end is not strictly later than the start.
    """
    if exact_filetime:
        start_ticks = parse_exact_filetime(sdatetime)
        end_ticks = parse_exact_filetime(edatetime)
        if end_ticks <= start_ticks:
            raise ValueError("end date/time must be later than the start date/time")

    for node, err in xml_records(evtfile, exact_filetime=exact_filetime):
        if err is not None:
            continue
        if exact_filetime:
            sys = get_child(node, "System")
            if sys is None:
                continue
            time_created = get_child(sys, "TimeCreated")
            if time_created is None:
                continue
            system_time = time_created.get("SystemTime")
            if system_time is None:
                continue
            try:
                ticks = exact_filetime_to_ticks(system_time)
            except ValueError:
                # malformed SystemTime text: skip rather than crash.
                continue
            if start_ticks <= ticks < end_ticks:
                yield node
        else:
            sys = get_child(node, "System")
            t = parsed_date(get_child(sys, "TimeCreated").get("SystemTime"))
            if event_in_daterange(t, sdatetime, edatetime):
                yield node


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Filter EVTX events by their System/TimeCreated SystemTime.")
    parser.add_argument("evtfile", type=str)
    parser.add_argument(
        "start",
        help="Start date/time. Default: YYYY-mm-dd HH:MM:SS(.f); "
        "with --exact-filetime: YYYY-MM-DDTHH:MM:SS.fffffffZ (UTC).",
    )
    parser.add_argument(
        "-e",
        dest="end",
        help="End date/time (same format as start). Default: now; "
        "with --exact-filetime there is no default and the end is exclusive.",
        default=None,
    )
    parser.add_argument(
        "--exact-filetime",
        action="store_true",
        help="Use full 100-nanosecond FILETIME precision: boundaries are "
        "YYYY-MM-DDTHH:MM:SS.fffffffZ UTC strings, the start is inclusive and "
        "the end is exclusive.",
    )
    args = parser.parse_args()

    try:
        if args.exact_filetime:
            if args.end is None:
                raise ValueError("--exact-filetime requires an end date/time (-e)")
            # validate the boundaries eagerly: matching_records is a
            # generator, so its checks would otherwise fire during
            # iteration and bypass the exit-code handling below.
            start_ticks = parse_exact_filetime(args.start)
            end_ticks = parse_exact_filetime(args.end)
            if end_ticks <= start_ticks:
                raise ValueError("end date/time must be later than the start date/time")
            matches = matching_records(args.evtfile, args.start, args.end, exact_filetime=True)
        else:
            start = parsed_date(args.start)
            end = parsed_date(args.end) if args.end is not None else datetime.datetime.now()
            matches = matching_records(args.evtfile, start, end)
    except ValueError as exc:
        parser.exit(2, "error: {}\n".format(exc))

    for record in matches:
        print(etree.tostring(record, pretty_print=True).decode("utf-8"))


if __name__ == "__main__":
    main()
