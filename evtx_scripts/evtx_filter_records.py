#!/usr/bin/env python

import json
import os
import sys

from lxml import etree

from Evtx.Evtx import Evtx
from Evtx.Query import QuerySyntaxError, parse_query
from Evtx.Views import evtx_file_xml_view

# import xml.etree.cElementTree as etree


def to_lxml(record_xml):
    """
    @type record: Record
    """
    # lxml refuses an encoding declaration on a unicode string; encode
    # to bytes (the declared UTF-8) so the declaration is consistent.
    payload = ('<?xml version="1.0" encoding="utf-8" standalone="yes" ?>%s' % record_xml).encode("utf-8")
    return etree.fromstring(payload)


def xml_records(filename):
    """
    If the second return value is not None, then it is an
      Exception encountered during parsing.  The first return value
      will be the XML string.

    @type filename str
    @rtype: generator of (etree.Element or str), (None or Exception)
    """
    with Evtx(filename) as evtx:
        for xml, record in evtx_file_xml_view(evtx.get_file_header()):
            try:
                yield to_lxml(xml), None
            except etree.XMLSyntaxError as e:
                yield xml, e


def get_child(node, tag, ns="{http://schemas.microsoft.com/win/2004/08/events/event}"):
    """
    @type node: etree.Element
    @type tag: str
    @type ns: str
    """
    return node.find("%s%s" % (ns, tag))


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description=(
            "Print only entries from an EVTX file that match a query. "
            "Queries are evaluated directly on the BinXML fields, so non-matching "
            "records are never expanded to XML. Legacy usage with a positional EID "
            "is still supported and keeps its original (XML-based) behavior."
        )
    )
    parser.add_argument("evtx", type=str, help="Path to the Windows EVTX file")
    parser.add_argument(
        "eid",
        type=int,
        nargs="?",
        default=None,
        help="(legacy) The EID of records to print; equivalent to --query 'System.EventID = <eid>'.",
    )
    parser.add_argument(
        "--query",
        "-q",
        type=str,
        default=None,
        help=(
            "BinXML query expression, e.g. \"System.EventID = 4624 AND EventData.TargetUserName = 'alice'\". "
            "Supports field existence, =, !=, <, <=, >, >=, and AND/OR/NOT with parentheses. "
            "Fields: System.<Element> or EventData.<Data Name>; integers stay integers, "
            "strings must be quoted, NULL and other types compare only by existence."
        ),
    )
    parser.add_argument(
        "--recover",
        action="store_true",
        help="Use forensic recovery (scans record region and chunk slack, full validation) "
        "instead of the classic record walk. Rejection diagnostics go to stderr.",
    )
    parser.add_argument(
        "--jsonl",
        action="store_true",
        help="Print one JSON object per hit (offset, record_num, xml) instead of raw XML.",
    )
    parser.add_argument(
        "--show-offset",
        action="store_true",
        help="Prefix each hit's XML with an '# offset=0x...' comment for the source record offset.",
    )

    args = parser.parse_args()

    if args.eid is not None and args.query is not None:
        parser.error("pass either a positional EID or --query, not both")
    if args.eid is None and args.query is None:
        parser.error("a query is required: a positional EID or --query")

    legacy_eid = args.eid is not None
    if legacy_eid:
        query_text = "System.EventID = %d" % args.eid
    else:
        query_text = args.query

    if not legacy_eid or not args.recover:
        # the BinXML query path (also used for --recover below).
        try:
            query = parse_query(query_text)
        except QuerySyntaxError as exc:
            parser.error("invalid query: %s" % exc)

    def emit_xml(xml_text, offset, record_num):
        if args.jsonl:
            print(json.dumps({"offset": offset, "record_num": record_num, "xml": xml_text}))
        elif args.show_offset:
            print("# offset=%s record_num=%s" % (hex(offset), record_num))
            print(xml_text)
        else:
            print(xml_text)

    if args.recover:
        with Evtx(args.evtx) as log:
            report = log.recover_records(query=query)
        for rejected in report.rejected:
            print(
                "# rejected candidate at %s: %s" % (hex(rejected.offset), rejected.reason),
                file=sys.stderr,
            )
        for event in report:
            emit_xml(event.xml, event.offset, event.record_num)
        return

    if legacy_eid:
        # preserve the exact legacy XML/lxml-based output contract.
        for node, err in xml_records(args.evtx):
            if err is not None:
                continue
            system_node = get_child(node, "System")
            if args.eid == int(get_child(system_node, "EventID").text):
                print(etree.tostring(node, pretty_print=True))
        return

    with Evtx(args.evtx) as log:
        for record in log.filter_records(query):
            # XML is rendered only for records the query matched.
            emit_xml(record.xml(), record.offset(), record.record_num())


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        # downstream consumer (e.g. `| head`) closed the pipe; finish
        # quietly instead of dumping a traceback.
        try:
            sys.stdout.close()
        except Exception:
            pass
        os._exit(0)
