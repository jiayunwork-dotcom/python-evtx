python-evtx
===========

Introduction
------------

python-evtx is a pure Python parser for recent Windows Event Log files (those with the file extension ".evtx").  The module provides programmatic access to the File and Chunk headers, record templates, and event entries.  For example, you can use python-evtx to review the event logs of Windows 7 systems from a Mac or Linux workstation. The structure definitions and parsing strategies were heavily inspired by the work of Andreas Schuster and his Perl implementation "Parse-Evtx".

Background
----------
With the release of Windows Vista, Microsoft introduced an updated event log file format.  The format used in Windows XP was a circular buffer of record structures that each contained a list of strings.  A viewer resolved templates hosted in system library files and inserted the strings into appropriate positions.  The newer event log format is proprietary binary XML.  Unpacking chunks from an event log file from Windows 7 results in a complete XML document with a variable schema.  The changes helped Microsoft tune the file format to real-world uses of event logs, such as long running logs with hundreds of megabytes of data, and system independent template resolution.

Related Work
------------
Andreas Schuster released the first public description of the .evtx file format in 2007.  He is the author of the thorough document "Introducing the Microsoft Vista event log file format" that describes the motivation and details of the format.  Mr. Schuster also maintains the Perl implementation of a parser called "Parse-Evtx".  I referred to the source code of this library extensively during the development of python-evtx.

Joachim Metz also released a cross-platform, LGPL licensed C++ based parser in 2011.  His document "Windows XML Event Log (EVTX): Analysis of EVTX" provides a detailed description of the structures and context of newer event log files.

Dependencies
------------
python-evtx is a pure Python 3 module, so it works equally well across platforms like Windows, macOS, and Linux. 

python-evtx operates on event log files from Windows operating systems newer than Windows Vista.  These files typically have the file extension .evtx.  Version 5.09 of the `file` utility identifies such a file as "MS Vista Windows Event Log".  To manual confirm the file type, look for the ASCII string "ElfFile" in the first seven bytes:

    willi/evtx  » xxd -l 32 Security.evtx 
    0000000: 456c 6646 696c 6500 0000 0000 0000 0000  ElfFile.........
    0000010: d300 0000 0000 0000 375e 0000 0000 0000  ........7^......


Examples
--------
Provided with the parsing module `Evtx` are four scripts that mimic the tools distributed with Parse-Evtx.  `evtx_info.py` prints metadata about the event log and verifies the checksums of each chunk.  `evtx_templates.py` builds and prints the templates used throughout the event log. `evtx_dump.py` parses the event log and transforms the binary XML into a human readable ASCII XML format. Finally, `evtx_dump_json.py` parses event logs, similar to `evtx_dump.py` and transforms the binary XML into JSON with the added capability to output the JSON array to a file. 

Note the length of the `evtx_dump.py` script: its only 20 lines.  Now, review the contents and notice the complete implementation of the logic:

    print(e_views.XML_HEADER)
    print('<Events>')
    for record in log.records:
        print(record.xml())
    print('</Events>')  

Working with python-evtx is really easy!

Forensic recovery
-----------------
When a log file is damaged, `log.records()` stops a chunk at the first inconsistent record and never looks into chunk slack space. `log.recover_records()` instead scans every locatable chunk for record signatures and fully validates each candidate, recovering intact records that follow corrupt ones as well as complete records in chunk slack:

    with evtx.Evtx("corrupt.evtx") as log:
        report = log.recover_records()
        for event in report:
            print(event.offset, event.record_num, event.xml)
        for rejected in report.rejected:
            print(rejected.offset, rejected.reason)

The same report is available on the command line as newline-delimited JSON via `evtx_dump --recover-jsonl`. See [docs/forensic_recovery.md](docs/forensic_recovery.md) for the supported corruption types, the validation rules, and the report format.

Full-precision FILETIME values
-------------------------------
EVTX FILETIME values count 100-nanosecond intervals since 1601-01-01 UTC, so they carry up to seven fractional digits. The default rendering converts through a float-based `datetime` and rounds the last digit away; exact mode keeps every digit and renders FILETIME values as `YYYY-MM-DDTHH:MM:SS.fffffffZ` using integer arithmetic:

    with evtx.Evtx("Security.evtx") as log:
        for record in log.records():
            print(record.timestamp_ticks())          # raw unsigned header ticks
            print(record.xml(exact_filetime=True))   # full-precision body FILETIME values

`record.timestamp_ticks()` reads the record header's own bytes; `record.xml(exact_filetime=True)` renders the body's own FILETIME values (inline values, template substitutions, and nested BXml bodies alike). A zero tick count renders as the epoch `1601-01-01T00:00:00.0000000Z`; ticks outside the four-digit year range raise `ValueError`. Exact and default renders of the same record never interfere with one another, even across threads.

The same flag works for forensic recovery — `log.recover_records(exact_filetime=True)` yields exact XML, and each recovered event exposes an integer `timestamp_ticks` that stays readable after the file is closed and a same-named decimal-string field in `to_dict()`. A body FILETIME outside the representable range fails that candidate (reported as a parse failure) without stopping the rest of the scan:

    evtx_dump Security.evtx --exact-filetime
    evtx_dump Security.evtx --recover-jsonl --exact-filetime

To query events back at the original precision, use `evtx_scripts.evtx_dates.matching_records(FILE, start, end, exact_filetime=True)`, which compares the `System/TimeCreated` `SystemTime` on raw ticks: the start is inclusive, the end is exclusive, and events one tick apart are distinguished. Boundaries are `YYYY-MM-DDTHH:MM:SS.fffffffZ` UTC strings; malformed boundaries or an end not later than the start raise `ValueError` (the CLI exits with status 2):

    python -m evtx_scripts.evtx_dates Security.evtx \
        2012-03-14T04:17:43.3545627Z -e 2012-03-14T04:17:43.3545628Z \
        --exact-filetime

See [docs/exact_filetime.md](docs/exact_filetime.md) for the full contract. Without `--exact-filetime`/`exact_filetime=True`, all outputs keep their original behavior.


Installation
------------
Updates to python-evtx are pushed to PyPi, so you can install the module using `pip`.  For example:

    pip install python-evtx

The source code for python-evtx is hosted at Github, and you may download, fork, and review it from this repository (http://www.github.com/williballenthin/python-evtx).  Please report issues or feature requests through Github's bug tracker associated with the project.

Development
-----------
For formatting, use isort:
    
    isort --length-sort --profile black --line-length=120 Evtx/ scripts/ tests/

and black:

    black --line-length=120 Evtx/ scripts/ tests/

For linting, use ruff:

    ruff check Evtx/ scripts/ tests/

Or use [just](https://github.com/casey/just) to run the linters:

    just lint

License
-------
python-evtx is licensed under the Apache License, Version 2.0.  This means it is freely available for use and modification in a personal and professional capacity.  

