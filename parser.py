#!/usr/bin/env python3
"""Parse Sysmon Event ID 1 (Process Creation) XML and emit key fields as JSON.

Usage:
    python3 parser.py <path-to-sysmon-xml> [--image X] [--user Y]
        [--integrity LEVEL] [--commandline TEXT ...] [--format json|jsonl|csv]

Output formats (--format, default json):
    json  - pretty-printed. Without filters, a single JSON object for one event
            or a JSON array for many; with any filter, always a JSON array.
    jsonl - one compact JSON object per line (streaming / line-oriented tools).
    csv   - CSV with a header row and a fixed column order.

See CLAUDE.md for the field spec.
"""
import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET

# Rendered Sysmon XML declares the Windows Event schema as its default
# namespace, so ElementTree reports every tag as "{<NS>}Tag" rather than a
# bare "Tag". We keep the URI here and build the "{NS}Tag" lookup keys where
# needed. Some tools export events with the namespace stripped, so the lookup
# helpers below fall back to bare tag names too.
NS = "http://schemas.microsoft.com/win/2004/08/events/event"

# The Sysmon-specific fields live under <EventData> as repeated
# <Data Name="...">value</Data> elements, keyed by the Name attribute rather
# than by position or tag. This is the subset from CLAUDE.md we extract; the
# output uses these same names as JSON keys. EventID and Computer are handled
# separately because they live under <System>, not <EventData>.
EVENTDATA_FIELDS = [
    "UtcTime",
    "Image",
    "CommandLine",
    "User",
    "IntegrityLevel",
    "ParentImage",
    "ParentCommandLine",
    "Hashes",
]

# Valid Windows/Sysmon integrity levels, used to constrain the --integrity
# filter choices. Ordered high-to-low privilege for readability.
INTEGRITY_LEVELS = ["System", "High", "Medium", "Low"]

# Full output key order, matching what parse_event() produces: the two
# <System> fields lead, then the <EventData> fields. Used as the CSV header /
# column order so it stays in lockstep with the JSON key order.
FIELDNAMES = ["EventID", "Computer"] + EVENTDATA_FIELDS


def _find(elem, tag):
    """Find a direct child by tag, tolerant of the namespace being present or not.

    Tries the namespaced form ("{NS}Tag") first, since that is what standard
    rendered Sysmon XML uses, then falls back to the bare tag for exports that
    have had the namespace stripped. Returns the Element, or None if neither
    form matches.
    """
    child = elem.find(f"{{{NS}}}{tag}")
    if child is None:
        child = elem.find(tag)
    return child


def _findall(elem, tag):
    """Like _find, but return every matching direct child as a list.

    Only falls back to the bare tag when the namespaced search finds nothing,
    so we never mix namespaced and bare matches in a single result.
    """
    children = elem.findall(f"{{{NS}}}{tag}")
    if not children:
        children = elem.findall(tag)
    return children


def _findtext(elem, tag):
    """Return the text content of a direct child by tag, or None if absent.

    Guards against both a missing element and an empty (self-closing) one.
    """
    child = _find(elem, tag)
    return child.text if child is not None else None


def parse_event(event):
    """Extract the CLAUDE.md field set from a single <Event> element.

    Returns a flat dict whose keys are always the full field set (EventID and
    Computer, followed by the EVENTDATA_FIELDS). Any field not present in the
    event comes back as None so downstream consumers see a stable schema
    regardless of which fields a given event happened to include.
    """
    # EventID and Computer come from <System>; seed them first so they lead
    # the output in a predictable, readable order.
    result = {"EventID": None, "Computer": None}

    system = _find(event, "System")
    if system is not None:
        result["EventID"] = _findtext(system, "EventID")
        result["Computer"] = _findtext(system, "Computer")

    # Pre-populate the EventData fields with None so the key set is stable
    # even when an event omits some of them (see docstring).
    for name in EVENTDATA_FIELDS:
        result[name] = None

    # Walk the <Data> children once and pick out the ones we care about,
    # matching on the Name attribute. Unknown Data names are ignored.
    event_data = _find(event, "EventData")
    if event_data is not None:
        for data in _findall(event_data, "Data"):
            name = data.get("Name")
            if name in EVENTDATA_FIELDS:
                result[name] = data.text

    return result


def parse_events(path):
    """Parse a Sysmon XML file into a list of event dicts (always a list).

    Handles two shapes: a file whose root is a single <Event>, and a file whose
    root wraps many <Event> elements (e.g. a batch export under <Events>). This
    is the workhorse used for filtering, which always needs a uniform list.
    """
    tree = ET.parse(path)
    root = tree.getroot()

    # root.tag is "{NS}Event" when namespaced; strip the "{...}" prefix so we
    # can compare against the bare local name either way.
    tag = root.tag.split("}")[-1]
    if tag == "Event":
        events = [root]
    else:
        events = _findall(root, "Event")

    return [parse_event(e) for e in events]


def parse_file(path):
    """Parse a Sysmon XML file into one dict, or a list of dicts.

    Thin convenience wrapper over parse_events: a lone event is returned as a
    bare dict, multiple events as a list, so callers can tell the two cases
    apart. Used for the no-filter output path.
    """
    events = parse_events(path)
    return events[0] if len(events) == 1 else events


def event_matches(event, image=None, user=None, integrity=None, commandline=None):
    """Return True if an event dict satisfies every supplied filter (AND).

    A filter argument left as None is ignored. Image is a case-insensitive
    substring test; User and IntegrityLevel are exact matches. `commandline` is
    a list of substrings matched OR-wise (the event passes if CommandLine
    contains ANY of them, case-insensitive) — while the different filter types
    are still AND-combined. The `(event.get(...) or "")` guards keep the
    substring tests safe when a field is absent (None).
    """
    if image is not None and image.lower() not in (event.get("Image") or "").lower():
        return False
    if user is not None and event.get("User") != user:
        return False
    if integrity is not None and event.get("IntegrityLevel") != integrity:
        return False
    if commandline is not None:
        cmd = (event.get("CommandLine") or "").lower()
        if not any(term.lower() in cmd for term in commandline):
            return False
    return True


def filter_events(events, image=None, user=None, integrity=None, commandline=None):
    """Return the subset of events matching all supplied filters."""
    return [e for e in events
            if event_matches(e, image, user, integrity, commandline)]


def compute_stats(events):
    """Summarize a list of event dicts into a small stats object.

    # This stats feature is for quick triage to understand what's in a file
    # before deep analysis.

    Returns total count, the distinct Images and Users (count + sorted values),
    and a breakdown of events per IntegrityLevel. None/absent field values are
    dropped from the unique lists; a missing IntegrityLevel is bucketed under
    "(none)" so it still shows up in the breakdown rather than vanishing.
    """
    images = sorted({e["Image"] for e in events if e.get("Image")})
    users = sorted({e["User"] for e in events if e.get("User")})

    by_integrity = {}
    for e in events:
        level = e.get("IntegrityLevel") or "(none)"
        by_integrity[level] = by_integrity.get(level, 0) + 1

    return {
        "total_events": len(events),
        "unique_images": {"count": len(images), "values": images},
        "unique_users": {"count": len(users), "values": users},
        "events_by_integrity_level": dict(sorted(by_integrity.items())),
    }


def main(argv):
    # argparse handles usage, --help, and validation of --integrity choices,
    # replacing the old manual argument-count check.
    parser = argparse.ArgumentParser(
        description="Parse Sysmon Event ID 1 XML and emit key fields as JSON.")
    parser.add_argument("path", help="path to a Sysmon XML file")
    parser.add_argument("--image",
                        help="filter: Image contains this substring (case-insensitive)")
    parser.add_argument("--user", help="filter: exact User match")
    parser.add_argument("--integrity", choices=INTEGRITY_LEVELS,
                        help="filter: exact IntegrityLevel match")
    parser.add_argument("--commandline", action="append", metavar="TEXT",
                        help="filter: CommandLine contains this substring "
                             "(case-insensitive). Repeat to match ANY of several "
                             "terms. Use the = form for values starting with '-', "
                             "e.g. --commandline=-enc")
    parser.add_argument("--format", choices=["json", "jsonl", "csv"],
                        default="json",
                        help="output format: json (default, pretty array/object), "
                             "jsonl (one JSON object per line), or csv (with header)")
    parser.add_argument("--stats", action="store_true",
                        help="instead of events, print summary statistics "
                             "(total, unique images/users, integrity breakdown) "
                             "as JSON; honors any filters. Ignores --format.")
    args = parser.parse_args(argv[1:])

    # Always parse to a list so filtering has a uniform input.
    # Distinguish the two common failure modes for a clear diagnostic:
    # malformed XML (ParseError) vs. an unreadable/missing file (OSError).
    try:
        events = parse_events(args.path)
    except ET.ParseError as exc:
        print(f"error: failed to parse XML: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    # Apply filters if any were supplied. `selected` is always a list; the
    # json format below re-applies the object-for-one special case.
    filtering = any(x is not None
                    for x in (args.image, args.user, args.integrity, args.commandline))
    if filtering:
        selected = filter_events(events, args.image, args.user, args.integrity,
                                 args.commandline)
    else:
        selected = events

    # --stats short-circuits event output: emit the triage summary and stop.
    # It reflects the filtered set, so `--user X --stats` summarizes just X's
    # events. Always JSON (the shape is a single object, not per-event rows).
    if args.stats:
        print(json.dumps(compute_stats(selected), indent=2))
        return 0

    if args.format == "jsonl":
        # One compact JSON object per line — friendly for streaming and for
        # line-oriented tools (grep, jq -c, etc.).
        for event in selected:
            print(json.dumps(event))
    elif args.format == "csv":
        # Fixed column order (FIELDNAMES) so the header is stable across runs.
        # DictWriter renders None as an empty cell and quotes values containing
        # commas/quotes/newlines (e.g. CommandLine). newline handling is left to
        # print()/stdout; we pass lineterminator="\n" to avoid stray blank rows.
        writer = csv.DictWriter(sys.stdout, fieldnames=FIELDNAMES,
                                lineterminator="\n")
        writer.writeheader()
        writer.writerows(selected)
    else:
        # json: when any filter is supplied, always emit an array (even for 0 or
        # 1 match) so scripted consumers get a predictable shape. With no filter,
        # preserve the original object-for-one / array-for-many behavior.
        # Pretty-print so the JSON is readable when piped to a terminal or file.
        if filtering:
            result = selected
        else:
            result = selected[0] if len(selected) == 1 else selected
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
