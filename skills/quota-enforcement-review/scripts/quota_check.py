#!/usr/bin/env python3
"""Check an owner-produced usage export against its quota limits, offline.

Reads one JSON file that the owner exports from their own systems. It never connects to a database, an API or a
payment provider, and writes nothing.

Input:
  {"limits": [{"tenant": "t1", "metric": "api_calls", "limit": 1000, "window": "hour"}],
   "usage":  [{"id": "u1", "tenant": "t1", "metric": "api_calls", "units": 3, "at": "2026-12-15T10:05:00Z"}]}
  window is hour, day or month. Usage is bucketed by UTC hour, day or month per tenant and metric, and every
  limit row is checked on its own. A usage id that appears more than once is QTA-DUP (double metering). A repeat
  for the same tenant and metric is not summed again; under another tenant or metric it is still summed there.

Checks:
  QTA-OVER          HIGH    units in one window bucket exceed the limit
  QTA-NONPOSITIVE   MEDIUM  units is zero, negative or not an integer, or units or a limit is out of range
                            (10^18 or more either way); such units are not summed and such a limit is not compared
  QTA-DUP           HIGH    a usage id appears more than once, under any tenant or metric (double metering)
  QTA-NO-LIMIT      MEDIUM  usage for a tenant and metric that has no limit
  QTA-BAD-TIME      MEDIUM  a time that is missing, unparsable or has no time zone

Usage:
  python quota_check.py export.json [--json]
  python quota_check.py --self-test
Exit 0: no findings. Exit 1: findings. Exit 2: bad input (a missing path, a folder, an empty file, bytes that are
not UTF-8, invalid or too deeply nested JSON, a repeated JSON key, JSON that is not the shape above, or an export
with no limits and no usage), printed as one line on stderr.
Values from the export are printed with control and line-separator characters escaped, so they cannot add a line.
"""
import argparse
import io
import json
import os
import sys
from datetime import datetime, timezone

WINDOWS = {"hour": "%Y-%m-%dT%HZ", "day": "%Y-%m-%d", "month": "%Y-%m"}
SEVERITY = {"QTA-OVER": "HIGH", "QTA-DUP": "HIGH", "QTA-NONPOSITIVE": "MEDIUM", "QTA-NO-LIMIT": "MEDIUM",
            "QTA-BAD-TIME": "MEDIUM"}
RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
BOUND = 10**18  # beyond any real quota; keeps every sum short enough to print
# Everything str.splitlines() breaks on, and other controls: C0, DEL, C1, and the line and paragraph separators.
CONTROL = {c: f"\\x{c:02x}" for c in (*range(32), *range(127, 160))} | {0x2028: "\\u2028", 0x2029: "\\u2029"}


class OutOfRange:
    """Stands in for a JSON integer of more than 18 digits, which is never turned into an int."""
    def __repr__(self):
        return "<integer of more than 18 digits>"


OUT_OF_RANGE = OutOfRange()


def read_int(text):
    return int(text) if len(text.lstrip("-")) <= 18 else OUT_OF_RANGE


def is_int(value):
    return type(value) is int  # bool is an int subclass; True is not an amount


def out_of_range(value):
    return value is OUT_OF_RANGE or (is_int(value) and abs(value) >= BOUND)


def parse_time(value):
    """Return an aware UTC datetime, or None for a missing, unparsable or zone-less time."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"  # Python 3.10's fromisoformat does not read a trailing Z
    try:
        moment = datetime.fromisoformat(text)
        return moment.astimezone(timezone.utc) if moment.tzinfo else None
    except (ValueError, OverflowError):
        return None


def validate(export):
    """Raise ValueError naming the first part of the export that is not the expected shape."""
    if not isinstance(export, dict) or not isinstance(export.get("limits"), list) \
            or not isinstance(export.get("usage"), list):
        raise ValueError('expected a JSON object with "limits" and "usage" lists')
    for i, row in enumerate(export["limits"]):
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("tenant", "metric")):
            raise ValueError(f"limits[{i}]: needs string tenant and metric")
        if not out_of_range(row.get("limit")) and (not is_int(row.get("limit")) or row["limit"] < 0):
            raise ValueError(f"limits[{i}]: limit must be a non-negative integer")
        if not isinstance(row.get("window"), str) or row["window"] not in WINDOWS:
            raise ValueError(f"limits[{i}]: window must be hour, day or month")
    for i, row in enumerate(export["usage"]):
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("id", "tenant", "metric")):
            raise ValueError(f"usage[{i}]: needs string id, tenant and metric")
    if not export["limits"] and not export["usage"]:
        raise ValueError("the export holds no limits or usage records, so nothing was checked")


def audit(export):
    """Validate the export and return its findings, highest severity first."""
    validate(export)
    findings = []

    def add(check, record, message):
        findings.append({"severity": SEVERITY[check], "check": check, "record": record.translate(CONTROL),
                         "message": message.translate(CONTROL)})

    limited = {(row["tenant"], row["metric"]) for row in export["limits"]}
    ids, events, counted, unlimited = set(), set(), {}, {}
    for row in export["usage"]:
        rid, pair, units = row["id"], (row["tenant"], row["metric"]), row.get("units")
        moment = parse_time(row.get("at"))
        if rid in ids:
            add("QTA-DUP", rid, "usage id appears more than once (double metering)")
        if (pair, rid) in events:  # the same event again: not summed twice
            continue
        ids.add(rid)
        events.add((pair, rid))
        if out_of_range(units):
            add("QTA-NONPOSITIVE", rid, "units out of range (10^18 or more either way); not summed")
        elif not is_int(units):
            add("QTA-NONPOSITIVE", rid, f"units {units!r} is not an integer")
        elif units <= 0:
            add("QTA-NONPOSITIVE", rid, f"units {units} is not positive")
        if moment is None:
            add("QTA-BAD-TIME", rid, f"time {row.get('at')!r} is missing, unparsable or has no time zone")
        if pair not in limited:
            unlimited.setdefault(pair, []).append(rid)
        elif is_int(units) and 0 < units < BOUND and moment is not None:
            counted.setdefault(pair, []).append((units, moment))
    for (tenant, metric), ids in unlimited.items():
        add("QTA-NO-LIMIT", f"{tenant}/{metric}", f"{len(ids)} usage event(s) and no limit, first {ids[0]}")
    for tenant, metric, limit, window in dict.fromkeys(
            (r["tenant"], r["metric"], r["limit"], r["window"]) for r in export["limits"]):
        if out_of_range(limit):
            add("QTA-NONPOSITIVE", f"{tenant}/{metric}",
                f"{window} limit out of range (10^18 or more either way); this window is not checked")
            continue
        buckets = {}
        for units, moment in counted.get((tenant, metric), []):
            key = moment.strftime(WINDOWS[window])
            buckets[key] = buckets.get(key, 0) + units
        for key, total in buckets.items():
            if total > limit:
                add("QTA-OVER", f"{tenant}/{metric}@{key}", f"{total} units in the {window} window, limit {limit}")
    return sorted(findings, key=lambda f: RANK[f["severity"]])


def counts(findings):
    tally = {"total": len(findings), "critical": 0, "high": 0, "medium": 0}
    for finding in findings:
        tally[finding["severity"].lower()] += 1
    return tally


def _unique_keys(pairs):
    """json object_pairs_hook: a repeated key is an error, never last-one-wins (it would hide the first value)."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def load_export(path):
    """Read and parse the export. Raises ValueError (one-line message) for any bad input."""
    if os.path.isdir(path):
        raise ValueError(f"{path}: is a folder, not a file")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        raise ValueError(f"{path}: not UTF-8 text") from None
    except OSError as err:
        raise ValueError(f"{path}: cannot read ({err.strerror or 'not a file'})") from None
    if not text.strip():
        raise ValueError(f"{path}: empty file")
    try:
        # A long integer becomes OUT_OF_RANGE, never an int.
        return json.loads(text, parse_int=read_int, object_pairs_hook=_unique_keys)
    except (ValueError, RecursionError) as err:  # deep nesting raises RecursionError, not ValueError
        raise ValueError(f"{path}: invalid JSON ({err})") from None


def self_test():
    """Built-in passing and failing cases, in memory; prints one summary line."""
    limit = {"tenant": "t", "metric": "m", "limit": 10, "window": "hour"}

    def found(usage, limits=(limit,)):
        return sorted({f["check"] for f in audit({"limits": list(limits), "usage": usage})})

    def ev(rid, units: object = 5, at: object = "2099-01-01T10:00:00Z", tenant="t"):
        return {"id": rid, "tenant": tenant, "metric": "m", "units": units, "at": at}

    def rejects(export):
        try:
            audit(export)
        except ValueError:
            return True
        return False

    cases = [
        ("a clean export has no findings", found([ev("a"), ev("b")]) == []),
        ("usage over the limit in one UTC hour", found([ev("a", 6), ev("b", 5, "2099-01-01T11:30:00+01:00")])
         == ["QTA-OVER"]),
        ("the same usage in two UTC hours is clean", found([ev("a", 6), ev("b", 5, "2099-01-01T11:00:00Z")]) == []),
        ("zero, negative, float and bool units", found([ev("a", 0), ev("b", -1), ev("c", 1.5), ev("d", True)])
         == ["QTA-NONPOSITIVE"]),
        ("a repeated id is double metering, counted once", found([ev("a", 6), ev("a", 6)]) == ["QTA-DUP"]),
        ("the same id for another tenant is a repeat",
         found([ev("a", 6), ev("a", 6, tenant="u")], [limit, {**limit, "tenant": "u"}]) == ["QTA-DUP"]),
        ("the same id for another metric is a repeat, and is summed there",
         found([ev("a", 6), {**ev("a", 6), "metric": "n"}, {**ev("b", 5), "metric": "n"}],
               [limit, {**limit, "metric": "n"}]) == ["QTA-DUP", "QTA-OVER"]),
        ("an export with no records is refused", rejects({"limits": [], "usage": []})),
        ("usage with no limit", found([ev("a", tenant="u")]) == ["QTA-NO-LIMIT"]),
        ("a time with no zone", found([ev("a", at="2099-01-01T10:00:00")]) == ["QTA-BAD-TIME"]),
        ("units or a limit of 10^18 or more is out of range", found([ev("a", 10**18)]) == ["QTA-NONPOSITIVE"]
         and found([ev("a")], [{**limit, "limit": json.loads("1" + "0" * 18, parse_int=read_int)}])
         == ["QTA-NONPOSITIVE"] and found([ev("a", 10**18 - 1)], [{**limit, "limit": 10**18 - 1}]) == []),
        ("a wrong shape is rejected", rejects({}) and rejects({"limits": [], "usage": [{"id": ["x"]}]})),
        ("a bad window is rejected", rejects({"limits": [{**limit, "window": "week"}], "usage": []})),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    # Tenant names and ids can hold characters a cp1252 console cannot encode; escape them instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check a usage export against its quota limits, offline.")
    parser.add_argument("export", nargs="?", help="the owner's usage export (JSON)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of lines")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        print(f"error: unknown argument {unknown[0]}", file=sys.stderr)
        return 2
    if args.self_test:
        return self_test()
    if not args.export:
        print("error: give the path of a usage export (JSON)", file=sys.stderr)
        return 2
    try:
        findings = audit(load_export(args.export))
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    tally = counts(findings)
    if args.json:
        print(json.dumps({"findings": findings, "counts": tally}, indent=2))
    else:
        for f in findings:
            print(f"{f['severity']} {f['check']} {f['record']}: {f['message']}")
        print(f"findings: {tally['total']} (critical {tally['critical']}, high {tally['high']},"
              f" medium {tally['medium']})")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
