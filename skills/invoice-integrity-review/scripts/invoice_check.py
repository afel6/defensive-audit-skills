#!/usr/bin/env python3
"""Check an owner's JSON invoice export for numbering, arithmetic, currency and sign problems.

The owner produces the export from their own invoicing system. This script reads that one local file; it never
touches the network, a database, an accounting API or a payment provider.

Usage:
  python invoice_check.py invoices.json
  python invoice_check.py invoices.json --json
  python invoice_check.py --self-test

Input: {"invoices": [{"number", "series", "type": "invoice" or "credit_note", "currency",
        "lines": [{"quantity", "unit_price", "total", "currency" (optional)}], "subtotal", "tax", "total"}]}
The line total, subtotal, tax and total are integers in minor units; a float, string, bool or missing value there
is INV-INTEGER. Quantity and unit price (in minor units) are an integer, a finite JSON number or a plain decimal
string such as "1.25"; anything else is INV-NUMBER. A value of 10^18 or more either way is out of range, the same
finding (a JSON integer of over 18 digits is never read as an int). Arithmetic that needs a bad value is skipped.
INV-LINE-MATH fires when the line total is more than half a minor unit from quantity times unit price, so a total
rounded to the nearest whole minor unit passes (half-up or half-even). A missing series counts as "".
Duplicates are keyed on (series, number), with the series compared without surrounding spaces and the number without
any whitespace or invisible format character (Unicode category Cf, such as a zero-width space); a series with
surrounding spaces, and a number with whitespace, format characters or non-ASCII digits, is INV-NUMBER. An invoice
(not a credit note) with a negative total or negative tax is INV-NEGATIVE. A sequence is the numbers that share a
series and the text before their trailing integer, so 2025-0099 then 2026-0001 is a yearly reset, not a gap. Two
different numbers with the same sequence integer (F-1 and F-0001) are INV-DUP-NUMBER.

Checks: INV-DUP-NUMBER (HIGH), INV-GAP (MEDIUM, for the owner to confirm), INV-LINE-MATH (HIGH),
INV-SUBTOTAL (HIGH), INV-TOTAL (HIGH), INV-INTEGER (HIGH), INV-NUMBER (HIGH), INV-CURRENCY (MEDIUM),
INV-NEGATIVE (MEDIUM). Text output escapes every non-printable character, so export data cannot drive the terminal.

Exit 0: no findings. Exit 1: findings. Exit 2: bad input, as one line on stderr: no path, a missing path, a folder,
an empty file, bytes that are not UTF-8, invalid or too deeply nested JSON, a repeated JSON key, or JSON not of
the shape above (the top
level is not an object, "invoices" is not a non-empty list, an invoice or a line is not an object, "lines" is not a
list, "type" is not invoice or credit_note, "number" is not a non-empty string or an integer, "series" is not a string).
"""
import argparse
import io
import json
import math
import os
import re
import sys
import unicodedata
from fractions import Fraction

SEVERITY = {
    "INV-DUP-NUMBER": "HIGH", "INV-GAP": "MEDIUM", "INV-LINE-MATH": "HIGH", "INV-SUBTOTAL": "HIGH",
    "INV-TOTAL": "HIGH", "INV-INTEGER": "HIGH", "INV-NUMBER": "HIGH", "INV-CURRENCY": "MEDIUM",
    "INV-NEGATIVE": "MEDIUM",
}
RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
TYPES = ("invoice", "credit_note")
CODE = re.compile(r"[A-Z]{3}")  # three uppercase letters; membership of the ISO 4217 list is not checked
TRAILING = re.compile(r"(?<![0-9])([0-9]{1,18})\Z")  # longer digit runs are not gap-checked
DECIMAL = re.compile(r"-?[0-9]{1,18}(\.[0-9]{1,18})?")  # ASCII digits only: no exponent, NaN, "_" or padding
HALF = Fraction(1, 2)
LIMIT = 10**18  # minor units: beyond any real invoice, and keeps every sum and message printable
RANGE = "out of range (10^18 minor units or more)"


class OutOfRange(str):
    """A JSON integer of more than 18 digits, kept as its digits: never a huge int, never an amount."""


def read_int(text):  # json parse_int; a minus does not count as a digit
    return int(text) if len(text.lstrip("-")) <= 18 else OutOfRange(text)


def _unique_keys(pairs):
    """json object_pairs_hook: a repeated key is an error, never last-one-wins (it would hide the first value)."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def is_int(value):
    return type(value) is int  # bool is a subclass of int and is not an amount


def exact(value):
    """A quantity or unit price as an exact Fraction, or None when it is not a number."""
    if is_int(value):
        return Fraction(value)
    if type(value) is float and math.isfinite(value):  # json.loads accepts NaN and Infinity
        return Fraction(repr(value))  # the decimal the export wrote, not the binary float
    if isinstance(value, str) and DECIMAL.fullmatch(value):
        return Fraction(value)
    return None


def printable(text):
    """Escape control and other non-printable characters (ESC, bidi overrides, line breaks)."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)


def visible(text):
    """The text without whitespace or invisible format characters (Unicode category Cf, such as a zero-width space)."""
    return "".join(c for c in text if not (c.isspace() or unicodedata.category(c) == "Cf"))


def invoices_of(export):
    """Return the invoice list, or raise ValueError naming the first part that is not the expected shape."""
    if not isinstance(export, dict) or not isinstance(export.get("invoices"), list):
        raise ValueError('not an invoice export: expected a JSON object with an "invoices" list')
    invoices = export["invoices"]
    if not invoices:
        raise ValueError("the export holds no invoices, so nothing was checked")
    for index, inv in enumerate(invoices, 1):
        if not isinstance(inv, dict):
            raise ValueError(f"invoice {index} is not an object")
        number = inv.get("number")
        if not (is_int(number) or isinstance(number, str) and number.strip()):  # a long integer arrives as OutOfRange
            raise ValueError(f"invoice {index} has no number")
        if type(inv.get("series", "")) is not str:  # OutOfRange is an integer, not a series
            raise ValueError(f"invoice {index}: series must be a string")
        if inv.get("type") not in TYPES:
            raise ValueError(f"invoice {index}: type must be invoice or credit_note")
        lines = inv.get("lines")
        if not isinstance(lines, list) or not all(isinstance(line, dict) for line in lines):
            raise ValueError(f"invoice {index}: lines must be a list of objects")
    return invoices


def check(export):
    """Return the findings for a parsed export, highest severity first. Raises ValueError for a bad shape."""
    found, counts, sequences, clashes = [], {}, {}, {}

    def add(check_id, record, message):
        found.append({"severity": SEVERITY[check_id], "check": check_id, "record": record, "message": message})

    def integer(record, where, value):
        if is_int(value) and abs(value) < LIMIT:
            return True
        reason = RANGE if is_int(value) or isinstance(value, OutOfRange) else f"{value!r}, not an integer"
        add("INV-INTEGER", record, f"{where} is {reason}")
        return False

    def number(record, where, value):
        parsed = exact(value)
        if isinstance(value, OutOfRange) or parsed is not None and abs(parsed) >= LIMIT:
            add("INV-NUMBER", record, f"{where} is {RANGE}")
            return None
        if parsed is None:
            add("INV-NUMBER", record, f"{where} is {value!r}, not an integer or a plain decimal")
        return parsed

    for inv in invoices_of(export):
        record, written = str(inv["number"]), inv.get("series", "")
        series = "".join(c for c in written if unicodedata.category(c) != "Cf").strip()  # spaces inside are kept
        key = visible(record)
        counts[(series, key)] = counts.get((series, key), 0) + 1
        if written != series:
            add("INV-NUMBER", record, f"series {written!r} has surrounding spaces or invisible format characters")
        if record != record.strip():
            add("INV-NUMBER", record, "number has surrounding spaces")
        if visible(record.strip()) != record.strip():
            add("INV-NUMBER", record, "number holds spaces or invisible format characters")
        if any(ch.isdigit() and not ch.isascii() for ch in record):
            add("INV-NUMBER", record, "number holds non-ASCII digits")
        trailing = TRAILING.search(record)
        if trailing:  # one sequence per series and text before the trailing digits (a yearly reset starts anew)
            seen = sequences.setdefault((series, record[:trailing.start()]), {})
            first = seen.setdefault(int(trailing.group(1)), record)
            if first != record:  # F-1 and F-0001: fail closed rather than drop one
                clashes.setdefault((series, record), first)

        currency = inv.get("currency")
        if not (isinstance(currency, str) and CODE.fullmatch(currency)):
            add("INV-CURRENCY", record, f"invoice currency {currency!r} is not a code of three uppercase letters")
        line_totals_ok, line_sum = True, 0
        for n, line in enumerate(inv["lines"], 1):
            quantity = number(record, f"line {n} quantity", line.get("quantity"))
            price = number(record, f"line {n} unit_price", line.get("unit_price"))
            total = line.get("total")
            total_ok = integer(record, f"line {n} total", total)
            if quantity is not None and price is not None and total_ok and abs(total - quantity * price) > HALF:
                add("INV-LINE-MATH", record, f"line {n}: quantity {line['quantity']} times unit price "
                                             f"{line['unit_price']} rounds to {round(quantity * price)}, "
                                             f"but the line total is {total}")
            if total_ok:
                line_sum += total
            else:
                line_totals_ok = False
            if "currency" in line and line["currency"] != currency:
                add("INV-CURRENCY", record,
                    f"line {n} currency {line['currency']!r} differs from the invoice currency {currency!r}")

        subtotal, tax, total = inv.get("subtotal"), inv.get("tax"), inv.get("total")
        sub_ok, tax_ok, total_ok = (integer(record, key, inv.get(key)) for key in ("subtotal", "tax", "total"))
        if sub_ok and line_totals_ok and line_sum != subtotal:
            add("INV-SUBTOTAL", record, f"the line totals sum to {line_sum}, but the subtotal is {subtotal}")
        if sub_ok and tax_ok and total_ok and subtotal + tax != total:
            add("INV-TOTAL", record, f"subtotal {subtotal} plus tax {tax} is {subtotal + tax}, but the total is {total}")
        if inv["type"] == "invoice" and total_ok and total < 0:
            add("INV-NEGATIVE", record,
                f"an invoice with a negative total ({total}); a correction should be issued as a credit note")
        if inv["type"] == "invoice" and tax_ok and tax < 0:
            add("INV-NEGATIVE", record,
                f"an invoice with negative tax ({tax}); a correction should be issued as a credit note")

    for (series, record), count in counts.items():
        if count > 1:
            add("INV-DUP-NUMBER", record, f"number used {count} times in series {series!r}")
    for (series, record), first in clashes.items():
        add("INV-DUP-NUMBER", record, f"{record!r} and {first!r} hold the same sequence number in series {series!r}")
    for (series, _), numbers in sequences.items():
        ordered = sorted(numbers)
        for low, high in zip(ordered, ordered[1:]):
            if high - low > 1:
                missing = f"{low + 1}" if high - low == 2 else f"{low + 1} to {high - 1}"
                add("INV-GAP", numbers[high], f"series {series!r} jumps from {numbers[low]} to {numbers[high]}, "
                                              f"so {missing} is missing; the owner confirms whether that is allowed")
    found.sort(key=lambda f: RANK[f["severity"]])
    return found


def tally(found):
    counts = {severity.lower(): sum(f["severity"] == severity for f in found) for severity in RANK}
    counts["total"] = len(found)
    return counts


def load_export(path):
    """Parse the export file. Raises OSError or ValueError with a one-line reason."""
    if os.path.isdir(path):
        raise ValueError(f"{path} is a folder, not a JSON export")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8 text") from None
    if not text.strip():
        raise ValueError(f"{path} is empty")
    try:
        return json.loads(text, parse_int=read_int, object_pairs_hook=_unique_keys)
    except (RecursionError, ValueError) as err:  # deep nesting raises RecursionError, bad JSON a ValueError
        reason = "JSON nested too deeply" if isinstance(err, RecursionError) else f"not valid JSON: {err}"
        raise ValueError(f"{path} is {reason}") from None


def self_test():
    """Built-in passing and failing cases, in memory; prints one summary line."""
    good = {"number": "T-0001", "series": "T", "type": "invoice", "currency": "EUR",
            "lines": [{"quantity": 2, "unit_price": 250, "total": 500, "currency": "EUR"}],
            "subtotal": 500, "tax": 100, "total": 600}

    def variant(number="T-0001", line=None, **changes):
        inv: dict[str, object] = dict(good, number=number, **changes)
        if line:
            inv["lines"] = [dict(good["lines"][0], **line)]
        return inv

    def ids(*invoices):
        return {f["check"] for f in check({"invoices": list(invoices)})}

    def rejects(export):
        try:
            check(export)
        except ValueError:
            return True
        return False

    negative = {"line": {"unit_price": -250, "total": -500}, "subtotal": -500, "tax": -100, "total": -600}
    cases = [
        ("a correct export has no findings", ids(good, variant("T-0002")) == set()),
        ("a repeated number is a duplicate", ids(good, variant()) == {"INV-DUP-NUMBER"}),
        ("the same number in another series is not a duplicate", ids(good, variant(series="U")) == set()),
        ("a skipped number is a gap", ids(good, variant("T-0003")) == {"INV-GAP"}),
        ("a wrong line total", "INV-LINE-MATH" in ids(variant(line={"total": 499}))),
        ("a wrong subtotal", ids(variant(subtotal=501, total=601)) == {"INV-SUBTOTAL"}),
        ("a wrong total", ids(variant(total=601)) == {"INV-TOTAL"}),
        ("a decimal quantity and unit price are fine", ids(variant(line={"quantity": 1.5, "unit_price": "333.33"}))
         == set()),
        ("a decimal line total is a finding, not a crash", ids(variant(line={"total": 500.0})) == {"INV-INTEGER"}),
        ("a bool amount is a finding", ids(variant(tax=True)) == {"INV-INTEGER"}),
        ("a non-number quantity is a finding", ids(variant(line={"quantity": "two"})) == {"INV-NUMBER"}),
        ("10^18 or more is out of range", ids(variant(tax=10**18), variant("T-0002", tax=read_int("9" * 5000)))
         == {"INV-INTEGER"}),
        ("a yearly reset is no gap", ids(variant("T-2025-0099"), variant("T-2026-0001")) == set()),
        ("a gap after a yearly reset", ids(variant("T-2025-0001"), variant("T-2026-0001"), variant("T-2026-0003"))
         == {"INV-GAP"}),
        ("one sequence number written twice", ids(variant("T-1"), variant("T-0001")) == {"INV-DUP-NUMBER"}),
        ("a lowercase currency code", ids(variant(currency="eur")) == {"INV-CURRENCY"}),
        ("a line in another currency", ids(variant(line={"currency": "USD"})) == {"INV-CURRENCY"}),
        ("a negative invoice should be a credit note", ids(variant(**negative)) == {"INV-NEGATIVE"}),
        ("a negative credit note is fine", ids(variant(type="credit_note", **negative)) == set()),
        ("negative tax on an invoice is a finding", "INV-NEGATIVE" in ids(variant(tax=-100, total=400))),
        ("a number with surrounding spaces is a duplicate", "INV-DUP-NUMBER" in ids(good, variant("T-0001 "))),
        ("a series with surrounding spaces is reported and a duplicate",
         ids(good, variant(series="T ")) == {"INV-NUMBER", "INV-DUP-NUMBER"}),
        ("a space or zero-width character inside a number is reported and a duplicate",
         all(ids(good, variant(odd)) == {"INV-NUMBER", "INV-DUP-NUMBER"} for odd in ("T -0001", "T-0001\u200b"))),
        ("an empty export is refused", rejects({"invoices": []})),
        ("an unknown type is refused", rejects({"invoices": [variant(type="quote")]})),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    # Invoice numbers can hold characters the console cannot encode (cp1252 on Windows); escape them.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check an owner's JSON invoice export (standard library, offline).")
    parser.add_argument("export", nargs="?", help="path to the owner's invoice export (JSON)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of lines")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.export:
        print("error: give the path to a JSON invoice export", file=sys.stderr)
        return 2
    try:
        found = check(load_export(args.export))
    except (OSError, ValueError, RecursionError) as err:
        print(printable("error: " + " ".join(str(err).split())), file=sys.stderr)
        return 2
    counts = tally(found)
    if args.json:
        print(json.dumps({"findings": found, "counts": counts}, indent=2))  # json.dumps escapes control characters
    else:
        for f in found:
            print(printable(f"{f['severity']} {f['check']} {f['record']}: {f['message']}"))
        print(f"findings: {counts['total']} (critical {counts['critical']}, high {counts['high']}, "
              f"medium {counts['medium']})")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
