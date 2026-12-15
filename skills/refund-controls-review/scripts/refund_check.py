#!/usr/bin/env python3
"""Check an owner-produced payments and refunds export for gaps in refund controls.

Reads one local JSON file that the owner exported from their own systems. It never connects to a database, an API
or a payment provider.

Input (amounts are integers in minor units; every payment and refund has a currency; approval_threshold maps a
currency to its limit in that currency's minor units; approval_threshold, idempotency_key and approved_by are optional):
  {"approval_threshold": {"EUR": 50000, "JPY": 75000},
   "payments": [{"id": "pay_1", "status": "succeeded", "captured": 10000, "currency": "EUR"}],
   "refunds":  [{"id": "re_1", "payment_id": "pay_1", "amount": 2500, "currency": "EUR",
                 "idempotency_key": "k1", "approved_by": "ops-lead"}]}

Checks:
  REF-OVER      CRITICAL  positive refunds in the payment's currency total more than it captured
  REF-CURRENCY  HIGH      a refund's currency differs from its payment's (that refund is left out of REF-OVER)
  REF-STATUS    HIGH      a refund on a payment whose status is not "succeeded", or on a payment not in the export
  REF-DUP       HIGH      a refund ID or idempotency key used more than once
  REF-APPROVAL  MEDIUM    a refund over the approval_threshold for its currency with no approved_by (currencies the
                          threshold does not list are not checked)
  REF-INTEGER   HIGH      an amount or captured value that is not an integer (float, string, boolean, missing), or
                          an amount, captured value or approval_threshold limit of 10^18 minor units or more (out of
                          range: left out of every sum and comparison, and that currency's approval is not checked)
  REF-AMOUNT    HIGH      a refund amount of zero or less (never summed, so it cannot offset other refunds)

Usage:
  python refund_check.py export.json [--json]
  python refund_check.py --self-test
Exit 0: no findings. Exit 1: findings. Exit 2: bad input (a missing path, a folder, an empty file, bytes that are
not UTF-8, invalid or too deeply nested JSON or not the expected shape), printed as one line on stderr. Control and
line-separator characters from the export are printed escaped (\\x0a), so a record ID cannot add an output line.
"""
import argparse
import io
import json
import sys
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")
LIMIT = 10**18  # minor units; an integer literal of more than 18 digits never becomes an int
# Everything str.splitlines() breaks on, and other controls: C0, DEL, C1, and the line and paragraph separators.
CONTROL = {c: f"\\x{c:02x}" for c in (*range(32), *range(127, 160))} | {0x2028: "\\u2028", 0x2029: "\\u2029"}


class OutOfRange:
    """An integer literal of more than 18 digits, kept as text so it is never converted, summed or compared."""

    def __init__(self, text):
        self.text = text

    def __repr__(self):
        return "an integer of 10^18 or more"


def to_int(text):
    """json parse_int hook: int() on thousands of digits hits Python's digit limit, so long literals stay text."""
    return OutOfRange(text) if len(text.lstrip("-")) > 18 else int(text)


def problem(value):
    """Why a value is not a usable amount in minor units, or None when it is one."""
    if isinstance(value, OutOfRange) or (type(value) is int and abs(value) >= LIMIT):
        return "is out of range (10^18 minor units or more)"
    if type(value) is not int:  # bool is a subclass of int and must not pass
        return f"is {'missing' if value is None else 'a ' + type(value).__name__}, not an integer in minor units"
    return None


def is_amount(value):
    return problem(value) is None


def ident(record, field, where):
    """A record's ID as a string; refuses a missing, empty or unhashable value."""
    value = record.get(field)
    if isinstance(value, OutOfRange):  # a long integer ID (a 64-bit snowflake has 19 digits) is still an ID
        return value.text
    if type(value) not in (str, int) or value == "":
        raise ValueError(f"{where} has no usable '{field}' (a non-empty string or an integer)")
    return str(value)


def currency(record, where):
    """A record's currency code; refuses a missing, empty or non-string value."""
    value = record.get("currency")
    if type(value) is not str or not value.strip():
        raise ValueError(f"{where} has no usable 'currency' (a non-empty string such as EUR)")
    return value


def approval_limits(data):
    """The per-currency approval thresholds; refuses a bare number, whose minor units would differ by currency."""
    limits = data.get("approval_threshold")
    if limits is None:
        return {}
    if not isinstance(limits, dict) or not all(type(v) is int or isinstance(v, OutOfRange) for v in limits.values()):
        raise ValueError("'approval_threshold' must map each currency to an integer in minor units, "
                         "such as {\"EUR\": 50000}")
    return limits


def records(data, key):
    items = data.get(key)
    if not isinstance(items, list):
        raise ValueError(f"'{key}' must be a list")
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{key}[{i}] is not an object")
    return items


def check(data):
    """Return the findings for one parsed export, highest severity first. Raises ValueError for a wrong shape."""
    if not isinstance(data, dict):
        raise ValueError("the export must be a JSON object with 'payments' and 'refunds' lists")
    limits = approval_limits(data)
    findings = []

    def add(severity, check_id, record, message):
        findings.append({"severity": severity, "check": check_id,
                         "record": record.translate(CONTROL), "message": message.translate(CONTROL)})

    for cur, limit in limits.items():
        if not is_amount(limit):  # out of range: that currency's refunds are not checked for approval
            add("HIGH", "REF-INTEGER", f"approval_threshold.{cur}", f"limit {problem(limit)}")

    payments = {}
    for i, payment in enumerate(records(data, "payments")):
        pid = ident(payment, "id", f"payments[{i}]")
        currency(payment, f"payments[{i}]")
        if pid in payments:
            raise ValueError(f"payment id {pid} appears more than once")
        payments[pid] = payment
        if not is_amount(payment.get("captured")):
            add("HIGH", "REF-INTEGER", pid, f"captured {problem(payment.get('captured'))}")
    refunded, seen_ids, seen_keys = {}, set(), set()
    for i, item in enumerate(records(data, "refunds")):
        rid = ident(item, "id", f"refunds[{i}]")
        pid = ident(item, "payment_id", f"refunds[{i}]")
        cur = currency(item, f"refunds[{i}]")
        key = item.get("idempotency_key")
        if key is not None and type(key) is not str:
            raise ValueError(f"refunds[{i}] has an idempotency_key that is not a string")
        if rid in seen_ids:
            add("HIGH", "REF-DUP", rid, "refund ID used more than once")
        seen_ids.add(rid)
        if key:
            if key in seen_keys:
                add("HIGH", "REF-DUP", rid, "idempotency key already used by another refund")
            seen_keys.add(key)
        payment = payments.get(pid)
        if payment is None:
            add("HIGH", "REF-STATUS", rid, f"payment {pid} is not in the export")
        else:
            if payment.get("status") != "succeeded":
                add("HIGH", "REF-STATUS", rid, f"payment {pid} did not succeed (status {payment.get('status')!r})")
            if cur != payment["currency"]:
                add("HIGH", "REF-CURRENCY", rid, f"refund currency {cur!r} differs from payment {pid} ({payment['currency']!r})")
        amount = item.get("amount")
        if not is_amount(amount):
            add("HIGH", "REF-INTEGER", rid, f"amount {problem(amount)}")
            continue
        if amount <= 0:  # never summed, so it cannot offset an over-refund
            add("HIGH", "REF-AMOUNT", rid, f"amount {amount} is not positive")
        elif payment is not None and cur == payment["currency"]:  # minor units of other currencies never add up
            refunded[pid] = refunded.get(pid, 0) + amount
        approver = item.get("approved_by")
        limit = limits.get(cur)
        if is_amount(limit) and amount > limit and not (isinstance(approver, str) and approver.strip()):
            add("MEDIUM", "REF-APPROVAL", rid, f"amount {amount} {cur} is over the approval threshold {limit} with no approver")
    for pid, total in refunded.items():
        captured = payments[pid].get("captured")
        if is_amount(captured) and total > captured:
            add("CRITICAL", "REF-OVER", pid,
                f"refunds total {total} {payments[pid]['currency']}, more than the {captured} captured")
    return sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))


def tally(findings):
    counts = {s.lower(): sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    return {**counts, "total": len(findings)}


def load_export(path):
    target = Path(path)
    if not target.exists():
        raise ValueError(f"no such file: {path}")
    if target.is_dir():
        raise ValueError(f"{path} is a folder, not a JSON export")
    try:
        with open(target, encoding="utf-8-sig") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8 text") from None
    if not text.strip():
        raise ValueError(f"{path} is empty")
    try:
        return json.loads(text, parse_int=to_int)
    except json.JSONDecodeError as err:
        raise ValueError(f"{path} is not valid JSON ({err})") from None
    except (ValueError, RecursionError) as err:  # nesting deeper than the interpreter's recursion limit
        raise ValueError(f"{path} is not a usable JSON export ({type(err).__name__})") from None


def self_test():
    """Built-in passing and failing cases on in-memory exports; prints one summary line."""
    paid = {"id": "p1", "status": "succeeded", "captured": 1000, "currency": "EUR"}

    def ref(rid, amount, **extra):
        return {"id": rid, "payment_id": "p1", "amount": amount, "currency": "EUR", **extra}

    def found(payments, refunds, **extra):
        return {(f["check"], f["record"]) for f in check({"payments": payments, "refunds": refunds, **extra})}

    def refused(data):
        try:
            check(data)
        except ValueError:
            return True
        return False

    cases = [
        ("a clean export has no findings", found([paid], [ref("r1", 400), ref("r2", 600)]) == set()),
        ("an over-refund is critical", ("REF-OVER", "p1") in found([paid], [ref("r1", 600), ref("r2", 500)])),
        ("a negative amount does not hide an over-refund",
         {("REF-OVER", "p1"), ("REF-AMOUNT", "r2")} <= found([paid], [ref("r1", 1100), ref("r2", -200)])),
        ("a zero amount is a finding", ("REF-AMOUNT", "r1") in found([paid], [ref("r1", 0)])),
        ("another currency is a finding and is not summed",
         found([paid], [ref("r1", 600), ref("r2", 500, currency="USD")]) == {("REF-CURRENCY", "r2")}),
        ("a failed payment is a finding", ("REF-STATUS", "r1") in found([dict(paid, status="failed")], [ref("r1", 1)])),
        ("an unknown payment is a finding", ("REF-STATUS", "r1") in found([], [ref("r1", 1)])),
        ("a repeated refund ID is a finding", ("REF-DUP", "r1") in found([paid], [ref("r1", 1), ref("r1", 1)])),
        ("a repeated idempotency key is a finding",
         ("REF-DUP", "r2") in found([paid], [ref("r1", 1, idempotency_key="k"), ref("r2", 1, idempotency_key="k")])),
        ("missing keys are not duplicates", found([paid], [ref("r1", 1), ref("r2", 1, idempotency_key=None)]) == set()),
        ("an unapproved refund over the threshold is a finding",
         ("REF-APPROVAL", "r1") in found([paid], [ref("r1", 501)], approval_threshold={"EUR": 500})),
        ("a refund at the threshold passes", found([paid], [ref("r1", 500)], approval_threshold={"EUR": 500}) == set()),
        ("an approved refund passes",
         found([paid], [ref("r1", 501, approved_by="a")], approval_threshold={"EUR": 500}) == set()),
        ("another currency's threshold does not apply",
         found([paid], [ref("r1", 501)], approval_threshold={"JPY": 500}) == set()),
        ("a float amount is a finding", ("REF-INTEGER", "r1") in found([paid], [ref("r1", 1.5)])),
        ("a boolean amount is a finding", ("REF-INTEGER", "r1") in found([paid], [ref("r1", True)])),
        ("an amount of 10^18 or more is out of range and not summed",
         found([paid], [ref("r1", to_int("1" + "0" * 18)), ref("r2", 10**18), ref("r3", 400)])
         == {("REF-INTEGER", "r1"), ("REF-INTEGER", "r2")}),
        ("a list is refused", refused([])),
        ("a duplicate payment ID is refused", refused({"payments": [paid, paid], "refunds": []})),
        ("a payment with no currency is refused", refused({"payments": [dict(paid, currency=None)], "refunds": []})),
        ("a refund with no currency is refused", refused({"payments": [paid], "refunds": [ref("r1", 1, currency="")]})),
        ("a bare-number threshold is refused",
         refused({"payments": [paid], "refunds": [], "approval_threshold": 500})),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    # Record IDs can hold characters the console cannot encode (cp1252 on Windows); escape them.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check an owner's payments and refunds export for refund-control gaps.")
    parser.add_argument("export", nargs="?", help="path to the owner's payments and refunds export")
    parser.add_argument("--json", action="store_true", help="print JSON instead of lines")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.export:
        print("error: give the path to the owner's payments and refunds export (JSON)", file=sys.stderr)
        return 2
    try:
        findings = check(load_export(args.export))
    except (OSError, ValueError, RecursionError) as err:
        print(f"error: {str(err).translate(CONTROL)}", file=sys.stderr)
        return 2
    counts = tally(findings)
    if args.json:
        print(json.dumps({"findings": findings, "counts": counts}, indent=2))
    else:
        for f in findings:
            print(f"{f['severity']} {f['check']} {f['record']}: {f['message']}")
        print(f"findings: {counts['total']} (critical {counts['critical']}, high {counts['high']}, medium {counts['medium']})")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
