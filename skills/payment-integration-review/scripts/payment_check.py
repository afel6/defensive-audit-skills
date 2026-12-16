#!/usr/bin/env python3
"""Check an owner's JSON export of orders, payments and webhook events for payment-integrity findings.

The owner exports the data from their own systems. This script reads that one local file; it never touches the
network, a database or a payment provider.

Input (amounts are integers in minor units, for example cents):
  {"orders":   [{"id", "amount", "currency", "fulfilled": true or false}],
   "payments": [{"id", "order_id", "status", "amount", "currency"}],
   "events":   [{"id", "times_processed"}]}
A payment succeeded when its status is "succeeded" (any case): map the provider's success status to it.

Order and payment ids are unique, compared as text (7 and "7" are the same order): a repeated id is bad input.

Checks:
  PAY-DUP-EVENT          HIGH    an event id processed more than once, summed over all its rows
  PAY-AMOUNT             HIGH    an order's succeeded payments in its currency add up to another amount (a double
                                 charge or a short payment); reported on each of those payments
  PAY-CURRENCY           HIGH    a succeeded payment's currency differs from its order's
  PAY-UNPAID-FULFILMENT  HIGH    an order fulfilled with no succeeded payment
  PAY-ORPHAN             MEDIUM  a payment for an order the export does not hold
  PAY-INTEGER            HIGH    an amount that is not an integer (a float, a string, a bool or missing), is below 0,
                                 or is out of range (10^18 minor units or more). Such an order amount means that
                                 order's total is not compared; such a payment is left out of the sum and the other
                                 payments are still compared, so it cannot hide a second charge
Control characters and line separators in export values are escaped (\\x0a, \\u2028), so no value can forge a line.

Usage:
  python payment_check.py export.json [--json]
  python payment_check.py --self-test
Exit 0: no findings. Exit 1: findings. Exit 2: bad input (a missing path, a folder, an empty file, bytes that
are not UTF-8, invalid JSON, a repeated JSON key, the wrong shape, a repeated order or payment id, or an export
whose orders, payments and events lists are all empty), printed as one line on stderr.
"""
import argparse
import io
import json
import os
import sys

SEVERITY = {"PAY-DUP-EVENT": "HIGH", "PAY-AMOUNT": "HIGH", "PAY-CURRENCY": "HIGH",
            "PAY-UNPAID-FULFILMENT": "HIGH", "PAY-ORPHAN": "MEDIUM", "PAY-INTEGER": "HIGH"}
RANK = ("CRITICAL", "HIGH", "MEDIUM")
# Everything str.splitlines() breaks on, and other controls: C0, DEL, C1, and the line and paragraph separators.
CONTROL = {c: f"\\x{c:02x}" for c in (*range(32), *range(127, 160))} | {0x2028: "\\u2028", 0x2029: "\\u2029"}
LIMIT = 10**18  # an integer of 10^18 or more is out of range: never summed, compared or turned into text


class Huge:
    """A JSON integer literal of more than 18 digits, kept as its text so it is never converted to an int."""

    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text

    __repr__ = __str__  # a huge literal inside a list amount shows as its digits, not an object address


def parse_int(text):
    return Huge(text) if len(text.lstrip("-")) > 18 else int(text)


def _unique_keys(pairs):
    """json object_pairs_hook: a repeated key is an error, never last-one-wins (it would hide the first value)."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) < LIMIT


def is_amount(value):
    return is_int(value) and value >= 0


def is_key(value):  # ids compare as text, so a huge integer id is its digits
    return isinstance(value, (str, Huge)) or is_int(value)


def same_currency(a, b):
    return a.strip().upper() == b.strip().upper()


# Required fields per list, with the test each value must pass. A missing or odd amount is a finding, not bad input.
FIELDS = {
    "orders": {"id": (is_key, "a string or integer id"), "currency": (lambda v: isinstance(v, str), "a string"),
               "fulfilled": (lambda v: isinstance(v, bool), "true or false")},
    "payments": {"id": (is_key, "a string or integer id"), "order_id": (is_key, "a string or integer id"),
                 "status": (lambda v: isinstance(v, str), "a string"),
                 "currency": (lambda v: isinstance(v, str), "a string")},
    "events": {"id": (is_key, "a string or integer id"),
               "times_processed": (lambda v: is_int(v) and v >= 0, "a count of zero or more, under 10^18")},
}


def validate(data):
    """Raise ValueError naming the first list or record that is not the expected shape."""
    if not isinstance(data, dict):
        raise ValueError("the export must be a JSON object with orders, payments and events lists")
    for key, fields in FIELDS.items():
        records = data.get(key)
        if not isinstance(records, list):
            raise ValueError(f"the export has no {key} list")
        for i, record in enumerate(records):
            if not isinstance(record, dict):
                raise ValueError(f"{key}[{i}] is not an object")
            for field, (ok, what) in fields.items():
                if field not in record:
                    raise ValueError(f"{key}[{i}] has no {field}")
                if not ok(record[field]):
                    raise ValueError(f"{key}[{i}].{field} must be {what}")
    seen = set()
    for i, record in enumerate(data["orders"]):  # fail closed: which of two orders a payment pays is unknowable
        if str(record["id"]) in seen:
            raise ValueError(f"orders[{i}].id duplicates an earlier order")
        seen.add(str(record["id"]))
    seen = set()
    for i, record in enumerate(data["payments"]):  # fail closed: which order a repeated payment id paid is unknowable
        if str(record["id"]) in seen:
            raise ValueError(f"payments[{i}].id duplicates an earlier payment")
        seen.add(str(record["id"]))
    if not any(data[key] for key in FIELDS):
        raise ValueError("the export holds no orders, payments or events records, so nothing was checked")


def read_export(path):
    """Return the parsed export. Raises ValueError, with a one-line reason, for anything unreadable."""
    if not os.path.exists(path):
        raise ValueError(f"no such file: {path}")
    if os.path.isdir(path):
        raise ValueError(f"{path} is a folder, not an export file")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8 text") from None
    except OSError as err:
        raise ValueError(f"cannot read {path}: {err.strerror or err}") from None
    if not text.strip():
        raise ValueError(f"{path} is empty")
    try:
        return json.loads(text, parse_int=parse_int, object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as err:
        raise ValueError(f"{path} is not valid JSON (line {err.lineno}, column {err.colno})") from None
    except (ValueError, RecursionError) as err:
        reason = str(err).splitlines()[0][:200] if isinstance(err, ValueError) else type(err).__name__
        raise ValueError(f"{path} is not a usable JSON export: {reason}") from None


def check(data):
    """Validate the export and return its findings, highest severity first."""
    validate(data)
    findings = []

    def add(check_id, record, message):
        findings.append({"severity": SEVERITY[check_id], "check": check_id,
                         "record": str(record).translate(CONTROL), "message": message.translate(CONTROL)})

    def not_integer(what, value):  # never repr() an out-of-range int: Python refuses one of over 4300 digits
        if is_int(value):
            return f"{what} amount {value} is below 0"
        if isinstance(value, (Huge, int)) and not isinstance(value, bool):
            return f"{what} amount is out of range (10^18 minor units or more)"
        return f"{what} amount {repr(value)[:40]} is not an integer in minor units"

    orders = {str(order["id"]): order for order in data["orders"]}  # validate() made the ids unique
    for order in data["orders"]:
        if not is_amount(order.get("amount")):
            add("PAY-INTEGER", order["id"], not_integer("order", order.get("amount")))
    captured = {}  # order id -> its succeeded payments
    for pay in data["payments"]:
        if not is_amount(pay.get("amount")):
            add("PAY-INTEGER", pay["id"], not_integer("payment", pay.get("amount")))
        order = orders.get(str(pay["order_id"]))
        if order is None:
            add("PAY-ORPHAN", pay["id"], f"payment for order {pay['order_id']}, which the export does not hold")
        elif pay["status"].strip().lower() == "succeeded":
            captured.setdefault(str(pay["order_id"]), []).append(pay)
            if not same_currency(pay["currency"], order["currency"]):
                add("PAY-CURRENCY", pay["id"], f"succeeded payment currency {pay['currency']} differs from order "
                                               f"{order['id']} currency {order['currency']}")
    for key, order in orders.items():
        pays = captured.get(key, [])
        if order["fulfilled"] and not pays:
            add("PAY-UNPAID-FULFILMENT", order["id"], "order fulfilled with no succeeded payment")
        # Sum per order, so a split payment that adds up is clean and a second charge is not. A payment whose
        # amount is not an integer, is out of range or is below 0 is already PAY-INTEGER: it is left out of the
        # sum, never the whole order, so it cannot hide a second charge among the others.
        same = [pay for pay in pays if same_currency(pay["currency"], order["currency"]) and is_amount(pay.get("amount"))]
        if same and is_amount(order.get("amount")):
            total = sum(pay["amount"] for pay in same)
            if total != order["amount"]:
                for pay in same:
                    add("PAY-AMOUNT", pay["id"], f"succeeded payment total {total} ({len(same)} payment"
                                                 f"{'s' if len(same) > 1 else ''}) differs from order {order['id']} "
                                                 f"amount {order['amount']}")
    processed = {}
    for event in data["events"]:
        key = str(event["id"])
        processed[key] = processed.get(key, 0) + event["times_processed"]
    for key, times in processed.items():
        if times > 1:  # listed twice but processed once is a provider retry the handler de-duplicated
            add("PAY-DUP-EVENT", key, f"event processed {times} times")
    return sorted(findings, key=lambda f: RANK.index(f["severity"]))


def counts(findings):
    return {"total": len(findings), **{s.lower(): sum(f["severity"] == s for f in findings) for s in RANK}}


def self_test():
    """Built-in passing and failing cases, in memory; prints one summary line."""
    def order(oid, amount: object = 100, fulfilled=False):
        return {"id": oid, "amount": amount, "currency": "EUR", "fulfilled": fulfilled}

    def pay(pid, oid, amount: object = 100, status="succeeded", currency="EUR"):
        return {"id": pid, "order_id": oid, "status": status, "amount": amount, "currency": currency}

    clean = {"orders": [order("o1", fulfilled=True)], "payments": [pay("p1", "o1")],
             "events": [{"id": "e1", "times_processed": 1}]}

    def hits(**parts):
        return {(f["check"], f["record"]) for f in check({**clean, **parts})}

    def rejected(data):
        try:
            validate(data)
        except ValueError:
            return True
        return False

    event = {"id": "e1", "times_processed": 1}
    huge = json.loads("9" * 5000, parse_int=parse_int)  # through the parser, as read_export() reads it
    odd =hits(orders=[order("o1", 1.5, True)], payments=[pay("p1", "o1", "100"), pay("p2", "o1", True)])
    cases = [
        ("a clean export has no findings", hits() == set()),
        ("an event processed in two rows is a duplicate", ("PAY-DUP-EVENT", "e1") in hits(events=[event, event])),
        ("an event listed twice but processed once is clean",
         hits(events=[event, {"id": "e1", "times_processed": 0}]) == set()),
        ("an event processed twice is a duplicate",
         ("PAY-DUP-EVENT", "e2") in hits(events=[{"id": "e2", "times_processed": 2}])),
        ("a succeeded amount mismatch is found", ("PAY-AMOUNT", "p1") in hits(payments=[pay("p1", "o1", 99)])),
        ("a failed payment's amount is not compared",
         ("PAY-AMOUNT", "p2") not in hits(payments=[pay("p1", "o1"), pay("p2", "o1", 1, "failed")])),
        ("a double charge is an amount mismatch",
         {("PAY-AMOUNT", "p1"), ("PAY-AMOUNT", "p2")} <= hits(payments=[pay("p1", "o1"), pay("p2", "o1")])),
        ("a split payment that adds up is clean", hits(payments=[pay("p1", "o1", 60), pay("p2", "o1", 40)]) == set()),
        ("a currency mismatch is found", ("PAY-CURRENCY", "p1") in hits(payments=[pay("p1", "o1", currency="USD")])),
        ("a failed payment's currency is not compared",
         hits(payments=[pay("p1", "o1"), pay("p2", "o1", status="failed", currency="USD")]) == set()),
        ("currency case is not a mismatch", hits(payments=[pay("p1", "o1", currency="eur")]) == set()),
        ("fulfilment without a succeeded payment is found",
         ("PAY-UNPAID-FULFILMENT", "o1") in hits(payments=[pay("p1", "o1", status="pending")])),
        ("a payment for an unknown order is an orphan",
         ("PAY-ORPHAN", "p9") in hits(payments=[pay("p1", "o1"), pay("p9", "o9")])),
        ("float, string and bool amounts are not integers", {("PAY-INTEGER", r) for r in ("o1", "p1", "p2")} <= odd),
        ("an amount of 10^18 or more, or of over 18 digits, is out of range and not summed",
         hits(payments=[pay("p1", "o1", 10**18)]) == hits(payments=[pay("p1", "o1", huge)]) == {("PAY-INTEGER", "p1")}
         and hits(payments=[pay("p1", "o1", 10**18 - 1)]) == {("PAY-AMOUNT", "p1")}),
        ("a wrong shape or a repeated order id is rejected",
         all(rejected(d) for d in ([], {}, {**clean, "events": {}}, {**clean, "orders": [{"id": "o1"}]},
                                   {**clean, "orders": [order("o1"), order("o1")]}))),
        ("a payment below 0 is reported and cannot hide a second charge",
         {("PAY-INTEGER", "p2"), ("PAY-AMOUNT", "p1")} <= hits(payments=[pay("p1", "o1", 200), pay("p2", "o1", -100)])),
        ("a non-integer or out-of-range payment cannot hide a second charge",
         all({("PAY-INTEGER", "p3"), ("PAY-AMOUNT", "p1")} <= hits(payments=[pay("p1", "o1"), pay("p2", "o1"),
                                                                            pay("p3", "o1", odd_amount)])
             for odd_amount in ("x", 10**18))),
        ("a repeated payment id is rejected", rejected({**clean, "payments": [pay("p1", "o1"), pay("p1", "o1")]})),
        ("an export with no records is rejected", rejected({"orders": [], "payments": [], "events": []})),
        ("control characters in a value are escaped",
         check({**clean, "events": [{"id": "e\n1\u2028", "times_processed": 2}]})[0]["record"] == "e\\x0a1\\u2028"),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    # Record ids and paths can hold characters a cp1252 console cannot encode; escape them instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check an owner's JSON export of orders, payments and events.")
    parser.add_argument("export", nargs="?", help="path to the owner's export JSON file")
    parser.add_argument("--json", action="store_true", help="print JSON instead of lines")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.export:
        print("error: give the path to the export JSON file", file=sys.stderr)
        return 2
    try:
        findings = check(read_export(args.export))
    except ValueError as err:  # json.JSONDecodeError and UnicodeDecodeError are ValueErrors too
        print(f"error: {str(err).translate(CONTROL)}", file=sys.stderr)  # a path can hold a line break too
        return 2
    total = counts(findings)
    if args.json:
        print(json.dumps({"findings": findings, "counts": total}, indent=2))
    else:
        for f in findings:
            print(f"{f['severity']} {f['check']} {f['record']}: {f['message']}")
        print(f"findings: {total['total']} (critical {total['critical']}, high {total['high']}, medium {total['medium']})")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
