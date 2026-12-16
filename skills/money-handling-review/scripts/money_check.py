#!/usr/bin/env python3
"""Check a ledger export for double-entry balance, integer amounts, currency codes and duplicate IDs and keys.

The owner exports the ledger from their own system as JSON. This script reads that one local file; it never
connects to a database, an API or a payment provider, and it never moves money.

Input:
  {"entries": [{"id": "e-1", "transaction_id": "t-1", "account": "cash", "amount": 1250, "currency": "EUR",
                "idempotency_key": "k-1"}, ...]}
  amount is an integer in minor units (1250 is 12.50 in a two-decimal currency); idempotency_key is optional.
Usage:
  python money_check.py ledger.json
  python money_check.py ledger.json --json
  python money_check.py --self-test
Exit 0: no findings. Exit 1: findings. Exit 2: bad input (a missing path, a folder, an empty file, bytes that are
not UTF-8, invalid JSON, a repeated JSON key, JSON that is not a non-empty entries list, or transaction_id values
that mix numbers and strings, so 1 and "1" can never pass as one balanced transaction), as one line on stderr.
Checks:
  MNY-BALANCE   CRITICAL  a transaction's entries do not sum to zero in one of its currencies
  MNY-INTEGER   HIGH      an amount that is not an integer (a float, string, bool or nothing is a finding),
                          or one out of range (10^18 minor units or more either way)
  MNY-CURRENCY  MEDIUM    a currency that is missing or not three uppercase letters
  MNY-DUP-ID    HIGH      an entry ID used more than once
  MNY-DUP-KEY   HIGH      one idempotency_key used by more than one transaction
A transaction with a non-integer amount is not balance-checked: fix its MNY-INTEGER finding, then run again.
"""
import argparse
import io
import json
import os
import re
import sys

SEVERITY = {"MNY-BALANCE": "CRITICAL", "MNY-INTEGER": "HIGH", "MNY-CURRENCY": "MEDIUM",
            "MNY-DUP-ID": "HIGH", "MNY-DUP-KEY": "HIGH"}
RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
CURRENCY = re.compile(r"[A-Z]{3}")
# C0 and C1 controls, DEL and the Unicode line and paragraph separators: anything that could start a new line.
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
AMOUNT_LIMIT = 10**18  # beyond any real ledger; keeps sums printable
SHOWN_TRANSACTIONS = 5


class OutOfRange(str):
    """A JSON integer literal of 19 or more digits (10^18 or more either way), kept as its text, never as an int."""


def parse_int(text):
    """json parse_int hook: no int past 18 digits is built, so no digit limit or huge sum is ever reached."""
    return OutOfRange(text) if len(text.lstrip("-")) > 18 else int(text)


def _unique_keys(pairs):
    """json object_pairs_hook: a repeated key is an error, never last-one-wins (it would hide the first value)."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def is_int(value):
    """True for a JSON integer. bool is an int in Python but never an amount or an ID."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_text(value):
    return isinstance(value, str) and not isinstance(value, OutOfRange)


def entries_of(data):
    """Return the export's entries, or raise ValueError saying why it is not a ledger export."""
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a ledger export: expected an object with an 'entries' list")
    if not entries:
        raise ValueError("the export has no entries to check")
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"entry {number} is not an object")
        for key in ("id", "transaction_id"):
            value = entry.get(key)
            if not (is_int(value) or isinstance(value, str) and value.strip()):
                raise ValueError(f"entry {number} has no usable '{key}' (a non-empty string or an integer)")
    # An integer of over 18 digits is read as OutOfRange, a str subclass, but it is still a number here.
    if len({is_text(entry["transaction_id"]) for entry in entries}) > 1:
        raise ValueError('transaction_id mixes numbers and strings (such as 1 and "1"): export one type')
    return entries


def load(path):
    """Read and shape-check one export file. Raises ValueError (or OSError) with a one-line reason."""
    if not os.path.exists(path):
        raise ValueError(f"no such file: {path}")
    if os.path.isdir(path):
        raise ValueError(f"{path} is a folder; give the export file")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8 text") from None
    if not text.strip():
        raise ValueError(f"{path} is empty")
    try:
        data = json.loads(text, parse_int=parse_int, object_pairs_hook=_unique_keys)
    except ValueError as err:
        raise ValueError(f"{path} is not valid JSON: {err}") from None
    except RecursionError:
        raise ValueError(f"{path} is nested too deeply to read") from None
    return entries_of(data)


def escape(match):
    """Show a control or line-separator character as a visible escape, so a record ID cannot start a new line."""
    code = ord(match.group())
    return f"\\x{code:02x}" if code <= 0xff else f"\\u{code:04x}"


def describe(value):
    return "missing" if value is None else f"a {type(value).__name__}"


def check(entries):
    """Return the findings for shape-checked ledger entries, highest severity first."""
    findings = []

    def add(check_id, record, message):
        findings.append({"severity": SEVERITY[check_id], "check": check_id, "record": record, "message": message})

    totals, unchecked, id_uses, key_transactions = {}, set(), {}, {}
    for entry in entries:
        record, transaction = str(entry["id"]), str(entry["transaction_id"])
        amount, currency = entry.get("amount"), entry.get("currency")
        id_uses[record] = id_uses.get(record, 0) + 1
        if isinstance(amount, OutOfRange) or is_int(amount) and abs(amount) >= AMOUNT_LIMIT:
            add("MNY-INTEGER", record, f"amount out of range (10^18 minor units or more); "
                                       f"transaction {transaction} is not balance-checked")
            unchecked.add(transaction)
        elif not is_int(amount):
            add("MNY-INTEGER", record, f"amount is {describe(amount)}, not an integer in minor units; "
                                       f"transaction {transaction} is not balance-checked")
            unchecked.add(transaction)
        else:
            bucket = (transaction, currency if isinstance(currency, str) else str(currency))
            totals[bucket] = totals.get(bucket, 0) + amount
        if not (isinstance(currency, str) and CURRENCY.fullmatch(currency)):
            add("MNY-CURRENCY", record, "currency is missing" if currency is None
                else f"currency {currency!r:.20} is not three uppercase letters")
        key = entry.get("idempotency_key")
        if key is not None and str(key).strip():  # a blank key is no key
            key_transactions.setdefault(str(key), {})[transaction] = None
    for (transaction, currency), total in totals.items():
        if total != 0 and transaction not in unchecked:
            add("MNY-BALANCE", transaction, f"entries sum to {total} in currency {currency}, not 0")
    for record, uses in id_uses.items():
        if uses > 1:
            add("MNY-DUP-ID", record, f"entry ID used {uses} times")
    for key, transactions in key_transactions.items():
        if len(transactions) > 1:
            shown = list(transactions)[:SHOWN_TRANSACTIONS]
            more = " ..." if len(transactions) > SHOWN_TRANSACTIONS else ""
            add("MNY-DUP-KEY", key, f"idempotency key used by {len(transactions)} transactions: {', '.join(shown)}{more}")
    return sorted(findings, key=lambda finding: RANK[finding["severity"]])


def counts(findings):
    tally = {"total": len(findings), "critical": 0, "high": 0, "medium": 0}
    for finding in findings:
        tally[finding["severity"].lower()] += 1
    return tally


def self_test():
    """Built-in passing and failing cases on in-memory ledgers; prints one summary line."""
    good = [{"id": "e1", "transaction_id": "t1", "account": "cash", "amount": 1250, "currency": "EUR",
             "idempotency_key": "k1"},
            {"id": "e2", "transaction_id": "t1", "account": "sales", "amount": -1250, "currency": "EUR",
             "idempotency_key": "k1"}]
    other = [{**good[0], "id": "e3", "transaction_id": "t2"}, {**good[1], "id": "e4", "transaction_id": "t2"}]

    def found(entries):
        return {(finding["check"], finding["record"]) for finding in check(entries)}

    def rejects(data):
        try:
            entries_of(data)
        except ValueError:
            return True
        return False

    cases = [
        ("a balanced ledger has no findings", found(good) == set()),
        ("mixed transaction_id types are refused", rejects({"entries": [{**good[0], "transaction_id": 1},
                                                                        {**good[1], "transaction_id": "1"}]})),
        ("integer transaction IDs past 18 digits are numbers, not strings",
         not rejects(json.loads('{"entries": [{"id": "e1", "transaction_id": 999999999999999999, "amount": 0}, '
                                '{"id": "e2", "transaction_id": 1000000000000000000, "amount": 0}]}',
                                parse_int=parse_int))),
        ("an unbalanced transaction is a finding", ("MNY-BALANCE", "t1") in found([good[0], {**good[1], "amount": -1249}])),
        ("balance is per currency", ("MNY-BALANCE", "t1") in found([good[0], {**good[1], "currency": "USD"}])),
        ("a float amount is a finding", ("MNY-INTEGER", "e1") in found([{**good[0], "amount": 12.5}, good[1]])),
        ("a string amount is a finding", ("MNY-INTEGER", "e1") in found([{**good[0], "amount": "1250"}, good[1]])),
        ("a bool amount is a finding", ("MNY-INTEGER", "e1") in found([{**good[0], "amount": True}, good[1]])),
        ("an out-of-range amount is a finding, not a balance",
         found([{**good[0], "amount": 10**18}, {**good[1], "amount": -1}]) == {("MNY-INTEGER", "e1")}),
        ("the largest in-range amount still balances",
         found([{**good[0], "amount": 10**18 - 1}, {**good[1], "amount": 1 - 10**18}]) == set()),
        ("a 5000-digit JSON amount is an integer finding, not a crash",
         found(entries_of(json.loads('{"entries": [{"id": "e1", "transaction_id": "t1", "amount": 1%s, '
                                     '"currency": "EUR"}]}' % ("0" * 4999), parse_int=parse_int)))
         == {("MNY-INTEGER", "e1")}),
        ("a lower-case currency is a finding", ("MNY-CURRENCY", "e1") in found([{**good[0], "currency": "eur"}, good[1]])),
        ("a missing currency is a finding", ("MNY-CURRENCY", "e1") in found([{**good[0], "currency": None}, good[1]])),
        ("a duplicate entry ID is a finding", ("MNY-DUP-ID", "e1") in found([good[0], {**good[1], "id": "e1"}])),
        ("a key shared by two transactions is a finding", ("MNY-DUP-KEY", "k1") in found(good + other)),
        ("an export with no entries is refused", rejects({"entries": []})),
        ("an entry with no transaction_id is refused", rejects({"entries": [{"id": "e1", "amount": 1}]})),
        ("a list is not a ledger export", rejects([])),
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
    parser = argparse.ArgumentParser(description="Check an owner's ledger export (JSON) for double-entry balance, "
                                                 "integer amounts, currency codes and duplicate IDs and keys.")
    parser.add_argument("export", nargs="?", help="the ledger export, a JSON file")
    parser.add_argument("--json", action="store_true", help="print JSON instead of lines")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.export:
        print("error: give the path of a ledger export JSON file", file=sys.stderr)
        return 2
    try:
        entries = load(args.export)
    except (OSError, ValueError) as err:
        print(f"error: {CONTROL.sub(' ', str(err))}", file=sys.stderr)
        return 2
    findings = check(entries)
    tally = counts(findings)
    if args.json:
        print(json.dumps({"findings": findings, "counts": tally}, indent=2))
    else:
        for finding in findings:
            line = f"{finding['severity']} {finding['check']} {finding['record']}: {finding['message']}"
            print(CONTROL.sub(escape, line))
        print(f"findings: {tally['total']} (critical {tally['critical']}, high {tally['high']}, medium {tally['medium']})")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
