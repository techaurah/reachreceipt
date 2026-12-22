#!/usr/bin/env python3
"""ReachReceipt: audit an AI agent research log and print a provenance receipt.

Agents can now read X, Reddit, YouTube, GitHub and more through tools like
Agent Reach. What they rarely leave behind is a receipt: which source was
read, when, through which channel, with a public page or a logged in
account, and whether the same page was read five times in a minute.

ReachReceipt reads a JSONL research log (one read per line) and reports:
- missing citation fields (url, channel, fetched_at)
- stale reads older than a freshness window you choose
- duplicate reads of the same URL
- reads spaced closer than a minimum interval on the same channel
- logged in reads, flagged so a human can review account risk
- secret looking strings hiding in notes (tokens, cookies, passwords)

Read only, no network, Python standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

SECRET_PATTERNS = [
    ("bearer_token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{12,}")),
    ("api_key", re.compile(r"(?i)(api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*\S{8,}")),
    ("cookie", re.compile(r"(?i)(cookie|sessionid|session_id)\s*[:=]\s*\S{8,}")),
    ("password", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S{4,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]

SEVERITY_ORDER = {"info": 0, "warning": 1, "high": 2}


def parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment


def load_reads(text):
    reads, errors = [], []
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append({"line": number, "error": f"invalid JSON: {exc.msg}"})
            continue
        if not isinstance(item, dict):
            errors.append({"line": number, "error": "line is not a JSON object"})
            continue
        item["_line"] = number
        reads.append(item)
    return reads, errors


def audit(reads, errors, now, max_age_hours, min_interval_seconds):
    findings = []

    def add(severity, kind, line, detail):
        findings.append(
            {"severity": severity, "kind": kind, "line": line, "detail": detail}
        )

    for error in errors:
        add("warning", "unreadable_line", error["line"], error["error"])

    url_counts = Counter()
    channel_times = defaultdict(list)
    channels = Counter()
    auth_levels = Counter()
    domains = Counter()

    for read in reads:
        line = read["_line"]
        url = read.get("url")
        channel = read.get("channel")
        fetched = parse_time(read.get("fetched_at"))
        auth = str(read.get("auth", "public")).lower()

        if not url:
            add("warning", "missing_url", line, "read has no url, it cannot be cited")
        else:
            url_counts[url] += 1
            host = urlparse(str(url)).hostname
            if host:
                domains[host] += 1
            else:
                add("warning", "bad_url", line, f"url has no host: {url}")
        if not channel:
            add("warning", "missing_channel", line, "read has no channel")
        else:
            channels[str(channel)] += 1
        if fetched is None:
            add("warning", "missing_fetched_at", line,
                "read has no valid fetched_at timestamp, freshness is unknown")
        else:
            age_hours = (now - fetched).total_seconds() / 3600
            if age_hours > max_age_hours:
                add("info", "stale_read", line,
                    f"read is {age_hours:.1f}h old, window is {max_age_hours}h")
            if channel:
                channel_times[str(channel)].append((fetched, line))

        auth_levels[auth] += 1
        if auth in {"login", "logged_in", "cookie", "account"}:
            add("info", "logged_in_read", line,
                "read used a logged in account, review account risk and terms")

        notes = str(read.get("notes", ""))
        for name, pattern in SECRET_PATTERNS:
            if pattern.search(notes):
                add("high", "secret_in_notes", line,
                    f"notes contain a {name} looking string, remove it before sharing")

    for url, count in sorted(url_counts.items()):
        if count > 1:
            add("info", "duplicate_read", None, f"{url} read {count} times")

    for channel, times in sorted(channel_times.items()):
        times.sort()
        for (first, first_line), (second, second_line) in zip(times, times[1:]):
            gap = (second - first).total_seconds()
            if 0 <= gap < min_interval_seconds:
                add("warning", "reads_too_close", second_line,
                    f"{channel} reads on lines {first_line} and {second_line} "
                    f"are {gap:.0f}s apart, minimum is {min_interval_seconds}s")

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["line"] or 0))
    return {
        "reads": len(reads),
        "channels": dict(sorted(channels.items())),
        "auth_levels": dict(sorted(auth_levels.items())),
        "domains": dict(domains.most_common()),
        "findings": findings,
        "summary": {
            severity: sum(1 for f in findings if f["severity"] == severity)
            for severity in SEVERITY_ORDER
        },
    }


def roman_urdu_summary(report):
    s = report["summary"]
    if not report["findings"]:
        return (f"Receipt saaf hai: {report['reads']} reads, koi masla nahi mila. "
                "Har source cite karne ke qabil hai.")
    return (f"Receipt mein {report['reads']} reads hain. "
            f"High masle: {s['high']}, warnings: {s['warning']}, notes: {s['info']}. "
            "Pehle high wale theek karein, phir report share karein.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit an agent research log (JSONL) and print a provenance receipt.")
    parser.add_argument("log", nargs="?", default="-",
                        help="JSONL file to audit, or - for stdin")
    parser.add_argument("--json", action="store_true", help="print JSON only")
    parser.add_argument("--max-age-hours", type=float, default=24.0,
                        help="reads older than this are flagged stale (default 24)")
    parser.add_argument("--min-interval-seconds", type=float, default=10.0,
                        help="minimum spacing between reads on one channel (default 10)")
    parser.add_argument("--fail-on", choices=["info", "warning", "high"], default=None,
                        help="exit 1 when a finding at or above this severity exists")
    args = parser.parse_args(argv)

    text = sys.stdin.read() if args.log == "-" else Path(args.log).read_text(encoding="utf-8")
    reads, errors = load_reads(text)
    report = audit(reads, errors, datetime.now(timezone.utc),
                   args.max_age_hours, args.min_interval_seconds)
    report["roman_urdu"] = roman_urdu_summary(report)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"ReachReceipt: {report['reads']} reads, "
              f"channels {report['channels'] or 'none'}, auth {report['auth_levels'] or 'none'}")
        for finding in report["findings"]:
            where = f"line {finding['line']}" if finding["line"] else "log"
            print(f"[{finding['severity']}] {finding['kind']} ({where}): {finding['detail']}")
        print(report["roman_urdu"])

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= floor for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
