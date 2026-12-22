# ReachReceipt

Your agent can read the whole internet now. Can it show its receipts?

Tools like Agent Reach give AI agents read access to X, Reddit, YouTube, GitHub, Bilibili and more. That is powerful, and it creates a quiet problem for small businesses: a research report lands on your desk, but nobody can tell which sources were actually read, how fresh they are, whether a logged in account was used, or whether a cookie ended up pasted into the notes.

ReachReceipt audits the research log your agent leaves behind and prints a provenance receipt a human can check in seconds.

## What it checks

- Missing citation fields: a read with no URL, channel or timestamp cannot be cited or rechecked
- Stale reads older than a freshness window you choose
- Duplicate reads of the same URL
- Reads spaced too close together on one channel, a simple rate limit guard
- Logged in reads, flagged for a human to review account risk and platform terms
- Secret looking strings in notes (tokens, cookies, passwords), flagged high and never echoed back

Read only, no network, Python standard library only. It never reads the platforms itself, it only audits the log.

## Quick start

```bash
python reachreceipt.py examples/reads.jsonl
python reachreceipt.py examples/reads.jsonl --json
cat reads.jsonl | python reachreceipt.py - --fail-on warning
```

Example output:

```text
ReachReceipt: 3 reads, channels {'reddit': 2, 'youtube': 1}, auth {'login': 1, 'public': 2}
[info] duplicate_read (log): https://www.reddit.com/r/smallbusiness/example read 2 times
[info] logged_in_read (line 3): read used a logged in account, review account risk and terms
Receipt mein 3 reads hain. High masle: 0, warnings: 0, notes: 2. Pehle high wale theek karein, phir report share karein.
```

Every run ends with a short Roman Urdu summary, so a non technical owner in Lahore or Karachi can read the verdict without decoding the findings list. Example: "Receipt saaf hai" means the log is clean and every source can be cited.

## Log format

One JSON object per line:

```json
{"url": "https://example.com/post", "channel": "reddit", "fetched_at": "2026-12-22T09:00:00Z", "auth": "public", "notes": "why this source matters"}
```

`auth` is `public` for open pages and `login` when a signed in account was used. Only `url`, `channel` and `fetched_at` are needed for a citable receipt.

## Use it as a gate

```bash
python reachreceipt.py reads.jsonl --fail-on high
```

Exit code 1 when a finding at or above the chosen severity exists, so CI or a scheduled agent job can stop a report that carries secrets or uncitable sources.

## Why TechAura built this

TechAura builds AI lead automation for small businesses. Research agents that read the web are only trustworthy when the owner can audit what was read, when, and with whose account. ReachReceipt is that audit step, small enough to run anywhere.

Inspired by the read access layer popularised by Agent Reach (Panniantong/Agent-Reach, MIT). This is original TechAura code, not a fork, and it does not copy Agent Reach code or channels. It audits logs, whoever produced them.

## Tests

```bash
python -m unittest -v
```

CI runs the tests on Ubuntu and Windows with Python 3.10 and 3.12.

## Licence

MIT. See LICENSE.
