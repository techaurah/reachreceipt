import unittest
from datetime import datetime, timezone

from reachreceipt import audit, load_reads, roman_urdu_summary

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


def run(text, max_age=24, interval=10):
    reads, errors = load_reads(text)
    return audit(reads, errors, NOW, max_age, interval)


def kinds(report):
    return {f["kind"] for f in report["findings"]}


class ReachReceiptTests(unittest.TestCase):
    def test_clean_log_has_no_findings(self):
        report = run(
            '{"url": "https://example.com/a", "channel": "web", '
            '"fetched_at": "2026-12-22T11:00:00Z", "auth": "public"}\n'
        )
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["domains"], {"example.com": 1})

    def test_missing_fields_are_warnings(self):
        report = run('{"notes": "read something useful"}\n')
        self.assertTrue(
            {"missing_url", "missing_channel", "missing_fetched_at"} <= kinds(report)
        )

    def test_stale_and_duplicate_reads(self):
        line = (
            '{"url": "https://example.com/a", "channel": "web", '
            '"fetched_at": "2026-12-20T11:00:00Z"}\n'
        )
        report = run(line + line.replace("20T11", "20T12"))
        self.assertIn("stale_read", kinds(report))
        self.assertIn("duplicate_read", kinds(report))

    def test_reads_too_close_on_same_channel(self):
        report = run(
            '{"url": "https://example.com/a", "channel": "reddit", '
            '"fetched_at": "2026-12-22T11:00:00Z"}\n'
            '{"url": "https://example.com/b", "channel": "reddit", '
            '"fetched_at": "2026-12-22T11:00:03Z"}\n'
        )
        self.assertIn("reads_too_close", kinds(report))

    def test_logged_in_read_is_flagged_for_review(self):
        report = run(
            '{"url": "https://example.com/a", "channel": "x", '
            '"fetched_at": "2026-12-22T11:00:00Z", "auth": "login"}\n'
        )
        self.assertIn("logged_in_read", kinds(report))

    def test_secret_in_notes_is_high(self):
        report = run(
            '{"url": "https://example.com/a", "channel": "web", '
            '"fetched_at": "2026-12-22T11:00:00Z", '
            '"notes": "used cookie: abcdefgh12345678 for this"}\n'
        )
        secret = [f for f in report["findings"] if f["kind"] == "secret_in_notes"]
        self.assertEqual(secret[0]["severity"], "high")
        self.assertNotIn("abcdefgh12345678", secret[0]["detail"])

    def test_bad_json_line_is_reported_not_fatal(self):
        report = run("not json\n")
        self.assertIn("unreadable_line", kinds(report))
        self.assertEqual(report["reads"], 0)

    def test_roman_urdu_summary_mentions_counts(self):
        report = run('{"notes": "x"}\n')
        self.assertIn("warnings", roman_urdu_summary(report))


if __name__ == "__main__":
    unittest.main()
