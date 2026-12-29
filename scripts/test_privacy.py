"""Synthetic checks for the public rules. Run with python3 scripts/test_privacy.py."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_privacy as privacy


class PrivacyTests(unittest.TestCase):
    def test_examples_and_middle_labels(self):
        for data in (b"server.example.com", b"proxy.corp.example.org",
                     b"/home/user/demo", rb"C:\\Users\\admin\\sample"):
            privacy.check(data)

    def test_sensitive_text_is_not_quoted(self):
        for data in (b"account@" + b"campus" + b".edu", b"server" + b"%2ecorp",
                     b"/Users" + b"/personal/demo", b"/home" + b"/operator",
                     b"report" + b"\x00", b"data\xff", b"-----BEGIN " + b"PRIVATE KEY-----",
                     b"PSRP-Delivery-" + b"123.txt"):
            with self.assertRaises(privacy.Blocked) as raised:
                privacy.check(data)
            self.assertNotIn(data, str(raised.exception).encode())

    def test_artifacts(self):
        for path in (b"build/tool.exe", b"tmp/run.log", b"config/.env", b"auth.keytab"):
            with self.assertRaises(privacy.Blocked):
                privacy.check(path, path=True)

    def test_intermediate_commit_is_checked(self):
        base, head = "1" * 40, "3" * 40
        middle = b"2" * 40

        def git(*args):
            if args[0] == "rev-parse":
                return b"false\n"
            if args[0] == "rev-list":
                return head.encode() + b"\n" + middle + b"\n"
            if args[0] == "ls-tree":
                if args[-1] == middle:
                    return b"100644 blob " + b"4" * 40 + b"\tdebug.log\0"
                return b""
            if args[:2] == ("cat-file", "commit"):
                return b"ordinary change"
            raise AssertionError("unexpected Git invocation")

        with patch.object(privacy, "git", git), self.assertRaisesRegex(privacy.Blocked, "artifact"):
            privacy.history(base, head)


if __name__ == "__main__":
    unittest.main()
