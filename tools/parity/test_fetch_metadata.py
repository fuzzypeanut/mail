"""Tests of fetch_metadata.py's retries. No network: the opener is a stand-in."""
import io
import pathlib
import sys
import unittest
import urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import fetch_metadata  # noqa: E402


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def http(code):
    return urllib.error.HTTPError("https://example.test/x", code, "status", None, None)


def opener(script):
    steps = list(script)
    calls = []

    def call(url, timeout):
        calls.append(url)
        step = steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return Answer(step)

    return call, calls


class Fetch(unittest.TestCase):
    def run_fetch(self, script):
        call, calls = opener(script)
        pauses = []
        body = fetch_metadata.fetch("https://example.test/x", opener=call, sleep=pauses.append, log=io.StringIO())
        return body, calls, pauses

    def test_first_answer_is_used(self):
        body, calls, pauses = self.run_fetch([b"file"])
        self.assertEqual((body, len(calls), pauses), (b"file", 1, []))

    def test_a_503_is_asked_again(self):
        body, calls, pauses = self.run_fetch([http(503), http(503), b"file"])
        self.assertEqual((body, len(calls), pauses), (b"file", 3, [2, 5]))

    def test_429_timeout_and_dropped_connection_are_asked_again(self):
        body, calls, _ = self.run_fetch([http(429), TimeoutError(), urllib.error.URLError("reset"), b"file"])
        self.assertEqual((body, len(calls)), (b"file", 4))

    def test_it_gives_up_after_the_last_attempt(self):
        with self.assertRaises(urllib.error.HTTPError):
            self.run_fetch([http(503)] * fetch_metadata.ATTEMPTS)
        call, calls = opener([http(503)] * fetch_metadata.ATTEMPTS)
        with self.assertRaises(urllib.error.HTTPError):
            fetch_metadata.fetch("u", opener=call, sleep=lambda _: None, log=io.StringIO())
        self.assertEqual(len(calls), fetch_metadata.ATTEMPTS)

    def test_a_missing_file_fails_at_once(self):
        for code in (400, 403, 404, 410):
            call, calls = opener([http(code), b"file"])
            with self.assertRaises(urllib.error.HTTPError):
                fetch_metadata.fetch("u", opener=call, sleep=lambda _: None, log=io.StringIO())
            self.assertEqual(len(calls), 1, code)

    def test_other_errors_fail_at_once(self):
        call, calls = opener([ValueError("unknown url type"), b"file"])
        with self.assertRaises(ValueError):
            fetch_metadata.fetch("u", opener=call, sleep=lambda _: None, log=io.StringIO())
        self.assertEqual(len(calls), 1)

    def test_a_wrong_hash_is_never_asked_again(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            baseline = pathlib.Path(tmp) / "baseline.json"
            baseline.write_text(json.dumps({"public_metadata": [{"id": "a", "url": "u", "sha256": "0" * 64}]}))
            call, calls = opener([b"other", b"other"])
            real = fetch_metadata.urllib.request.urlopen
            fetch_metadata.urllib.request.urlopen = call
            try:
                defaults = fetch_metadata.fetch.__defaults__
                fetch_metadata.fetch.__defaults__ = (call,) + defaults[1:]
                with self.assertRaises(SystemExit):
                    fetch_metadata.main(str(baseline), str(pathlib.Path(tmp) / "out"))
            finally:
                fetch_metadata.fetch.__defaults__ = defaults
                fetch_metadata.urllib.request.urlopen = real
            self.assertEqual(len(calls), 1)
            self.assertFalse((pathlib.Path(tmp) / "out" / "a.txt").exists())


if __name__ == "__main__":
    unittest.main()
