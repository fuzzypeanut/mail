"""Self-tests of the licence policy's reading of an expression (tools/licenses.py, acceptable).

  python -I -B tools/test_licenses.py        (bash tests/mailhold.sh and bash tools/licenses.sh run it in the pinned container)
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from licenses import acceptable  # noqa: E402


class Expressions(unittest.TestCase):
    def test_accepted(self):
        for expression in ("MIT", "MIT OR Apache-2.0", "Apache-2.0 AND MIT", "MIT/Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0",
                           "Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", "GPL-3.0-only OR MIT",
                           "(GPL-3.0-only OR MIT) AND (Apache-2.0 OR LGPL-2.1-only)", "MIT AND (GPL-2.0-only OR (ISC AND Zlib))", "((MIT))",
                           "Unlicense OR MIT", "OFL-1.1 AND MIT OR Apache-2.0"):
            self.assertTrue(acceptable(expression), expression)

    def test_refused(self):
        # PRD 0094, "Build, tests, licences", 3: the brackets were dropped, so the first of these read as acceptable.
        for expression in ("(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0", "(MIT OR Apache-2.0) AND GPL-3.0-only", "MIT AND (GPL-3.0-only OR OFL-1.1)",
                           "GPL-3.0-only", "MIT AND GPL-3.0-only", "GPL-3.0-only AND MIT OR LGPL-2.1-only", "Apache-2.0 WITH Classpath-exception-2.0",
                           "GPL-2.0-only WITH LLVM-exception", "MIT WITH", "", "   ", "MIT OR", "OR MIT", "AND", "(MIT", "MIT)", "()", "MIT Apache-2.0",
                           "MIT AND AND ISC", "mit", "MIT or GPL-3.0-only", "MIT and Apache-2.0"):
            self.assertFalse(acceptable(expression), expression)


if __name__ == "__main__":
    unittest.main()
