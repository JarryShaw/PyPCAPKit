# -*- coding: utf-8 -*-
"""The POP3 command crawler marks ``PASS`` alone for bandit (#3610).

bandit's B105 reads ``PASS = 'PASS'`` as a hardcoded password. The crawler writes
the ``# nosec B105`` that silences it, so a regenerated
:mod:`pcapkit.const.pop3.command` keeps it, and writes it on no other member.

"""
from __future__ import annotations

import re
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: A member line as the crawler writes it: the keyword, valued itself, and what
#: trails the assignment.
MEMBER = re.compile(r"^(?P<name>[A-Z0-9]+) = '(?P=name)'(?P<tail>.*)$")


class POP3NosecTests(unittest.TestCase):
    """The B105 marker on the crawler's members."""

    def test_only_pass_carries_the_b105_marker(self) -> None:
        from pcapkit.vendor.pop3.command import DATA, Command

        crawler = object.__new__(Command)
        tails = {}
        for entry in crawler.process(DATA):
            match = MEMBER.match(entry.splitlines()[-1].strip())
            self.assertIsNotNone(match, entry)
            tails[match['name']] = match['tail']

        self.assertEqual(list(tails), list(DATA))
        self.assertEqual({name: tail for name, tail in tails.items() if tail},
                         {'PASS': '  # nosec B105'})


if __name__ == '__main__':
    unittest.main()
