# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.pop3` crawlers render the committed modules (#2964).

No registry lists every POP3 command, so its crawler reads a ``DATA`` literal
transcribed from RFC 1939, RFC 2449 and the extensions IANA's POP3 Capabilities
registry names. The response codes are IANA's POP3 Response Codes registry, fed
here as rows recorded from its CSV export. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``pop3-extension-mechanism-2.csv`` as its export reads, split at its
#: CRLF record separators as :meth:`Vendor.request` splits it; a multi-line cell
#: keeps its LF.
RESPONSE_CODES = [
    'Response Code,Response Types,Commands,Reference',
    'LOGIN-DELAY,-ERR,"USER[1], PASS, APOP, AUTH",[RFC 2449]',
    'IN-USE,-ERR,"PASS, APOP, AUTH",[RFC 2449]',
    'SYS/PERM,-ERR,All commands,[RFC 3206]',
    'SYS/TEMP,-ERR,All commands,[RFC 3206]',
    'AUTH,-ERR,"Any authentication command         \nincluding AUTH USER [2],\nPASS, or APOP.",[RFC 3206]',
    'UTF8,-ERR,"LIST, TOP, RETR",[RFC 6856]',
]


def _render(crawler: 'type', data: 'object' = None) -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from ``data`` or from its own ``DATA``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    if data is None:
        data = self._request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


class POP3CrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.pop3.command import Command
        from pcapkit.vendor.pop3.response_code import ResponseCode

        for crawler, module, data in ((Command, 'command', None),
                                      (ResponseCode, 'response_code', RESPONSE_CODES)):
            with self.subTest(crawler=crawler.__name__):
                committed = (ROOT / 'pcapkit' / 'const' / 'pop3' / f'{module}.py').read_text()
                self.assertEqual(_render(crawler, data), committed)

    def test_commands_are_the_rfcs(self) -> None:
        """RFC 1939, section 9; CAPA of RFC 2449, section 5; and every command IANA's
        POP3 Capabilities registry records as added."""
        from pcapkit.vendor.pop3.command import DATA

        self.assertEqual(list(DATA), ['USER', 'PASS', 'QUIT', 'STAT', 'LIST', 'RETR', 'DELE', 'NOOP',
                                      'RSET', 'APOP', 'TOP', 'UIDL', 'CAPA', 'STLS', 'AUTH', 'UTF8', 'LANG'])
        self.assertEqual({keyword for keyword, (_, cites) in DATA.items() if not cites[0].startswith(':rfc:`1939')},
                         {'CAPA', 'STLS', 'AUTH', 'UTF8', 'LANG'})
        self.assertEqual(DATA['QUIT'][1], (':rfc:`1939#section-4`', ':rfc:`1939#section-6`'))

    def test_response_code_rows_are_checked(self) -> None:
        """A code the case-folding lookup would miss, or a citation the role cannot
        render, raises rather than being guessed at."""
        from pcapkit.vendor.pop3.response_code import ResponseCode

        for row in ('in-use,-ERR,PASS,[RFC 2449]', 'X-NEW,-ERR,PASS,[draft-example]'):
            with self.subTest(row=row), self.assertRaises(ValueError):
                _render(ResponseCode, [RESPONSE_CODES[0], row])

    def test_link(self) -> None:
        from pcapkit.vendor.pop3.response_code import ResponseCode

        self.assertEqual(ResponseCode.LINK, 'https://www.iana.org/assignments/pop3-extension-mechanism/'
                                            'pop3-extension-mechanism-2.csv')

    def test_exports(self) -> None:
        import pcapkit.const.pop3 as const
        import pcapkit.vendor.pop3 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
