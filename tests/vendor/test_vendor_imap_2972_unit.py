# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.imap` crawlers render the committed modules (#2972).

No registry lists every IMAP command, so its crawler reads a ``DATA`` literal
transcribed from RFC 3501 and RFC 9051. The response codes are IANA's IMAP
Response Codes registry, fed here as rows recorded from its CSV export. Nothing
is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``imap-response-codes-1.csv`` as its export reads, split at its CRLF
#: record separators as :meth:`Vendor.request` splits it.
RESPONSE_CODES = [
    'Response Code,Reference,Status Description (Optional)',
    'NEWNAME,[RFC 2060],obsolete',
    'REFERRAL,[RFC 2221],',
    'ALERT,[RFC 3501]; [RFC 9051],',
    'BADCHARSET,[RFC 3501]; [RFC 9051],',
    'PARSE,[RFC 3501]; [RFC 9051],',
    'PERMANENTFLAGS,[RFC 3501]; [RFC 9051],',
    'READ-ONLY,[RFC 3501]; [RFC 9051],',
    'READ-WRITE,[RFC 3501]; [RFC 9051],',
    'TRYCREATE,[RFC 3501]; [RFC 9051],',
    'UIDNEXT,[RFC 3501]; [RFC 9051],',
    'UIDVALIDITY,[RFC 3501]; [RFC 9051],',
    'UNSEEN,[RFC 3501]; [RFC 9051],',
    'UNKNOWN-CTE,[RFC 3516]; [RFC 9051],',
    'UIDNOTSTICKY,[RFC 4315]; [RFC 9051],',
    'APPENDUID,[RFC 4315]; [RFC 9051],',
    'COPYUID,[RFC 4315]; [RFC 9051],',
    'URLMECH,[RFC 4467],',
    'TOOBIG,[RFC 4469],',
    'BADURL,[RFC 4469],',
    'HIGHESTMODSEQ,[RFC 4551],',
    'NOMODSEQ,[RFC 4551],',
    'MODIFIED,[RFC 4551],',
    'COMPRESSIONACTIVE,[RFC 4978],',
    'CLOSED,[RFC 5162]; [RFC 9051],',
    'NOTSAVED,[RFC 5182],',
    'BADCOMPARATOR,[RFC 5255],',
    'ANNOTATE,[RFC 5257],',
    'ANNOTATIONS,[RFC 5257],',
    'TEMPFAIL,[RFC 5259],',
    'MAXCONVERTMESSAGES,[RFC 5259],',
    'MAXCONVERTPARTS,[RFC 5259],',
    'NOUPDATE,[RFC 5267],',
    'NOTIFICATIONOVERFLOW,[RFC 5465],',
    'BADEVENT,[RFC 5465],',
    'UNDEFINED-FILTER,[RFC 5466],',
    'METADATA,[RFC 5464],',
    'UNAVAILABLE,[RFC 5530]; [RFC 9051],',
    'AUTHENTICATIONFAILED,[RFC 5530]; [RFC 9051],',
    'AUTHORIZATIONFAILED,[RFC 5530]; [RFC 9051],',
    'EXPIRED,[RFC 5530]; [RFC 9051],',
    'PRIVACYREQUIRED,[RFC 5530]; [RFC 9051],',
    'CONTACTADMIN,[RFC 5530]; [RFC 9051],',
    'NOPERM,[RFC 5530]; [RFC 9051],',
    'INUSE,[RFC 5530]; [RFC 9051],',
    'EXPUNGEISSUED,[RFC 5530]; [RFC 9051],',
    'CORRUPTION,[RFC 5530]; [RFC 9051],',
    'SERVERBUG,[RFC 5530]; [RFC 9051],',
    'CLIENTBUG,[RFC 5530]; [RFC 9051],',
    'CANNOT,[RFC 5530]; [RFC 9051],',
    'LIMIT,[RFC 5530]; [RFC 9051],',
    'OVERQUOTA,[RFC 5530]; [RFC 9051],',
    'ALREADYEXISTS,[RFC 5530]; [RFC 9051],',
    'NONEXISTENT,[RFC 5530]; [RFC 9051],',
    'USEATTR,[RFC 6154],',
    'DOWNGRADED,[RFC 6858],',
    'MAILBOXID,[RFC 8474],',
    'CAPABILITY,[RFC 3501]; [RFC 9051],',
    'HASCHILDREN,[RFC 9051],',
    'UIDREQUIRED,[RFC 9586],',
    'INPROGRESS,[RFC 9585],',
    'TOOMANY,[RFC 10022],',
    'TOOFEW,[RFC 10022],',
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


class IMAPCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.imap.command import Command
        from pcapkit.vendor.imap.response_code import ResponseCode

        for crawler, module, data in ((Command, 'command', None),
                                      (ResponseCode, 'response_code', RESPONSE_CODES)):
            with self.subTest(crawler=crawler.__name__):
                committed = (ROOT / 'pcapkit' / 'const' / 'imap' / f'{module}.py').read_text()
                self.assertEqual(_render(crawler, data), committed)

    def test_commands_are_the_rfcs(self) -> None:
        """RFC 9051, section 6, in its order, and the commands of RFC 3501, section 6,
        it removed."""
        from pcapkit.vendor.imap.command import DATA

        self.assertEqual(list(DATA), ['CAPABILITY', 'NOOP', 'LOGOUT', 'STARTTLS', 'AUTHENTICATE', 'LOGIN',
                                      'ENABLE', 'SELECT', 'EXAMINE', 'CREATE', 'DELETE', 'RENAME', 'SUBSCRIBE',
                                      'UNSUBSCRIBE', 'LIST', 'LSUB', 'NAMESPACE', 'STATUS', 'APPEND', 'IDLE',
                                      'CHECK', 'CLOSE', 'UNSELECT', 'EXPUNGE', 'SEARCH', 'FETCH', 'STORE', 'COPY',
                                      'MOVE', 'UID'])
        cited = {rfc: {keyword for keyword, (_, cites) in DATA.items()
                       if any(cite.startswith(f':rfc:`{rfc}#') for cite in cites)} for rfc in (3501, 9051)}
        self.assertEqual(set(DATA) - cited[3501], {'ENABLE', 'NAMESPACE', 'IDLE', 'UNSELECT', 'MOVE'})
        self.assertEqual(set(DATA) - cited[9051], {'LSUB', 'CHECK'})
        self.assertEqual(DATA['LOGIN'][1], (':rfc:`3501#section-6.2.3`', ':rfc:`9051#section-6.2.3`'))

    def test_lookups_fold_case(self) -> None:
        """Command names and response codes are not case-sensitive (RFC 9051, section 9)."""
        from pcapkit.const.imap.command import Command
        from pcapkit.const.imap.response_code import ResponseCode

        for registry, value, member in ((Command, 'login', Command.LOGIN), (Command, 'Uid', Command.UID),
                                        (ResponseCode, 'read-write', ResponseCode.READ_WRITE),
                                        (ResponseCode, 'Alert', ResponseCode.ALERT)):
            with self.subTest(value=value):
                self.assertIs(registry(value), member)
                self.assertIs(registry.get(value), member)
        for registry, value, name in ((Command, 'xfoo', 'XFOO'), (ResponseCode, 'x-Foo', 'X-FOO')):
            with self.subTest(value=value):
                member = registry(value)
                self.assertEqual((member.name, member.value), (name, value))
        for registry, value in ((Command, 1), (ResponseCode, 1), (ResponseCode, 'A B'), (ResponseCode, 'A]')):
            with self.subTest(value=value), self.assertRaises(ValueError):
                registry(value)
        for registry in (Command, ResponseCode):
            with self.subTest(registry=registry.__name__), self.assertRaises(ValueError):
                registry.get(1)

    def test_response_code_rows_are_checked(self) -> None:
        """A code the case-folding lookup would miss, or a citation the role cannot
        render, raises rather than being guessed at."""
        from pcapkit.vendor.imap.response_code import ResponseCode

        for row in ('alert,[RFC 3501],', 'A B,[RFC 3501],', 'X-NEW,[draft-example],'):
            with self.subTest(row=row), self.assertRaises(ValueError):
                _render(ResponseCode, [RESPONSE_CODES[0], row])

    def test_link(self) -> None:
        from pcapkit.vendor.imap.response_code import ResponseCode

        self.assertEqual(ResponseCode.LINK,
                         'https://www.iana.org/assignments/imap-response-codes/imap-response-codes-1.csv')

    def test_exports(self) -> None:
        import pcapkit.const.imap as const
        import pcapkit.vendor.imap as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
