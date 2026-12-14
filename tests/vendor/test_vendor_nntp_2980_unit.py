# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.nntp` crawlers render their ``DATA`` into the committed modules (#2980).

No registry lists NNTP's commands or response codes, so each crawler reads a ``DATA``
literal transcribed from RFC 3977 and its extensions, and running it reproduces its
:mod:`pcapkit.const.nntp` module byte for byte. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]


def _render(crawler: 'type') -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    data = self._request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


class NNTPCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.nntp.command import Command
        from pcapkit.vendor.nntp.response_code import ResponseCode

        for crawler, module in ((Command, 'command'), (ResponseCode, 'response_code')):
            with self.subTest(crawler=crawler.__name__):
                committed = (ROOT / 'pcapkit' / 'const' / 'nntp' / f'{module}.py').read_text()
                self.assertEqual(_render(crawler), committed)

    def test_data_is_the_rfcs(self) -> None:
        """The commands of RFC 3977, appendix B, and the codes of appendix C, then the extensions'."""
        from pcapkit.vendor.nntp.command import DATA as COMMANDS
        from pcapkit.vendor.nntp.response_code import DATA as CODES

        self.assertEqual(list(COMMANDS), [
            'ARTICLE', 'BODY', 'CAPABILITIES', 'DATE', 'GROUP', 'HDR', 'HEAD', 'HELP', 'IHAVE', 'LAST', 'LIST',
            'LISTGROUP', 'MODE', 'NEWGROUPS', 'NEWNEWS', 'NEXT', 'OVER', 'POST', 'QUIT', 'STAT',
            'AUTHINFO', 'STARTTLS', 'CHECK', 'TAKETHIS', 'COMPRESS',
        ])
        added = {code: cites for code, (_, cites) in CODES.items() if cites != (':rfc:`3977#appendix-C`',)}
        self.assertEqual(added, {
            203: (':rfc:`4644#section-4`',), 206: (':rfc:`8054#section-6`',), 238: (':rfc:`4644#section-4`',),
            239: (':rfc:`4644#section-4`',), 281: (':rfc:`4643#section-4`',), 283: (':rfc:`4643#section-4`',),
            381: (':rfc:`4643#section-4`',), 382: (':rfc:`4642#section-4`',), 383: (':rfc:`4643#section-4`',),
            431: (':rfc:`4644#section-4`',), 438: (':rfc:`4644#section-4`',), 439: (':rfc:`4644#section-4`',),
            481: (':rfc:`4643#section-4`',), 482: (':rfc:`4643#section-4`',), 580: (':rfc:`4642#section-4`',),
        })
        # neither RFC 3977 nor a registered extension takes an x9x code (section 3.2)
        self.assertFalse([code for code in CODES if code // 10 % 10 == 9])
        self.assertEqual(sorted(CODES), list(CODES))

    def test_exports(self) -> None:
        import pcapkit.const.nntp as const
        import pcapkit.vendor.nntp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
