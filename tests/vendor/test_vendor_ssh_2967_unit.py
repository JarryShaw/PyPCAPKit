# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.ssh` crawler renders the committed module (#2967).

The message numbers are IANA's Message Numbers registry of the Secure Shell
(SSH) Protocol Parameters, fed here as rows recorded from its CSV export.
Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``ssh-parameters-1.csv`` as its export reads, split at its CRLF
#: record separators as :meth:`Vendor.request` splits it.
MESSAGE_NUMBERS = [
    'Value,Message ID,Reference',
    '0,Reserved,',
    '1,SSH_MSG_DISCONNECT,[RFC 4253]',
    '2,SSH_MSG_IGNORE,[RFC 4253]',
    '3,SSH_MSG_UNIMPLEMENTED,[RFC 4253]',
    '4,SSH_MSG_DEBUG,[RFC 4253]',
    '5,SSH_MSG_SERVICE_REQUEST,[RFC 4253]',
    '6,SSH_MSG_SERVICE_ACCEPT,[RFC 4253]',
    '7,SSH_MSG_EXT_INFO,[RFC 8308]',
    '8,SSH_MSG_NEWCOMPRESS,[RFC 8308]',
    '9-19,Unassigned (Transport layer generic),',
    '20,SSH_MSG_KEXINIT,[RFC 4253]',
    '21,SSH_MSG_NEWKEYS,[RFC 4253]',
    '22-29,Unassigned (Algorithm negotiation),',
    '30-49,Reserved (key exchange method specific),[RFC 4251]',
    '50,SSH_MSG_USERAUTH_REQUEST,[RFC 4252]',
    '51,SSH_MSG_USERAUTH_FAILURE,[RFC 4252]',
    '52,SSH_MSG_USERAUTH_SUCCESS,[RFC 4252]',
    '53,SSH_MSG_USERAUTH_BANNER,[RFC 4252]',
    '54-59,Unassigned (User authentication generic),',
    '60,SSH_MSG_USERAUTH_INFO_REQUEST,[RFC 4256]',
    '61,SSH_MSG_USERAUTH_INFO_RESPONSE,[RFC 4256]',
    '62-79,Reserved (User authentication method specific),[RFC 4251]',
    '80,SSH_MSG_GLOBAL_REQUEST,[RFC 4254]',
    '81,SSH_MSG_REQUEST_SUCCESS,[RFC 4254]',
    '82,SSH_MSG_REQUEST_FAILURE,[RFC 4254]',
    '83-89,Unassigned (Connection protocol generic),',
    '90,SSH_MSG_CHANNEL_OPEN,[RFC 4254]',
    '91,SSH_MSG_CHANNEL_OPEN_CONFIRMATION,[RFC 4254]',
    '92,SSH_MSG_CHANNEL_OPEN_FAILURE,[RFC 4254]',
    '93,SSH_MSG_CHANNEL_WINDOW_ADJUST,[RFC 4254]',
    '94,SSH_MSG_CHANNEL_DATA,[RFC 4254]',
    '95,SSH_MSG_CHANNEL_EXTENDED_DATA,[RFC 4254]',
    '96,SSH_MSG_CHANNEL_EOF,[RFC 4254]',
    '97,SSH_MSG_CHANNEL_CLOSE,[RFC 4254]',
    '98,SSH_MSG_CHANNEL_REQUEST,[RFC 4254]',
    '99,SSH_MSG_CHANNEL_SUCCESS,[RFC 4254]',
    '100,SSH_MSG_CHANNEL_FAILURE,[RFC 4254]',
    '101-127,Unassigned (Channel related messages),',
    '128-191,Reserved (for client protocols),',
    '192-255,Reserved for Private Use (local extensions),',
]


def _render(crawler: 'type', data: 'list[str]') -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from ``data``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


class SSHCrawlerTests(unittest.TestCase):
    """The crawler against its committed module."""

    def test_crawler_reproduces_its_module(self) -> None:
        from pcapkit.vendor.ssh.message_number import MessageNumber

        committed = (ROOT / 'pcapkit' / 'const' / 'ssh' / 'message_number.py').read_text()
        self.assertEqual(_render(MessageNumber, MESSAGE_NUMBERS), committed)

    def test_every_number_resolves(self) -> None:
        """The range rows cover every value of the one-octet field (RFC 4253, section 6)."""
        from pcapkit.const.ssh.message_number import MessageNumber

        self.assertEqual(MessageNumber.get(21), MessageNumber.SSH_MSG_NEWKEYS)
        for value, name in ((9, 'Unassigned'), (30, 'Reserved'), (128, 'Reserved'),
                            (192, 'Reserved_for_Private_Use'), (255, 'Reserved_for_Private_Use')):
            with self.subTest(value=value):
                self.assertEqual((int(MessageNumber.get(value)), MessageNumber.get(value).name), (value, name))
        for value in (-1, 256):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MessageNumber.get(value)

    def test_link(self) -> None:
        from pcapkit.vendor.ssh.message_number import MessageNumber

        self.assertEqual(MessageNumber.LINK, 'https://www.iana.org/assignments/ssh-parameters/ssh-parameters-1.csv')

    def test_exports(self) -> None:
        import pcapkit.const.ssh as const
        import pcapkit.vendor.ssh as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
