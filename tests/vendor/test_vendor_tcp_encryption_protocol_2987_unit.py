# -*- coding: utf-8 -*-
"""The TCP-ENO and MP_TCPRST crawlers render the committed modules (#2987).

Each fixture is an IANA CSV whole, as its export read on 2026-12-16, joined at its
CRLF record separators. ``MPTCPRSTReason`` inherits ``EncryptionProtocol.process``,
and its registry cites RFC sections, which the TCP-ENO registry does not. Each
fixture is fed through the crawler's own ``request``, ``count`` and ``context``,
with no fetch and no write.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: IANA's ``tcp-encryption.csv``, the TCP Encryption Protocol Identifiers.
ENO_CSV = '\r\n'.join([
    'Value,Meaning,Reference',
    '0x20,Experimental Use,[RFC 8547]',
    '0x21,TCPCRYPT_ECDHE_P256,[RFC 8548]',
    '0x22,TCPCRYPT_ECDHE_P521,[RFC 8548]',
    '0x23,TCPCRYPT_ECDHE_Curve25519,[RFC 8548]',
    '0x24,TCPCRYPT_ECDHE_Curve448,[RFC 8548]',
    '0x25-0x6f,Unassigned,',
    '0x70-0x7f,Reserved for extended values,[RFC 8547]',
]) + '\r\n'

#: IANA's ``mptcp-mp-tcprst-reason-codes.csv``, the MPTCP MP_TCPRST Reason Codes.
TCPRST_CSV = '\r\n'.join([
    'Code,Meaning,Reference',
    '0x00,Unspecified error,"[RFC 8684, Section 3.6]"',
    '0x01,MPTCP-specific error,"[RFC 8684, Section 3.6]"',
    '0x02,Lack of resources,"[RFC 8684, Section 3.6]"',
    '0x03,Administratively prohibited,"[RFC 8684, Section 3.6]"',
    '0x04,Too much outstanding data,"[RFC 8684, Section 3.6]"',
    '0x05,Unacceptable performance,"[RFC 8684, Section 3.6]"',
    '0x06,Middlebox interference,"[RFC 8684, Section 3.6]"',
    '0x07-0xff,Unassigned,',
]) + '\r\n'

#: Per crawler class, its module, the CSV it fetches, that CSV as recorded, and the
#: module it writes under :file:`pcapkit/const/tcp/`.
CRAWLERS = {
    'EncryptionProtocol': ('pcapkit.vendor.tcp.encryption_protocol',
                           'https://www.iana.org/assignments/tcp-parameters/tcp-encryption.csv',
                           ENO_CSV, 'encryption_protocol.py'),
    'MPTCPRSTReason': ('pcapkit.vendor.tcp.mp_tcprst_reason',
                       'https://www.iana.org/assignments/tcp-parameters/mptcp-mp-tcprst-reason-codes.csv',
                       TCPRST_CSV, 'mp_tcprst_reason.py'),
}


class EncryptionProtocolCrawlerTests(unittest.TestCase):
    """What ``EncryptionProtocol.process`` makes of each registry's rows."""

    def render(self, name: 'str') -> 'str':
        """The module the ``name`` crawler writes from its recorded CSV."""
        module, _, fixture, _ = CRAWLERS[name]
        (crawler,) = import_from_checkout(self, module)
        vendor, data = make_crawler(getattr(crawler, name), fixture)
        return normalize(vendor.context(data))

    def test_each_row_becomes_a_member_or_a_range(self) -> None:
        for name, line in (
                # A plain RFC citation.
                ('EncryptionProtocol', '    #: Experimental Use [:rfc:`8547`]\n    Experimental_Use = 0x20\n'),
                # An ``RFC NNNN, Section X`` citation.
                ('MPTCPRSTReason',
                 '    #: Unspecified error [:rfc:`8684#section-3.6`]\n    Unspecified_error = 0x00\n'),
                # A range, with no citation and with one.
                ('EncryptionProtocol',
                 '        if 0x25 <= value <= 0x6f:\n'
                 '            #: Unassigned\n'
                 "            return cls._unregistered_member(value, 'Unassigned')\n"),
                ('EncryptionProtocol',
                 '        if 0x70 <= value <= 0x7f:\n'
                 '            #: Reserved for extended values [:rfc:`8547`]\n'
                 "            return cls._unregistered_member(value, 'Reserved_for_extended_values')\n"),
                ('MPTCPRSTReason',
                 '        if 0x07 <= value <= 0xff:\n'
                 '            #: Unassigned\n'
                 "            return cls._unregistered_member(value, 'Unassigned')\n"),
        ):
            with self.subTest(crawler=name, line=line):
                self.assertIn(line, self.render(name))

    def test_the_committed_modules_are_the_rendered_ones(self) -> None:
        for name, (module, link, _, path) in CRAWLERS.items():
            with self.subTest(crawler=name):
                (crawler,) = import_from_checkout(self, module)
                self.assertEqual(getattr(crawler, name).LINK, link)
                committed = ROOT / 'pcapkit' / 'const' / 'tcp' / path
                self.assertEqual(self.render(name), committed.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
