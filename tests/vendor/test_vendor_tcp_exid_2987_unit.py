# -*- coding: utf-8 -*-
"""The TCP ExID crawler renders the committed module (#2987).

The fixture is IANA's ``tcp-udp-exids.csv`` whole, as its export read on 2026-12-18,
joined at its CRLF record separators. It is fed through the crawler's own ``request``,
``count`` and ``context``, with no fetch and no write.

"""
from __future__ import annotations

import unittest

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: IANA's ``tcp-udp-exids.csv``, the TCP/UDP Experimental Option Experiment Identifiers.
CSV = '\r\n'.join([
    'Value,Protocol,Description,Reference',
    '0x00AC,TCP,TCP ACK Rate Request,[draft-gomez-tcpm-ack-rate-request-02]',
    '0x00BD,TCP,Bidirectional Traceroute,[Kevin_Vermeulen]',
    '0x00D1,TCP,SIO LOCAL-ID,[draft-cmcc-tcp-sro-03]',
    '0x00D1,UDP,"SIO LOCAL-ID, per [RFC 9868]",[draft-cmcc-tcp-sro-03]',
    '0x00D2,TCP,SIO PEER-ID,[draft-cmcc-tcp-sro-03]',
    '0x00D2,UDP,"SIO PEER-ID, per [RFC 9868]",[draft-cmcc-tcp-sro-03]',
    '0x0348,TCP,HOST_ID,[RFC 7974]',
    '0x0A0D,TCP,Autonomous System Compensation,[draft-donnerhacke-linktax-02]',
    '0x0CA0,TCP,TCP Capability Option,[draft-boucadair-tcpm-capability-option-00]',
    '0x0ED0,TCP,Extended Data Offset,[draft-ietf-tcpm-tcp-edo-00]',
    '0x454E,TCP,TCP-ENO [2],[RFC 8547]',
    '0x5323,TCP,Service Number,[draft-touch-tcpm-sno-00]',
    '0x6F7D,TCP,SCONE-TCP,[draft-eddy-tcpm-scone-01]',
    '0x75ECFFEE,TCP,Timestamp Interval,[draft-trammell-tcpm-timestamp-interval-00]',
    '0xACC0,TCP,AccECN Experimental Option - Order 0 (current and new implementations SHOULD use option kind '
    '172),[RFC 9768]',
    '0xACC1,TCP,AccECN Experimental Option - Order 1 (current and new implementations SHOULD use option kind '
    '174),[RFC 9768]',
    '0xACCE,TCP,AccECN Experimental Option (current and new implementations SHOULD use option kinds 172 or '
    '174),[RFC 9768]',
    '0xE2D4C3D9,TCP,Shared Memory Communications over RMDA protocol,[RFC 7609]',
    '0xF989,TCP,Fast Open (current and new implementations SHOULD use option 34),[RFC 7413]',
    '0xF990,TCP,Low Latency,[draft-wang-tcpm-low-latency-opt-00]',
]) + '\r\n'


class ExIDCrawlerTests(unittest.TestCase):
    """What ``ExID.process`` makes of IANA's rows."""

    def render(self, data: 'str' = CSV) -> 'str':
        """The module the crawler writes from ``data``."""
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.tcp.exid')
        vendor, rows = make_crawler(crawler.ExID, data)
        return normalize(vendor.context(rows))

    def test_each_tcp_row_becomes_a_member(self) -> None:
        module = self.render()
        for line in (
                # A draft citation, and a person's with its underscore spaced.
                '    #: TCP ACK Rate Request [draft-gomez-tcpm-ack-rate-request-02]\n    TCP_ACK_Rate_Request = 0x00AC\n',
                '    #: Bidirectional Traceroute [Kevin Vermeulen]\n    Bidirectional_Traceroute = 0x00BD\n',
                # A footnote marker dropped, and an RFC citation.
                '    #: TCP-ENO [:rfc:`8547`]\n    TCP_ENO = 0x454E\n',
                # A 32-bit value, kept as IANA writes it.
                '    Timestamp_Interval = 0x75ECFFEE\n',
                # The parenthesis out of the name, but in the comment.
                '    #: Fast Open (current and new implementations SHOULD use option 34)\n'
                '    #: [:rfc:`7413`]\n    Fast_Open = 0xF989\n',
        ):
            with self.subTest(line=line):
                self.assertIn(line, module)

    def test_the_udp_rows_are_left_out(self) -> None:
        module = self.render()
        self.assertNotIn('RFC 9868', module)
        self.assertEqual((module.count('SIO_LOCAL_ID = 0x00D1'), module.count('SIO_PEER_ID = 0x00D2')), (1, 1))

    def test_a_row_naming_tcp_among_others_is_kept(self) -> None:
        module = self.render('\r\n'.join(['Value,Protocol,Description,Reference',
                                          '0x1234,"TCP, UDP",Shared Experiment,[RFC 9868]']) + '\r\n')
        self.assertIn('    #: Shared Experiment [:rfc:`9868`]\n    Shared_Experiment = 0x1234\n', module)

    def test_the_committed_module_is_the_rendered_one(self) -> None:
        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.tcp.exid')
        self.assertEqual(crawler.ExID.LINK, 'https://www.iana.org/assignments/tcp-parameters/tcp-udp-exids.csv')
        committed = ROOT / 'pcapkit' / 'const' / 'tcp' / 'exid.py'
        self.assertEqual(self.render(), committed.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
