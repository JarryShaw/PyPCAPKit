# -*- coding: utf-8 -*-
"""GitHub issue #3890: the IP pseudo-header walk stops at an extension header the capture cut.

``IP_Pseudo._walk`` reads the cut through ``cut_at``. A Destination Options header the capture
ends inside, past its Next Header, is as unwalked as one not captured, so the pseudo-header
takes no source from it rather than walking on to the Next Header the cut left. Every case
builds its own octets.

"""

import unittest

from tests.foundation import _roundtrip as wire

#: A Destination Options header of 16 octets (Hdr Ext Len 1), Next Header TCP, a PadN filling it.
OPTIONS = bytes([6, 1, 1, 12]) + bytes(12)


class IPPseudoCutWalkTests(unittest.TestCase):

    def test_a_cut_extension_header_ends_the_walk(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        packet = wire.ipv6(OPTIONS + wire.tcp(b'', seq=1), nxt=60)
        whole = IP_Pseudo.from_fields(ip=IPv6(packet, len(packet)))
        self.assertEqual(int(whole.info.protocol), 6)
        # every cut past the Next Header and inside the options, the header holding them
        for cut in range(42, 40 + len(OPTIONS)):
            with self.subTest(cut=cut):
                layer = IPv6(packet[:cut], cut)
                with self.assertRaisesRegex(ProtocolError, '^IP_Pseudo: Destination Options of IPv6 not parsed; '
                                                           'give src$'):
                    IP_Pseudo.from_fields(ip=layer)


if __name__ == '__main__':
    unittest.main()
