# -*- coding: utf-8 -*-
"""What Shim6's protocol number reaches while it is not dissected (#3008).

:file:`pcapkit/protocols/internet/NotImplemented/shim6.py` holds the place of Shim6,
which #3014 dissects at IPv6 next header 140. IPv6 frames it as a generic extension
header, so the pin is on the packet's extension headers rather than its payload.

"""
from __future__ import annotations

import struct

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`, as ``module:QualName``.
IPV6_EXT = 'pcapkit.protocols.internet.ipv6_ext.protocol:IPv6_Ext'


def checksum(data: 'bytes') -> 'int':
    """The one's complement of the one's complement sum of ``data``'s 16-bit words."""
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


#: An I1 with no options: no next header, a length of one unit, type 1, the Initiator
#: Context Tag and the Initiator Nonce (RFC 5533, sections 5.3 and 5.4).
_I1 = bytes((59, 1, 1, 0)) + bytes(2) + bytes.fromhex('00a1b2c3d4e5' '01020304')
I1 = _I1[:4] + struct.pack('!H', checksum(_I1)) + _I1[6:]


class Shim6StubTests(_ledger.StubLedger):
    """Shim6, at IPv6 next header 140."""

    STUB = 'pcapkit/protocols/internet/NotImplemented/shim6.py'

    def test_ipv6_frames_the_message_generically(self) -> None:
        """The message is a generic extension header holding all but its first two octets."""
        from pcapkit.const.ipv6.extension_header import ExtensionHeader
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        octets = _ledger.generator(self, 'dispatch')._ip6(140, I1)
        packet = IPv6(octets, len(octets))
        headers = list(packet.extension_headers.items())
        self.assertEqual([(code, _ledger.class_path(header)) for code, header in headers],
                         [(ExtensionHeader.Shim6, IPV6_EXT)],
                         f'IPv6 next header 140 reaches another class: {self.landed()}')
        self.assertEqual(headers[0][1].info['data'], I1[2:])
        self.assertEqual(IPv6.from_data(packet.info).data, octets)
