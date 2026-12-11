# -*- coding: utf-8 -*-
"""How IPv6 reads ECN while its Traffic Class is not divided (#3008).

:file:`pcapkit/protocols/internet/NotImplemented/ecn.py` holds the place of ECN, which
#3000 reads apart from DSCP in IPv6's Traffic Class. IPv6 keeps the Traffic Class as
one field, so there is no code or port to probe, and the pin is on that field.

"""
from __future__ import annotations

from tests.protocols.undissected import _ledger

#: Test tier (#1958): a pin on what the messages of a placeholder protocol reach.
__tier__ = 'LATEST'

#: DSCP EF and the ECN codepoint CE (RFC 3246; RFC 3168, section 5).
TRAFFIC_CLASS = 46 << 2 | 0b11


class ECNStubTests(_ledger.StubLedger):
    """ECN, in IPv6's Traffic Class."""

    STUB = 'pcapkit/protocols/internet/NotImplemented/ecn.py'

    def test_ipv6_keeps_the_traffic_class_whole(self) -> None:
        """The Traffic Class reads as one integer and rebuilds byte for byte (RFC 8200, section 7)."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        octets = IPv6.from_fields(traffic_class=TRAFFIC_CLASS, next=59, src='2001:db8::1', dst='2001:db8::2',
                                  payload=b'').data
        packet = IPv6(octets, len(octets))
        traffic_class = packet.info['class']
        self.assertIs(type(traffic_class), int, f'the Traffic Class is no longer one field: {self.landed()}')
        self.assertEqual(traffic_class, TRAFFIC_CLASS)
        self.assertEqual(IPv6.from_data(packet.info).data, octets)
