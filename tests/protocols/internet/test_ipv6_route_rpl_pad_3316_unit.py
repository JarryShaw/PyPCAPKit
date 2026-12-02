# -*- coding: utf-8 -*-
"""An RPL Source Route header whose Pad is not 0 where CmprI and CmprE are both 0 (#3316).

RFC 6554, section 3, has Pad carry 0 when CmprI and CmprE are both 0, a value rule the
reader reads past, so, as #3234 rules, a parse warns and reads on, a rebuild is byte-exact
and warns as it did, and a fresh construction raises. Wireshark 4.6.10's
``dissect_routing6_rpl`` (``epan/dissectors/packet-ipv6.c``) flags such a Pad with
``ei_ipv6_routing_rpl_cmpri_cmpre_pad`` (``PI_WARN``) and reads on; tshark 4.6.10 reports
``When cmprI equals 0 and cmprE equals 0, pad MUST equal 0 but instead was 8``. So under
``PCAPKIT_MIMIC=wireshark`` it is as unset. DPKT's ``IP6RoutingHeader`` and Scapy's
``IPv6ExtHdrRouting`` read the word holding it as reserved bits, silently, but Scapy refuses an
odd Hdr Ext Len, as the Mimic Mode table has it.

"""
from __future__ import annotations

import contextlib
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one header's value rule under a process variable, pure Python.
__tier__ = 'LATEST'

#: A TCP segment of 20 octets.
TCP = wire.tcp(b'', seq=1, ack=1)
#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def rpl(hdr_ext_len: int, cmpr_i: int, cmpr_e: int, pad: int) -> bytes:
    """An RPL Source Route header, next header TCP, its octets after the first word counting up."""
    # Segments Left 0 keeps a count below 1 clear of RFC 6554 section 4.2's Segments Left rule (#3352).
    return (bytes([6, hdr_ext_len, 3, 0, (cmpr_i << 4) | cmpr_e, pad << 4, 0, 0])
            + bytes(range(1, 8 * hdr_ext_len + 1)))


#: One address of 16 octets and 8 of Pad: a whole count, so the Pad rule alone is broken.
WHOLE = rpl(3, 0, 0, 8)
#: 16 octets and Pad 4: the count is not whole either.
SHORT = rpl(2, 0, 0, 4)
#: What each rule reports.
PAD = 'IPv6-Route: [TypeNo 3] invalid format: Pad {} with CmprI and CmprE both 0'
COUNT = 'IPv6-Route: [TypeNo 3] invalid format: Hdr Ext Len {} gives no whole number of addresses'


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class RPLPadTests(unittest.TestCase):
    """Parse, rebuild and construction of such a header, under each value."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def construct(route: bytes) -> 'Any':
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        return IPv6_Route.from_fields(next=6, type=3, seg_left=0, data=route[4:], payload=TCP)

    def test_as_unset_it_warns_rebuilds_and_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES[:2]:
            for (route, expected) in ((WHOLE, [PAD.format(8)]),
                                      (SHORT, [PAD.format(4)] + ([COUNT.format(2)] if value is None else []))):
                with self.subTest(mimic=value, route=route.hex()), mimic(value):
                    with reported() as messages:
                        proto = IPv6_Route(route + TCP)
                    self.assertEqual((messages, str(proto.protochain)), (expected, 'IPv6-Route:TCP'))
                    self.assertEqual((proto.info.pad, proto.info.cmpr_i, proto.info.cmpr_e), (route[5] >> 4, 0, 0))
                    with reported() as messages:
                        self.assertEqual(IPv6_Route.from_data(proto.info).data.hex(), (route + TCP).hex())
                    self.assertEqual(messages, expected)
                    with reported(), self.assertRaisesRegex(ProtocolError, re.escape(PAD.format(route[5] >> 4)) + '$'):
                        self.construct(route)

    def test_under_ipv6_the_chain_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        data = wire.ipv6(WHOLE + TCP, nxt=43)
        for value in VALUES[:2]:
            with self.subTest(mimic=value), mimic(value):
                with reported() as messages:
                    proto = IPv6(data)
                self.assertEqual((str(proto.protochain), messages), ('IPv6:IPv6-Route:TCP', [PAD.format(8)]))
                with reported():
                    self.assertEqual(IPv6.from_data(proto.info).data.hex(), data.hex())

    def test_dpkt_and_scapy_read_the_word_silently(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (('dpkt', WHOLE), ('dpkt', SHORT), ('scapy', SHORT))
        for (value, route) in cases:
            with self.subTest(mimic=value, route=route.hex()), mimic(value), reported() as messages:
                proto = IPv6_Route(route + TCP)
                self.assertEqual(IPv6_Route.from_data(proto.info).data.hex(), (route + TCP).hex())
                self.assertEqual(self.construct(route).data.hex(), (route + TCP).hex())
            self.assertEqual(messages, [])
        # its Hdr Ext Len of 3 is odd (#3355)
        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, 'Hdr Ext Len 3 is odd$'):
            IPv6_Route(WHOLE + TCP)

    def test_a_pad_of_0_or_a_compressed_header_is_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for route in (rpl(4, 0, 0, 0), rpl(2, 0, 1, 4)):
            for value in VALUES:
                with self.subTest(mimic=value, route=route.hex()), mimic(value), reported() as messages:
                    proto = IPv6_Route(route + TCP)
                self.assertNotIn(PAD.format(route[5] >> 4), messages)
                self.assertEqual(proto.data.hex(), (route + TCP).hex())


if __name__ == '__main__':
    unittest.main()
