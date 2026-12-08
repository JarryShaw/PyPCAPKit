# -*- coding: utf-8 -*-
"""IPv6-Route refuses a Source Route header of an odd Hdr Ext Len with ``ProtocolError``
(GitHub issue #3238).

RFC 2460 section 4.4 has a Type 0 Routing header's Hdr Ext Len two times its number of
addresses (RFC 8200 obsoletes it, and RFC 5095 deprecates Type 0). The address list
raised ``FieldValueError`` ahead of its reader's own ``ProtocolError``, and a next-layer
fallback keeps the first loud (#2588); a ``ProtocolError`` keeps the header raw quietly. A
parse reads such a header on (#3380), so the refusal is a construction's, and under
``PCAPKIT_MIMIC=scapy`` that of a parse cut short of what Scapy 2.8.0 reads as the header.
A real pcapkit bug at the same site stays loud.

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest
from unittest import mock

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as wire

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'


def source_route(hdr_ext_len: int) -> bytes:
    """A Source Route header, next header 59 and Segments Left 1 if it holds an address, of ``hdr_ext_len``."""
    # RFC 2460 section 4.4 has Segments Left be at most the address count (#3352).
    return bytes([59, hdr_ext_len, 0, min(hdr_ext_len // 2, 1)]) + bytes(4) + bytes(i % 256 for i in range(hdr_ext_len * 8))


class SourceRouteRefusalTests(unittest.TestCase):
    """An odd Hdr Ext Len is refused with ``ProtocolError``, quietly behind IPv6."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_a_construction_raises_protocol_error(self) -> None:
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        for length in (1, 3, 5, 255):
            raw = source_route(length)
            with self.subTest(hdr_ext_len=length):
                with self.assertLogs('pcapkit', level='CRITICAL'):
                    with self.assertRaises(ProtocolError) as context:
                        IPv6_Route.from_fields(next=59, type=0, seg_left=raw[3], data=raw[4:])
                self.assertNotIsInstance(context.exception, FieldValueError)
                self.assertEqual(str(context.exception),
                                 f'IPv6-Route: [TypeNo 0] invalid format: Hdr Ext Len {length} is odd')

    def test_refused_under_ipv6_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities import config

        # cut inside Reserved, which Scapy 2.8.0 cannot read either
        for length in (1, 3, 5, 255):
            raw = wire.ipv6(source_route(length)[:6], nxt=43)
            with self.subTest(hdr_ext_len=length), mock.patch.object(config, 'MIMIC', 'scapy'):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv6 = IPv6(raw, len(raw))
                    rebuilt = IPv6.from_data(ipv6.info).data
                self.assertIs(type(ipv6.payload), Raw)
                self.assertIn(f'Hdr Ext Len {length} is odd', ipv6.payload.info.error)
                self.assertEqual(rebuilt.hex(), raw.hex())

    def test_even_lengths_are_the_control(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in (0, 2, 4):
            raw = wire.ipv6(source_route(length), nxt=43)
            with self.subTest(hdr_ext_len=length):
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ipv6 = IPv6(raw, len(raw))
                route, = (ext for _, ext in ipv6.extension_headers.items(multi=True))
                self.assertIsInstance(route, IPv6_Route)
                self.assertEqual(len(route.info.ip), length // 2)
                self.assertEqual(IPv6.from_data(ipv6.info).data.hex(), raw.hex())

    def test_a_rebuild_packs_the_addresses(self) -> None:
        # a pack resolves the address list with no length yet, which the shared helper passes
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

        for length in (0, 2, 4):
            raw = source_route(length)
            with self.subTest(hdr_ext_len=length):
                self.assertEqual(IPv6_Route.from_data(IPv6_Route(raw, len(raw)).info).data.hex(), raw.hex())

    def test_a_pcapkit_bug_at_the_site_stays_loud(self) -> None:
        # a FieldValueError the Source Route reader raises is no input refusal, so it logs (#2588)
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import FieldValueError

        def broken(*args: object, **kwargs: object) -> None:
            raise FieldValueError('IPv6-Route: a schema bug')

        raw = wire.ipv6(source_route(2), nxt=43)
        with mock.patch.object(IPv6_Route, '_read_data_type_src', broken):
            with self.assertLogs('pcapkit', level='CRITICAL') as logs:
                ipv6 = IPv6(raw, len(raw))
        self.assertIs(type(ipv6.payload), Raw)
        self.assertIn('FieldValueError: IPv6-Route: a schema bug', '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
