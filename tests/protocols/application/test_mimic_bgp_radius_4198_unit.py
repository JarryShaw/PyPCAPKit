# -*- coding: utf-8 -*-
"""RADIUS's and BGP-4's Mimic Mode verdicts, read through their tables, under every engine and unset (#4198).

RADIUS refuses under ``wireshark`` a Length outside 20 to 4096 and a Code its table
does not list, flags a value short of what it reads ahead, reads every other rule
silently, and is accepted throughout under ``scapy``, which reads a packet short of
its Length on the wire too. BGP-4's Wireshark flags an Error Code it knows no subcodes
of and a Graceful Restart capability of no address family, values the RFCs allow, which
are warned of and built under ``wireshark`` alone.

"""
from __future__ import annotations

import re
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


def radius(code: int, *attributes: bytes, length: 'Optional[int]' = None) -> bytes:
    """A RADIUS packet of ``attributes`` (RFC 2865 section 3), its Length theirs by default."""
    body = b''.join(attributes)
    return bytes((code, 1)) + struct.pack('!H', 20 + len(body) if length is None else length) + bytes(16) + body


def attr(type_: int, value: bytes = b'') -> bytes:
    """A RADIUS attribute: its Type, its Length and ``value``."""
    return bytes((type_, 2 + len(value))) + value


def bgp(type_: int, body: bytes) -> bytes:
    """A BGP-4 message of ``type_`` carrying ``body`` (RFC 4271 section 4.1)."""
    return b'\xff' * 16 + struct.pack('!HB', 19 + len(body), type_) + body


def open_capabilities(*capabilities: bytes, extended: bool = False) -> bytes:
    """A BGP-4 OPEN of one Capabilities parameter of ``capabilities`` (RFC 5492 section 4),
    of the extended format if ``extended`` (RFC 9072 section 2)."""
    value = b''.join(capabilities)
    fixed = bytes((4,)) + struct.pack('!HHI', 65001, 180, 0x0A000001)
    if extended:
        params = bytes((2,)) + struct.pack('!H', len(value)) + value
        return bgp(1, fixed + b'\xff\xff' + struct.pack('!H', len(params)) + params)
    params = bytes((2, len(value))) + value
    return bgp(1, fixed + bytes((len(params),)) + params)


#: Each RADIUS rule's packet, its warning, and the engines that refuse and accept it;
#: any other warns as unset (RFC 2865 section 3, RFC 6929, RFC 8044).
RADIUS_RULES = (
    ('length', radius(1, length=18), 'invalid length: 18', ('wireshark',), ('scapy',)),
    ('code Wireshark does not list', radius(14), 'invalid code: 14', ('wireshark',), ('scapy',)),
    ('code Wireshark lists', radius(129), 'invalid code: 129', (), ('wireshark', 'scapy')),
    ('value Wireshark flags', radius(1, attr(26, b'\x00\x00')), '[Attribute 26] invalid vsa: 2 octet(s)', (),
     ('scapy',)),
    ('value Wireshark names wrong', radius(1, attr(4, b'\x01\x02\x03')),
     '[Attribute 4] invalid ipv4addr: 3 octet(s)', (), ('wireshark', 'scapy')),
    ('rule', radius(1, attr(97, b'\x01\x40' + bytes(8))), '[Attribute 97] reserved field set: 0x01', (),
     ('wireshark', 'scapy')),
)

#: Each BGP-4 value the RFCs allow and Wireshark flags, and its warning.
BGP_FLAGS = (
    ('error code', bgp(3, b'\x08\x00'), '[Type 3] unknown error code: 8, which Wireshark flags'),
    ('helper mode', open_capabilities(b'\x40\x02\x00\xb4'),
     '[Capability 64] supported in Helper mode only, which Wireshark flags'),
)


class RADIUSVerdictTests(unittest.TestCase):
    """Each RADIUS site, read and built under each engine."""

    def test_rules(self) -> None:
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError

        for label, raw, message, refusing, accepting in RADIUS_RULES:
            warned = f'RADIUS: {message}'
            for value in ENGINES:
                with self.subTest(rule=label, mimic=value), mimic(value):
                    if value in refusing:
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                            RADIUS(raw, len(raw))
                        with mimic(None), collect_protocol_warnings():
                            layer = RADIUS(raw, len(raw))
                    else:
                        with collect_protocol_warnings() as caught:
                            layer = RADIUS(raw, len(raw))
                        self.assertEqual(caught, [] if value in accepting else [warned])
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(RADIUS.from_data(layer.info).data, raw)
                    self.assertEqual(caught, [] if value in accepting else [warned])
                    fields = RADIUS._make_data(layer.info)  # pylint: disable=protected-access
                    if value in accepting:
                        with collect_protocol_warnings() as caught:
                            self.assertEqual(RADIUS.from_fields(**fields).data, raw)
                        self.assertEqual(caught, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(warned)}$'):
                            RADIUS.from_fields(**fields)

    def test_unknown_code(self) -> None:
        """Protocol-Error (RFC 7930) is valid, and refused under ``wireshark`` alone, as no RADIUS to it."""
        from pcapkit.protocols.application.radius.protocol import RADIUS
        from pcapkit.utilities.exceptions import ProtocolError

        raw = radius(52, attr(18, b'ok'))
        warned = 'RADIUS: unknown code: 52'
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                if value == 'wireshark':
                    with self.assertRaisesRegex(ProtocolError, f'^{warned}$'):
                        RADIUS(raw, len(raw))
                    with mimic(None):
                        info = RADIUS(raw, len(raw)).info
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(RADIUS.from_data(info).data, raw)
                    self.assertEqual(caught, [warned])
                    with self.assertRaisesRegex(ProtocolError, f'^{warned}$'):
                        RADIUS.from_fields(**RADIUS._make_data(info))  # pylint: disable=protected-access
                else:
                    with collect_protocol_warnings() as caught:
                        layer = RADIUS(raw, len(raw))
                        self.assertEqual(RADIUS.from_data(layer.info).data, raw)
                        fields = RADIUS._make_data(layer.info)  # pylint: disable=protected-access
                        self.assertEqual(RADIUS.from_fields(**fields).data, raw)
                    self.assertEqual(caught, [])

    def test_code_cut(self) -> None:
        """A Code the capture cuts is not checked, under any engine (#3890)."""
        from pcapkit.protocols.application.radius.protocol import RADIUS

        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as caught:
                self.assertEqual(RADIUS(b'', 0).data, b'')
            self.assertEqual(caught, [])

    def test_short_on_the_wire(self) -> None:
        """A packet short of its Length on the wire is ``Raw`` but under ``scapy`` (RFC 2865 section 3)."""
        from pcapkit.protocols.transport.udp.protocol import UDP

        raw = radius(1, attr(18, b'ok'))
        datagram = struct.pack('!HHHH', 50000, 1812, 8 + len(raw) - 1, 0) + raw[:-1]
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value), collect_protocol_warnings() as caught:
                udp = UDP(datagram, len(datagram))
                self.assertEqual(str(udp.protochain), 'UDP:RADIUS' if value == 'scapy' else 'UDP:Raw')
            self.assertEqual(caught, [])

    def test_table(self) -> None:
        """Each site's entry, a callable one by the octets it is given."""
        from pcapkit.protocols.application.radius.protocol import _MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        cases = (
            (('wire',), {'scapy': 'accept'}),
            (('length',), {'wireshark': 'refuse', 'scapy': 'accept'}),
            (('code', 52), {'wireshark': 'refuse', 'scapy': 'accept'}),
            (('code', 129), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('value', 'tlv', b'\x01\x03\x00'), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('value', 'tlv', b'\x01\x01'), {'scapy': 'accept'}),
            (('value', 'tlv', b'\x01'), {'scapy': 'accept'}),
            (('value', 'vsa', b'\x00\x00'), {'scapy': 'accept'}),
            (('value', 'vsa', b'\x00\x00\x00\x09'), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('value', None, b''), {'wireshark': 'accept', 'scapy': 'accept'}),
            (('rule',), {'wireshark': 'accept', 'scapy': 'accept'}),
        )
        for args, verdicts in cases:
            for value in ENGINES:
                with self.subTest(site=args, mimic=value), mimic(value):
                    self.assertEqual(engine_verdict(_MIMIC_RULES[args[0]], *args[1:]), verdicts.get(value))  # type: ignore[arg-type]


class BGPVerdictTests(unittest.TestCase):
    """Each BGP-4 value Wireshark flags, read and built under each engine."""

    def test_flags(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        for label, raw, message in BGP_FLAGS:
            for value in ENGINES:
                expected = [f'BGP-4: {message}'] if value == 'wireshark' else []
                with self.subTest(site=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as caught:
                        layer = BGPv4(raw)
                    self.assertEqual(caught, expected)
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(BGPv4.from_data(layer.info).data, raw)
                    self.assertEqual(caught, expected)
                    fields = BGPv4._make_data(layer.info)  # pylint: disable=protected-access
                    with collect_protocol_warnings() as caught:
                        self.assertEqual(BGPv4.from_fields(**fields).data, raw)
                    self.assertEqual(caught, expected)

    def test_helper_mode_extended(self) -> None:
        """A Graceful Restart capability of no address family in an OPEN of the extended format,
        whose parameters Wireshark misreads, is not flagged under ``wireshark`` (RFC 9072 section 2)."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        raw = open_capabilities(b'\x40\x02\x00\xb4', extended=True)
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as caught:
                    layer = BGPv4(raw)
                    self.assertEqual(BGPv4.from_data(layer.info).data, raw)
                self.assertEqual(caught, [])
                message = layer.info.message  # type: Any
                self.assertEqual((message.parameters_length, message.parameters[0].value[0].code), (255, 64))

    def test_table(self) -> None:
        """Each site's entry, by the value it is given."""
        from pcapkit.protocols.application.bgpv4.protocol import _MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        cases = (
            (('error_code', 7), None),
            (('error_code', 8), 'flag'),
            (('helper_mode', False), 'flag'),
            (('helper_mode', True), None),
        )  # type: tuple[tuple[tuple[Any, ...], Optional[str]], ...]
        for args, flagged in cases:
            for value in ENGINES:
                with self.subTest(site=args, mimic=value), mimic(value):
                    self.assertEqual(engine_verdict(_MIMIC_RULES[args[0]], *args[1:]), flagged if value == 'wireshark' else None)


if __name__ == '__main__':
    unittest.main()
