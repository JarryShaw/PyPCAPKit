# -*- coding: utf-8 -*-
"""GitHub issue #2978: PPP's ECP, CCP, MPLSCP, BACP, BAP and LQR packets, Multi-Link, IPX and EAP.

:class:`~pcapkit.protocols.link.ppp.protocol.PPP` reads ECP and CCP, with their
individual-link forms, MPLSCP and BACP in LCP's packet format (:rfc:`1661`
section 5), a Configure packet's options typed by its protocol's registry; BAP
datagrams with their Response Code and options (:rfc:`2125` section 5.5); and the
48-octet Link-Quality-Report (:rfc:`1989` section 2.6). A Multilink fragment's
header (:rfc:`1990` section 3) is read in the format a ``PPPContext`` names, and a
fragment holding its whole packet dispatches it as PPP; IPX and EAP are bound.
Every octet string here is built by hand, and every layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest
import warnings

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A UDP datagram from port 1234 to 5678 in IPv4, 10.0.0.1 to 10.0.0.2.
IPV4 = bytes.fromhex('4500001c000100004011f9d10a0000010a000002' '04d2162e00080000')

#: A control packet of each protocol number #2978 reads, by number.
CONTROL_PACKETS = {
    # ECP Configure-Request offering DESE-bis (RFC 2419), its nonce.
    0x8053: bytes.fromhex('0103000e' '030a0102030405060708'),
    # Individual-link ECP Configure-Request, no option (RFC 1968 Section 2).
    0x8055: bytes.fromhex('01040004'),
    # Individual-link CCP Configure-Request offering Deflate (RFC 1979).
    0x80FB: bytes.fromhex('01040008' '1a047800'),
    # CCP Configure-Request offering Deflate and BSD Compress (RFC 1977).
    0x80FD: bytes.fromhex('0101000b' '1a047800' '15032f'),
    # MPLSCP Configure-Reject of an option MPLSCP does not define (RFC 3032 Section 4.4).
    0x8281: bytes.fromhex('04070008' '01040000'),
    # A Link-Quality-Report, its twelve counters (RFC 1989 Section 2.6).
    0xC025: bytes(range(48)),
    # BACP Configure-Request with a Favored-Peer (RFC 2125 Section 4.1).
    0xC02B: bytes.fromhex('0105000a' '010600000001'),
    # BAP Call-Response, Request-Ack, with a Link-Type (RFC 2125 Section 6.1).
    0xC02D: bytes.fromhex('0206000a' '00' '0105004001'),
}


def _mp(flags: int, sequence: int, payload: bytes, short: bool = False) -> bytes:
    """A Multilink fragment in HDLC-like framing (RFC 1990 Section 3)."""
    if short:
        header = struct.pack('!H', (flags << 8) | sequence)
    else:
        header = struct.pack('!I', (flags << 24) | sequence)
    return b'\xff\x03\x00\x3d' + header + payload


class TestPPPControlProtocols(unittest.TestCase):
    """Pin the control protocols, Multi-Link and the bindings #2978 adds."""

    def _parse(self, data: bytes, **kwargs):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data), **kwargs)

    def _assert_rebuilds(self, layer, **kwargs) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data, **kwargs)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    ##########################################################################
    # Control packets.
    ##########################################################################

    def test_configure_options_are_typed_by_their_protocol(self) -> None:
        from pcapkit.const.ppp.bacp_option import BACPOption
        from pcapkit.const.ppp.ccp_option import CCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.const.ppp.ecp_option import ECPOption

        cases = (
            (0x8053, Code.Configure_Request, [(ECPOption.DESE_bis, bytes(range(1, 9)))]),
            (0x8055, Code.Configure_Request, []),
            (0x80FB, Code.Configure_Request, [(CCPOption.Deflate, b'\x78\x00')]),
            (0x80FD, Code.Configure_Request, [(CCPOption.Deflate, b'\x78\x00'), (CCPOption.BSD_Compress, b'\x2f')]),
            (0x8281, Code.Configure_Reject, [(1, b'\x00\x00')]),
            (0xC02B, Code.Configure_Request, [(BACPOption.Favored_Peer, b'\x00\x00\x00\x01')]),
        )
        for protocol, code, options in cases:
            with self.subTest(protocol=hex(protocol)):
                packet = CONTROL_PACKETS[protocol]
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet + b'\x00\x00')
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertEqual((control.identifier, control.length), (packet[1], len(packet)))
                self.assertEqual([(option.type, option.data) for option in control.options], options)
                self.assertEqual([option.length for option in control.options],
                                 [2 + len(data) for _, data in options])
                for (expected, _), option in zip(options, control.options):
                    self.assertIs(type(option.type), type(expected))
                self.assertIsNone(control.data)
                self.assertEqual(ppp.length, 4 + len(packet))
                self.assertEqual(ppp.payload.data, b'\x00\x00')
                self._assert_rebuilds(ppp)

    def test_other_codes_keep_their_data(self) -> None:
        """A Reset-Request's and a Vendor-Specific packet's data are octets (RFC 1962, RFC 2153)."""
        from pcapkit.const.ppp.code import Code

        for protocol, packet, code in ((0x80FD, bytes.fromhex('0e020006abcd'), Code.Reset_Request),
                                       (0x8053, bytes.fromhex('00030009' '00000102ff'), Code.Vendor_Specific)):
            with self.subTest(protocol=hex(protocol)):
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + packet)
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                self.assertIsNone(control.options)
                self.assertEqual(control.data, packet[4:])
                self._assert_rebuilds(ppp)

    def test_bap_datagrams(self) -> None:
        from pcapkit.const.ppp.bap_option import BAPOption
        from pcapkit.const.ppp.bap_response_code import BAPResponseCode
        from pcapkit.const.ppp.bap_type import BAPType

        cases = (
            (bytes.fromhex('01060009' '0105004001'), BAPType.Call_Request, None),
            (CONTROL_PACKETS[0xC02D], BAPType.Call_Response, BAPResponseCode.Request_Ack),
            (bytes.fromhex('080a0005' '03'), BAPType.Call_Status_Response, BAPResponseCode.Request_Full_Nak),
        )
        for packet, type_, response in cases:
            with self.subTest(type=type_.name):
                ppp = self._parse(b'\xc0\x2d' + packet)
                control = ppp.info.control_packet
                self.assertIs(control.type, type_)
                self.assertIs(control.response_code, response)
                self.assertEqual(control.length, len(packet))
                if len(packet) > 5:
                    self.assertEqual([(option.type, option.data) for option in control.options],
                                     [(BAPOption.Link_Type, b'\x00\x40\x01')])
                else:
                    self.assertEqual(control.options, ())
                self._assert_rebuilds(ppp)

    def test_link_quality_report(self) -> None:
        """Twelve four-octet counters and no Length; the octets after them are padding."""
        ppp = self._parse(b'\xff\x03\xc0\x25' + CONTROL_PACKETS[0xC025] + b'\x00\x00')
        report = ppp.info.control_packet
        self.assertEqual((report.magic_number, report.last_out_lqrs, report.peer_out_octets),
                         (0x00010203, 0x04050607, 0x2C2D2E2F))
        self.assertEqual(ppp.length, 52)
        self.assertEqual((type(ppp.payload).__name__, ppp.payload.data), ('Raw', b'\x00\x00'))
        self._assert_rebuilds(ppp)

    def test_what_cannot_be_read_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            (0x80FD, '01010006' '1a01', r'^PPP: invalid option length: 1$'),
            (0x80FD, '01010007' '1a0478', r'^PPP: options overrun the 3 octet\(s\) the packet length leaves them$'),
            (0x80FD, '01010007' '1a0478' '00', r'^PPP: options overrun the 3 octet\(s\)'),
            (0xC02D, '00010004', r'^PPP: unknown BAP datagram type: <BAPType.Unassigned: 0>$'),
            (0xC02D, '09010004', r'^PPP: unknown BAP datagram type: <BAPType.Unassigned: 9>$'),
            (0xC02D, '02060004', r'^PPP: BAP Call_Response of 4 octet\(s\) has no Response Code$'),
        )
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for protocol, packet, message in cases:
            frame = b'\xff\x03' + struct.pack('!H', protocol) + bytes.fromhex(packet)
            with self.subTest(packet=packet), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                with self.assertRaisesRegex(ProtocolError, message):
                    self._parse(frame)
                # Under EtherType 0x880B, the refused frame is kept as Raw, quietly (#2588).
                with self.assertNoLogs('pcapkit', level='DEBUG'):
                    ethernet = Ethernet(bytes(12) + b'\x88\x0b' + frame)
                self.assertEqual((type(ethernet.payload).__name__, ethernet.payload.data), ('Raw', frame))

    def test_every_cut_rebuilds_as_captured(self) -> None:
        """A capture cut at any octet, the fixed fields' included, rebuilds byte-exactly."""
        for protocol, packet in CONTROL_PACKETS.items():
            for acfc in (False, True):
                frame = (b'' if acfc else b'\xff\x03') + struct.pack('!H', protocol) + packet
                for size in range(1, len(frame) + 1):
                    with self.subTest(protocol=hex(protocol), acfc=acfc, size=size), \
                            warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        ppp = self._parse(frame[:size])
                        if size == len(frame):
                            self.assertIsNotNone(getattr(ppp.info, 'control_packet', None))
                        self._assert_rebuilds(ppp)

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.ppp.bap_type import BAPType
        from pcapkit.const.ppp.ccp_option import CCPOption
        from pcapkit.const.ppp.code import Code
        from pcapkit.protocols.link.ppp.protocol import PPP

        cases = (
            (0x80FD, {'code': Code.Configure_Request, 'identifier': 1,
                      'options': [(CCPOption.Deflate, b'\x78\x00'), {'type': 21, 'data': b'\x2f'}]},
             CONTROL_PACKETS[0x80FD]),
            (0x80FD, {'code': 14, 'identifier': 2, 'data': b'\xab\xcd'}, bytes.fromhex('0e020006abcd')),
            (0x8281, {'code': 4, 'identifier': 7, 'options': [(1, b'\x00\x00')]}, CONTROL_PACKETS[0x8281]),
            (0x8055, {'code': 1, 'identifier': 4}, CONTROL_PACKETS[0x8055]),
            (0xC025, {name: int.from_bytes(CONTROL_PACKETS[0xC025][4 * index:4 * index + 4], 'big')
                      for index, name in enumerate((
                          'magic_number', 'last_out_lqrs', 'last_out_packets', 'last_out_octets',
                          'peer_in_lqrs', 'peer_in_packets', 'peer_in_discards', 'peer_in_errors',
                          'peer_in_octets', 'peer_out_lqrs', 'peer_out_packets', 'peer_out_octets'))},
             CONTROL_PACKETS[0xC025]),
            (0xC025, {}, bytes(48)),
            (0xC02D, {'type': BAPType.Call_Response, 'identifier': 6,
                      'options': [{'type': 1, 'data': b'\x00\x40\x01'}]}, CONTROL_PACKETS[0xC02D]),
            (0xC02D, {'type': 7, 'identifier': 1}, bytes.fromhex('07010004')),
        )
        for protocol, fields, packet in cases:
            with self.subTest(protocol=hex(protocol), fields=fields):
                made = PPP.from_fields(protocol=protocol, control_packet=fields)
                frame = b'\xff\x03' + struct.pack('!H', protocol) + packet
                self.assertEqual(made.data.hex(), frame.hex())
                self.assertEqual(PPP.from_data(self._parse(frame).info).data, frame)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        cases = (
            (0x80FD, {'code': 1, 'data': b'x'}, ProtocolError, r'carries options, not data$'),
            (0x80FD, {'code': 14, 'options': []}, ProtocolError, r'carries data, not options$'),
            (0x80FD, {'code': 14, 'data': 'ab'}, ProtocolError, r'^PPP: invalid control packet data: '),
            (0x80FD, {'code': 1, 'options': b'\x1a\x02'}, ProtocolError, r'^PPP: invalid options: '),
            (0x80FD, {'code': 1, 'options': [26]}, ProtocolError, r'^PPP: invalid option: '),
            (0x80FD, {'code': 1, 'options': [(26, 'x')]}, ProtocolError, r'^PPP: invalid option data: '),
            (0x80FD, {'code': 1, 'options': [{'type': 26, 'data': b'', 'length': 3}]}, ProtocolError,
             r'^PPP: option length 3 is not the 2 octet\(s\) of its fields$'),
            (0x80FD, {'code': 1, 'options': [{'type': 26, 'size': 1}]}, UnexpectedKeyword, r"'size'"),
            (0x80FD, {'code': 1, 'length': 9}, ProtocolError,
             r'^PPP: control packet length 9 is not the 4 octet\(s\) of its fields$'),
            (0x80FD, {'code': 14, 'data': b'ab', 'length': 5}, ProtocolError,
             r'^PPP: control packet length 5 is not the 6 octet\(s\) of its fields$'),
            (0x80FD, {'code': 256}, ProtocolError, r'control packet code'),
            (0xC02D, {'type': 1, 'response_code': 0}, ProtocolError, r'has no Response Code$'),
            (0xC025, {'magic_number': 1 << 32}, ProtocolError, r'magic_number'),
            (0xC025, {'magic': 1}, UnexpectedKeyword, r"'magic'"),
        )
        for protocol, fields, error, message in cases:
            with self.subTest(fields=fields), self.assertRaisesRegex(error, message):
                PPP.from_fields(protocol=protocol, control_packet=fields)

    ##########################################################################
    # Multi-Link.
    ##########################################################################

    def test_a_whole_packet_in_a_fragment_is_read_as_ppp(self) -> None:
        from pcapkit.protocols.link.ppp.data import MultilinkHeader

        ppp = self._parse(_mp(0xC0, 1, b'\x21' + IPV4))
        self.assertEqual(ppp.info.multilink, MultilinkHeader(begin=True, end=True, reserved=0, sequence=1,
                                                             short_sequence=False))
        self.assertEqual(ppp.length, 8)
        self.assertEqual(ppp.protochain.chain, 'PPP:PPP:IPv4:UDP')
        self._assert_rebuilds(ppp)

    def test_other_fragments_are_raw(self) -> None:
        """A part of a packet, or one opening with Address and Control, is no packet (RFC 1990 Section 3)."""
        for label, frame in (('begin', _mp(0x80, 2, b'\x00\x21' + IPV4[:10])),
                             ('end', _mp(0x40, 3, IPV4[10:])),
                             ('middle', _mp(0x00, 4, b'\x01\x02')),
                             ('ff03', _mp(0xC0, 5, b'\xff\x03\x00\x21' + IPV4))):
            with self.subTest(fragment=label):
                ppp = self._parse(frame)
                self.assertEqual(ppp.protochain.chain, 'PPP:Raw')
                self.assertEqual(ppp.payload.data, frame[8:])
                self._assert_rebuilds(ppp)

    def test_the_short_format_is_the_contexts(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP, PPPContext

        frame = _mp(0xC0, 0x45, b'\x21' + IPV4, short=True)
        context = PPPContext(short_sequence=True)
        ppp = self._parse(frame, context=context)
        self.assertEqual((ppp.info.multilink.short_sequence, ppp.info.multilink.sequence), (True, 0x45))
        self.assertEqual(ppp.length, 6)
        self.assertEqual(ppp.protochain.chain, 'PPP:PPP:IPv4:UDP')
        self._assert_rebuilds(ppp)
        self._assert_rebuilds(ppp, context=context)

        # Without the context, the same octets read in the long format.
        self.assertEqual(self._parse(frame).info.multilink.sequence, 0x452145)

        # A construction takes the context as the default format, and the field over it.
        made = PPP.from_fields(protocol=0x3D, multilink={'sequence': 0x45}, payload=b'\x21' + IPV4,
                               context=context)
        self.assertEqual(made.data, frame)
        made = PPP.from_fields(protocol=0x3D, multilink={'sequence': 0x45, 'short_sequence': False},
                               payload=b'\x21' + IPV4, context=context)
        self.assertEqual(made.data, _mp(0xC0, 0x45, b'\x21' + IPV4))

    def test_reserved_bits_under_each_mimic(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        frame = _mp(0xC1, 1, b'\x21' + IPV4)
        message = 'PPP: invalid Multilink reserved bits: 0x1, not zero'
        for value in VALUES:
            accepted = value == 'wireshark'
            expected = [] if accepted else [message]
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as parsed:
                    ppp = self._parse(frame)
                self.assertEqual(parsed, expected)
                self.assertEqual(ppp.info.multilink.reserved, 1)
                with collect_protocol_warnings() as rebuilt:
                    self.assertEqual(PPP.from_data(ppp.info).data, frame)
                self.assertEqual(rebuilt, expected)
                fields = {'protocol': 0x3D, 'multilink': {'reserved': 1, 'sequence': 1}, 'payload': b'\x21' + IPV4}
                if accepted:
                    self.assertEqual(PPP.from_fields(**fields).data, frame)
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{message}$'):
                        PPP.from_fields(**fields)

    def test_make_refuses_a_misplaced_multilink_header(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        cases = (
            ({'protocol': 0x3D}, ProtocolError, r'needs a Multilink header$'),
            ({'protocol': 0x21, 'multilink': {}}, ProtocolError, r'carries no Multilink header$'),
            ({'protocol': 0x3D, 'multilink': 1}, ProtocolError, r'^PPP: invalid Multilink header: '),
            ({'protocol': 0x3D, 'multilink': {'short_sequence': 1}}, ProtocolError,
             r'^PPP: invalid short sequence flag: 1$'),
            ({'protocol': 0x3D, 'multilink': {'sequence': 1 << 12, 'short_sequence': True}}, ProtocolError,
             r'sequence number'),
            ({'protocol': 0x3D, 'multilink': {'sequence': 1 << 24}}, ProtocolError, r'sequence number'),
            ({'protocol': 0x3D, 'multilink': {'class': 1}}, UnexpectedKeyword, r"'class'"),
        )
        for fields, error, message in cases:
            with self.subTest(fields=fields), self.assertRaisesRegex(error, message):
                PPP.from_fields(**fields)

    def test_the_context(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPPContext
        from pcapkit.utilities.exceptions import ProtocolError

        context = PPPContext(short_sequence=True)
        self.assertIs(context.short_sequence, True)
        self.assertIs(PPPContext().short_sequence, False)
        self.assertEqual(PPPContext.protocol(), ('PPP',))
        self.assertEqual(repr(context), 'PPPContext(short_sequence=True)')
        with self.assertRaisesRegex(ProtocolError, r'^PPP: invalid short sequence flag: 1$'):
            PPPContext(short_sequence=1)  # type: ignore[arg-type]

    ##########################################################################
    # Bindings.
    ##########################################################################

    def test_ipx_and_eap_are_bound(self) -> None:
        from pcapkit.protocols.internet.ipx.protocol import IPX
        from pcapkit.protocols.link.eap.protocol import EAP

        for protocol, payload, chain in ((0x002B, bytes(IPX.from_fields()), 'PPP:IPX'),
                                         (0xC227, bytes.fromhex('0108000501'), 'PPP:EAP')):
            with self.subTest(chain=chain):
                ppp = self._parse(b'\xff\x03' + struct.pack('!H', protocol) + payload)
                self.assertEqual(ppp.protochain.chain, chain)
                self.assertEqual(ppp.payload.data, payload)
                self.assertIsInstance(ppp.payload, IPX if protocol == 0x002B else EAP)
                self._assert_rebuilds(ppp)


if __name__ == '__main__':
    unittest.main()
