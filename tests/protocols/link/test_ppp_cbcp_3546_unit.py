# -*- coding: utf-8 -*-
"""GitHub issue #3546: PPP's Callback Control Protocol, CBCP, at protocol number ``0xC029``.

:class:`~pcapkit.protocols.link.ppp.protocol.PPP` reads a CBCP packet's Code,
Identifier and Length, and the Callback Configuration Options of a Callback
Request, Response or Acknowledgment typed by
:class:`~pcapkit.const.ppp.cbcp_option.CBCPOption` ([MS-CBCP] sections 2.2.3 and
2.2.4). Any other Code keeps its data as octets, warned of on a parse and a
rebuild and refused on a construction, but under ``wireshark``, whose
``dissect_cp`` reads it silently. Every octet string here is built by hand, and
every layer rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import struct
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A Callback Request offering no callback, a callback to a number the caller gives,
#: its Callback Delay 0 and its Address an empty string of Address Type 1, and one to
#: a pre-specified number ([MS-CBCP] section 2.2.4.1).
REQUEST = bytes.fromhex('011c000e' '0102' '0205000100' '030300')
#: A Callback Response choosing a callback to the number ``12`` after 10 seconds
#: ([MS-CBCP] section 2.2.4.2).
RESPONSE = bytes.fromhex('021c000b' '02070a01313200')
#: The Callback Acknowledgment of :data:`RESPONSE` ([MS-CBCP] section 2.2.4.3).
ACK = bytes.fromhex('031c000b' '02070a01313200')
#: Codes [MS-CBCP] does not define: those ``dissect_cp`` reads as LCP's, and others.
OTHER_CODES = (0, 4, 5, 8, 13, 255)


def _frame(packet: bytes) -> bytes:
    return b'\xff\x03\xc0\x29' + packet


class TestPPPCBCP(unittest.TestCase):
    """Pin CBCP's packets and options."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.link.ppp.protocol import PPP
        return PPP(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    def test_request_options_are_typed(self) -> None:
        from pcapkit.const.ppp.cbcp_code import CBCPCode
        from pcapkit.const.ppp.cbcp_option import CBCPOption
        from pcapkit.protocols.link.ppp.data import CBCPPacket

        with collect_protocol_warnings() as caught:
            ppp = self._parse(_frame(REQUEST) + b'\x00\x00')
        self.assertEqual(caught, [])
        control = ppp.info.control_packet
        self.assertIsInstance(control, CBCPPacket)
        self.assertIs(control.code, CBCPCode.Callback_Request)
        self.assertEqual((control.identifier, control.length, control.data), (28, 14, None))
        self.assertEqual([(option.type, option.length, option.data) for option in control.options], [
            (CBCPOption.No_Callback, 2, b''),
            (CBCPOption.User_Specified_Number, 5, b'\x00\x01\x00'),
            (CBCPOption.Pre_Specified_Number, 3, b'\x00'),
        ])
        self.assertEqual((ppp.length, ppp.payload.data), (18, b'\x00\x00'))
        self._assert_rebuilds(ppp)

    def test_response_and_acknowledgment_carry_the_chosen_option(self) -> None:
        from pcapkit.const.ppp.cbcp_code import CBCPCode
        from pcapkit.const.ppp.cbcp_option import CBCPOption

        for packet, code in ((RESPONSE, CBCPCode.Callback_Response), (ACK, CBCPCode.Callback_Acknowledgment)):
            with self.subTest(code=code):
                ppp = self._parse(_frame(packet))
                control = ppp.info.control_packet
                self.assertIs(control.code, code)
                (option,) = control.options
                self.assertEqual((option.type, option.length, option.data),
                                 (CBCPOption.User_Specified_Number, 7, b'\x0a\x01\x31\x32\x00'))
                self._assert_rebuilds(ppp)

    def test_option_types_follow_ms_cbcp_and_its_draft(self) -> None:
        """Types 1 to 3 are MS-CBCP's and 4 its Internet-Draft's.

        Type 0 is no Vendor-Specific option, as CBCP has no vendor-extensible fields ([MS-CBCP] section 1.8).

        """
        from pcapkit.const.ppp.cbcp_option import CBCPOption

        packet = bytes.fromhex('01010010' '0402' '0002' '0503' 'ff' 'ff02' '0103' '00')
        ppp = self._parse(_frame(packet))
        options = ppp.info.control_packet.options
        self.assertEqual([option.type.name for option in options],
                         ['List_of_Numbers', 'Unassigned', 'Unassigned', 'Unassigned', 'No_Callback'])
        self.assertEqual([int(option.type) for option in options], [4, 0, 5, 255, 1])
        self.assertTrue(all(isinstance(option.type, CBCPOption) for option in options))
        self._assert_rebuilds(ppp)

    def test_other_codes_keep_their_data(self) -> None:
        """A Code other than 1 to 3 keeps its data as octets, under every value, as Wireshark does not.

        Unset, a parse and a rebuild warn and a construction is refused, as
        [MS-CBCP] section 2.2.4 defines no other and a receiver drops it
        (sections 3.1.5.1 and 3.2.5.1). Under ``wireshark``, which reads it
        through ``dissect_cp`` unflagged, each is silent and built. ``dpkt`` and
        ``scapy`` dissect no CBCP, so are as unset.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for code in OTHER_CODES:
            packet = struct.pack('!BBH', code, 9, 10) + bytes.fromhex('010400000000')
            frame = _frame(packet)
            message = f'PPP: invalid CBCP code: {code}, not 1 to 3'
            fields = {'code': code, 'identifier': 9, 'data': packet[4:]}
            for value in VALUES:
                expected = [] if value == 'wireshark' else [message]
                with self.subTest(code=code, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        ppp = self._parse(frame)
                    self.assertEqual(parsed, expected)
                    control = ppp.info.control_packet
                    self.assertEqual((int(control.code), control.options, control.data), (code, None, packet[4:]))
                    self.assertEqual(control.code.name, 'Unassigned')

                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(PPP.from_data(ppp.info).data, frame)
                    self.assertEqual(rebuilt, expected)

                    if value == 'wireshark':
                        with collect_protocol_warnings() as made:
                            self.assertEqual(PPP.from_fields(protocol=0xC029, control_packet=fields).data, frame)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{message}$'):
                            PPP.from_fields(protocol=0xC029, control_packet=fields)

    def test_options_overrunning_the_length_are_refused(self) -> None:
        """The options have the octets the Length leaves past the fixed fields, here 3."""
        from pcapkit.utilities.exceptions import ProtocolError

        for packet in (bytes.fromhex('01010007' '020500' '0100'), bytes.fromhex('02010007' '0101' '00')):
            with self.subTest(packet=packet.hex()), collect_protocol_warnings():
                with self.assertRaisesRegex(ProtocolError, r'^PPP: (options overrun the 3 octet\(s\) the packet '
                                                           r'length leaves them|invalid option length: 1)$'):
                    self._parse(_frame(packet))

    def test_every_cut_rebuilds_as_captured(self) -> None:
        """A capture cut at any octet rebuilds, its CBCP packet read once the Protocol field is in.

        It warns of no Code, which may be the zero the cut left, as BAP's Type is not
        checked in a cut either.

        """
        from pcapkit.protocols.link.ppp.data import CBCPPacket

        for packet in (REQUEST, RESPONSE, ACK, bytes.fromhex('05030006' 'abcd')):
            for acfc in (False, True):
                header = (b'' if acfc else b'\xff\x03') + b'\xc0\x29'
                frame = header + packet
                for size in range(1, len(frame)):
                    with self.subTest(packet=packet.hex(), acfc=acfc, size=size), mimic(None):
                        with collect_protocol_warnings() as caught:
                            ppp = self._parse(frame[:size])
                            self._assert_rebuilds(ppp)
                        self.assertFalse([item for item in caught if 'invalid CBCP code' in item])
                        if size >= len(header):
                            self.assertIsInstance(ppp.info.control_packet, CBCPPacket)

    def test_make_round_trips(self) -> None:
        """``make()`` takes the Code and the option types as members or ints, and the Length optionally."""
        from pcapkit.const.ppp.cbcp_code import CBCPCode
        from pcapkit.const.ppp.cbcp_option import CBCPOption
        from pcapkit.protocols.link.ppp.protocol import PPP

        frame = _frame(REQUEST)
        options = [(CBCPOption.No_Callback, b''), (2, b'\x00\x01\x00'), {'type': 3, 'data': b'\x00'}]
        for fields in ({'code': CBCPCode.Callback_Request, 'identifier': 28, 'options': options},
                       {'code': 1, 'identifier': 28, 'length': 14, 'options': options},
                       {'code': 1, 'identifier': 28, 'options': [{'type': 1, 'length': 2, 'data': b''},
                                                                  (2, b'\x00\x01\x00'), (3, b'\x00')]}):
            with self.subTest(fields=fields):
                self.assertEqual(PPP.from_fields(protocol=0xC029, control_packet=fields).data.hex(), frame.hex())
        self.assertEqual(PPP.from_fields(protocol=0xC029, control_packet={'code': 3}).data,
                         _frame(bytes.fromhex('03000004')))
        self.assertEqual(PPP.from_data(self._parse(frame).info).data, frame)

    def test_make_refuses_what_would_not_read_back(self) -> None:
        """The Code a refusal names is CBCP's member, not LCP's of the same value."""
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ({'code': 1, 'data': b''}, r'^PPP: <CBCPCode\.Callback_Request: 1> carries options, not data$'),
            ({'code': 5, 'options': []}, r'^PPP: <CBCPCode\.Unassigned: 5> carries data, not options$'),
            ({'code': 2, 'length': 5, 'options': [(1, b'')]},
             r'^PPP: control packet length 5 is not the 6 octet\(s\) of its fields$'),
            ({'code': 'Callback_Request'}, r"^PPP: invalid control packet code: 'Callback_Request'$"),
            ({'code': 256}, r'^PPP: invalid control packet code: 256$'),
            ({'code': 1, 'options': [(256, b'')]}, r'^PPP: invalid option type: 256$'),
            ({}, r'^PPP: invalid CBCP code: 0, not 1 to 3$'),
        )
        for fields, pattern in cases:
            with self.subTest(fields=fields), mimic(None), self.assertRaisesRegex(ProtocolError, pattern):
                PPP.from_fields(protocol=0xC029, control_packet=fields)
        with self.assertRaisesRegex(ProtocolError, r'needs a control packet$'):
            PPP.from_fields(protocol=0xC029, payload=b'\x01\x01\x00\x04')


class TestPPPCBCPRegistries(unittest.TestCase):
    """Pin the range of CBCP's Code and option registries."""

    def test_an_unlisted_value_resolves_without_minting(self) -> None:
        from pcapkit.const.ppp.cbcp_code import CBCPCode
        from pcapkit.const.ppp.cbcp_option import CBCPOption

        for enum, listed in ((CBCPCode, {1, 2, 3}), (CBCPOption, {1, 2, 3, 4})):
            self.assertEqual({int(member) for member in enum}, listed)
            for value in (0, max(listed) + 1, 255):
                with self.subTest(registry=enum.__name__, value=value):
                    members = dict(enum.__members__)
                    for member in (enum.get(value), enum(value), enum._missing_(value)):
                        self.assertIsInstance(member, enum)
                        self.assertEqual((member.name, int(member)), ('Unassigned', value))
                    self.assertNotIn(value, enum._value2member_map_)
                    self.assertEqual(dict(enum.__members__), members)

    def test_a_value_outside_the_octet_is_refused(self) -> None:
        from pcapkit.const.ppp.cbcp_code import CBCPCode
        from pcapkit.const.ppp.cbcp_option import CBCPOption
        from pcapkit.utilities.exceptions import EnumValueError

        for enum in (CBCPCode, CBCPOption):
            for value in (-1, 256):
                with self.subTest(registry=enum.__name__, value=value):
                    message = f'{value!r} is not a valid {enum.__name__}'
                    with self.assertRaises(EnumValueError) as caught:
                        enum.get(value)
                    self.assertEqual(str(caught.exception), message)
                    for call in (enum, enum._missing_):
                        with self.assertRaises(ValueError) as refused:
                            call(value)
                        self.assertEqual(str(refused.exception), message)


if __name__ == '__main__':
    unittest.main()
