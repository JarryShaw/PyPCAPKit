# -*- coding: utf-8 -*-
"""L2TPv3 reads its four forms as RFC 3931 lays them out (#2976).

A message comes over UDP port 1701 or directly over IP protocol 115, as a control
message or a data message (RFC 3931, sections 3.2.1, 4.1.1.1, 4.1.1.2 and 4.1.2.1).
A data message's Cookie and Default L2-Specific Sublayer (section 4.6) are its
session's, which an ``L2TPv3Context`` gives, as the AVPs negotiating them (section
5.4.4) are kept raw. Each form parses against the specification's field values,
rebuilds byte-exactly from its data model and its :obj:`dict`, and a construction
parses back to its own data. A control message with ``T``, ``L`` or ``S`` clear is
read by what the bits say, as Wireshark reads it.

Unit tier: every case builds its own octets in memory and reads no capture.

"""
from __future__ import annotations

import struct
import unittest
import warnings

from tests._support import VALUES, collect_protocol_warnings, mimic

#: A data message over UDP: Session ID ``0x5678ff03``, then the tunnelled frame.
UDP_DATA = bytes.fromhex('0003' '0000' '5678ff03') + b'frame'

#: A control message over UDP: T, L and S set, Length 20, Control Connection ID 1,
#: Ns 2, Nr 3, then a Message Type AVP of SCCRQ (RFC 3931, section 5.4.1).
UDP_CONTROL = bytes.fromhex('c803' '0014' '00000001' '0002' '0003' '8008' '0000' '0000' '0001')

#: A data message over IP: Session ID ``0x12345678``, then the frame.
IP_DATA = bytes.fromhex('12345678') + b'frame'

#: A control message over IP: the 32 zero bits, then the header with no AVPs.
IP_CONTROL = bytes.fromhex('00000000' 'c803' '000c' '00000001' '0002' '0003')


def ipv4(proto: int, payload: bytes) -> bytes:
    """A minimal IPv4 header carrying ``payload`` under protocol ``proto``."""
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                       bytes((10, 0, 0, 1)), bytes((10, 0, 0, 2))) + payload


def ipv6(proto: int, payload: bytes) -> bytes:
    """A minimal IPv6 header carrying ``payload`` under next header ``proto``."""
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), proto, 64,
                       bytes(15) + b'\x01', bytes(15) + b'\x02') + payload


def udp(payload: bytes) -> bytes:
    """A UDP header from and to port 1701, carrying ``payload``."""
    return struct.pack('!HHHH', 1701, 1701, 8 + len(payload), 0) + payload


class L2TPv3Tests(unittest.TestCase):
    """Each form reads its fields and rebuilds byte-exactly."""

    def assertRebuilds(self, layer: 'object', octets: bytes) -> None:  # pylint: disable=invalid-name
        """``layer`` holds ``octets``, and rebuilds them from its data model and its :obj:`dict`."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        self.assertEqual(layer.data, octets)  # type: ignore[attr-defined]
        for form, data in (('info', layer.info), ('dict', layer.info.to_dict())):  # type: ignore[attr-defined]
            with self.subTest(form=form):
                rebuilt = L2TPv3.from_data(data)
                self.assertEqual(rebuilt.data, octets)
                self.assertEqual(rebuilt.info, layer.info)  # type: ignore[attr-defined]

    def test_a_data_message_over_udp(self) -> None:
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        layer = L2TPv3(UDP_DATA)
        info = layer.info
        self.assertIs(info.udp, True)
        self.assertIs(info.type, Type.Data)
        self.assertEqual((info.version, info.reserved_bits, info.reserved), (3, 0, 0))
        self.assertEqual(info.session_id, 0x5678FF03)
        self.assertEqual(info.cookie, b'')
        self.assertIsNone(info.sublayer)
        self.assertEqual((info.length, info.ccid, info.ns, info.nr), (None, None, None, None))
        self.assertEqual((layer.length, layer.version, layer.type), (8, 3, Type.Data))
        self.assertEqual(info.raw.packet, b'frame')
        self.assertEqual(layer.alias, 'L2TPv3')
        self.assertEqual(layer.name, 'Layer 2 Tunnelling Protocol version 3')
        self.assertRebuilds(layer, UDP_DATA)

    def test_a_control_message_over_udp(self) -> None:
        """Its Length counts from the ``T`` bit, so its AVPs are the payload and the rest a trailer."""
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        octets = UDP_CONTROL + b'tail'
        layer = L2TPv3(octets)
        info = layer.info
        self.assertIs(info.udp, True)
        self.assertIs(info.type, Type.Control)
        self.assertEqual((info.length, info.ccid, info.ns, info.nr), (20, 1, 2, 3))
        self.assertEqual(info.reserved_bits, 0)
        self.assertEqual((info.session_id, info.cookie, info.sublayer, info.reserved), (None, None, None, None))
        self.assertEqual(layer.length, 12)
        self.assertEqual(info.raw.packet, UDP_CONTROL[12:])
        self.assertEqual(info.trailer, b'tail')
        self.assertRebuilds(layer, octets)

    def test_a_data_message_over_ip(self) -> None:
        """It opens with its Session ID and carries no version nibble (RFC 3931, section 4.1.1.1)."""
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        layer = L2TPv3(IP_DATA, udp=False)
        info = layer.info
        self.assertIs(info.udp, False)
        self.assertIs(info.type, Type.Data)
        self.assertEqual(info.version, 3)
        self.assertEqual(info.session_id, 0x12345678)
        self.assertEqual((info.reserved_bits, info.reserved), (None, None))
        self.assertEqual(layer.length, 4)
        self.assertEqual(info.raw.packet, b'frame')
        self.assertRebuilds(layer, IP_DATA)

    def test_a_control_message_over_ip(self) -> None:
        """A zero Session ID marks it, and its Length leaves those 32 bits out (section 4.1.1.2)."""
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        layer = L2TPv3(IP_CONTROL, udp=False)
        info = layer.info
        self.assertIs(info.udp, False)
        self.assertIs(info.type, Type.Control)
        self.assertEqual(info.session_id, 0)
        self.assertEqual((info.length, info.ccid, info.ns, info.nr), (12, 1, 2, 3))
        self.assertEqual(layer.length, 16)
        self.assertRebuilds(layer, IP_CONTROL)

    def test_reserved_bits_are_read_and_rebuilt(self) -> None:
        """Ignored on receipt, as RFC 3931 says, so carried as captured rather than refused."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        for octets, bits in ((bytes.fromhex('7ff3' 'abcd' '00000001'), 0x7FF0),
                             (bytes.fromhex('fff3' '000c' '00000001' '0002' '0003'), 0x37F0)):
            with self.subTest(octets=octets.hex()):
                layer = L2TPv3(octets)
                self.assertEqual(layer.info.reserved_bits, bits)
                self.assertRebuilds(layer, octets)

    def test_a_construction_parses_back(self) -> None:
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3, L2TPv3Context

        # NOTE: The context gives only the last session a Cookie and the sublayer.
        context = L2TPv3Context()
        context.register(9, cookie_length=8, sublayer=1)
        for label, fields, octets, udp in (
                ('udp data', {'session_id': 0x5678FF03, 'payload': b'frame'}, UDP_DATA, True),
                ('udp control', {'type': 1, 'ccid': 1, 'ns': 2, 'nr': 3, 'payload': UDP_CONTROL[12:]},
                 UDP_CONTROL, True),
                ('ip data', {'udp': False, 'session_id': 0x12345678, 'payload': b'frame'}, IP_DATA, False),
                ('ip control', {'udp': False, 'type': 1, 'ccid': 1, 'ns': 2, 'nr': 3}, IP_CONTROL, False),
                ('cookie and sublayer', {'session_id': 9, 'cookie': b'12345678',
                                         'sublayer': {'seq': True, 'number': 7, 'flags': 0x81},
                                         'payload': b'frame'},
                 bytes.fromhex('0003' '0000' '00000009') + b'12345678' + bytes.fromhex('c1000007') + b'frame',
                 True)):
            with self.subTest(form=label):
                made = L2TPv3.from_fields(**fields)
                self.assertEqual(made.data, octets)
                parsed = L2TPv3(made.data, udp=udp, context=context)
                self.assertEqual(parsed.info, made.info)
                self.assertRebuilds(parsed, octets)

    def test_a_construction_sets_t_l_and_s(self) -> None:
        """Left out, or given as set, the flags of a control message are all set."""
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.data import Flags
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        payload = UDP_CONTROL[12:]
        for flags in (None, {}, {'type': Type.Control, 'len': True, 'seq': True},
                      Flags(type=Type.Control, len=True, seq=True)):
            with self.subTest(flags=flags):
                made = L2TPv3.from_fields(type=1, flags=flags, ccid=1, ns=2, nr=3, payload=payload)
                self.assertEqual(made.data, UDP_CONTROL)
                self.assertEqual(made.info.flags, Flags(type=Type.Control, len=True, seq=True))

    def test_the_class_call_constructs_with_version_and_udp(self) -> None:
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        self.assertEqual(L2TPv3(udp=False, session_id=0x12345678, payload=b'frame').data, IP_DATA)
        self.assertEqual(L2TPv3(version=3, udp=True, session_id=0x5678FF03, payload=b'frame').data, UDP_DATA)
        self.assertEqual(L2TPv3(session_id=0x5678FF03, payload=b'frame').data, UDP_DATA)

    def test_make_takes_a_type_as_a_member_or_an_int(self) -> None:
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(L2TPv3.from_fields(type=Type.Control, ccid=1).data,
                         L2TPv3.from_fields(type=1, ccid=1).data)
        for type_ in ('Control', 2):
            with self.subTest(type=type_):
                with self.assertRaisesRegex(ProtocolError, '^L2TPv3: invalid type: '):
                    L2TPv3.from_fields(type=type_)

    def test_make_refuses_what_the_form_does_not_carry(self) -> None:
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.utilities.exceptions import ProtocolError

        for fields, message in (
                ({'session_id': 1, 'ccid': 1}, 'ccid given, but this message carries none'),
                ({'session_id': 1, 'total_length': 12}, 'total_length given, but this message carries none'),
                ({'type': 1, 'session_id': 1}, 'session_id given, but this message carries none'),
                ({'type': 1, 'cookie': b''}, 'cookie given, but this message carries none'),
                ({'type': 1, 'sublayer': {'seq': 0, 'number': 0}}, 'sublayer given, but this message carries none'),
                ({'type': 1, 'reserved': 0}, 'reserved given, but this message carries none'),
                ({'session_id': 1, 'flags': {}}, 'flags given, but this message carries none'),
                ({'type': 1, 'flags': {'len': False}, 'total_length': 12},
                 'total_length given, but this message carries none'),
                ({'type': 1, 'flags': {'seq': False}, 'ns': 1}, 'ns given, but this message carries none'),
                ({'type': 1, 'flags': {'seq': False}, 'nr': 1}, 'nr given, but this message carries none'),
                ({'type': 1, 'flags': {'type': 0}}, 'invalid flags type: 0, which over UDP marks a data message'),
                ({'type': 1, 'flags': {'len': 2}}, 'invalid flags len: 2'),
                ({'type': 1, 'flags': {'seq': -1}}, 'invalid flags seq: -1'),
                ({'udp': False, 'session_id': 1, 'reserved': 0}, 'reserved given, but this message carries none'),
                ({'session_id': 1, 'trailer': b'x'}, 'trailer given, but this message carries none'),
                ({'session_id': 1, 'reserved_bits': 0x8000}, r'reserved bits outside 0x7ff0: 0x8000'),
                ({'type': 1, 'reserved_bits': 0x0800}, r'reserved bits outside 0x37f0: 0x0800'),
                ({'udp': False, 'session_id': 1, 'reserved_bits': 0x10}, r'reserved bits outside 0x0000: 0x0010'),
                ({'session_id': 1, 'cookie': b'abc'}, r"invalid cookie: b'abc'"),
                ({'session_id': 1, 'cookie': 'abcd'}, r"invalid cookie: 'abcd'"),
                ({'udp': False}, 'invalid Session ID: 0, which marks a control message over IP'),
                ({'udp': 1, 'session_id': 1}, 'invalid udp: 1'),
                ({'version': True, 'session_id': 1}, 'invalid version: True'),
                ({'session_id': 1, 'sublayer': {'seq': 1, 'number': 1, 'flags': 0x40}},
                 'sublayer flags set the S bit: 0x40'),
                ({'session_id': 1, 'sublayer': {'seq': 1, 'number': 1 << 24}}, 'invalid sublayer number: 16777216'),
                ({'session_id': 1 << 32}, 'invalid session_id: 4294967296'),
                ({'type': 1, 'total_length': 1 << 16}, 'invalid total_length: 65536'),
                ({'type': 1, 'ns': 1 << 16}, 'invalid ns: 65536')):
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ProtocolError, f'^L2TPv3: {message}$'):
                    L2TPv3.from_fields(**fields)

    def test_a_layout_rfc_3931_does_not_define_is_refused(self) -> None:
        """A ``Ver`` but 3, or a control message's Length shorter than the header its bits give
        it, 12 octets or 8 without ``S``, so the layer falls back to raw. A structural refusal
        warns of no clear bit ahead of it."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        for octets, udp, message in (
                (bytes.fromhex('0002' '0000' '00000001'), True, 'invalid version: 2'),
                (bytes.fromhex('c803' '000b' '00000001' '0002' '0003'), True, 'invalid length: 11'),
                (bytes.fromhex('c003' '0007' '00000001'), True, 'invalid length: 7'),
                (bytes.fromhex('00000000' 'c802' '000c' '00000001' '0002' '0003'), False, 'invalid version: 2')):
            with self.subTest(octets=octets.hex()):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    with self.assertRaisesRegex(ProtocolError, f'^L2TPv3: {message}'):
                        L2TPv3(octets, udp=udp)
                self.assertEqual([str(item.message) for item in caught
                                  if issubclass(item.category, ProtocolWarning)], [])

    def test_a_control_message_with_a_flag_clear(self) -> None:
        """RFC 3931 section 3.2.1 sets ``T``, ``L`` and ``S``. A clear one warns and is read by what
        it says, a clear ``L`` leaving out the Length and a clear ``S`` Ns and Nr, and over IP the
        zero Session ID marks a control message whatever ``T`` says (section 4.1.1.2). Each is
        rebuilt byte-exactly and refused on a construction, bar under Wireshark, which reads them
        so silently."""
        from pcapkit.const.l2tp.type import Type
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.utilities.exceptions import ProtocolError

        message = 'L2TPv3: invalid {} bit: 0, which a control message sets'
        for label, octets, udp, clear, fields, read in (
                ('L clear', bytes.fromhex('8803' '00000001' '0002' '0003') + b'avps', True, 'L',
                 {'flags': {'len': False}, 'ccid': 1, 'ns': 2, 'nr': 3, 'payload': b'avps'},
                 (None, 2, 3, 10, b'avps', b'')),
                ('S clear', bytes.fromhex('c003' '0010' '00000001') + b'avpsavps' + b'tail', True, 'S',
                 {'flags': {'seq': False}, 'ccid': 1, 'payload': b'avpsavps', 'trailer': b'tail'},
                 (16, None, None, 8, b'avpsavps', b'tail')),
                ('L and S clear', bytes.fromhex('8003' '00000001') + b'avps', True, 'LS',
                 {'flags': {'len': False, 'seq': False}, 'ccid': 1, 'payload': b'avps'},
                 (None, None, None, 6, b'avps', b'')),
                ('T clear over IP', bytes.fromhex('00000000' '4803' '000c' '00000001' '0002' '0003'), False, 'T',
                 {'udp': False, 'flags': {'type': Type.Data}, 'ccid': 1, 'ns': 2, 'nr': 3},
                 (12, 2, 3, 16, b'', b''))):
            expected = [message.format(bit) for bit in clear]
            # NOTE: No specification places octets past the Length, so they warn under every value (#4323).
            trailer = [f'L2TPv3: {len(read[5])} octets past the Length are kept as a trailer, '
                       'though no specification places them there'] if read[5] else []
            for value in VALUES:
                with self.subTest(case=label, mimic=value), mimic(value):
                    with collect_protocol_warnings() as warned:
                        layer = L2TPv3(octets, udp=udp)
                    self.assertEqual(warned, ([] if value == 'wireshark' else expected) + trailer)
                    info = layer.info
                    self.assertIs(info.type, Type.Control)
                    self.assertEqual((info.flags.type, info.flags.len, info.flags.seq),
                                     (Type.Data if 'T' in clear else Type.Control, 'L' not in clear,
                                      'S' not in clear))
                    self.assertEqual((info.length, info.ccid, info.ns, info.nr, layer.length),
                                     (read[0], 1, read[1], read[2], read[3]))
                    self.assertEqual((layer.payload.data, info.get('trailer', b'')), read[4:])
                    with collect_protocol_warnings():
                        self.assertRebuilds(layer, octets)
                    if value == 'wireshark':
                        self.assertEqual(L2TPv3.from_fields(type=1, **fields).data, octets)
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{expected[0]}$'):
                            L2TPv3.from_fields(type=1, **fields)

    def test_a_session_id_of_zero_over_udp(self) -> None:
        """Reserved for control messages (section 4.1.1.1): warned of, rebuilt, and refused on a
        construction, bar under Wireshark, which reads it unchecked."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.utilities.exceptions import ProtocolError

        octets = bytes.fromhex('0003' '0000' '00000000') + b'frame'
        message = 'L2TPv3: invalid Session ID: 0, which is reserved for control messages'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as warned:
                    layer = L2TPv3(octets)
                self.assertEqual(warned, [] if value == 'wireshark' else [message])
                self.assertEqual(layer.info.session_id, 0)
                with collect_protocol_warnings():
                    self.assertEqual(L2TPv3.from_data(layer.info).data, octets)
                if value == 'wireshark':
                    self.assertEqual(L2TPv3.from_fields(session_id=0).data, octets[:8])
                else:
                    with self.assertRaisesRegex(ProtocolError, f'^{message}$'):
                        L2TPv3.from_fields(session_id=0)


class L2TPv3ContextTests(unittest.TestCase):
    """A data message reads its session's Cookie length and sublayer off the context."""

    def test_a_registered_session_and_the_defaults(self) -> None:
        from pcapkit.const.l2tp.sublayer_type import SublayerType
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3, L2TPv3Context

        context = L2TPv3Context(cookie_length=4)
        context.register(5, cookie_length=8, sublayer=SublayerType.Default_L2_Specific_Sublayer_present)
        self.assertEqual(context.match(5), (8, SublayerType.Default_L2_Specific_Sublayer_present))
        self.assertEqual(context.match(6), (4, SublayerType.No_L2_Specific_Sublayer))

        registered = bytes.fromhex('0003' '0000' '00000005') + b'cookie!!' + bytes.fromhex('4000002a') + b'frame'
        layer = L2TPv3(registered, context=context)
        self.assertEqual(layer.info.cookie, b'cookie!!')
        self.assertEqual((layer.info.sublayer.seq, layer.info.sublayer.number, layer.info.sublayer.flags),
                         (True, 42, 0))
        self.assertEqual(layer.length, 20)
        self.assertEqual(layer.info.raw.packet, b'frame')

        default = bytes.fromhex('00000006') + b'ck!!' + b'frame'
        layer = L2TPv3(default, udp=False, context=context)
        self.assertEqual(layer.info.cookie, b'ck!!')
        self.assertIsNone(layer.info.sublayer)
        self.assertEqual(layer.info.raw.packet, b'frame')

        # a control message has neither, whatever the context says
        layer = L2TPv3(IP_CONTROL, udp=False, context=L2TPv3Context(cookie_length=8, sublayer=1))
        self.assertEqual(layer.data, IP_CONTROL)

    def test_a_message_too_short_for_its_session_id_reads_no_layout(self) -> None:
        """Cut before its Session ID, a data message names no session, so has neither."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3, L2TPv3Context

        context = L2TPv3Context(cookie_length=8, sublayer=1)
        for octets, udp in ((bytes.fromhex('123456'), False), (bytes.fromhex('0003' '0000' '5678'), True)):
            with self.subTest(octets=octets.hex()):
                layer = L2TPv3(octets, udp=udp, context=context)
                self.assertEqual(layer.info.cookie, b'')
                self.assertIsNone(layer.info.sublayer)
                with collect_protocol_warnings():
                    self.assertEqual(L2TPv3.from_data(layer.info).data, octets)

    def test_without_a_context_a_data_message_has_neither(self) -> None:
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        octets = bytes.fromhex('00000005') + b'cookie!!frame'
        layer = L2TPv3(octets, udp=False)
        self.assertEqual(layer.info.cookie, b'')
        self.assertEqual(layer.info.raw.packet, b'cookie!!frame')

    def test_register_replaces_and_sessions_is_a_copy(self) -> None:
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3Context

        context = L2TPv3Context()
        context.register(5, cookie_length=4)
        context.register(5, cookie_length=8, sublayer=1)
        sessions = context.sessions
        self.assertEqual(sessions, {5: (8, 1)})
        sessions.clear()
        self.assertEqual(context.sessions, {5: (8, 1)})
        self.assertEqual((context.cookie_length, context.sublayer), (0, 0))
        self.assertEqual(L2TPv3Context.protocol(), ('L2TPv3',))

    def test_a_layout_rfc_3931_does_not_give_is_refused(self) -> None:
        """A Cookie of 0, 4 or 8 octets (section 5.4.4), and no sublayer or the Default one: the
        ATM, MPT and PSP sublayers are not dissected, so a context naming one is refused."""
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3Context
        from pcapkit.utilities.exceptions import ProtocolError

        for call, message in ((lambda: L2TPv3Context(cookie_length=2), 'invalid cookie length: 2'),
                              (lambda: L2TPv3Context(cookie_length=True), 'invalid cookie length: True'),
                              (lambda: L2TPv3Context(sublayer=2), 'invalid sublayer: 2'),
                              (lambda: L2TPv3Context(sublayer=True), 'invalid sublayer: True'),
                              (lambda: L2TPv3Context(sublayer='1'), "invalid sublayer: '1'"),
                              (lambda: L2TPv3Context().register(0), 'invalid Session ID: 0'),
                              (lambda: L2TPv3Context().register(True), 'invalid Session ID: True'),
                              (lambda: L2TPv3Context().register(1 << 32), 'invalid Session ID: 4294967296'),
                              (lambda: L2TPv3Context().register('1'), "invalid Session ID: '1'"),
                              (lambda: L2TPv3Context().register(1, cookie_length=3), 'invalid cookie length: 3')):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ProtocolError, f'^L2TPv3: {message}$'):
                    call()


class L2TPv3DispatchTests(unittest.TestCase):
    """IP protocol 115 binds L2TPv3, and UDP port 1701 the base, which picks it by its nibble."""

    def test_ip_protocol_115(self) -> None:
        """Over IP the layer is told it is not over UDP, so reads the IP forms."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        for label, klass, octets, payload in (('ipv4 data', IPv4, ipv4(115, IP_DATA), IP_DATA),
                                              ('ipv4 control', IPv4, ipv4(115, IP_CONTROL), IP_CONTROL),
                                              ('ipv6 data', IPv6, ipv6(115, IP_DATA), IP_DATA)):
            with self.subTest(packet=label):
                layer = klass(octets)
                l2tp = layer.payload
                self.assertIs(type(l2tp), L2TPv3)
                self.assertIs(l2tp.info.udp, False)
                self.assertEqual(l2tp.data, payload)
                self.assertEqual(klass.from_data(layer.info).data, octets)

    def test_ip_protocol_115_reads_the_context(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3Context

        context = L2TPv3Context()
        context.register(0x12345678, cookie_length=4, sublayer=1)
        payload = bytes.fromhex('12345678' 'deadbeef' '40000007') + b'frame'
        layer = IPv4(ipv4(115, payload), context=context)
        self.assertEqual(layer.payload.info.cookie, bytes.fromhex('deadbeef'))
        self.assertEqual(layer.payload.info.sublayer.number, 7)
        self.assertEqual(IPv4.from_data(layer.info).data, ipv4(115, payload))

    def test_udp_port_1701_by_the_version_nibble(self) -> None:
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.protocols.transport.udp.protocol import UDP

        v2 = struct.pack('!HHH', 0x0002, 0x1234, 0x5678) + b'\xff\x03\x00\x21PPP'
        for label, payload, member in (('v3 data', UDP_DATA, L2TPv3), ('v3 control', UDP_CONTROL, L2TPv3),
                                       ('v2 data', v2, L2TPv2)):
            with self.subTest(payload=label):
                layer = UDP(udp(payload))
                self.assertIs(type(layer.payload), member)
                self.assertIsInstance(layer.payload, L2TP)
                self.assertEqual(layer.payload.data, payload)
                self.assertEqual(UDP.from_data(layer.info).data, udp(payload))
        self.assertIs(UDP(udp(UDP_DATA)).payload.info.udp, True)

    def test_octets_short_of_what_the_bits_say_fall_back_to_raw(self) -> None:
        """Inside a frame, a header cut short of the fields its bits give it is refused, quietly,
        where the whole header is read as L2TPv3."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.udp.protocol import UDP

        for label, klass, whole in (
                ('L clear, Nr cut', UDP, bytes.fromhex('8803' '00000001' '0002' '0003')),
                ('S clear, CCID cut', UDP, bytes.fromhex('c003' '0008' '00000001')),
                ('L and S clear, CCID cut', UDP, bytes.fromhex('8003' '00000001')),
                ('T clear over IP, Nr cut', IPv4, bytes.fromhex('00000000' '4803' '000c' '00000001' '0002' '0003'))):
            with self.subTest(case=label):
                full = udp(whole) if klass is UDP else ipv4(115, whole)
                with collect_protocol_warnings():
                    self.assertIs(type(klass(full).payload), L2TPv3)

                payload = whole[:-1]
                octets = udp(payload) if klass is UDP else ipv4(115, payload)
                with collect_protocol_warnings() as warned:
                    layer = klass(octets)
                self.assertEqual(warned, [])
                self.assertIs(type(layer.payload), Raw)
                self.assertEqual(layer.payload.data, payload)
                self.assertEqual(klass.from_data(layer.info).data, octets)

    def test_the_base_gives_l2tpv3_for_version_3(self) -> None:
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.protocols.link.l2tpv3.protocol import L2TPv3

        self.assertIs(type(L2TP(UDP_DATA)), L2TPv3)
        self.assertIs(type(L2TP(UDP_CONTROL)), L2TPv3)
        self.assertIs(type(L2TP.from_fields(version=3, session_id=1)), L2TPv3)
        self.assertIs(type(L2TP.from_data(L2TPv3(UDP_DATA).info)), L2TPv3)
        self.assertEqual(L2TPv3.id(), ('L2TP', 'L2TPv3'))
        self.assertEqual(L2TPv3.__index__(), 115)


if __name__ == '__main__':
    unittest.main()
