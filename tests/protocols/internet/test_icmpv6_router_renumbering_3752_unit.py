# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes type 138. C.f. #3752.

RFC 2894 section 3 lays out the Router Renumbering message: a Command's body is
Prefix Control Operations, each a Match-Prefix Part and the Use-Prefix Parts its
OpLength counts; a Result's is Match Reports. Section 5 lays out no body for a
Sequence Number Reset, so its octets are kept as ``data``. A value rule warns on a
parse and a rebuild and is refused on a construction (#3234); under
``PCAPKIT_MIMIC`` it reads and builds silently where its engine does, as the Mimic
Mode table of the ICMPv6 page has it. A MatchedLen past 128, which section 3.3
sets no bound on, is an anomaly instead, warned of on a construction too.

"""
from __future__ import annotations

import io
import ipaddress
import re
import unittest
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')


def message(code: int, *entries: bytes, flags: int = 0x40, reserved: bytes = bytes(4)) -> bytes:
    """An RR message: SequenceNumber 7, SegmentNumber 1, ``flags``, MaxDelay 1000 (RFC 2894 section 3.1)."""
    return (bytes([138, code, 0, 0]) + bytes.fromhex('00000007' '01') + bytes([flags]) + bytes.fromhex('03e8')
            + reserved + b''.join(entries))


def match(opcode: int = 2, oplength: int = 3, ordinal: int = 1, match_len: int = 32,
          prefix: str = '2001:db8::', reserved: bytes = bytes(2)) -> bytes:
    """A Match-Prefix Part of MinLen 32 and MaxLen 64 (RFC 2894 section 3.2.1.1)."""
    return bytes([opcode, oplength, ordinal, match_len, 32, 64]) + reserved + ipaddress.IPv6Address(prefix).packed


def use(use_len: int = 48, keep_len: int = 16, prefix: str = '2001:db8:1::', flags: int = 0x80000000) -> bytes:
    """A Use-Prefix Part: the L and A flags set, lifetimes 86400 and 14400 (RFC 2894 section 3.2.1.2)."""
    return (bytes([use_len, keep_len, 0xc0, 0xc0]) + bytes.fromhex('00015180' '00003840') + flags.to_bytes(4, 'big')
            + ipaddress.IPv6Address(prefix).packed)


def report(flags: int = 0, ordinal: int = 1, matched_len: int = 32, index: int = 2,
           prefix: str = '2001:db8::') -> bytes:
    """A Match Report (RFC 2894 section 3.3)."""
    return (flags.to_bytes(2, 'big') + bytes([ordinal, matched_len]) + index.to_bytes(4, 'big')
            + ipaddress.IPv6Address(prefix).packed)


def ipv6(payload: bytes, length: int) -> bytes:
    """An IPv6 header carrying ICMPv6 and declaring ``length`` payload octets, then ``payload``."""
    return (bytes.fromhex('60000000') + length.to_bytes(2, 'big') + bytes([58, 255])
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return ICMPv6.from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                              body=layer.info)


RR = 'ICMPv6: [TypeNo 138]'

#: Case -> a message breaking a value rule, what a parse warns of unset, and the
#: values of ``PCAPKIT_MIMIC`` that read it silently, as their engines do. Each
#: Command holds whole Use-Prefix Parts past its first Match-Prefix Part, which
#: is how ``wireshark`` reads it.
RULES = {
    'opcode': (message(0, match(opcode=4)), f'{RR} invalid OpCode: 4, not 1 to 3', ('wireshark',)),
    'oplength': (message(0, match(oplength=4) + bytes(8), match(ordinal=2)),
                 f'{RR} invalid OpLength: 4, not of the form 4N+3', ('wireshark',)),
    'ordinal': (message(0, *(match(ordinal=ordinal) for ordinal in (1, 2, 3, 4, 1))),
                f'{RR} invalid Ordinal: 1, repeated', ('wireshark',)),
    'uselen and keeplen': (message(0, match(oplength=7) + use(use_len=100, keep_len=40)),
                           f'{RR} invalid UseLen and KeepLen: 100 and 40, past 128 together', ('wireshark',)),
    'multicast useprefix': (message(0, match(oplength=7) + use(prefix='ff02::1')),
                            f'{RR} invalid UsePrefix: ff02::1, of multicast or link-local form', ('wireshark',)),
    'link-local useprefix': (message(0, match(oplength=7) + use(prefix='fe80::')),
                             f'{RR} invalid UsePrefix: fe80::, of multicast or link-local form', ('wireshark',)),
    # dissect_rrenum flags this one, so its mimic warns too (#3316).
    'matchlen': (message(0, match(match_len=129)), f'{RR} invalid MatchLen: 129, past 128', ()),
}


class RuleTests(unittest.TestCase):
    """A value rule, and a MatchedLen past 128, under each value of ``PCAPKIT_MIMIC``."""

    def test_each_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for case, (packet, message_, silent) in RULES.items():
            for value in VALUES:
                expected = [] if value in silent else [message_]
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, expected)
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if expected:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(message_)}$'):
                            construct(layer)
                    else:
                        with collect_protocol_warnings() as messages:
                            made = construct(layer)
                        self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_a_matchedlen_past_128_warns_and_is_built_under_each_value(self) -> None:
        # No rule bounds a MatchedLen, so it is an anomaly (#3234); dissect_rrenum flags it, so its mimic warns too.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet, expected = message(1, report(matched_len=200)), [f'{RR} invalid MatchedLen: 200, past 128']
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual(messages, expected)
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                with collect_protocol_warnings() as messages:
                    made = construct(layer)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), expected))


class CommandTests(unittest.TestCase):
    """A Command."""

    def test_a_command_reads_its_operations(self) -> None:
        from pcapkit.protocols.internet.icmpv6.data import RouterRenumbering
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = message(0, match(oplength=11) + use() + use(0, 64, '2001:db8:2::', 0x40000000),
                         match(opcode=1, ordinal=2, match_len=0, prefix='::'))
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
        info = layer.info
        self.assertIsInstance(info, RouterRenumbering)
        self.assertEqual((info.code, info.seq, info.segment, info.t_flag, info.r_flag, info.a_flag, info.s_flag,
                          info.p_flag, info.res, info.max_delay, info.reserved, info.reports, info.data, messages),
                         (0, 7, 1, False, True, False, False, False, 0, 1000, bytes(4), (), b'', []))
        first, second = info.operations
        self.assertEqual((first.opcode, first.oplength, first.ordinal, first.match_len, first.min_len, first.max_len,
                          first.reserved, first.match_prefix, first.data, second.opcode, second.oplength,
                          second.match_prefix, second.use_prefixes),
                         (2, 11, 1, 32, 32, 64, bytes(2), ipaddress.IPv6Address('2001:db8::'), b'', 1, 3,
                          ipaddress.IPv6Address('::'), ()))
        self.assertEqual([(part.use_len, part.keep_len, part.flag_mask, part.ra_flags, part.valid_lifetime,
                           part.preferred_lifetime, part.v_flag, part.p_flag, part.reserved, str(part.use_prefix))
                          for part in first.use_prefixes],
                         [(48, 16, 0xc0, 0xc0, 86400, 14400, True, False, 0, '2001:db8:1::'),
                          (0, 64, 0xc0, 0xc0, 86400, 14400, False, True, 0, '2001:db8:2::')])
        self.assertEqual((ICMPv6.from_data(info).data.hex(), construct(layer).data.hex()), (packet.hex(), packet.hex()))
        part = {'keep_len': 64, 'flag_mask': 0xc0, 'ra_flags': 0xc0, 'valid_lifetime': 86400,
                'preferred_lifetime': 14400, 'p_flag': True, 'use_prefix': '2001:db8:2::'}
        operations = [{'opcode': 2, 'ordinal': 1, 'match_len': 32, 'min_len': 32, 'max_len': 64,
                       'match_prefix': '2001:db8::', 'use_prefixes': [first.use_prefixes[0], part]}, second]
        made = ICMPv6.from_fields(type=138, code=0, body={'seq': 7, 'segment': 1, 'r_flag': True, 'max_delay': 1000,
                                                          'operations': operations})
        self.assertEqual(made.data.hex(), packet.hex())

    def test_reserved_fields_and_a_commands_p_flag_are_kept_as_read(self) -> None:
        # They are "ignored on receipt" (RFC 2894 sections 3 and 3.1), a reserved bit set warned of, and
        # Wireshark builds it silently (#3808); the P flag is assigned.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = message(0, match(oplength=7, reserved=b'\xab\xcd') + use(flags=0x3fffffff), flags=0x0f,
                         reserved=b'\x01\x02\x03\x04')
        warned = [f'{RR} invalid {field}: reserved bits {bits:#x}, not 0' for field, bits in (
            ('res', 7), ('reserved', 0x1020304), ('PrefixControlOperation reserved', 0xabcd),
            ('UsePrefixPart reserved', 0x3fffffff))]
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
            info = layer.info
            self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
        operation, = info.operations
        self.assertEqual((info.p_flag, info.res, info.reserved, operation.reserved,
                          operation.use_prefixes[0].reserved, messages),
                         (True, 7, b'\x01\x02\x03\x04', b'\xab\xcd', 0x3fffffff, warned * 2))
        with mimic('wireshark'):
            self.assertEqual(construct(layer).data.hex(), packet.hex())

    def test_wireshark_reads_one_match_prefix_part_then_use_prefix_parts(self) -> None:
        # dissect_rrenum reads no OpLength, and throws at a Use-Prefix Part past the message.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        packet = message(0, match(oplength=3) + use())
        with self.assertRaisesRegex(ProtocolError, '^' + re.escape(f'{RR} invalid Prefix Control Operation: the one '
                                                                   'at octet 24 runs past the 56 octet(s) after the '
                                                                   'header') + '$'), collect_protocol_warnings():
            parse(packet)
        with mimic('wireshark'):
            with collect_protocol_warnings() as messages:
                layer = parse(packet)
            operation, = layer.info.operations
            self.assertEqual((operation.oplength, len(operation.use_prefixes), messages), (3, 1, []))
            self.assertEqual((ICMPv6.from_data(layer.info).data.hex(), construct(layer).data.hex()),
                             (packet.hex(), packet.hex()))
            operations = [{'opcode': 2, 'oplength': 3, 'ordinal': 1, 'match_len': 32, 'min_len': 32, 'max_len': 64,
                           'match_prefix': '2001:db8::', 'use_prefixes': [operation.use_prefixes[0]]}]
            made = ICMPv6.from_fields(type=138, code=0, body={'seq': 7, 'segment': 1, 'r_flag': True,
                                                              'max_delay': 1000, 'operations': operations})
            self.assertEqual(made.data.hex(), packet.hex())
        packet = message(0, match(), match(ordinal=2))
        text = f'{RR} invalid Use-Prefix Part: the one at octet 24 runs past the 48 octet(s) after the header'
        frame = ipv6(packet, len(packet))
        with mimic('wireshark'):
            with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                parse(packet)
            with collect_protocol_warnings() as messages:
                payload = IPv6(io.BytesIO(frame), len(frame)).payload
            self.assertEqual((type(payload), messages), (Raw, []))
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
        self.assertEqual((len(layer.info.operations), messages), (2, []))

    def test_an_operation_past_the_message_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        for case, packet, text in (
                ('oplength', message(0, match(oplength=11) + use()),
                 'invalid Prefix Control Operation: the one at octet 0 runs past the 56 octet(s) after the header'),
                ('match-prefix part', message(0, match(oplength=7) + use(), match()[:20]),
                 'invalid Prefix Control Operation: the one at octet 56 runs past the 76 octet(s) after the header'),
                ('short oplength', message(0, match(oplength=2)),
                 'invalid OpLength: 2, short of the Match-Prefix Part'),
        ):
            frame = ipv6(packet, len(packet))
            with self.subTest(case=case):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"{RR} {text}")}$'):
                    parse(packet)
                with collect_protocol_warnings() as messages:
                    payload = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual((type(payload), messages), (Raw, []))


class ResultTests(unittest.TestCase):
    """A Result, a Sequence Number Reset, and a message of another Code."""

    def test_a_result_reads_its_match_reports(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = message(1, report(), report(0xfffe, 2, 0, 0, '::'), flags=0x48)
        warned = [f'{RR} invalid MatchReport reserved: reserved bits 0x3fff, not 0']
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
            info = layer.info
            self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())
        self.assertEqual((info.r_flag, info.p_flag, info.operations, info.data, messages),
                         (True, True, (), b'', warned * 2))
        self.assertEqual([(entry.reserved, entry.b_flag, entry.f_flag, entry.ordinal, entry.matched_len,
                           entry.interface_index, str(entry.matched_prefix)) for entry in info.reports],
                         [(0, False, False, 1, 32, 2, '2001:db8::'), (0x3fff, True, False, 2, 0, 0, '::')])
        # The second report's Reserved is set, which Wireshark builds silently (#3808).
        with mimic('wireshark'):
            self.assertEqual(construct(layer).data.hex(), packet.hex())
            made = ICMPv6.from_fields(type=138, code=1, body={'seq': 7, 'segment': 1, 'r_flag': True, 'p_flag': True,
                                                              'max_delay': 1000, 'reports': [
                info.reports[0], {'reserved': 0x3fff, 'b_flag': True, 'ordinal': 2},
            ]})
        self.assertEqual(made.data.hex(), packet.hex())

    def test_a_report_past_the_message_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        packet = message(1, report(), report()[:-1])
        text = f'{RR} invalid Match Report: the one at octet 24 runs past the 47 octet(s) after the header'
        frame = ipv6(packet, len(packet))
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    parse(packet)
                with collect_protocol_warnings() as messages:
                    payload = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual((type(payload), messages), (Raw, []))

    def test_a_reset_keeps_its_body_as_data(self) -> None:
        # RFC 2894 section 5 lays out no body for a Sequence Number Reset, only that it
        # "SHOULD contain no PCOs, since they will be ignored"; dissect_rrenum reads none
        # past its header either.
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, packet in (('empty', message(255)), ('pco', message(255, match(oplength=7) + use())),
                             ('matchlen', message(255, match(match_len=129))),
                             ('junk', message(255, bytes(range(10))))):
            frame = ipv6(packet, len(packet))
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                        rebuilt, made = ICMPv6.from_data(layer.info), construct(layer)
                    self.assertIsInstance(layer, ICMPv6)
                    info = layer.info
                    self.assertEqual((info.code, info.operations, info.reports, info.data, messages),
                                     (255, (), (), packet[16:], []))
                    self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_another_code_keeps_its_body_as_data(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        packet = message(2, match())
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt, made = ICMPv6.from_data(layer.info), construct(layer)
                info = layer.info
                self.assertEqual((info.code, info.operations, info.reports, info.data, messages),
                                 (2, (), (), packet[16:], []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))


class MakerTests(unittest.TestCase):
    """A construction refuses what no parse reads back."""

    def test_entries_its_code_lays_out_none_of_are_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for code, body, name in ((1, {'operations': [{}]}, 'Prefix Control Operations'),
                                 (7, {'operations': [{}]}, 'Prefix Control Operations'),
                                 (255, {'operations': [{}]}, 'Prefix Control Operations'),
                                 (0, {'reports': [{}]}, 'Match Reports'),
                                 (255, {'reports': [{}]}, 'Match Reports')):
            with self.subTest(code=code, body=body), self.assertRaisesRegex(
                    ProtocolError, f'^{re.escape(f"{RR} invalid code: {code} for {name}")}$'):
                ICMPv6.from_fields(type=138, code=code, body=body)
        # The defaults: an ADD of Ordinal 0 matching ::/0, its OpLength counted.
        made = ICMPv6.from_fields(type=138, code=0, body={'operations': [{}]})
        self.assertEqual(made.data.hex(), (bytes([138, 0]) + bytes(14) + bytes([1, 3]) + bytes(22)).hex())
        # A Sequence Number Reset's body is octets, as a parse reads it.
        packet = message(255, bytes(range(10)))
        made = ICMPv6.from_fields(type=138, code=255, body={'seq': 7, 'segment': 1, 'r_flag': True, 'max_delay': 1000,
                                                            'data': packet[16:]})
        self.assertEqual((made.data.hex(), parse(made.data).info.data), (packet.hex(), packet[16:]))

    def test_a_maker_refuses_what_no_parse_reads_back(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        for code, body, text in (
                (0, {'operations': [{}], 'data': b'\x00'},
                 f'{RR} both Prefix Control Operations and the octets in their place given'),
                (0, {'operations': [{}], 'reports': [{}]},
                 f'{RR} both Prefix Control Operations and Match Reports given'),
                (0, {'operations': [{'oplength': 4}]}, 'ICMPv6: invalid OpLength: 4 for 24 octet(s)'),
                (0, {'operations': [{'data': b'\x00'}]}, 'ICMPv6: invalid OpLength: 3 for 25 octet(s)'),
                (0, {'operations': [{'data': bytes(2048)}]}, 'ICMPv6: invalid OpLength: 259'),
                (0, {'operations': [{'match_len': 256}]}, 'ICMPv6: invalid MatchLen: 256'),
                (0, {'operations': [{'reserved': b'\x00'}]},
                 "ICMPv6: invalid reserved octets: must be 2 octets, not b'\\x00'"),
                (0, {'operations': [{'use_prefixes': [{'reserved': 1 << 30}]}]},
                 f'ICMPv6: invalid reserved bits: {1 << 30!r}'),
                (1, {'reports': [{'b_flag': 2}]}, 'ICMPv6: invalid B flag: 2'),
                (0, {'t_flag': 2}, 'ICMPv6: invalid T flag: 2'),
                (0, {'reserved': b'\x00'}, "ICMPv6: invalid reserved octets: must be 4 octets, not b'\\x00'"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}'):
                ICMPv6.from_fields(type=138, code=code, body=body)
        for code, body, text in (
                (0, {'operations': [{'prefix': '::'}]}, "[PCO 0] unexpected keyword(s): 'prefix'"),
                (0, {'operations': [{'use_prefixes': [{'len': 1}]}]}, "[Use-Prefix 0] unexpected keyword(s): 'len'"),
                (1, {'reports': [{'index': 1}]}, "[Report 0] unexpected keyword(s): 'index'"),
        ):
            with self.subTest(body=body), self.assertRaisesRegex(UnexpectedKeyword, re.escape(text)):
                ICMPv6.from_fields(type=138, code=code, body=body)
        for body in ({'operations': [{'match_prefix': True}]},
                     {'operations': [{'use_prefixes': [{'use_prefix': '192.0.2.1'}]}]}):
            with self.subTest(body=body), self.assertRaises(FieldValueError):
                ICMPv6.from_fields(type=138, code=0, body=body)
        with self.assertRaises(FieldValueError):
            ICMPv6.from_fields(type=138, code=1, body={'reports': [{'matched_prefix': True}]})


class CutTests(unittest.TestCase):
    """A message decodes its entries whole; cut short, it decodes none and rebuilds as captured."""

    def test_each_message_cut_behind_ipv6_rebuilds_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, packet, name in (('command', message(0, match(oplength=7) + use()), 'operations'),
                                   ('result', message(1, report()), 'reports')):
            whole = ipv6(packet, len(packet))
            with self.subTest(case=case, cut=None):
                self.assertTrue(IPv6(io.BytesIO(whole), len(whole)).payload.info.get(name))
            for cut in range(4, len(packet)):
                part = packet[:cut]
                frame = ipv6(part, len(packet))
                with self.subTest(case=case, cut=cut):
                    with collect_protocol_warnings() as messages:
                        layer = IPv6(io.BytesIO(frame), len(frame)).payload
                        rebuilt = ICMPv6.from_data(layer.info)
                    self.assertIsInstance(layer, ICMPv6)
                    self.assertEqual((rebuilt.data.hex(), messages), (part.hex(), []))
                    self.assertFalse(layer.info.get(name))

    def test_a_message_its_ipv6_length_declares_short_of_the_header_is_refused(self) -> None:
        # "If the ICMPv6 length derived from the IPv6 length is less than 16 octets, the
        # message MUST be discarded" (RFC 2894 section 4.1).
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw

        packet = message(0)
        for length in (8, 15):
            frame = ipv6(packet[:length], length)
            with self.subTest(length=length):
                with collect_protocol_warnings() as messages:
                    payload = IPv6(io.BytesIO(frame), len(frame)).payload
                self.assertEqual((type(payload), messages), (Raw, []))


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class ScapyTests(unittest.TestCase):
    """The ``scapy`` rows of the ICMPv6 page: Scapy reads no Router Renumbering message."""

    def test_the_installed_scapy_reads_no_router_renumbering_message(self) -> None:
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw

        packet = message(0, match(oplength=7) + use())
        self.assertIsInstance(IPv6(ipv6(packet, len(packet))).payload, Raw)


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class DPKTTests(unittest.TestCase):
    """The ``dpkt`` rows of the ICMPv6 page: ``ICMP6`` reads no Router Renumbering message."""

    def test_the_installed_dpkt_reads_no_router_renumbering_message(self) -> None:
        from dpkt.icmp6 import ICMP6

        for packet in (message(0, match(oplength=7) + use()), message(1, report())):
            with self.subTest(code=packet[1]):
                self.assertEqual(ICMP6(packet).data, packet[4:])


if __name__ == '__main__':
    unittest.main()
