# -*- coding: utf-8 -*-
"""TCP decodes the TCP-ENO, AccECN and MP_TCPRST options (GitHub issue #2987).

Each was read as octets. In a SYN segment, a TCP-ENO option (RFC 8547 section 4)
holds a global suboption and TEP identifiers, whose data a length byte sizes or
runs to the end of the option; another segment's contents are the TEP's, kept as
octets. An AccECN option (RFC 9768 section 3.2.3) holds up to three 24-bit
counters, in the order its kind gives. MP_TCPRST (RFC 8684 section 3.6) holds the
``U``, ``V``, ``W`` and ``T`` flags and a reason code.

Every round trip is byte-exact. What the RFCs bar a sender from sending warns on a
parse and a rebuild and is refused on a construction, unless the engine
``PCAPKIT_MIMIC`` names reads it silently: Wireshark has no TCP-ENO dissector and
reads the MP_TCPRST flags unflagged, but flags an AccECN Length, and dpkt and
Scapy keep all three as octets. Every case builds its own octets, so this belongs
to the unit tier.

"""
from __future__ import annotations

import re
import struct
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a per-protocol field-by-field table.
__tier__ = 'LATEST'

#: TCP flags.
SYN, ACK = 0x02, 0x10
#: The engines ``PCAPKIT_MIMIC`` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')
#: Header fields of a construction other than its flags and options, as :func:`segment` has them.
FIELDS = {'srcport': 40000, 'dstport': 9, 'seq_no': 1, 'ack_no': 2, 'window': 0xffff, 'checksum': b'\x00\x00'}


def segment(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, padded with End of Option List."""
    option += bytes(-len(option) % 4)
    return (struct.pack('!HHII', 40000, 9, 1, 2) + bytes([(5 + len(option) // 4) << 4, flags])
            + b'\xff\xff\x00\x00\x00\x00' + option)


def made(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, aligned as a construction aligns it: NOPs, then End of Option List."""
    pad = -len(option) % 4
    return segment(flags, option + b'\x01' * (pad - 1) + b'\x00' if pad else option)


def read(flags: int, option: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse a segment of ``flags`` carrying ``option``, and rebuild it from its data.

    Returns:
        The segment's info, what the parse warned of, the rebuilt octets, and
        what the rebuild warned of.

    """
    from pcapkit.protocols.transport.tcp.protocol import TCP

    raw = segment(flags, option)
    with collect_protocol_warnings() as parsed:
        info = TCP(raw, len(raw)).info
    with collect_protocol_warnings() as rebuilt:
        octets = TCP.from_data(info).data
    return info, parsed, octets, rebuilt


def first(info: 'Any') -> 'Any':
    """The first option of ``info``."""
    return next(option for _, option in info.options.items(multi=True))


def build(flags: int, options: 'Any') -> bytes:
    """Construct a segment of ``flags`` from its fields and ``options``."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    return TCP.from_fields(options=options, syn=bool(flags & SYN), ack=bool(flags & ACK), **FIELDS).data


#: TCP-ENO options of a SYN segment that a host ignores (RFC 8547 section 4.4), by
#: name: the option, and the warning.
IGNORED = {
    'length byte running past the option': (
        bytes([69, 5, 0x82, 0xa1, 0x00]),
        'TCP: [OptNo 69] invalid length byte: 0x82 at octet 0, running past the option'),
    'length byte last': (
        bytes([69, 3, 0x80]),
        'TCP: [OptNo 69] invalid length byte: 0x80 at octet 0, running past the option'),
    'length byte then a TEP identifier without data': (
        bytes([69, 6, 0x21, 0x80, 0x21, 0x00]),
        'TCP: [OptNo 69] invalid length byte: 0x80 at octet 1, followed by 0x21, no TEP identifier with data'),
    'length byte then a global suboption': (
        bytes([69, 5, 0x80, 0x05, 0x00]),
        'TCP: [OptNo 69] invalid length byte: 0x80 at octet 0, followed by 0x05, no TEP identifier with data'),
    'zero bit set, then a length byte running past the option': (
        bytes([69, 4, 0x04, 0x80]),
        'TCP: [OptNo 69] invalid length byte: 0x80 at octet 1, running past the option'),
}

#: TCP-ENO options of a SYN segment that break a value rule (RFC 8547 sections 4.1
#: and 4.2), by name: the options, and the warning.
NONCONFORMING = {
    'a zero bit set': (
        bytes([69, 3, 0x04]),
        'TCP: [OptNo 69] invalid global suboption: 0x04 at octet 0, a zero bit set'),
    'a second global suboption': (
        bytes([69, 5, 0x01, 0x21, 0x00]),
        'TCP: [OptNo 69] invalid global suboption: 0x00 at octet 2, after the first'),
    'a second TCP-ENO option': (
        bytes([69, 3, 0x21, 69, 3, 0x22]),
        'TCP: [OptNo 69] invalid option: a second TCP-ENO option in a SYN segment'),
}


class ENOReadTests(unittest.TestCase):
    """A TCP-ENO option is read by its suboptions in a SYN segment, and as octets in another."""

    def test_the_suboptions_of_a_syn_segment_are_decoded(self) -> None:
        from pcapkit.const.tcp.encryption_protocol import EncryptionProtocol

        # A global suboption, a TEP identifier without data, one a length byte sizes, and one to the end.
        for flags in (SYN, SYN | ACK):
            with self.subTest(flags=flags):
                info, parsed, octets, rebuilt = read(flags, bytes([69, 9, 0x01, 0x21, 0x81, 0xa2, 0xaa, 0xbb,
                                                                   0xa3]))
                option = first(info)
                self.assertEqual((option.length, option.data), (9, b''))
                glob, bare, sized, tail = option.suboptions
                self.assertEqual((glob.passive, glob.aware, glob.reserved), (True, False, 0))
                self.assertIs(bare.tep, EncryptionProtocol.TCPCRYPT_ECDHE_P256)
                self.assertEqual((bare.data, bare.explicit), (None, False))
                self.assertIs(sized.tep, EncryptionProtocol.TCPCRYPT_ECDHE_P521)
                self.assertEqual((sized.data, sized.explicit), (b'\xaa\xbb', True))
                self.assertIs(tail.tep, EncryptionProtocol.TCPCRYPT_ECDHE_Curve25519)
                self.assertEqual((tail.data, tail.explicit), (b'', False))
                self.assertEqual((parsed, rebuilt), ([], []))
                self.assertEqual(octets, segment(flags, bytes([69, 9, 0x01, 0x21, 0x81, 0xa2, 0xaa, 0xbb, 0xa3])))

    def test_the_last_suboption_takes_the_rest_of_the_option(self) -> None:
        info, parsed, octets, _ = read(SYN, bytes([69, 7, 0x02, 0xa4, 0x01, 0x02, 0x03]))
        glob, tail = first(info).suboptions
        self.assertEqual((glob.passive, glob.aware), (False, True))
        self.assertEqual((int(tail.tep), tail.data, tail.explicit), (0x24, b'\x01\x02\x03', False))
        self.assertEqual((parsed, octets), ([], segment(SYN, bytes([69, 7, 0x02, 0xa4, 0x01, 0x02, 0x03]))))

    def test_another_segment_keeps_its_contents_as_octets(self) -> None:
        # Its contents are the TEP's, so even a SYN segment's ignored form is not warned of.
        for contents in (b'', b'\x01\x02\x03', b'\x82\xa1', b'\x04\x00'):
            option = bytes([69, 2 + len(contents)]) + contents
            with self.subTest(contents=contents):
                info, parsed, octets, rebuilt = read(ACK, option)
                self.assertEqual((first(info).suboptions, first(info).data), ((), contents))
                self.assertEqual((parsed, rebuilt, octets), ([], [], segment(ACK, option)))

    def test_an_empty_option_has_no_suboption(self) -> None:
        info, parsed, octets, _ = read(SYN, bytes([69, 2]))
        self.assertEqual((first(info).suboptions, first(info).data, parsed), ((), b'', []))
        self.assertEqual(octets, segment(SYN, bytes([69, 2])))

    def test_an_option_a_host_ignores_keeps_its_contents_and_warns(self) -> None:
        for name, (option, error) in IGNORED.items():
            with self.subTest(case=name):
                info, parsed, octets, rebuilt = read(SYN, option)
                self.assertEqual((first(info).suboptions, first(info).data), ((), option[2:]))
                self.assertEqual((parsed, rebuilt), ([error], [error]))
                self.assertEqual(octets, segment(SYN, option))

    def test_a_value_rule_warns_and_the_suboptions_are_kept(self) -> None:
        for name, (option, error) in NONCONFORMING.items():
            with self.subTest(case=name):
                info, parsed, octets, rebuilt = read(SYN, option)
                self.assertTrue(first(info).suboptions)
                self.assertEqual((parsed, rebuilt), ([error], [error]))
                self.assertEqual(octets, segment(SYN, option))

    def test_under_ipv4_the_layer_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for name, (option, error) in {**IGNORED, **NONCONFORMING}.items():
            with self.subTest(case=name), collect_protocol_warnings() as caught:
                ip = IPv4(wire.ipv4(segment(SYN, option), proto=6))
            self.assertIsInstance(ip.payload, TCP)
            self.assertEqual(caught, [error])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (option, error) in {**IGNORED, **NONCONFORMING}.items():
            info, _, _, _ = read(SYN, option)
            for given, options in (('parsed', info.options), ('octets', [option])):
                with self.subTest(case=name, given=given), self.assertRaisesRegex(ProtocolError, re.escape(error)):
                    build(SYN, options)

    def test_every_engine_reads_and_builds_it_silently(self) -> None:
        for value in ENGINES:
            for name, (option, _) in {**IGNORED, **NONCONFORMING}.items():
                with self.subTest(mimic=value, case=name), mimic(value):
                    info, parsed, octets, rebuilt = read(SYN, option)
                    self.assertEqual((parsed, rebuilt, octets), ([], [], segment(SYN, option)))
                    self.assertEqual(build(SYN, info.options), segment(SYN, option))
                    # Decoded as unset decodes it: only the warning goes.
                    self.assertEqual(bool(first(info).suboptions), name in NONCONFORMING)


class ENOMakeTests(unittest.TestCase):
    """A TCP-ENO option is built from its suboptions, and refused where they cannot be encoded."""

    def test_the_suboptions_are_encoded(self) -> None:
        from pcapkit.const.tcp.encryption_protocol import EncryptionProtocol

        option = bytes([69, 10, 0x02, 0x21, 0x81, 0xa2, 0x01, 0x02, 0xa3, 0x03])
        for tep in (0x21, EncryptionProtocol.TCPCRYPT_ECDHE_P256):
            suboptions = [{'aware': True}, {'tep': tep}, {'tep': 0x22, 'data': b'\x01\x02', 'explicit': True},
                          {'tep': 0x23, 'data': b'\x03'}]
            with self.subTest(tep=tep):
                self.assertEqual(build(SYN, [(69, {'suboptions': suboptions})]), made(SYN, option))
        info, _, _, _ = read(SYN, option)
        self.assertEqual(build(SYN, info.options), segment(SYN, option))
        self.assertEqual(build(SYN, [(69, {'suboptions': first(info).suboptions})]), made(SYN, option))
        self.assertEqual(build(ACK, [(69, {'data': b'\x01\x02'})]), made(ACK, bytes([69, 4, 0x01, 0x02])))
        self.assertEqual(build(SYN, [(69, {})]), made(SYN, bytes([69, 2])))

    def test_what_cannot_be_encoded_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        name = '[OptNo 69] suboption 0'
        refused = {
            'suboptions in another segment': (ACK, {'suboptions': [{'tep': 0x21}]}, ProtocolError,
                                              'TCP: invalid [OptNo 69] suboptions: only a SYN segment holds them'),
            'a suboption not a mapping': (SYN, {'suboptions': [0x21]}, ProtocolError,
                                          f'TCP: invalid {name}: 33, not a mapping'),
            'a TEP identifier below 0x20': (SYN, {'suboptions': [{'tep': 0x10}]}, ProtocolError,
                                            f'TCP: invalid {name} tep: 0x10, below 0x20'),
            'a TEP identifier past 7 bits': (SYN, {'suboptions': [{'tep': 0x80}]}, ProtocolError,
                                             f'TCP: invalid {name} tep: 128'),
            'a TEP identifier by name': (SYN, {'suboptions': [{'tep': 'TCPCRYPT_ECDHE_P256'}]}, ProtocolError,
                                         f"TCP: invalid {name} tep: 'TCPCRYPT_ECDHE_P256'"),
            'explicit without data': (SYN, {'suboptions': [{'tep': 0x21, 'explicit': True}]}, ProtocolError,
                                      f'TCP: invalid {name}: explicit, with no data'),
            'explicit with no octet': (SYN, {'suboptions': [{'tep': 0x21, 'data': b'', 'explicit': True}]},
                                       ProtocolError,
                                       f'TCP: invalid {name} data: 0 octets, not 1 to 32 for a length byte'),
            'explicit with 33 octets': (SYN, {'suboptions': [{'tep': 0x21, 'data': bytes(33), 'explicit': True}]},
                                        ProtocolError,
                                        f'TCP: invalid {name} data: 33 octets, not 1 to 32 for a length byte'),
            'data to the end, then a suboption': (
                SYN, {'suboptions': [{'tep': 0x21, 'data': b'\x01'}, {'tep': 0x22}]}, ProtocolError,
                f'TCP: invalid {name}: data no length byte sizes, followed by more octets it would take in'),
            'data to the end, then octets': (
                SYN, {'suboptions': [{'tep': 0x21, 'data': b'\x01'}], 'data': b'\x22'}, ProtocolError,
                f'TCP: invalid {name}: data no length byte sizes, followed by more octets it would take in'),
            'data not bytes': (SYN, {'suboptions': [{'tep': 0x21, 'data': 'ab'}]}, ProtocolError,
                               f"TCP: invalid {name} data: 'ab', not bytes"),
            'a passive bit past 1 bit': (SYN, {'suboptions': [{'passive': 2}]}, ProtocolError,
                                         f'TCP: invalid {name} passive: 2'),
            'zero bits past 3 bits': (SYN, {'suboptions': [{'reserved': 8}]}, ProtocolError,
                                      f'TCP: invalid {name} reserved: 8'),
            'a TEP identifier with a global field': (SYN, {'suboptions': [{'tep': 0x21, 'passive': True}]},
                                                     UnexpectedKeyword, f'TCP: {name} unexpected keyword'),
            'a global suboption with a TEP field': (SYN, {'suboptions': [{'aware': True, 'data': b'\x01'}]},
                                                    UnexpectedKeyword, f'TCP: {name} unexpected keyword'),
        }
        for case, (flags, kwargs, error, message) in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(error, re.escape(message)):
                build(flags, [(69, kwargs)])


#: AccECN Lengths RFC 9768 allows, and those it does not, by the whole fields that fit.
GOOD = (2, 5, 8, 11)
BAD = (3, 4, 6, 7, 9, 10, 12, 13, 14, 20)


def accecn(kind: int, length: int) -> bytes:
    """An AccECN option of ``kind`` and ``length``, each 3-octet field counting up from 1."""
    data = b''.join(value.to_bytes(3, 'big') for value in range(1, (length - 2) // 3 + 1))
    return bytes([kind, length]) + data + bytes(range(0xf0, 0xf0 + (length - 2) % 3))


def counters(kind: int, length: int) -> 'tuple[Any, Any, Any]':
    """The ``EE0B``, ``ECEB`` and ``EE1B`` fields :func:`accecn` gives an option of ``kind`` and ``length``."""
    values = [*range(1, min((length - 2) // 3, 3) + 1), None, None, None][:3]
    return (values[0], values[1], values[2]) if kind == 172 else (values[2], values[1], values[0])


class AccECNTests(unittest.TestCase):
    """An AccECN option is read by the whole fields its Length holds, in the order its kind gives."""

    def test_each_length_rfc_9768_allows(self) -> None:
        for value in (None, *ENGINES):
            for kind in (172, 174):
                for length in GOOD:
                    option = accecn(kind, length)
                    with self.subTest(mimic=value, kind=kind, length=length), mimic(value):
                        info, parsed, octets, rebuilt = read(ACK, option)
                        data = first(info)
                        self.assertEqual((data.ee0b, data.eceb, data.ee1b), counters(kind, length))
                        self.assertEqual((data.length, data.padding, parsed, rebuilt), (length, b'', [], []))
                        self.assertEqual(octets, segment(ACK, option))
                        self.assertEqual(build(ACK, info.options), segment(ACK, option))

    def test_another_length_reads_the_whole_fields_and_warns(self) -> None:
        for kind in (172, 174):
            for length in BAD:
                option = accecn(kind, length)
                error = f'TCP: [OptNo {kind}] invalid length: {length}, not 2, 5, 8 or 11'
                with self.subTest(kind=kind, length=length):
                    info, parsed, octets, rebuilt = read(ACK, option)
                    data = first(info)
                    self.assertEqual((data.ee0b, data.eceb, data.ee1b), counters(kind, length))
                    self.assertEqual(data.padding, option[2 + 3 * min((length - 2) // 3, 3):])
                    self.assertEqual((parsed, rebuilt, octets), ([error], [error], segment(ACK, option)))

    def test_another_length_is_refused_on_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'wireshark'):
            for kind in (172, 174):
                for length in BAD:
                    option = accecn(kind, length)
                    error = f'TCP: [OptNo {kind}] invalid length: {length}, not 2, 5, 8 or 11'
                    with self.subTest(mimic=value, kind=kind, length=length), mimic(value):
                        info, parsed, octets, _ = read(ACK, option)
                        self.assertEqual((parsed, octets), ([error], segment(ACK, option)))
                        for options in (info.options, [option]):
                            with self.assertRaisesRegex(ProtocolError, re.escape(error)):
                                build(ACK, options)

    def test_dpkt_and_scapy_read_and_build_it_silently(self) -> None:
        for value in ('dpkt', 'scapy'):
            for kind in (172, 174):
                for length in BAD:
                    option = accecn(kind, length)
                    with self.subTest(mimic=value, kind=kind, length=length), mimic(value):
                        info, parsed, octets, rebuilt = read(ACK, option)
                        self.assertEqual((parsed, rebuilt, octets), ([], [], segment(ACK, option)))
                        self.assertEqual(build(ACK, info.options), segment(ACK, option))
                        data = first(info)
                        self.assertEqual((data.ee0b, data.eceb, data.ee1b), counters(kind, length))

    def test_the_fields_are_written_in_the_order_of_the_kind(self) -> None:
        written = {
            (172, (('ee0b', 1), ('eceb', 2), ('ee1b', 3))): '000001' '000002' '000003',
            (174, (('ee0b', 1), ('eceb', 2), ('ee1b', 3))): '000003' '000002' '000001',
            (172, (('ee0b', 7),)): '000007',
            (174, (('ee1b', 4), ('eceb', 5))): '000004' '000005',
            (172, ()): '',
        }
        for (kind, fields), data in written.items():
            option = bytes([kind, 2 + len(data) // 2]) + bytes.fromhex(data)
            with self.subTest(kind=kind, fields=fields):
                self.assertEqual(build(ACK, [(kind, dict(fields))]), made(ACK, option))

    def test_what_cannot_be_encoded_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        refused = {
            'ECEB without EE0B': (172, {'eceb': 1}, 'TCP: invalid [OptNo 172] eceb: given without ee0b, '
                                                    'which precedes it'),
            'EE0B without EE1B': (174, {'eceb': 1, 'ee0b': 2}, 'TCP: invalid [OptNo 174] eceb: given without '
                                                                'ee1b, which precedes it'),
            'a field past 24 bits': (172, {'ee0b': 1 << 24}, 'TCP: invalid [OptNo 172] ee0b: 16777216'),
            'a field given a bool': (172, {'ee0b': True}, 'TCP: invalid [OptNo 172] ee0b: True'),
            'padding not bytes': (172, {'padding': 'ab'}, "TCP: invalid [OptNo 172] padding: 'ab', not bytes"),
            'padding read as a field': (174, {'ee1b': 1, 'padding': bytes(3)},
                                        'TCP: invalid [OptNo 174] padding: 3 octets after 1 field(s), '
                                        'read as a field'),
        }
        for case, (kind, kwargs, message) in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, re.escape(message)):
                build(ACK, [(kind, kwargs)])


class MPTCPSubflowResetTests(unittest.TestCase):
    """An MP_TCPRST option is read by its flags and reason code."""

    def test_the_fields_are_decoded(self) -> None:
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.mp_tcprst_reason import MPTCPRSTReason

        info, parsed, octets, rebuilt = read(ACK | 0x04, bytes([30, 4, 0x81, 0x02]))
        data = first(info)
        self.assertIs(data.subtype, MPTCPOption.MP_TCPRST)
        self.assertEqual((data.reserved, data.transient), (0, True))
        self.assertIs(data.reason, MPTCPRSTReason.Lack_of_resources)
        self.assertEqual((parsed, rebuilt, octets), ([], [], segment(ACK | 0x04, bytes([30, 4, 0x81, 0x02]))))

    def test_an_unassigned_reason_is_kept(self) -> None:
        for reason in (0x07, 0x80, 0xff):
            with self.subTest(reason=reason):
                info, parsed, octets, _ = read(ACK, bytes([30, 4, 0x80, reason]))
                self.assertEqual((first(info).reason.name, int(first(info).reason)), ('Unassigned', reason))
                self.assertEqual((first(info).transient, parsed), (False, []))
                self.assertEqual(octets, segment(ACK, bytes([30, 4, 0x80, reason])))

    def test_a_flag_a_sender_must_clear_warns(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for flags in (0x1, 0x2, 0x4, 0x7):
            option = bytes([30, 4, 0x80 | flags << 1, 0x00])
            error = f'TCP: [OptNo 30] invalid reserved: reserved bits {flags:#x}, not 0'
            with self.subTest(flags=flags):
                info, parsed, octets, rebuilt = read(ACK, option)
                self.assertEqual((first(info).reserved, first(info).transient), (flags, False))
                self.assertEqual((parsed, rebuilt, octets), ([error], [error], segment(ACK, option)))
                for options in (info.options, [option]):
                    with self.assertRaisesRegex(ProtocolError, re.escape(error)):
                        build(ACK, options)
                with self.assertRaisesRegex(ProtocolError, re.escape(error)):
                    build(ACK, [(30, {'subtype': 8, 'reserved': flags})])
            for value in ENGINES:
                with self.subTest(flags=flags, mimic=value), mimic(value):
                    info, parsed, octets, rebuilt = read(ACK, option)
                    self.assertEqual((parsed, rebuilt, octets), ([], [], segment(ACK, option)))
                    self.assertEqual(build(ACK, [(30, {'subtype': 8, 'reserved': flags})]), segment(ACK, option))

    def test_a_surplus_is_refused_quietly_behind_ipv4(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        raw = segment(ACK, bytes([30, 5, 0x81, 0x02, 0x00]))
        with self.assertLogs('pcapkit', level='CRITICAL'):
            with self.assertRaisesRegex(ProtocolError, re.escape('TCP: [OptNo 30] invalid format')):
                TCP(raw, len(raw))
        with self.assertNoLogs('pcapkit', level='DEBUG'), collect_protocol_warnings() as caught:
            ip = IPv4(wire.ipv4(raw, proto=6))
        self.assertEqual((type(ip.payload), caught), (Raw, []))

    def test_wireshark_refuses_a_short_one(self) -> None:
        # ``dissect_tcpopt_mptcp`` reads the reason at octet 3, past a Length of 3.
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        raw = segment(ACK, bytes([30, 3, 0x81]))
        error = 'declares 3 octet(s), fewer than its fields take'
        with collect_protocol_warnings() as caught:
            TCP(raw, len(raw))
        self.assertEqual(len([message for message in caught if error in message]), 1)
        with mimic('wireshark'):
            with self.assertLogs('pcapkit', level='CRITICAL'), \
                    self.assertRaisesRegex(ProtocolError, re.escape(error)), collect_protocol_warnings():
                TCP(raw, len(raw))
            with collect_protocol_warnings() as caught:
                ip = IPv4(wire.ipv4(raw, proto=6))
        self.assertEqual((type(ip.payload), caught), (Raw, []))

    def test_the_fields_are_encoded(self) -> None:
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.mp_tcprst_reason import MPTCPRSTReason

        option = segment(ACK, bytes([30, 4, 0x81, 0x02]))
        for subtype in (8, MPTCPOption.MP_TCPRST):
            for reason in (2, MPTCPRSTReason.Lack_of_resources):
                with self.subTest(subtype=subtype, reason=reason):
                    kwargs = {'subtype': subtype, 'transient': True, 'reason': reason}
                    self.assertEqual(build(ACK, [(30, kwargs)]), option)
        self.assertEqual(build(ACK, [(30, {'subtype': 8})]), segment(ACK, bytes([30, 4, 0x80, 0x00])))

    def test_what_cannot_be_encoded_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        refused = {
            'flags past 3 bits': ({'reserved': 8}, 'TCP: invalid [OptNo 30] MP_TCPRST reserved: 8'),
            'a transient flag past 1 bit': ({'transient': 2}, 'TCP: invalid [OptNo 30] MP_TCPRST transient: 2'),
            'a reason past 8 bits': ({'reason': 256}, 'TCP: invalid [OptNo 30] MP_TCPRST reason: 256'),
            'a reason by name': ({'reason': 'Lack_of_resources'},
                                 "TCP: invalid [OptNo 30] MP_TCPRST reason: 'Lack_of_resources'"),
        }
        for case, (kwargs, message) in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, re.escape(message)):
                build(ACK, [(30, {'subtype': 8, **kwargs})])


class RegistryTests(unittest.TestCase):
    """The TEP identifiers and MP_TCPRST reason codes are the IANA registries' ranges."""

    def test_the_tep_identifiers_span_0x20_to_0x7f(self) -> None:
        from pcapkit.const.tcp.encryption_protocol import EncryptionProtocol

        self.assertEqual(EncryptionProtocol.get(0x20).name, 'Experimental_Use')
        self.assertEqual((EncryptionProtocol.get(0x25).name, int(EncryptionProtocol.get(0x25))), ('Unassigned', 0x25))
        self.assertEqual(EncryptionProtocol.get(0x7f).name, 'Reserved_for_extended_values')
        for value in (0x1f, 0x80):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EncryptionProtocol.get(value)

    def test_the_reason_codes_span_one_octet(self) -> None:
        from pcapkit.const.tcp.mp_tcprst_reason import MPTCPRSTReason

        self.assertEqual(MPTCPRSTReason.get(0x06).name, 'Middlebox_interference')
        self.assertEqual(MPTCPRSTReason.get(0xff).name, 'Unassigned')
        for value in (-1, 0x100):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MPTCPRSTReason.get(value)


if __name__ == '__main__':
    unittest.main()
