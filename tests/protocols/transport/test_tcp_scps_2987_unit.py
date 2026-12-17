# -*- coding: utf-8 -*-
"""TCP decodes the SCPS-TP options, kinds 20 to 23 (GitHub issue #2987).

Each was read as octets; CCSDS 714.0-B-2 defines them (sections 3.2.3, 3.2.5, 3.3.1,
3.4.2.6 and 3.5). What it bars warns on a parse and a rebuild and is refused on a
construction, unless ``PCAPKIT_MIMIC`` names an engine, as each reads these silently;
under Wireshark, which flags a SNACK Length other than 6, a bit-vector warns and is
built, and an extended capability is walked with no escape, as ``dissect_tcpopt_scps``
walks it. Every case builds its own octets, so this belongs to the unit tier.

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
#: Header fields of a construction other than its flags and options, as ``segment`` has them.
FIELDS = {'srcport': 40000, 'dstport': 9, 'seq_no': 1, 'ack_no': 2, 'window': 0xffff, 'checksum': b'\x00\x00'}
#: A standard SCPS Capabilities option, ``BETS`` set, to lead an extended one in a SYN segment.
STANDARD = bytes([20, 4, 0x80, 0x00])


def segment(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, padded with End of Option List."""
    option += bytes(-len(option) % 4)
    return (struct.pack('!HHII', 40000, 9, 1, 2) + bytes([(5 + len(option) // 4) << 4, flags])
            + b'\xff\xff\x00\x00\x00\x00' + option)


def made(flags: int, option: bytes) -> bytes:
    """A TCP header carrying ``option``, aligned as a construction aligns it: NOPs, then End of Option List."""
    pad = -len(option) % 4
    return segment(flags, option + b'\x01' * (pad - 1) + b'\x00' if pad else option)


def extended(contents: str) -> bytes:
    """An extended SCPS Capabilities option holding ``contents``, given in hex."""
    octets = bytes.fromhex(contents)
    return bytes([20, 2 + len(octets)]) + octets


def read(flags: int, option: bytes) -> 'tuple[Any, list[str], bytes, list[str]]':
    """Parse a segment of ``flags`` carrying ``option``: its info and warnings, its rebuild's octets and warnings."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    raw = segment(flags, option)
    with collect_protocol_warnings() as parsed:
        info = TCP(raw, len(raw)).info
    with collect_protocol_warnings() as rebuilt:
        octets = TCP.from_data(info).data
    return info, parsed, octets, rebuilt


def nth(info: 'Any', index: int) -> 'Any':
    """The option of ``info`` at ``index``."""
    return list(option for _, option in info.options.items(multi=True))[index]


def models(info: 'Any') -> 'list[str]':
    """The data model of each SCPS Capabilities option of ``info``, by name."""
    return [type(option).__name__ for kind, option in info.options.items(multi=True) if kind == 20]


def caps(info: 'Any') -> 'list[tuple[int, int, bytes]]':
    """The binding, nibble and data of each extended capability of the second option of ``info``."""
    return [(item.binding, item.nibble, item.data) for item in nth(info, 1).capabilities]


def build(flags: int, options: 'Any') -> bytes:
    """Construct a segment of ``flags`` from its fields and ``options``."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    return TCP.from_fields(options=options, syn=bool(flags & SYN), ack=bool(flags & ACK), **FIELDS).data


def options_of(capabilities: 'list[tuple[int, int, bytes]]') -> 'list[tuple[int, dict[str, Any]]]':
    """The fields of a standard SCPS Capabilities option, then of an extended one of ``capabilities``."""
    return [(20, {'bets': True}), (20, {'capabilities': [{'binding': binding, 'nibble': nibble, 'data': data}
                                                         for binding, nibble, data in capabilities]})]


#: SCPS Capabilities options that break a rule of CCSDS 714.0-B-2, by name: the
#: segment's flags, the options, the warning, and the fields that make them.
NONCONFORMING = {
    'SN2 without SN1': (
        SYN, bytes([20, 4, 0x20, 0x00]), 'TCP: [OptNo 20] invalid bit-vector: 0x20, SN2 set without SN1',
        [(20, {'sn2': True})]),
    'SN2 without SN1 in another segment': (
        ACK, bytes([20, 4, 0x30, 0x01]), 'TCP: [OptNo 20] invalid bit-vector: 0x30, SN2 set without SN1',
        [(20, {'sn2': True, 'com': True, 'connection_id': 1})]),
    'a first option of another Length in a SYN segment': (
        SYN, bytes([20, 6, 0x05, 0x10, 0xab, 0xcd]),
        'TCP: [OptNo 20] invalid length: 6, not 4 for the first in a SYN segment',
        [(20, {'capabilities': [{'binding': 5, 'data': b'\xab\xcd'}]})]),
    'a later option of Length 4 in a SYN segment': (
        SYN, STANDARD + bytes([20, 4, 0x40, 0x01]),
        'TCP: [OptNo 20] invalid length: 4, for an extended option in a SYN segment',
        [(20, {'bets': True}), (20, {'sn1': True, 'connection_id': 1})]),
}

#: Escaped capabilities that break a rule of CCSDS 714.0-B-2 section 3.2.5.2.5, by name: the
#: contents of an extended option after a standard one in a SYN segment, the warning, and what is read.
ESCAPES = {
    'an escape setting its reserved bits': ('ff0305', 'at octet 0: escaped, with reserved bits 0x3', [(261, 3, b'')]),
    'an escape the option ends inside': (
        '0500ff00', 'at octet 2: escaped, with the option ending inside its identifier', [(5, 0, b''), (255, 0, b'')]),
    'a second escape the option ends inside': (
        'ff00ff', 'at octet 0: escaped, with the option ending inside its identifier', [(511, 0, b'')]),
}

#: Every rule, as NONCONFORMING has it.
RULES = {**NONCONFORMING, **{
    name: (SYN, STANDARD + extended(contents), f'TCP: [OptNo 20] invalid extended capability {error}',
           options_of(read_as))
    for name, (contents, error, read_as) in ESCAPES.items()}}

#: Extended capabilities that run past their option, by name: the options, and the error.
STRUCTURAL = {
    'data running past the option': (
        STANDARD + bytes([20, 6, 0x05, 0x20, 0xab, 0xcd]),
        'TCP: [OptNo 20] invalid extended capability at octet 0: running past the option'),
    'a lone octet after a capability': (
        STANDARD + bytes([20, 5, 0x05, 0x00, 0x07]),
        'TCP: [OptNo 20] invalid extended capability at octet 2: running past the option'),
    'an escape the option ends inside, at a length past 0': (
        STANDARD + extended('0500ff10'),
        'TCP: [OptNo 20] invalid extended capability at octet 2: running past the option'),
}

#: Extended options Wireshark's walk, with no escape, reads apart from the others, by their contents
#: after a standard option: what the others and Wireshark read, or the octet a capability runs past at.
WALKS = {
    'ff00ff05': ([(517, 0, b'')], [(255, 0, b''), (255, 5, b'')]),
    'ff102cab': (0, [(255, 0, b'\x2c\xab')]),
    'ff1005abcd00': (5, [(255, 0, b'\x05\xab'), (205, 0, b'')]),
    'ff002c': ([(300, 0, b'')], 2),
    'ff0305': ([(261, 3, b'')], 2),
    'ff00ff': ([(511, 0, b'')], 2),
    'ff10ff05aa': (0, 4),
}  # type: dict[str, tuple[list[tuple[int, int, bytes]] | int, list[tuple[int, int, bytes]] | int]]


class SCPSReadTests(unittest.TestCase):
    """An SCPS Capabilities option is read as the standard one at a Length of 4, and as extended at another."""

    def test_the_standard_option_is_decoded(self) -> None:
        from pcapkit.protocols.transport.tcp.data import SCPSCapabilities

        option = bytes([20, 4, 0xdb, 0x07])
        for flags in (SYN, ACK):
            with self.subTest(flags=flags):
                info, parsed, octets, rebuilt = read(flags, option)
                data = nth(info, 0)
                self.assertIsInstance(data, SCPSCapabilities)
                self.assertEqual((data.kind, data.length, data.connection_id), (20, 4, 7))
                self.assertEqual((data.bets, data.sn1, data.sn2, data.com, data.nlts), (True, True, False, True, True))
                self.assertEqual((data.reserved, parsed, rebuilt, octets), (3, [], [], segment(flags, option)))

    def test_the_extended_capabilities_are_decoded(self) -> None:
        from pcapkit.protocols.transport.tcp.data import SCPSExtendedCapabilities

        # 5, then 300 escaped once and 600 twice, the escape's octets before the data its length counts
        # (CCSDS 714.0-B-2 section 3.2.5.2.5 and figure 3-6), then 6; 767 escaped twice; no capability at
        # all; and each escape at a length of 0 and of 1, a capability after it.
        cases = {
            '051aabcdff102c0102ff00ff580600': [(5, 0xa, b'\xab\xcd'), (300, 0, b'\x01\x02'), (600, 0, b''),
                                               (6, 0, b'')],
            'ff10ffffaabb': [(767, 0, b'\xaa\xbb')],
            '': [],
            'ff002c0500': [(300, 0, b''), (5, 0, b'')],
            'ff102cabcd0500': [(300, 0, b'\xab\xcd'), (5, 0, b'')],
            'ff00ff580500': [(600, 0, b''), (5, 0, b'')],
            'ff10ff58abcd0500': [(600, 0, b'\xab\xcd'), (5, 0, b'')],
        }
        for contents, capabilities in cases.items():
            option = extended(contents)
            with self.subTest(contents=contents):
                info, parsed, octets, rebuilt = read(SYN, STANDARD + option)
                self.assertIsInstance(nth(info, 1), SCPSExtendedCapabilities)
                self.assertEqual((caps(info), nth(info, 1).length, parsed, rebuilt), (capabilities, option[1], [], []))
                self.assertEqual(octets, segment(SYN, STANDARD + option))
                self.assertEqual(build(SYN, options_of(capabilities)), made(SYN, STANDARD + option))

    def test_another_segment_takes_either_length_silently(self) -> None:
        # CCSDS 714.0-B-2 section 3.2.5.1 orders the options of a SYN segment alone.
        for option, read_as in ((bytes([20, 6, 0x05, 0x10, 0xab, 0xcd]), ['SCPSExtendedCapabilities']),
                                (STANDARD + bytes([20, 4, 0x40, 0x01]), ['SCPSCapabilities', 'SCPSCapabilities'])):
            with self.subTest(option=option.hex()):
                info, parsed, octets, rebuilt = read(ACK, option)
                self.assertEqual((models(info), parsed, rebuilt, octets), (read_as, [], [], segment(ACK, option)))
                self.assertEqual(build(ACK, info.options), segment(ACK, option))

    def test_a_rule_warns_and_the_option_is_read_on(self) -> None:
        for name, (flags, option, error, _) in RULES.items():
            with self.subTest(case=name):
                info, parsed, octets, rebuilt = read(flags, option)
                self.assertEqual((parsed, rebuilt, octets), ([error], [error], segment(flags, option)))
                if name in ESCAPES:
                    self.assertEqual(caps(info), ESCAPES[name][2])

    def test_under_ipv4_the_layer_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for name, (flags, option, error, _) in RULES.items():
            with self.subTest(case=name):
                with collect_protocol_warnings() as caught:
                    ip = IPv4(wire.ipv4(segment(flags, option), proto=6))
                self.assertIsInstance(ip.payload, TCP)
                self.assertEqual(caught, [error])

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (flags, option, error, fields) in RULES.items():
            for given in ('parsed', 'octets', 'fields'):
                with self.subTest(case=name, given=given):
                    options = {'parsed': read(flags, option)[0].options, 'octets': [option], 'fields': fields}[given]
                    with self.assertRaisesRegex(ProtocolError, re.escape(error)):
                        build(flags, options)

    def test_every_engine_reads_and_builds_it_silently(self) -> None:
        # Wireshark walks these as identifiers instead, as WALKS has it.
        walked = {name for name, (contents, _, _) in ESCAPES.items() if contents in WALKS}
        for name, (flags, option, _, fields) in RULES.items():
            for value in (('dpkt', 'scapy') if name in walked else ENGINES):
                with self.subTest(mimic=value, case=name):
                    unset, _, _, _ = read(flags, option)
                    with mimic(value):
                        info, parsed, octets, rebuilt = read(flags, option)
                        self.assertEqual((parsed, rebuilt, octets), ([], [], segment(flags, option)))
                        self.assertEqual(build(flags, info.options), segment(flags, option))
                        self.assertEqual(build(flags, fields), made(flags, option))
                    # Decoded as unset decodes it: only the warning goes.
                    self.assertEqual(models(info), models(unset))
                    self.assertTrue(all(model.startswith('SCPS') for model in models(info)))
                    if name in ESCAPES:
                        self.assertEqual(caps(info), caps(unset))

    def test_a_capability_running_past_the_option_is_refused(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # Wireshark throws there too, so no engine reads on (#3296).
        for value in (None, *ENGINES):
            for name, (option, error) in STRUCTURAL.items():
                raw = segment(SYN, option)
                with self.subTest(mimic=value, case=name), mimic(value):
                    with self.assertRaisesRegex(ProtocolError, re.escape(error)):
                        TCP(raw, len(raw))
                    with collect_protocol_warnings() as caught:
                        ip = IPv4(wire.ipv4(raw, proto=6))
                    self.assertIsInstance(ip.payload, Raw)
                    self.assertEqual(caught, [])

    def test_wireshark_walks_an_escape_as_an_identifier(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # ``dissect_tcpopt_scps`` steps two octets and the 16-bit words of the length, whatever the identifier.
        for contents, (others, walked) in WALKS.items():
            option = STANDARD + extended(contents)
            raw = segment(SYN, option)
            with self.subTest(contents=contents):
                for value, expected in ((None, others), ('dpkt', others), ('scapy', others), ('wireshark', walked)):
                    with mimic(value):
                        if isinstance(expected, int):
                            error = f'invalid extended capability at octet {expected}: running past the option'
                            with self.assertRaisesRegex(ProtocolError, re.escape(error), msg=value):
                                TCP(raw, len(raw))
                            with collect_protocol_warnings() as caught:
                                ip = IPv4(wire.ipv4(raw, proto=6))
                            self.assertEqual((type(ip.payload), caught), (Raw, []), value)
                            continue
                        info, parsed, octets, rebuilt = read(SYN, option)
                        self.assertEqual((caps(info), octets), (expected, raw), value)
                        if value is not None:
                            self.assertEqual((parsed, rebuilt), ([], []), value)
                            self.assertEqual(build(SYN, options_of(expected)), made(SYN, option), value)


class SCPSMakeTests(unittest.TestCase):
    """An SCPS Capabilities option is built from its bits, or from its extended capabilities."""

    def test_the_standard_option_is_encoded(self) -> None:
        bits = {'bets': True, 'sn1': True, 'com': True, 'nlts': True, 'reserved': 3, 'connection_id': 7}
        self.assertEqual(build(SYN, [(20, bits)]), segment(SYN, bytes([20, 4, 0xdb, 0x07])))
        self.assertEqual(build(SYN, [(20, {})]), segment(SYN, bytes([20, 4, 0x00, 0x00])))
        info, _, _, _ = read(SYN, bytes([20, 4, 0xdb, 0x07]))
        self.assertEqual(build(SYN, info.options), segment(SYN, bytes([20, 4, 0xdb, 0x07])))

    def test_the_extended_capabilities_are_encoded(self) -> None:
        capabilities = [{'binding': 5, 'nibble': 0xa, 'data': b'\xab\xcd'}, {'binding': 300, 'data': b'\x01\x02'},
                        {'binding': 600}, {'binding': 767, 'data': b'\xaa\xbb'}]
        option = extended('051aabcdff102c0102ff00ff58ff10ffffaabb')
        self.assertEqual(build(SYN, [(20, {'bets': True}), (20, {'capabilities': capabilities})]),
                         made(SYN, STANDARD + option))
        info, _, _, _ = read(SYN, STANDARD + option)
        self.assertEqual(build(SYN, info.options), segment(SYN, STANDARD + option))
        self.assertEqual(build(SYN, [(20, {'bets': True}), (20, {'capabilities': nth(info, 1).capabilities})]),
                         made(SYN, STANDARD + option))
        self.assertEqual(build(ACK, [(20, {'capabilities': []})]), made(ACK, bytes([20, 2])))

    def test_what_cannot_be_encoded_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        name = '[OptNo 20] capability 0'
        refused = {
            'standard fields with capabilities': ({'bets': True, 'capabilities': []}, ProtocolError,
                                                  'TCP: invalid [OptNo 20]: standard fields given with capabilities'),
            'a capability not a mapping': ({'capabilities': [5]}, ProtocolError,
                                           f'TCP: invalid {name}: 5, not a mapping'),
            'a capability with a key it has not': ({'capabilities': [{'binding': 5, 'length': 1}]},
                                                   UnexpectedKeyword, f'TCP: {name} unexpected keyword'),
            'a bit past 1 bit': ({'bets': 2}, ProtocolError, 'TCP: invalid [OptNo 20] bets: 2'),
            'reserved bits past 3 bits': ({'reserved': 8}, ProtocolError, 'TCP: invalid [OptNo 20] reserved: 8'),
            'a connection identifier past 8 bits': ({'connection_id': 256}, ProtocolError,
                                                    'TCP: invalid [OptNo 20] connection_id: 256'),
            'no binding': ({'capabilities': [{'nibble': 1}]}, ProtocolError, f'TCP: invalid {name} binding: None'),
            'a binding above 767': ({'capabilities': [{'binding': 768, 'data': b'\x01'}]}, ProtocolError,
                                    f'TCP: invalid {name} binding: 768, which no escape spells'),
            'a binding of 255 with data': ({'capabilities': [{'binding': 255, 'data': b'\x01\x02'}]}, ProtocolError,
                                           f'TCP: invalid {name} binding: 255, an escape the option ends inside'),
            'a binding of 511 not the last': ({'capabilities': [{'binding': 511}, {'binding': 5}]}, ProtocolError,
                                              f'TCP: invalid {name} binding: 511, an escape the option ends inside'),
            'a nibble past 4 bits': ({'capabilities': [{'binding': 5, 'nibble': 16}]}, ProtocolError,
                                     f'TCP: invalid {name} nibble: 16'),
            'data not bytes': ({'capabilities': [{'binding': 5, 'data': 'ab'}]}, ProtocolError,
                               f"TCP: invalid {name} data: 'ab', not bytes"),
            'data of an odd count': ({'capabilities': [{'binding': 5, 'data': b'\x01'}]}, ProtocolError,
                                     f'TCP: invalid {name} data: 1 octets, not an even count of up to 30'),
            'data odd after an escape': ({'capabilities': [{'binding': 300, 'data': b'\x01'}]}, ProtocolError,
                                         f'TCP: invalid {name} data: 1 octets, not an even count'),
            'data past 30 octets': ({'capabilities': [{'binding': 5, 'data': bytes(32)}]}, ProtocolError,
                                    f'TCP: invalid {name} data: 32 octets, not an even count'),
            'the standard Length': ({'capabilities': [{'binding': 5}]}, ProtocolError,
                                    'TCP: invalid [OptNo 20]: extended, with the standard Length of 4'),
        }
        for case, (kwargs, error, message) in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(error, re.escape(message)):
                build(ACK, [(20, kwargs)])
        # Wireshark's walk spells no identifier past an octet.
        message = f'TCP: invalid {name} binding: 256, where Wireshark reads no escape'
        with self.subTest(case='a binding above 255 under Wireshark'), mimic('wireshark'):
            with self.assertRaisesRegex(ProtocolError, re.escape(message)):
                build(ACK, [(20, {'capabilities': [{'binding': 256}]})])


class SNACKTests(unittest.TestCase):
    """A SNACK option is read by its hole and its bit-vector, the octets past a Length of 6."""

    def test_the_fields_are_decoded_and_encoded(self) -> None:
        from pcapkit.protocols.transport.tcp.data import SNACK

        for value in (None, 'dpkt', 'scapy'):
            for option, bitvector in ((bytes([21, 6, 0x00, 0x01, 0x00, 0x02]), b''),
                                      (bytes([21, 8, 0x00, 0x01, 0x00, 0x02, 0xf0, 0x0f]), b'\xf0\x0f')):
                with self.subTest(mimic=value, length=option[1]), mimic(value):
                    info, parsed, octets, rebuilt = read(ACK, option)
                    data = nth(info, 0)
                    self.assertIsInstance(data, SNACK)
                    self.assertEqual((data.offset, data.size, data.bitvector), (1, 2, bitvector))
                    self.assertEqual((parsed, rebuilt, octets), ([], [], segment(ACK, option)))
                    self.assertEqual(build(ACK, info.options), segment(ACK, option))
                    self.assertEqual(build(ACK, [(21, {'offset': 1, 'size': 2, 'bitvector': bitvector})]),
                                     made(ACK, option))
        self.assertEqual(build(ACK, [(21, {})]), made(ACK, bytes([21, 6, 0x00, 0x00, 0x00, 0x00])))

    def test_what_cannot_be_encoded_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        refused = {
            'an offset past 16 bits': ({'offset': 1 << 16}, 'TCP: invalid [OptNo 21] offset: 65536'),
            'a size below zero': ({'size': -1}, 'TCP: invalid [OptNo 21] size: -1'),
            'a bit-vector not bytes': ({'bitvector': 'ab'}, "TCP: invalid [OptNo 21] bitvector: 'ab', not bytes"),
        }
        for case, (kwargs, message) in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, re.escape(message)):
                build(ACK, [(21, kwargs)])

    def test_a_bit_vector_under_wireshark_warns_and_is_built(self) -> None:
        # CCSDS allows it, but ``dissect_tcpopt_snack`` flags a Length other than 6 (#3354).
        option = bytes([21, 8, 0x00, 0x01, 0x00, 0x02, 0xf0, 0x0f])
        error = 'TCP: [OptNo 21] SNACK bit-vector: Length 8, not 6'
        with mimic('wireshark'):
            info, parsed, octets, rebuilt = read(ACK, option)
            self.assertEqual((parsed, rebuilt, octets), ([error], [error], segment(ACK, option)))
            with collect_protocol_warnings() as caught:
                self.assertEqual(build(ACK, info.options), segment(ACK, option))
                self.assertEqual(build(ACK, [(21, {'bitvector': b'\xf0'})]),
                                 made(ACK, bytes([21, 7, 0x00, 0x00, 0x00, 0x00, 0xf0])))
            self.assertIn(error, caught)
            self.assertIn('TCP: [OptNo 21] SNACK bit-vector: Length 7, not 6', caught)
            _, parsed, _, _ = read(ACK, bytes([21, 6, 0x00, 0x01, 0x00, 0x02]))
            self.assertEqual(parsed, [])


class EmptyOptionTests(unittest.TestCase):
    """A Record Boundary and a Corruption Experienced option are read and built at a Length of 2."""

    def test_each_is_decoded_and_encoded(self) -> None:
        from pcapkit.protocols.transport.tcp.data import CorruptionExperienced, RecordBoundary

        for kind, model in ((22, RecordBoundary), (23, CorruptionExperienced)):
            with self.subTest(kind=kind):
                info, parsed, octets, rebuilt = read(ACK, bytes([kind, 2]))
                self.assertEqual((type(nth(info, 0)), nth(info, 0).length, parsed, rebuilt), (model, 2, [], []))
                self.assertEqual(octets, segment(ACK, bytes([kind, 2])))
                self.assertEqual(build(ACK, [(kind, {})]), made(ACK, bytes([kind, 2])))


if __name__ == '__main__':
    unittest.main()
