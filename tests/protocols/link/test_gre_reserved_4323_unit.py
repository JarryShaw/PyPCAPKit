# -*- coding: utf-8 -*-
"""GRE's reserved bits, under every :envvar:`PCAPKIT_MIMIC` value (#4323).

With it unset, bits 1, 4 and 5 are refused on a parse, a rebuild and a
construction, as RFC 2784 section 2.3 discards them; bits 6 to 12 and Reserved1
where ``C`` gives it (sections 2.3 and 2.6) are declared
``rule=must_be_zero(...)``, so a parse and a rebuild warn and a construction
refuses. Under an engine, bit 1, and bit 8 where it reads an Acknowledgment
Number, are refused, and the rest are read and built silently.

Every case builds its own octets in memory and reads no capture.

"""

import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): pure-Python header checks, the same on every interpreter.
__tier__ = 'LATEST'

ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv4 header and an 8-octet UDP header, for GRE to carry.
IPV4 = bytes.fromhex('4500001c00000000401100000a0000010a000002') + bytes.fromhex('0001000200080000')

#: The flags word's bits a value rule reserves, by bit number (RFC 2784 section 2.3),
#: but for bit 8, which an engine may refuse.
RULED = (6, 7, 9, 10, 11, 12)
#: The Protocol Types an engine reads an Acknowledgment Number at with bit 8 set.
ACK_AT = {'wireshark': {0x88D2, 0x8881}, 'dpkt': {0x0800, 0x88D2, 0x8881, 0x880B}, 'scapy': {0x880B}}


def word(bit: 'int') -> 'int':
    """The flags word holding ``bit``, numbered from its most significant bit."""
    return 1 << (15 - bit)


def gre(flags: 'int', extra: 'bytes' = b'', protocol_type: 'int' = 0x0800) -> 'bytes':
    """A GRE header with ``flags``, ``extra`` after its first word, and IPv4 after it."""
    return flags.to_bytes(2, 'big') + protocol_type.to_bytes(2, 'big') + extra + IPV4


class RefusedBitTests(unittest.TestCase):
    """Bits 1, 4 and 5 unset, and bits 1 and 8 under an engine reading their fields."""

    def assertRefused(self, octets: 'bytes', message: 'str') -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, message):
            GRE(octets)
        info = GRE(gre(0)).info.to_dict()
        reserved = int.from_bytes(octets[:2], 'big') & 0x4FF8
        with self.assertRaisesRegex(ProtocolError, message):
            GRE.from_data({**info, 'reserved': reserved, 'protocol_type': int.from_bytes(octets[2:4], 'big')})
        with self.assertRaisesRegex(ProtocolError, message):
            GRE.from_fields(reserved=reserved, protocol_type=int.from_bytes(octets[2:4], 'big'))

    def test_bits_1_4_and_5_unset(self) -> 'None':
        for bit in (1, 4, 5):
            with self.subTest(bit=bit), mimic(None):
                self.assertRefused(gre(word(bit)), f'GRE: invalid flags: {word(bit):#06x}, bit 1, 4 or 5 set, '
                                                   'which RFC 2784 discards')

    def test_bit_1_under_every_engine(self) -> 'None':
        for engine in ENGINES[1:]:
            for protocol_type in (0x0800, 0x880B):
                with self.subTest(engine=engine, protocol_type=hex(protocol_type)), mimic(engine):
                    self.assertRefused(gre(word(1), protocol_type=protocol_type),
                                       f'GRE: invalid flags: 0x4000 at Protocol Type {protocol_type:#06x}, '
                                       'read as another layout')

    def test_bit_8_where_an_engine_reads_an_acknowledgment_number(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE

        for engine, types in ACK_AT.items():
            for protocol_type in (0x0800, 0x88D2, 0x8881, 0x880B):
                octets = gre(word(8), protocol_type=protocol_type)
                with self.subTest(engine=engine, protocol_type=hex(protocol_type)), mimic(engine):
                    if protocol_type in types:
                        self.assertRefused(octets, f'GRE: invalid flags: 0x0080 at Protocol Type '
                                                   f'{protocol_type:#06x}, read as another layout')
                        continue
                    with collect_protocol_warnings() as messages:
                        again = GRE.from_data(GRE(octets).info)
                        GRE.from_fields(reserved=word(8), protocol_type=protocol_type)
                    self.assertEqual(again.data, octets)
                    self.assertEqual(messages, [])

    def test_scapy_reads_rfc_2637_at_0x880b(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.utilities.exceptions import ProtocolError

        # (C, K) and the octets after the first word; only C clear with K set lines up.
        cases = {(0, 0): b'', (1, 0): b'\0' * 4, (1, 1): b'\0' * 8, (0, 1): b'\0\0\0\x07'}
        found = {(0, 0): 'K clear', (1, 0): 'C set and K clear', (1, 1): 'C set'}
        for engine in ENGINES:
            for (c, k), extra in cases.items():
                message = f'^GRE: invalid flags: {found.get((c, k))} at Protocol Type 0x880b, read as another layout$'
                octets = gre(word(0) * c | word(2) * k, extra, protocol_type=0x880B)
                fields = {'protocol_type': 0x880B, 'checksum_present': bool(c), 'key': 7 if k else None}
                with self.subTest(engine=engine, c=c, k=k), mimic(engine):
                    if engine == 'scapy' and (c or not k):
                        with self.assertRaisesRegex(ProtocolError, message):
                            GRE(octets)
                        info = GRE(gre(word(2), b'\0' * 4)).info.to_dict()
                        with self.assertRaisesRegex(ProtocolError, message):
                            GRE.from_data({**info, 'checksum': 0 if c else None, 'reserved1': 0 if c else None,
                                           'key': fields['key'], 'protocol_type': 0x880B})
                        with self.assertRaisesRegex(ProtocolError, message):
                            GRE.from_fields(**fields)
                        continue
                    with collect_protocol_warnings() as messages:
                        again = GRE.from_data(GRE(octets).info)
                        made = GRE.from_fields(**fields)
                    self.assertEqual(again.data[:4], octets[:4])
                    self.assertEqual(again.data[4:4 + len(extra)], octets[4:4 + len(extra)])
                    self.assertEqual(made.info.key, fields['key'])
                    self.assertEqual(messages, [])

    def test_bits_4_and_5_under_an_engine(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE

        octets = gre(word(4) | word(5))
        for engine in ENGINES[1:]:
            with self.subTest(engine=engine), mimic(engine), collect_protocol_warnings() as messages:
                again = GRE.from_data(GRE(octets).info)
                made = GRE.from_fields(reserved=word(4) | word(5))
            self.assertEqual(again.data, octets)
            self.assertEqual(made.info.reserved, 0x0C00)
            self.assertEqual(messages, [])

    def test_a_next_layer_is_kept_raw_quietly(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        header = bytes.fromhex('450000280000000040') + b'\x2f' + bytes.fromhex('00000a0000010a000002')
        cases = [(None, word(4), 0x0800), (None, word(1), 0x0800), ('scapy', 0, 0x880B),
                 *((engine, word(1), 0x0800) for engine in ENGINES[1:])]
        for engine, flags, protocol_type in cases:
            with self.subTest(engine=engine, flags=hex(flags), protocol_type=hex(protocol_type)), mimic(engine), \
                    collect_protocol_warnings() as messages:
                layer = IPv4(header + gre(flags, protocol_type=protocol_type)[:20])
            self.assertEqual(messages, [])
            self.assertEqual(type(layer.payload).__name__, 'Raw')


class RuledBitTests(unittest.TestCase):
    """Bits 6 to 12 and Reserved1, as TCP's Reserved bits are."""

    def assertParsesAndRebuilds(self, octets: 'bytes', expected: 'list[str]') -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = GRE(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = GRE.from_data(layer.info)
                self.assertEqual(again.data, octets)
                self.assertEqual(parsed, [] if engine else expected)
                self.assertEqual(rebuilt, [] if engine else expected)

    def test_each_bit_on_a_parse_and_a_rebuild(self) -> 'None':
        for bit in RULED:
            with self.subTest(bit=bit):
                self.assertParsesAndRebuilds(
                    gre(word(bit)), [f'GRE: invalid flags: reserved bits {word(bit):#x}, not 0'])

    def test_bit_8_unset(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE

        for protocol_type in (0x0800, 0x88D2, 0x8881, 0x880B):
            octets = gre(word(8), protocol_type=protocol_type)
            with self.subTest(protocol_type=hex(protocol_type)), mimic(None):
                with collect_protocol_warnings() as parsed:
                    layer = GRE(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = GRE.from_data(layer.info)
                self.assertEqual(again.data, octets)
                self.assertEqual(parsed, ['GRE: invalid flags: reserved bits 0x80, not 0'])
                self.assertEqual(rebuilt, parsed)

    def test_reserved1_where_c_gives_it(self) -> 'None':
        self.assertParsesAndRebuilds(gre(word(0) | 0x0378, b'\0\0\x12\x34'), [
            'GRE: invalid flags: reserved bits 0x378, not 0',
            'GRE: invalid reserved1: reserved bits 0x1234, not 0',
        ])

    def test_a_construction(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.utilities.exceptions import ProtocolError

        builds = {
            **{f'bit {bit}': ({'reserved': word(bit)}, f'flags: reserved bits {word(bit):#x}') for bit in RULED},
            'reserved1': ({'checksum_present': True, 'reserved1': 5}, 'reserved1: reserved bits 0x5'),
        }
        for engine in ENGINES:
            for name, (kwargs, message) in builds.items():
                with self.subTest(engine=engine, build=name), mimic(engine):
                    if engine is None:
                        with self.assertRaisesRegex(ProtocolError, f'GRE: invalid {message}, not 0'):
                            GRE.from_fields(**kwargs)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = GRE.from_fields(**kwargs)
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.info.reserved, kwargs.get('reserved', 0))
                    self.assertEqual(layer.info.reserved1, kwargs.get('reserved1'))
        with mimic(None), self.assertRaisesRegex(ProtocolError, 'GRE: invalid flags: reserved bits 0x80, not 0'):
            GRE.from_fields(reserved=word(8))

    def test_bits_not_reserved_read_silently(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE

        # C, K and S, with Reserved1 zero; and Reserved1 left out with C clear.
        octets = gre(word(0) | word(2) | word(3), b'\0' * 12)
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine), collect_protocol_warnings() as messages:
                GRE.from_data(GRE(octets).info)
                GRE.from_data(GRE(gre(0)).info)
                GRE.from_fields(checksum_present=True, key=1, sequence_number=2)
            self.assertEqual(messages, [])

    def test_the_engines_verdicts(self) -> 'None':
        from pcapkit.protocols.link.gre.mimic import MIMIC_RULES

        for engine in ENGINES[1:]:
            with self.subTest(engine=engine):
                self.assertEqual(MIMIC_RULES.reserved.verdict(engine), 'accept')
                flags = {'checksum_present': 0, 'reserved_1': 0, 'key_present': 1, 'reserved_2': 0}
                self.assertEqual(MIMIC_RULES.layout.verdict(engine, flags, 0x880B), 'accept')
                self.assertEqual(MIMIC_RULES.layout.verdict(engine, {**flags, 'reserved_1': 1}, 0x0800), 'refuse')
                self.assertEqual(MIMIC_RULES.checksum_key.verdict(engine, flags, 0x880B), 'accept')
                self.assertEqual(MIMIC_RULES.checksum_key.verdict(engine, {**flags, 'key_present': 0}, 0x880B),
                                 'refuse' if engine == 'scapy' else 'accept')
                self.assertEqual(MIMIC_RULES.checksum_key.verdict(engine, {**flags, 'key_present': 0}, 0x0800),
                                 'accept')


if __name__ == '__main__':
    unittest.main()
