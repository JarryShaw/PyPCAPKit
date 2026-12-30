# -*- coding: utf-8 -*-
"""GRE's reserved bits, under every :envvar:`PCAPKIT_MIMIC` value (#4323).

Routing Present (bit 1, RFC 1701) and Acknowledgment Present (bit 8, RFC 2637)
are refused on a parse, a rebuild and a construction under every value. The
other Reserved0 bits but ``K`` and ``S``, and Reserved1 where ``C`` gives it
(RFC 2784 sections 2.3 and 2.6), are declared ``rule=must_be_zero(...)``: a
parse and a rebuild warn and a construction refuses unset, and each engine reads
and builds them silently.

Every case builds its own octets in memory and reads no capture.

"""

import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): pure-Python header checks, the same on every interpreter.
__tier__ = 'LATEST'

ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: An IPv4 header and an 8-octet UDP header, for GRE to carry.
IPV4 = bytes.fromhex('4500001c00000000401100000a0000010a000002') + bytes.fromhex('0001000200080000')

#: The flags word's bits a value rule reserves, by bit number (RFC 2784 section 2.1).
RULED = (4, 5, 6, 7, 9, 10, 11, 12)


def word(bit: 'int') -> 'int':
    """The flags word holding ``bit``, numbered from its most significant bit."""
    return 1 << (15 - bit)


def gre(flags: 'int', extra: 'bytes' = b'', protocol_type: 'int' = 0x0800) -> 'bytes':
    """A GRE header with ``flags``, ``extra`` after its first word, and IPv4 after it."""
    return flags.to_bytes(2, 'big') + protocol_type.to_bytes(2, 'big') + extra + IPV4


class LayoutBitTests(unittest.TestCase):
    """Bits 1 and 8, refused under every engine."""

    def test_a_parse_is_refused(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {1: 0x0800, 8: 0x0800}
        for engine in ENGINES:
            for bit, protocol_type in (*cases.items(), (8, 0x88D2), (8, 0x880B)):
                with self.subTest(engine=engine, bit=bit, protocol_type=hex(protocol_type)), mimic(engine):
                    with self.assertRaisesRegex(ProtocolError, f'GRE: invalid flags: bits {word(bit):#06x} add '
                                                               'fields RFC 2784 does not define'):
                        GRE(gre(word(bit), protocol_type=protocol_type))
            with self.subTest(engine=engine, bits='1 and 8 with bit 4'), mimic(engine):
                with self.assertRaisesRegex(ProtocolError, 'bits 0x4080 add'):
                    GRE(gre(word(1) | word(8) | word(4)))

    def test_a_rebuild_and_a_construction_are_refused(self) -> 'None':
        from pcapkit.protocols.link.gre.protocol import GRE
        from pcapkit.utilities.exceptions import ProtocolError

        info = GRE(gre(0)).info.to_dict()
        for engine in ENGINES:
            for bit in (1, 8):
                with self.subTest(engine=engine, bit=bit), mimic(engine):
                    with self.assertRaisesRegex(ProtocolError, f'bits {word(bit):#06x} add'):
                        GRE.from_data({**info, 'reserved': word(bit)})
                    with self.assertRaisesRegex(ProtocolError, f'bits {word(bit):#06x} add'):
                        GRE.from_fields(reserved=word(bit))

    def test_a_next_layer_is_kept_raw_quietly(self) -> 'None':
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        header = bytes.fromhex('450000280000000040') + b'\x2f' + bytes.fromhex('00000a0000010a000002')
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine), collect_protocol_warnings() as messages:
                layer = IPv4(header + gre(word(1))[:20])
            self.assertEqual(messages, [])
            self.assertEqual(type(layer.payload).__name__, 'Raw')


class RuledBitTests(unittest.TestCase):
    """The other Reserved0 bits and Reserved1, as TCP's Reserved bits are."""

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

    def test_reserved1_where_c_gives_it(self) -> 'None':
        self.assertParsesAndRebuilds(gre(word(0) | 0x0F78, b'\0\0\x12\x34'), [
            'GRE: invalid flags: reserved bits 0xf78, not 0',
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


if __name__ == '__main__':
    unittest.main()
