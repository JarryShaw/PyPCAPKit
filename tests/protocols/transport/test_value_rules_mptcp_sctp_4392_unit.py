# -*- coding: utf-8 -*-
"""MPTCP's and SCTP's later reserved bits, and MP_CAPABLE's B flag (#4392).

These cases pin the Reserved bits of a REMOVE_ADDR, an MP_PRIO, an MP_FAIL and an
MP_FASTCLOSE, an MP_TCPRST's U, V and W flags (RFC 8684), and the flags of an AUTH, a
RE-CONFIG, an ASCONF and an ASCONF-ACK chunk (RFC 4895, RFC 6525, RFC 9260 section
3.2), each a nested schema its list's reader checks, and MP_CAPABLE's B flag, after
which RFC 8684 section 3.1 gives the option no layout, on a parse, a rebuild and a
construction under every :envvar:`PCAPKIT_MIMIC` value.

Every case builds its own octets in memory and reads no capture.

"""

import re
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pure-Python dissection, the same on every interpreter.
__tier__ = 'LATEST'

ENGINES = (None, 'wireshark', 'dpkt', 'scapy')

#: A Multipath TCP option with Reserved bits set, and the warning an unset parse gives.
MPTCP = {
    'remove_addr': (bytes([30, 5, 0x4F, 1, 2]), 'invalid reserved: reserved bits 0xf'),
    'mp_prio': (bytes([30, 3, 0x5E]), 'invalid reserved: reserved bits 0x7'),
    'mp_prio_addr_id': (bytes([30, 4, 0x5B, 9]), 'invalid reserved: reserved bits 0x5'),
    'mp_fail': (bytes([30, 12, 0x6F, 0xFF]) + bytes(8), 'invalid reserved: reserved bits 0xfff'),
    'mp_fastclose': (bytes([30, 12, 0x7A, 0xBC]) + bytes(8), 'invalid reserved: reserved bits 0xabc'),
    'mp_tcprst': (bytes([30, 4, 0x8F, 0x02]), 'invalid reserved: reserved bits 0x7'),
    'mp_tcprst_w': (bytes([30, 4, 0x82, 0x00]), 'invalid reserved: reserved bits 0x1'),
}


def tcp_segment(option: 'bytes') -> 'bytes':
    """A 20-octet TCP ACK carrying ``option``, padded to a word."""
    option += bytes(-len(option) % 4)
    return (bytes.fromhex('000100020000000000000000') + bytes([(20 + len(option)) << 2, 0x10])
            + b'\xff\xff' + bytes(4) + option)


class MPTCPTests(unittest.TestCase):
    """The Reserved bits of a REMOVE_ADDR, an MP_PRIO, an MP_FAIL and an MP_FASTCLOSE, and an MP_TCPRST's flags."""

    def test_a_parse_and_a_rebuild(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for name, (option, message) in MPTCP.items():
            octets = tcp_segment(option)
            expected = [f'TCP: [OptNo 30] {message}, not 0']
            for engine in ENGINES:
                with self.subTest(name=name, engine=engine), mimic(engine):
                    with collect_protocol_warnings() as parsed:
                        layer = TCP(octets)
                    with collect_protocol_warnings() as rebuilt:
                        again = TCP.from_data(layer.info)
                    self.assertEqual(again.data, octets)
                    self.assertEqual(parsed, [] if engine else expected)
                    self.assertEqual(rebuilt, [] if engine else expected)

    def test_bits_not_reserved_read_silently(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # Every Address ID bit, the backup flag, a Data Sequence Number's and a key's bits, and the transient
        # flag with every reason bit.
        cases = (bytes([30, 4, 0x40, 0xFF]), bytes([30, 3, 0x51]), bytes([30, 4, 0x51, 0xFF]),
                 bytes([30, 12, 0x60, 0]) + b'\xff' * 8, bytes([30, 12, 0x70, 0]) + b'\xff' * 8,
                 bytes([30, 4, 0x81, 0xFF]))
        for option in cases:
            for engine in ENGINES:
                with self.subTest(option=option.hex(), engine=engine), mimic(engine), \
                        collect_protocol_warnings() as messages:
                    TCP.from_data(TCP(tcp_segment(option)).info)
                self.assertEqual(messages, [])

    def test_a_construction(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # Each with the octets the option starts with once built.
        cases = (
            ({'subtype': MPTCPOption.REMOVE_ADDR, 'reserved': 0b1000, 'addr_id': [1]}, '0x8', bytes([30, 4, 0x48])),
            ({'subtype': MPTCPOption.MP_PRIO, 'reserved': 0b10, 'backup': True}, '0x2', bytes([30, 3, 0x55])),
            ({'subtype': MPTCPOption.MP_FAIL, 'reserved': 0x800, 'dsn': 1}, '0x800', bytes([30, 12, 0x68, 0])),
            ({'subtype': MPTCPOption.MP_FASTCLOSE, 'reserved': 1, 'key': 2}, '0x1', bytes([30, 12, 0x70, 1])),
            ({'subtype': MPTCPOption.MP_TCPRST, 'reserved': 0b100, 'transient': True}, '0x4', bytes([30, 4, 0x89])),
        )
        for engine in ENGINES:
            for option, bits, start in cases:
                fields = dict(srcport=1, dstport=2, ack=True, options=[(Option.Multipath_TCP, option)])
                with self.subTest(engine=engine, option=option['subtype']), mimic(engine):
                    if engine is None:
                        with self.assertRaisesRegex(
                                ProtocolError, rf'TCP: \[OptNo 30\] invalid reserved: reserved bits {bits}, not 0'):
                            TCP.from_fields(**fields)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = TCP.from_fields(**fields)
                    self.assertEqual(messages, [])
                    self.assertIn(start, layer.data)


#: MP_CAPABLE lengths: each RFC 8684 section 3.1 defines, one between them and one past them.
CAPABLE_LENGTHS = (4, 12, 16, 20, 22, 24, 28)


def capable(length: 'int', flags: 'int') -> 'bytes':
    """A version 1 MP_CAPABLE of ``length`` octets with ``flags``, the octets after them counting from 1."""
    return bytes([30, length, 0x01, flags]) + bytes(range(1, length - 3))


def read_capable(octets: 'bytes') -> 'tuple[Any, list[str], list[str]]':
    """The fields after the flags of the MP_CAPABLE in ``octets``, or its refusal, and the warnings."""
    from pcapkit.const.tcp.option import Option
    from pcapkit.protocols.transport.tcp.protocol import TCP
    from pcapkit.utilities.exceptions import ProtocolError

    with collect_protocol_warnings() as parsed:
        try:
            layer = TCP(octets)
        except ProtocolError as error:
            return str(error), parsed, []
    with collect_protocol_warnings() as rebuilt:
        again = TCP.from_data(layer.info)
    assert again.data == octets, (again.data.hex(), octets.hex())
    option = layer.info.options[Option.Multipath_TCP]
    return (option.skey, option.rkey, option.dl_len, option.checksum, option.data), parsed, rebuilt


class MPTCPCapableTests(unittest.TestCase):
    """MP_CAPABLE's ``B`` flag, which RFC 8684 section 3.1 has a sender clear."""

    def test_a_parse_and_a_rebuild_keep_the_octets_after_the_flags(self) -> 'None':
        expected = ['TCP: [OptNo 30] 0: invalid flags: B set']
        for length in CAPABLE_LENGTHS:
            for engine in (None, 'dpkt', 'scapy'):
                with self.subTest(length=length, engine=engine), mimic(engine):
                    fields, parsed, rebuilt = read_capable(tcp_segment(capable(length, 0xC1)))
                    self.assertEqual(fields, (None, None, None, None, bytes(range(1, length - 3))))
                    self.assertEqual((parsed, rebuilt), ([], []) if engine else (expected, expected))

    def test_wireshark_reads_it_as_with_b_clear(self) -> 'None':
        for length in CAPABLE_LENGTHS:
            with self.subTest(length=length), mimic('wireshark'):
                self.assertEqual(read_capable(tcp_segment(capable(length, 0xC1))),
                                 read_capable(tcp_segment(capable(length, 0x81))))

    def test_b_clear_reads_the_keys_silently(self) -> 'None':
        # A, C, D to G and H set, which RFC 8684 section 3.1 leaves to crypto negotiation.
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                fields, parsed, rebuilt = read_capable(tcp_segment(capable(24, 0xBF)))
                self.assertEqual(fields, (0x0102030405060708, 0x090A0B0C0D0E0F10, 0x1112, b'\x13\x14', None))
                self.assertEqual((parsed, rebuilt), ([], []))

    def test_a_construction(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # Each engine takes what its reader reads back: Wireshark the keys, DPKT and Scapy ``data``, the keys
        # then absent unless given; unset refuses ``B`` set, before either.
        head = bytes([30, 20, 0x01, 0x41])
        keys = 'invalid skey: must be None when data takes its place, not 1'
        data = r"invalid data: must be None when the engine mimicked reads the keys after the flags, not b'\xaa'"
        flag = '0: invalid flags: B set'
        cases = (
            ({'skey': 1}, {None: flag, 'wireshark': head + (1).to_bytes(8, 'big') + bytes(8), 'dpkt': keys}),
            ({'data': b'\xaa'}, {None: flag, 'wireshark': data, 'dpkt': bytes([30, 5, 0x01, 0x41, 0xAA])}),
            ({}, {None: flag, 'wireshark': head + bytes(16), 'dpkt': bytes([30, 4, 0x01, 0x41])}),
        )
        base = {'subtype': MPTCPOption.MP_CAPABLE, 'version': 1, 'flag_ext': True, 'flag_hsa': True}
        for engine in ENGINES:
            for option, outcomes in cases:
                outcome = outcomes['dpkt' if engine == 'scapy' else engine]
                fields = dict(srcport=1, dstport=2, ack=True, options=[(Option.Multipath_TCP, {**base, **option})])
                with self.subTest(engine=engine, option=option), mimic(engine):
                    if isinstance(outcome, str):
                        with self.assertRaisesRegex(ProtocolError, re.escape(f'TCP: [OptNo 30] {outcome}')):
                            TCP.from_fields(**fields)
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = TCP.from_fields(**fields)
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.data[20:20 + len(outcome)], outcome)

    def test_a_construction_reads_back_as_built(self) -> 'None':
        import itertools

        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        keys = ({}, {'skey': None, 'rkey': None}, {'skey': 1}, {'skey': 1, 'rkey': None}, {'skey': 1, 'rkey': 2},
                {'skey': 1, 'rkey': 2, 'dl_len': 3}, {'skey': 1, 'rkey': 2, 'dl_len': 3, 'checksum': b'\x04\x05'})
        datas = ({}, {'data': b''}, {'data': b'\xaa' * 6})
        for engine in ENGINES:
            built = 0
            for version, ext, key, data in itertools.product((0, 1), (False, True), keys, datas):
                option = {'subtype': MPTCPOption.MP_CAPABLE, 'version': version, 'flag_ext': ext, **key, **data}
                with self.subTest(engine=engine, option=option), mimic(engine):
                    try:
                        layer = TCP.from_fields(srcport=1, dstport=2, ack=True,
                                                options=[(Option.Multipath_TCP, option)])
                    except ProtocolError:
                        continue
                    built += 1
                    self.assertEqual(TCP.from_data(layer.info).data, layer.data)
                    self.assertEqual(layer.info, TCP(layer.data).info)
            # Per version, B clear builds the seven key cases without data; B set builds them again under
            # Wireshark, the two without keys with each data case under DPKT and Scapy, and none unset.
            self.assertEqual(built, 2 * {None: 7, 'wireshark': 14}.get(engine, 7 + 6), engine)

    def test_a_schema_packs_what_it_holds_under_any_engine(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.tcp.schema import MPTCPCapable

        # Built under one engine, ``data`` or the keys, then packed again under each.
        cases = (('dpkt', {'data': b'\xaa' * 6}, bytes([30, 10, 0x01, 0x40]) + b'\xaa' * 6),
                 ('wireshark', {'skey': 1, 'rkey': None}, bytes([30, 12, 0x01, 0x40]) + (1).to_bytes(8, 'big')))
        for built, option, octets in cases:
            with mimic(built):
                layer = TCP.from_fields(srcport=1, dstport=2, ack=True, options=[(Option.Multipath_TCP, {
                    'subtype': MPTCPOption.MP_CAPABLE, 'version': 1, 'flag_ext': True, **option})])
            schema = next(item for item in layer.__header__.options if isinstance(item, MPTCPCapable))
            for engine in ENGINES:
                with self.subTest(built=built, engine=engine), mimic(engine):
                    self.assertEqual(schema.pack(), octets)

    def test_a_replay_under_another_engine_takes_its_layout(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # The data of a parse unset or under DPKT or Scapy holds ``data``, which Wireshark refuses to build, and
        # the data of a Wireshark parse the keys, which the others refuse. Length 4 has no octets after the
        # flags, so replays under every engine; at Length 10, which RFC 8684 does not give, Wireshark's keys
        # run past the Length, so its parse records the declared octets, which a replay writes back under
        # every engine.
        data = 'invalid data: must be None when the engine mimicked reads the keys after the flags, not '
        keys = 'invalid skey: must be None when data takes its place, not '
        for length in (4, 10, 12, 20, 24):
            octets = tcp_segment(capable(length, 0xC1))
            for parsed in ENGINES:
                with mimic(parsed), collect_protocol_warnings():
                    info = TCP(octets).info
                for engine in ENGINES:
                    error = data if engine == 'wireshark' else keys
                    with self.subTest(length=length, parsed=parsed, engine=engine), mimic(engine), \
                            collect_protocol_warnings():
                        if (length == 4 or (parsed == 'wireshark') == (engine == 'wireshark')
                                or (length == 10 and parsed == 'wireshark')):
                            self.assertEqual(TCP.from_data(info).data, octets)
                            continue
                        with self.assertRaisesRegex(ProtocolError, re.escape(f'TCP: [OptNo 30] {error}')):
                            TCP.from_data(info)

    def test_a_replay_takes_only_empty_octets_as_no_data(self) -> 'None':
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # A parse's ``data``, edited to empty octets of another type, replays as none under every engine, and
        # to a falsy value that is not octets is refused: where the keys are read, as ``data`` given, and
        # where ``data`` is kept, as it cannot be measured.
        octets = tcp_segment(capable(4, 0xC1))
        for parsed in ENGINES:
            for engine in ENGINES:
                for value in (bytearray(), 0, False):
                    with self.subTest(parsed=parsed, engine=engine, value=value), collect_protocol_warnings():
                        with mimic(parsed):
                            info = TCP(octets).info
                        info.options[Option.Multipath_TCP].__update__([('data', value)])
                        with mimic(engine):
                            if isinstance(value, bytearray):
                                self.assertEqual(TCP.from_data(info).data, octets)
                            elif engine == 'wireshark':
                                with self.assertRaisesRegex(ProtocolError, re.escape(
                                        'TCP: [OptNo 30] invalid data: must be None when the engine mimicked '
                                        f'reads the keys after the flags, not {value!r}')):
                                    TCP.from_data(info)
                            else:
                                with self.assertRaises(TypeError):
                                    TCP.from_data(info)

    def test_the_layout_the_reader_does_not_read_is_refused(self) -> 'None':
        from pcapkit.const.tcp.mp_tcp_option import MPTCPOption
        from pcapkit.const.tcp.option import Option
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        clear = r"invalid data: must be None when flag_ext is False, not b'\xaa'"
        wireshark = r"invalid data: must be None when the engine mimicked reads the keys after the flags, not b'\xaa'"
        zero = 'invalid skey: must be None when data takes its place, not 0'
        cases = (({'flag_ext': False}, {}), ({'flag_ext': False, 'skey': None, 'rkey': None}, {}),
                 ({'flag_ext': True, 'skey': 0}, {None: '0: invalid flags: B set', 'dpkt': zero, 'scapy': zero,
                                                  'wireshark': wireshark}))
        for engine in ENGINES:
            for option, errors in cases:
                fields = {'subtype': MPTCPOption.MP_CAPABLE, 'data': b'\xaa', **option}
                error = errors.get(engine, clear)
                with self.subTest(engine=engine, option=option), mimic(engine), \
                        self.assertRaisesRegex(ProtocolError, re.escape(f'TCP: [OptNo 30] {error}')):
                    TCP.from_fields(srcport=1, dstport=2, ack=True, options=[(Option.Multipath_TCP, fields)])


def sctp(*chunks: 'bytes') -> 'bytes':
    """An SCTP packet of ``chunks``, with a zero checksum."""
    return bytes.fromhex('000100020000000000000000') + b''.join(chunks)


def chunk(code: 'int', flags: 'int', body: 'bytes' = b'') -> 'bytes':
    """A chunk of ``code`` holding ``body``, padded to a word."""
    return bytes([code, flags]) + (4 + len(body)).to_bytes(2, 'big') + body + bytes(-len(body) % 4)


class SCTPTests(unittest.TestCase):
    """The flags of an AUTH, a RE-CONFIG, an ASCONF and an ASCONF-ACK chunk."""

    def check(self, octets: 'bytes', expected: 'list[str]') -> 'None':
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = SCTP(octets)
                with collect_protocol_warnings() as rebuilt:
                    again = SCTP.from_data(layer.info)
                self.assertEqual(again.data, octets)
                self.assertEqual([message for message in parsed if 'reserved' in message], [] if engine else expected)
                self.assertEqual([message for message in rebuilt if 'reserved' in message], [] if engine else expected)

    def test_flags_on_a_parse_and_a_rebuild(self) -> 'None':
        cases = (
            (chunk(15, 0x80, bytes(4) + b'\xaa' * 20), '[Chunk 15] invalid flags: reserved bits 0x80'),
            (chunk(15, 0x01), '[Chunk 15] invalid flags: reserved bits 0x1'),
            (chunk(130, 0x01, bytes.fromhex('00110008' '00000001')), '[Chunk 130] invalid flags: reserved bits 0x1'),
            (chunk(193, 0xFF, bytes(4) + bytes.fromhex('00050008' '0a000001')),
             '[Chunk 193] invalid flags: reserved bits 0xff'),
            (chunk(128, 0x10, bytes(4)), '[Chunk 128] invalid flags: reserved bits 0x10'),
        )
        for octets, message in cases:
            with self.subTest(octets=octets.hex()):
                self.check(sctp(octets), [f'SCTP: {message}, not 0'])

    def test_flags_of_other_types_read_silently(self) -> 'None':
        # The flags of NR-SACK's 16, which neither an RFC nor the registry defines, an unassigned 129 and DTLS's
        # 65, whose flags are its draft's, are not reserved, and an AUTH's clear flags read silently.
        for octets in (chunk(16, 0xFF, bytes(12)), chunk(129, 0xFF), chunk(65, 0xFF, bytes(4)), chunk(15, 0)):
            with self.subTest(octets=octets.hex()):
                self.check(sctp(octets), [])

    def test_a_construction(self) -> 'None':
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.utilities.exceptions import ProtocolError

        codes = (Chunk.Authentication_Chunk, Chunk.Re_configuration_Chunk,
                 Chunk.Address_Configuration_Change_Chunk, Chunk.Address_Configuration_Acknowledgment)
        for engine in ENGINES:
            for code in codes:
                fields = {'flags': b'\x04', 'value': bytes(4)}
                with self.subTest(engine=engine, code=code), mimic(engine):
                    if engine is None:
                        with self.assertRaisesRegex(
                                ProtocolError, rf'SCTP: \[Chunk {code}\] invalid flags: reserved bits 0x4, not 0'):
                            SCTP.from_fields(chunks=[(code, fields)])
                        continue
                    with collect_protocol_warnings() as messages:
                        layer = SCTP.from_fields(chunks=[(code, fields)])
                    self.assertEqual(messages, [])
                    self.assertEqual(layer.data[12:14], bytes([code, 0x04]))

    def test_a_construction_with_its_flags_clear(self) -> 'None':
        from pcapkit.const.sctp.chunk import Chunk
        from pcapkit.protocols.transport.sctp.protocol import SCTP

        with mimic(None), collect_protocol_warnings() as messages:
            layer = SCTP.from_fields(chunks=[(Chunk.Authentication_Chunk, {'value': bytes(4)})])
        self.assertEqual(messages, [])
        self.assertEqual(layer.data[12:16], bytes([15, 0, 0, 8]))


if __name__ == '__main__':
    unittest.main()
