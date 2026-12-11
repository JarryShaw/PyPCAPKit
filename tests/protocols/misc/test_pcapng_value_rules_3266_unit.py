# -*- coding: utf-8 -*-
"""GitHub issue #3266: PCAP-NG reads past its format and value rules, and refuses them on construction.

As ruled on #3234, a value breaking a rule of draft-ietf-opsawg-pcapng-06 warns once on a
parse and is read on, a rebuild from the data model gives the octets back and warns as
the parse did, and a construction from fields is refused. Under ``PCAPKIT_MIMIC`` each
site follows its engine, as the *Mimic Mode* table lists: a value the engine reads
silently is read and built silently, and one it refuses is refused. The sites, by
section of the draft:

* 3.5, an option that may appear at most once in a block, repeated;
* 3.1, a Block Total Length off a multiple of 4, read as long as it says, or under
  Wireshark and Scapy to the next multiple, as a file needs that left its padding out of
  the count;
* 3.6.2, alignment padding that is not all zeros;
* 4.3.1, ``epb_flags`` or ``pack_flags`` reserved bits 12 to 15 set;
* 4.5, NRB name resolution data holding no name, or not ending in a zero terminator,
  which Wireshark refuses.

Each case writes a PCAP-NG file, extracts it with :func:`pcapkit.extract` and rebuilds
the block from its data. Every octet string is built here. :mod:`pcapkit` is imported
inside each test, after :func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import inspect
import os
import re
import struct
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import VALUES as MIMICS
from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.misc._pcapng import make_context

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): a process variable's switch over a protocol's rule sites, pure Python.
__tier__ = 'LATEST'

#: A block type no registry holds, so its body is read as octets.
UNKNOWN = 0x8000_1234


def block(type_: int, body: bytes, length: 'Optional[int]' = None) -> bytes:
    """A little-endian block of ``type_`` around ``body``, both lengths ``length`` or the octets'."""
    length = len(body) + 12 if length is None else length
    return struct.pack('<II', type_, length) + body + struct.pack('<I', length)


def item(code: int, value: bytes, padding: 'Optional[bytes]' = None) -> bytes:
    """A little-endian option or record of ``code`` holding ``value``, padded with zeros unless given."""
    return struct.pack('<HH', code, len(value)) + value + (bytes(-len(value) % 4) if padding is None else padding)


#: ``opt_endofopt``, which also reads as ``nrb_record_end``.
END = bytes(4)
#: A little-endian Section Header Block, version 1.0, of unknown section length.
SHB = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
#: An Ethernet Interface Description Block.
IDB = block(1, struct.pack('<HHI', 1, 0, 0x40000))


def epb(data: bytes = b'abcd', area: bytes = b'', padding: 'Optional[bytes]' = None) -> bytes:
    """An Enhanced Packet Block on interface 0 holding ``data``, then the option area ``area``."""
    pad = bytes(-len(data) % 4) if padding is None else padding
    return block(6, struct.pack('<IIIII', 0, 0, 0, len(data), len(data)) + data + pad + area)


def pb(area: bytes = b'', padding: bytes = b'') -> bytes:
    """An obsolete Packet Block on interface 0 holding ``abcd``, or ``abc`` and ``padding``, then ``area``."""
    data = b'abc' + padding if padding else b'abcd'
    return block(2, struct.pack('<HHIIII', 0, 0, 0, 0, 4 - bool(padding), 4 - bool(padding)) + data + area)


def capture(kind: str, area: bytes) -> 'dict[str, bytes]':
    """The blocks of a file, by kind, whose block of ``kind`` holds the option area ``area``."""
    blocks = {'shb': SHB, 'idb': block(1, struct.pack('<HHI', 1, 0, 0x40000) + (area if kind == 'idb' else b''))}
    if kind == 'nrb':
        blocks['nrb'] = block(4, END + area)
    if kind == 'isb':
        blocks['isb'] = block(5, struct.pack('<III', 0, 0, 0) + area)
    if kind == 'pb':
        blocks['pb'] = pb(area)
    blocks['epb'] = epb(area=area if kind == 'epb' else b'')
    return blocks


#: Every option that may appear at most once in a block: the block holding it, its code
#: and a value of its size (draft-ietf-opsawg-pcapng-06 sections 4.2 to 4.6, appendix A).
ONCE = {
    'if_name': ('idb', 2, b'eth0'),
    'if_description': ('idb', 3, b'desc'),
    'if_MACaddr': ('idb', 6, bytes(6)),
    'if_EUIaddr': ('idb', 7, bytes(8)),
    'if_speed': ('idb', 8, bytes(8)),
    'if_tsresol': ('idb', 9, b'\x06'),
    'if_tzone': ('idb', 10, bytes(4)),
    'if_filter': ('idb', 11, b'\x00tcp'),
    'if_os': ('idb', 12, b'os'),
    'if_fcslen': ('idb', 13, b'\x04'),
    'if_tsoffset': ('idb', 14, bytes(8)),
    'if_hardware': ('idb', 15, b'hw'),
    'if_txspeed': ('idb', 16, bytes(8)),
    'if_rxspeed': ('idb', 17, bytes(8)),
    'epb_flags': ('epb', 2, bytes(4)),
    'epb_dropcount': ('epb', 4, bytes(8)),
    'epb_packetid': ('epb', 5, bytes(8)),
    'epb_queue': ('epb', 6, bytes(4)),
    'ns_dnsname': ('nrb', 2, b'dns'),
    'ns_dnsIP4addr': ('nrb', 3, bytes(4)),
    'ns_dnsIP6addr': ('nrb', 4, bytes(16)),
    'isb_starttime': ('isb', 2, bytes(8)),
    'isb_endtime': ('isb', 3, bytes(8)),
    'isb_ifrecv': ('isb', 4, bytes(8)),
    'isb_ifdrop': ('isb', 5, bytes(8)),
    'isb_filteraccept': ('isb', 6, bytes(8)),
    'isb_osdrop': ('isb', 7, bytes(8)),
    'isb_usrdeliv': ('isb', 8, bytes(8)),
    'pack_flags': ('pb', 2, bytes(4)),
}


class PCAPNGValueRulesTests(unittest.TestCase):
    """Each PCAP-NG rule site, extracted, rebuilt and constructed, unset and under each mimic."""

    def setUp(self) -> None:
        # Dumping swaps the descriptor in Extractor.__output__['pcapng'] for the
        # class it names, and later classes read that entry.
        reimport_once_per_class(self, restore=True)

    def extract(self, blocks: 'list[bytes]', mimic: 'Optional[str]') -> 'tuple[Any, Any, list[str]]':
        """Extract a file of ``blocks`` under ``mimic``: its section context, its frames and what it reported."""
        import pcapkit
        from pcapkit.utilities import config

        with tempfile.TemporaryDirectory(prefix='pcapkit-3266-') as tmp:
            path = os.path.join(tmp, 'rules.pcapng')
            with open(path, 'wb') as file:
                file.write(b''.join(blocks))
            with mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
                extractor = pcapkit.extract(fin=path, store=True)
        return extractor.engine._ctx_list[0], extractor.frame, messages  # pylint: disable=protected-access

    def rebuild(self, info: 'Any', context: 'Any', mimic: 'Optional[str]') -> 'tuple[bytes, list[str]]':
        """Rebuild the block ``info`` holds under ``mimic``: its octets and what it reported."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), reported() as messages:
            data = PCAPNG.from_data(info, num=1, sct=1, ctx=context).data
        return data, messages

    def construct(self, mimic: 'Optional[str]', type_: int, block_: 'Any') -> 'Any':
        """Construct a block of ``type_`` from ``block_`` under ``mimic``."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', mimic), reported():
            return PCAPNG.from_fields(num=1, sct=1, ctx=make_context(), type=type_, block=block_)

    def assertRuled(self, messages: 'list[str]', text: str, times: int) -> None:  # pylint: disable=invalid-name
        """``text`` is warned of ``times`` times, on each channel."""
        for channel in ('logged', 'warned'):
            self.assertEqual(messages.count(f'{channel}: {text}'), times, messages)

    def assertRead(self, blocks: 'list[bytes]', mimic: 'Optional[str]', text: str, warned: bool,  # pylint: disable=invalid-name
                   held: 'Any', octets: bytes) -> 'Any':
        """The file extracts, warning of ``text`` once if ``warned``, and the block ``held`` finds rebuilds as ``octets``.

        Returns:
            The block's data model.

        """
        context, frames, messages = self.extract(blocks, mimic)
        self.assertRuled(messages, text, int(warned))
        info = held(context, frames)
        rebuilt, again = self.rebuild(info, context, mimic)
        self.assertEqual(rebuilt.hex(), octets.hex())
        self.assertRuled(again, text, int(warned))
        return info

    def test_a_repeated_once_only_option_is_kept(self) -> None:
        held = {
            'idb': lambda context, frames: context.interfaces[0], 'nrb': lambda context, frames: context.names[0],
            'isb': lambda context, frames: context.statistics[0], 'epb': lambda context, frames: frames[0].info,
            'pb': lambda context, frames: frames[0].info,
        }
        for name, (kind, code, value) in ONCE.items():
            blocks = capture(kind, item(code, value) * 2 + END)
            for mimic in MIMICS:
                with self.subTest(option=name, mimic=mimic):
                    info = self.assertRead(list(blocks.values()), mimic, f'PCAP-NG: [{name}] option must be only one, '
                                           'not 2', mimic is None, held[kind], blocks[kind])
                    self.assertEqual(len([key for key, _ in info.options.items(multi=True) if key == code]), 2)

    def test_the_table_names_every_once_only_check(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        source = inspect.getsource(PCAPNG)
        self.assertEqual(sorted(re.findall(r"_check_option_once\(schema\.type, '(\w+)'\)", source)), sorted(ONCE))
        self.assertEqual(sorted(re.findall(r"_check_option_once\(type, '(\w+)', made=True\)", source)), sorted(ONCE))

    def test_a_repeated_once_only_option_is_refused_on_construction(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.utilities.exceptions import ProtocolError

        given = {'keywords': [(OptionType.if_name, {'name': 'eth0'}), (OptionType.if_name, {'name': 'eth1'})],
                 # NOTE: An option given as octets is counted by the code it holds alone.
                 'octets': [item(2, b'eth0'), (OptionType.if_name, {'name': 'eth1'})]}
        for form, options in given.items():
            for mimic in MIMICS:
                with self.subTest(form=form, mimic=mimic):
                    fields = {'linktype': 1, 'snaplen': 0x40000, 'options': options}
                    if mimic is None:
                        with self.assertRaisesRegex(ProtocolError, r'\[if_name\] option must be only one, not 2'):
                            self.construct(mimic, BlockType.Interface_Description_Block, fields)
                        continue
                    built = self.construct(mimic, BlockType.Interface_Description_Block, fields)
                    self.assertEqual(built.data.count(b'eth'), 2)

    def test_a_block_given_to_from_fields_as_a_data_model_is_refused(self) -> None:
        # A data model handed to ``from_fields`` is a construction, built by hand or parsed.
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.protocols.misc.pcapng.data import InterfaceDescriptionBlock
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities.exceptions import ProtocolError

        idb = block(1, struct.pack('<HHI', 1, 0, 0x40000) + item(2, b'eth', b'\x07') + item(2, b'eth1') + END)
        context, _, _ = self.extract([SHB, idb, epb()], None)
        parsed = context.interfaces[0]
        for form, model in (('parsed', parsed), ('by hand', InterfaceDescriptionBlock.from_dict(parsed.to_dict()))):
            with self.subTest(form=form), reported():
                with self.assertRaisesRegex(ProtocolError, r'\[if_name\] option must be only one, not 2'):
                    PCAPNG.from_fields(num=1, sct=1, ctx=context, type=BlockType.Interface_Description_Block,
                                       block=model)

        rebuilt, messages = self.rebuild(parsed, context, None)
        self.assertEqual(rebuilt.hex(), idb.hex())
        self.assertRuled(messages, 'PCAP-NG: [if_name] option must be only one, not 2', 1)
        self.assertRuled(messages, 'PCAP-NG: [Option 2] padding is not all zeros: 07', 1)

    def test_the_dumper_writes_a_parsed_interface_back(self) -> None:
        # The PCAP-NG dumper rebuilds each interface it reads, which reports what its parse did.
        import pcapkit
        from pcapkit.foundation.options import DumpOptions

        idb = block(1, struct.pack('<HHI', 1, 0, 0x40000) + item(2, b'eth', b'\x07') + item(2, b'eth1') + END)
        with tempfile.TemporaryDirectory(prefix='pcapkit-3266-') as tmp:
            path, out = os.path.join(tmp, 'rules.pcapng'), os.path.join(tmp, 'out')
            with open(path, 'wb') as file:
                file.write(SHB + idb + epb())
            with reported() as messages:
                extractor = pcapkit.extract(fin=path, dump=DumpOptions(fout=out, format='pcapng'), store=True)
            with open(extractor.output, 'rb') as file:
                written = file.read()
        self.assertIn(idb, written)
        self.assertEqual(written.count(idb), 1)
        self.assertRuled(messages, 'PCAP-NG: [if_name] option must be only one, not 2', 2)

    def test_a_block_length_off_a_multiple_of_4_is_read_on(self) -> None:
        # Unset and under dpkt the block ends where its length says; under Wireshark and
        # Scapy it runs to the next multiple, so it holds two octets of padding it does not count.
        exact = struct.pack('<II', UNKNOWN, 14) + b'xy' + struct.pack('<I', 14)
        padded = struct.pack('<II', UNKNOWN, 14) + b'xy\x00\x00' + struct.pack('<I', 14)
        for mimic, octets, warned in ((None, exact, True), ('dpkt', exact, False),
                                      ('wireshark', padded, False), ('scapy', padded, True)):
            with self.subTest(mimic=mimic):
                info = self.assertRead([SHB, IDB, octets, epb()], mimic,
                                       f'PCAP-NG: [Block {UNKNOWN}] block length 14 is not a multiple of 4', warned,
                                       lambda context, frames: context.unknown[0], octets)
                self.assertEqual(info.length, 14)
                rebuilt, _ = self.rebuild(info.to_dict(), make_context(), mimic)
                self.assertEqual(rebuilt.hex(), octets.hex())
                _, frames, _ = self.extract([SHB, IDB, octets, epb()], mimic)
                self.assertEqual([frame.info.packet for frame in frames], [b'abcd'])

    def test_a_packet_block_leaving_its_padding_out_of_its_length(self) -> None:
        # The Block Total Length counts the packet data but not its padding, which the file holds
        # for the files Wireshark's ``pcapng_read_block`` rounds a length up for, and lacks for
        # a writer that pads nothing. The fields read as padded either way, so the length alone warns.
        head = struct.pack('<II', 6, 37) + struct.pack('<IIIII', 0, 0, 0, 5, 5) + b'abcde'
        exact, padded = head + struct.pack('<I', 37), head + bytes(3) + struct.pack('<I', 37)
        text = 'PCAP-NG: [Block 6] block length 37 is not a multiple of 4'
        for mimic, octets, warned in ((None, exact, True), ('dpkt', exact, False),
                                      ('wireshark', padded, False), ('scapy', padded, True)):
            with self.subTest(mimic=mimic):
                info = self.assertRead([SHB, IDB, octets, epb()], mimic, text, warned,
                                       lambda context, frames: frames[0].info, octets)
                self.assertEqual((info.length, info.packet), (37, b'abcde'))
                self.assertNotIn('padding_data', info)
                _, frames, messages = self.extract([SHB, IDB, octets, epb()], mimic)
                self.assertEqual([frame.info.packet for frame in frames], [b'abcde', b'abcd'])
                self.assertEqual([message for message in messages if message.startswith('warned: PCAP-NG')],
                                 [f'warned: {text}'] if warned else [])

    def test_a_block_length_off_a_multiple_of_4_the_file_ends_inside(self) -> None:
        # Wireshark and Scapy read on to the next multiple, past the end of the file here.
        exact = struct.pack('<II', UNKNOWN, 14) + b'xy' + struct.pack('<I', 14)
        for mimic in ('wireshark', 'scapy'):
            with self.subTest(mimic=mimic):
                info = self.assertRead([SHB, IDB, epb(), exact], mimic,
                                       f'PCAP-NG: [Block {UNKNOWN}] block length 16 exceeds the 14 octet(s) left in '
                                       'the file; block truncated', True, lambda context, frames: context.unknown[0],
                                       exact)
                self.assertEqual((info.length, info.body), (14, b'xy'))

    def test_a_section_header_of_an_unknown_byte_order_is_refused_under_a_mimic(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        octets = block(0x0A0D0D0A, struct.pack('<IHHq', 0x12345678, 1, 0, -1), 29)
        for mimic in ('wireshark', 'scapy'):
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic), reported():
                with self.assertRaisesRegex(ProtocolError, 'unknown byte-order magic'):
                    PCAPNG(octets, len(octets), num=0, sct=1, ctx=None)

    def test_a_block_length_off_a_multiple_of_4_is_refused_on_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        exact = struct.pack('<I', 14) + b'xy' + struct.pack('<I', 14)
        padded = struct.pack('<I', 14) + b'xy\x00\x00' + struct.pack('<I', 14)
        for mimic, octets in ((None, exact), ('scapy', padded)):
            with self.subTest(mimic=mimic):
                with self.assertRaisesRegex(ProtocolError, r'block length 14 is not a multiple of 4'):
                    self.construct(mimic, UNKNOWN, octets)
        for mimic, octets in (('dpkt', exact), ('wireshark', padded)):
            with self.subTest(mimic=mimic):
                built = self.construct(mimic, UNKNOWN, octets)
                self.assertEqual(built.data, struct.pack('<I', UNKNOWN) + octets)
                self.assertEqual(built.info.length, 14)

    def test_padding_that_is_not_all_zeros_is_kept(self) -> None:
        dsb = block(10, struct.pack('<II', 0x12345678, 3) + b'abc\x09')
        nrb = block(4, item(1, b'\x0a\x00\x00\x01a\x00', b'\x01\x00') + END)
        spb = block(3, struct.pack('<I', 3) + b'abc\x05')
        cases = {
            'EPB packet data': ([SHB, IDB, epb(b'abc', padding=b'\x01')], 'Block 6', '01',
                                lambda context, frames: frames[0].info),
            'PB packet data': ([SHB, IDB, pb(padding=b'\x02')], 'Block 2', '02', lambda context, frames: frames[0].info),
            'SPB packet data': ([SHB, IDB, spb], 'Block 3', '05', lambda context, frames: frames[0].info),
            'DSB secrets': ([SHB, IDB, dsb, epb()], 'Block 10', '09', lambda context, frames: context.secrets[0]),
            'option': ([SHB, block(1, struct.pack('<HHI', 1, 0, 0x40000) + item(2, b'eth', b'\x07') + END), epb()],
                       'Option 2', '07', lambda context, frames: context.interfaces[0]),
            'record': ([SHB, IDB, nrb, epb()], 'Record 1', '0100', lambda context, frames: context.names[0]),
        }
        for case, (blocks, where, padding, held) in cases.items():
            octets = blocks[2] if case != 'option' else blocks[1]
            for mimic in MIMICS:
                with self.subTest(case=case, mimic=mimic):
                    self.assertRead(blocks, mimic, f'PCAP-NG: [{where}] padding is not all zeros: {padding}',
                                    mimic is None, held, octets)

    def test_padding_that_is_not_all_zeros_is_refused_on_construction(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'linktype': 1, 'snaplen': 0x40000,
                  'options': [(OptionType.if_name, {'name': 'eth', 'padding': b'\x07'})]}
        with self.assertRaisesRegex(ProtocolError, r'\[Option 2\] padding is not all zeros: 07'):
            self.construct(None, BlockType.Interface_Description_Block, fields)
        for mimic in MIMICS[1:]:
            with self.subTest(mimic=mimic):
                built = self.construct(mimic, BlockType.Interface_Description_Block, fields)
                self.assertIn(item(2, b'eth', b'\x07'), built.data)

    def test_reserved_flags_bits_are_kept(self) -> None:
        for word, warned in ((0x0000_F000, True), (0x0000_1000, True), (0x0001_0000, False)):
            for kind, name in (('epb', 'epb_flags'), ('pb', 'pack_flags')):
                blocks = capture(kind, item(2, struct.pack('<I', word)) + END)
                for mimic in MIMICS:
                    with self.subTest(word=hex(word), option=name, mimic=mimic):
                        info = self.assertRead(list(blocks.values()), mimic,
                                               f'PCAP-NG: [{name}] reserved bits 12-15 are not zero: {word >> 12 & 0xF:#x}',
                                               warned and mimic is None, lambda context, frames: frames[0].info,
                                               blocks[kind])
                        self.assertEqual(list(info.options.values())[0].reserved, word >> 12 & 0xFFF)

    def test_reserved_flags_bits_are_refused_on_construction(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'packet_data': b'abcd', 'timestamp': 0, 'options': [(OptionType.epb_flags, {'reserved': 1})]}
        with self.assertRaisesRegex(ProtocolError, r'\[epb_flags\] reserved bits 12-15 are not zero: 0x1'):
            self.construct(None, BlockType.Enhanced_Packet_Block, fields)
        for mimic in MIMICS[1:]:
            with self.subTest(mimic=mimic):
                built = self.construct(mimic, BlockType.Enhanced_Packet_Block, fields)
                self.assertIn(item(2, struct.pack('<I', 1 << 12)), built.data)

    def test_name_resolution_data_not_ending_in_a_terminator(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for code, address, name in ((1, bytes([10, 0, 0, 1]), 'nrb_record_ipv4'),
                                    (2, bytes(range(16)), 'nrb_record_ipv6')):
            nrb = block(4, item(code, address + b'a\x00b') + END)
            text = f'PCAP-NG: [{name}] name resolution data is not zero-terminated'
            for mimic in MIMICS:
                with self.subTest(record=name, mimic=mimic):
                    if mimic == 'wireshark':
                        with self.assertRaisesRegex(ProtocolError, re.escape(text)):
                            self.extract([SHB, IDB, nrb, epb()], mimic)
                        continue
                    info = self.assertRead([SHB, IDB, nrb, epb()], mimic, text, True,
                                           lambda context, frames: context.names[0], nrb)
                    record = info.records[code]
                    self.assertEqual((record.records, record.unterminated), (('a', 'b'), True))
                    self.assertNotIn('records_raw', info)

    def test_name_resolution_data_holding_no_name(self) -> None:
        for code, address, name in ((1, bytes([10, 0, 0, 1]), 'nrb_record_ipv4'),
                                    (2, bytes(range(16)), 'nrb_record_ipv6')):
            nrb = block(4, item(code, address) + END)
            for mimic in MIMICS:
                with self.subTest(record=name, mimic=mimic):
                    info = self.assertRead([SHB, IDB, nrb, epb()], mimic,
                                           f'PCAP-NG: [{name}] name resolution data holds no name',
                                           mimic != 'wireshark', lambda context, frames: context.names[0], nrb)
                    record = info.records[code]
                    self.assertEqual((record.records, record.unterminated), ((), True))

    def test_name_resolution_data_is_refused_on_construction(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.record_type import RecordType
        from pcapkit.utilities.exceptions import ProtocolError

        for names, text, accepted in ((['a'], 'is not zero-terminated', ()), ([], 'holds no name', ('wireshark',))):
            fields = {'records': [(RecordType.nrb_record_ipv4,
                                   {'ip': '10.0.0.1', 'names': names, 'unterminated': True})]}
            for mimic in MIMICS:
                with self.subTest(names=names, mimic=mimic):
                    if mimic not in accepted:
                        with self.assertRaisesRegex(ProtocolError, text):
                            self.construct(mimic, BlockType.Name_Resolution_Block, fields)
                        continue
                    built = self.construct(mimic, BlockType.Name_Resolution_Block, fields)
                    self.assertIn(item(1, bytes([10, 0, 0, 1])), built.data)


if __name__ == '__main__':
    unittest.main()
