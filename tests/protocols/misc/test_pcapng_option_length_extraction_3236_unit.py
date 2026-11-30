# -*- coding: utf-8 -*-
"""GitHub issue #3236: a PCAP-NG option whose Length disagrees with its fields extracts.

:class:`~pcapkit.corekit.fields.collections.OptionField` ends each option where its
Length says. :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` still refuses a
fixed-size option whose Length is not that size, and as the file layer it has no
parent to keep a refused block raw, so the refusal would end the extraction. So
:class:`~pcapkit.protocols.misc.pcapng.schema.OptionAreaField` keeps an area holding
such an option as captured, as it keeps any malformed area (#1325), whether the
Length runs past the fields, ends inside them, or pads to them but not to the value
they read.

Each case writes a PCAP-NG file and extracts it with :func:`pcapkit.extract`, then
rebuilds the block from its data. Every octet string is built here.
:mod:`pcapkit` is imported inside each test, after
:func:`~tests._support.reimport_once_per_class`.

"""
from __future__ import annotations

import inspect
import os
import re
import struct
import tempfile
import unittest
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every PCAP-NG option whose reader checks its Length.
__tier__ = 'LATEST'

#: The block type of each block :func:`capture` puts an area in, by name: the NRB holds
#: its records' area as well as its options'.
BLOCKS = {'shb': 0x0A0D0D0A, 'idb': 1, 'pb': 2, 'nrb': 4, 'records': 4, 'isb': 5, 'epb': 6, 'dsb': 10}

#: Every block holding an option area, which the generic options may sit in.
OPTION_BLOCKS = ('shb', 'idb', 'pb', 'nrb', 'isb', 'epb', 'dsb')

#: Every PCAP-NG option or record whose reader refuses a Length other than its size, or
#: below its minimum: the blocks holding it, its codes, its size, and whether the size is
#: a minimum, past which a Length is no disagreement.
FIXED_LENGTHS = {
    'opt_endofopt': (OPTION_BLOCKS, (0,), 0, False),
    'opt_custom': (OPTION_BLOCKS, (2988, 2989, 19372, 19373), 4, True),
    'if_IPv4addr': (('idb',), (4,), 8, False),
    'if_IPv6addr': (('idb',), (5,), 17, False),
    'if_MACaddr': (('idb',), (6,), 6, False),
    'if_EUIaddr': (('idb',), (7,), 8, False),
    'if_speed': (('idb',), (8,), 8, False),
    'if_tsresol': (('idb',), (9,), 1, False),
    'if_tzone': (('idb',), (10,), 4, False),
    'if_filter': (('idb',), (11,), 1, True),
    'if_fcslen': (('idb',), (13,), 1, False),
    'if_tsoffset': (('idb',), (14,), 8, False),
    'if_txspeed': (('idb',), (16,), 8, False),
    'if_rxspeed': (('idb',), (17,), 8, False),
    'epb_flags': (('epb',), (2,), 4, False),
    'epb_dropcount': (('epb',), (4,), 8, False),
    'epb_packetid': (('epb',), (5,), 8, False),
    'epb_queue': (('epb',), (6,), 4, False),
    'epb_verdict': (('epb',), (7,), 1, True),
    'ns_dnsIP4addr': (('nrb',), (3,), 4, False),
    'ns_dnsIP6addr': (('nrb',), (4,), 16, False),
    'isb_starttime': (('isb',), (2,), 8, False),
    'isb_endtime': (('isb',), (3,), 8, False),
    'isb_ifrecv': (('isb',), (4,), 8, False),
    'isb_ifdrop': (('isb',), (5,), 8, False),
    'isb_filteraccept': (('isb',), (6,), 8, False),
    'isb_osdrop': (('isb',), (7,), 8, False),
    'isb_usrdeliv': (('isb',), (8,), 8, False),
    'pack_flags': (('pb',), (2,), 4, False),
    'nrb_record_end': (('records',), (0,), 0, False),
}

#: A TLS key log line, for a Decryption Secrets Block to hold.
KEY_LOG = b'CLIENT_RANDOM ' + b'00' * 32 + b' ' + b'11' * 48 + b'\n'


def block(type_: int, body: bytes) -> bytes:
    """A little-endian PCAP-NG block of ``type_`` around ``body``."""
    return struct.pack('<II', type_, len(body) + 12) + body + struct.pack('<I', len(body) + 12)


def item(code: int, length: int) -> bytes:
    """A PCAP-NG option or record of ``code`` declaring ``length`` octets, padded to 32 bits."""
    return struct.pack('<HH', code, length) + bytes(range(1, length + 1)) + bytes(-length % 4)


def capture(kind: str, area: bytes) -> 'dict[str, bytes]':
    """The blocks of a PCAP-NG file, in order, the block named ``kind`` holding ``area``.

    A section header, an interface and a packet; the other blocks are there only to hold
    the area.

    """
    held = {name: area if name == kind else b'' for name in BLOCKS}
    blocks = {
        'shb': block(BLOCKS['shb'], bytes.fromhex('4d3c2b1a 0100 0000') + b'\xff' * 8 + held['shb']),
        'idb': block(BLOCKS['idb'], struct.pack('<HHI', 1, 0, 0x40000) + held['idb']),
    }
    if kind in ('nrb', 'records'):
        blocks[kind] = block(BLOCKS[kind], (held['records'] or bytes(4)) + held['nrb'])
    if kind == 'isb':
        blocks[kind] = block(BLOCKS[kind], struct.pack('<III', 0, 0, 0) + area)
    if kind == 'dsb':
        blocks[kind] = block(BLOCKS[kind], struct.pack('<II', 0x544C534B, len(KEY_LOG)) + KEY_LOG + area)
    if kind == 'pb':
        blocks[kind] = block(BLOCKS[kind], struct.pack('<HHIIII', 0, 0, 0, 0, 4, 4) + b'abcd' + area)
    blocks['epb'] = block(BLOCKS['epb'], struct.pack('<IIIII', 0, 0, 0, 4, 4) + b'abcd' + held['epb'])
    return blocks


class PCAPNGOptionLengthExtractionTests(unittest.TestCase):
    """A PCAP-NG file holding an option whose Length disagrees with its fields still extracts."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def extract(self, kind: str, area: bytes) -> 'tuple[Any, bytes, list[str]]':
        """Extract the file :func:`capture` builds: the block of ``kind``, its rebuild, and what was reported."""
        import pcapkit
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        with tempfile.TemporaryDirectory(prefix='pcapkit-3236-') as tmp:
            path = os.path.join(tmp, 'options.pcapng')
            with open(path, 'wb') as file:
                file.write(b''.join(capture(kind, area).values()))
            with reported() as messages:
                extractor = pcapkit.extract(fin=path, store=True)
        context = extractor.engine._ctx_list[0]  # pylint: disable=protected-access
        found = {
            'shb': lambda: context.section, 'idb': lambda: context.interfaces[0],
            'nrb': lambda: context.names[0], 'records': lambda: context.names[0],
            'isb': lambda: context.statistics[0], 'dsb': lambda: context.secrets[0],
            'epb': lambda: extractor.frame[0].info, 'pb': lambda: extractor.frame[0].info,
        }[kind]()
        with reported():
            rebuilt = PCAPNG.from_data(found, num=1, sct=1, ctx=context).data
        return found, rebuilt, messages

    def assertKept(self, kind: str, area: bytes) -> 'list[str]':  # pylint: disable=invalid-name
        """The file extracts, and its ``kind`` block keeps ``area`` as captured and rebuilds so.

        Returns:
            What the extraction reported.

        """
        found, rebuilt, messages = self.extract(kind, area)
        field = 'records' if kind == 'records' else 'options'
        self.assertEqual(getattr(found, f'{field}_raw').hex(), area.hex())
        kept = f'; option area of {len(area)} octet(s) kept as captured'
        self.assertTrue(any(message.endswith(kept) for message in messages), messages)
        self.assertEqual(rebuilt.hex(), capture(kind, area)[kind].hex())
        return messages

    def test_if_tsresol_declaring_4(self) -> None:
        # Of length 1: the Length leaves a surplus after its fields, a Length its reader refuses.
        self.assertKept('idb', item(9, 4) + bytes(4))

    def test_if_speed_declaring_4(self) -> None:
        # Of length 8: its fields run past the Length into the end of the options.
        self.assertKept('idb', item(8, 4) + bytes(4))

    def test_every_fixed_length_too_long_and_too_short(self) -> None:
        # A size of 0 has no Length too short, and a minimum none too long. The area's warning
        # is the one the option's Length gives, as the option itself reports none.
        for name, (kinds, codes, size, minimum) in FIXED_LENGTHS.items():
            lengths = ([] if minimum else [size + 1]) + ([size - 1] if size else [])
            for kind in kinds:
                field = 'records' if kind == 'records' else 'options'
                for code in codes:
                    for length in lengths:
                        with self.subTest(option=name, block=kind, code=code, length=length):
                            messages = self.assertKept(kind, item(code, length) + bytes(4))
                            warned = [message for message in messages if message.startswith('warned: ')
                                      and 'has an option whose Length disagrees with its fields' in message]
                            self.assertEqual(len(warned), 1, messages)
                            self.assertTrue(warned[0].startswith(f'warned: PCAP-NG: Field {field} '), warned)

    def test_the_table_names_every_reader_check(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        checks = re.findall(r'\[(\w+)\] invalid length \(expected', inspect.getsource(PCAPNG))
        self.assertEqual(sorted(checks), sorted(FIXED_LENGTHS))

    def test_the_blocks_are_every_block_holding_an_area(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import BlockType, OptionAreaField

        held = {int(code) for code, schema in BlockType.registry.items()
                if any(isinstance(field, OptionAreaField) for field in schema.__fields__.values())}
        self.assertEqual(held, set(BLOCKS.values()))
        self.assertEqual({BLOCKS[kind] for kind in OPTION_BLOCKS}, held)

    def test_a_well_formed_area_parses(self) -> None:
        area = item(9, 1) + bytes(4)
        found, rebuilt, messages = self.extract('idb', area)
        self.assertIsNone(getattr(found, 'options_raw', None))
        self.assertFalse(any('kept as captured' in message for message in messages), messages)
        self.assertEqual([option.resolution for option in found.options.values() if option.length == 1], [10])
        self.assertEqual(rebuilt.hex(), capture('idb', area)['idb'].hex())


if __name__ == '__main__':
    unittest.main()
