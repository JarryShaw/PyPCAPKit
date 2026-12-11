# -*- coding: utf-8 -*-
"""GitHub issues #3236 and #3258: a PCAP-NG option whose Length disagrees with its fields extracts.

:class:`~pcapkit.corekit.fields.collections.OptionField` ends each option where its
Length says (#3236). :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` no longer
refuses a fixed-size option whose Length is not that size, so
:class:`~pcapkit.protocols.misc.pcapng.schema.OptionAreaField` reads such an option on
and reports it, whether the Length runs past the fields, ends inside them, or pads to
them but not to the value they read (#3258). Each case:

* writes a PCAP-NG file, the option at every Length and followed by items whose octets
  may complete its fields, and extracts it with :func:`pcapkit.extract`, which warns once
  that the Length disagrees, keeps no area as captured and reads each item after it where
  it begins;
* rebuilds the block from its data and from its :obj:`dict`, octet for octet, through
  the ``__declared__`` octets the option keeps;
* reads the block as a construction would, which refuses the Length.

Every octet string is built here. :mod:`pcapkit` is imported inside each test, after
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

from tests._support import WARNED, reimport_once_per_class
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every PCAP-NG option whose layout fixes its Length.
__tier__ = 'LATEST'

#: The block type of each block :func:`capture` puts an area in, by name: the NRB holds
#: its records' area as well as its options'.
BLOCKS = {'shb': 0x0A0D0D0A, 'idb': 1, 'pb': 2, 'nrb': 4, 'records': 4, 'isb': 5, 'epb': 6, 'dsb': 10}

#: Every block holding an option area, which the generic options may sit in.
OPTION_BLOCKS = ('shb', 'idb', 'pb', 'nrb', 'isb', 'epb', 'dsb')

#: Every PCAP-NG option or record whose layout fixes its Length, or a minimum of it: the
#: blocks holding it, its codes, its size, and whether the size is a minimum, past which a
#: Length is no disagreement (draft-ietf-opsawg-pcapng-06 sections 3.5 and 4).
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
    'nrb_record_ipv4': (('records',), (1,), 4, True),
    'nrb_record_ipv6': (('records',), (2,), 16, True),
}

#: The code and octets of a well-formed item to follow the one swept, for each area: an
#: ``opt_comment`` of four octets, and a record of an unassigned type.
TRAILERS = {
    'options': (1, struct.pack('<HH', 1, 4) + b'note'),
    'records': (0x7FFF, struct.pack('<HH', 0x7FFF, 4) + b'data'),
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
        # An option code nobody registered is added to Option.registry as
        # UnknownOption when parsed, so a later register() of it warns.
        reimport_once_per_class(self, restore=True)

    def extract(self, kind: str, area: bytes) -> 'tuple[Any, Any, list[str]]':
        """Extract the file :func:`capture` builds: the block of ``kind``, its context, and what was reported."""
        import pcapkit

        with tempfile.TemporaryDirectory(prefix='pcapkit-3258-') as tmp:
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
        return found, context, messages

    def assertReadOn(self, kind: str, area: bytes) -> 'Any':  # pylint: disable=invalid-name
        """The file extracts, its ``kind`` block reads the first item of ``area`` on, and rebuilds so.

        Returns:
            The data of that first item.

        """
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.misc.pcapng.schema import PCAPNG as Schema_PCAPNG
        from pcapkit.utilities.contextvars import constructing
        from pcapkit.utilities.exceptions import ProtocolError

        found, context, messages = self.extract(kind, area)
        field = 'records' if kind == 'records' else 'options'
        self.assertIsNone(getattr(found, f'{field}_raw', None))
        self.assertFalse(any('option area of' in message for message in messages), messages)
        warned = [message for message in messages if message.startswith('warned: ') and WARNED in message]
        self.assertEqual(len(warned), 1, messages)
        self.assertTrue(warned[0].startswith(f'warned: Field {field} '), warned)

        octets = capture(kind, area)[kind]
        for data in (found, found.to_dict()):
            with reported():
                self.assertEqual(PCAPNG.from_data(data, num=1, sct=1, ctx=context).data.hex(), octets.hex())

        token = constructing.set('fields')
        try:
            with self.assertRaisesRegex(ProtocolError, WARNED):
                Schema_PCAPNG.unpack(octets, len(octets), {'byteorder': 'little'})
        finally:
            constructing.reset(token)
        return next(iter(getattr(found, field).values()))

    def test_if_tsresol_declaring_4(self) -> None:
        # Of length 1: the Length leaves a surplus after its fields, kept as the option declared it.
        option = self.assertReadOn('idb', item(9, 4) + bytes(4))
        self.assertEqual((option.length, option['__declared__']), (4, item(9, 4)))

    def test_if_speed_declaring_4(self) -> None:
        # Of length 8: the Length ends inside its fields, which read short.
        option = self.assertReadOn('idb', item(8, 4) + bytes(4))
        self.assertEqual((option.length, option['__declared__']), (4, item(8, 4)))

    def test_ns_dnsip4addr_declaring_3(self) -> None:
        # Of length 4 and no padding: both take 8 octets, so only the value disagrees.
        option = self.assertReadOn('nrb', item(3, 3) + bytes(4))
        self.assertEqual((str(option.ip), option['__declared__']), ('1.2.3.0', item(3, 3)))

    def test_every_fixed_length_at_every_length(self) -> None:
        # Every Length up to one past the size, a minimum's below it alone, followed by up to
        # three items whose octets may complete the fields it leaves out: each is read where
        # it begins, never into the option before it.
        for name, (kinds, codes, size, minimum) in FIXED_LENGTHS.items():
            lengths = [length for length in range(size if minimum else size + 2) if length != size]
            for kind in kinds:
                after, trailer = TRAILERS['records' if kind == 'records' else 'options']
                for code in codes:
                    for length in lengths:
                        for count in range(4):
                            with self.subTest(option=name, block=kind, code=code, length=length, after=count):
                                area = item(code, length) + trailer * count + bytes(4)
                                option = self.assertReadOn(kind, area)
                                self.assertEqual(option['__declared__'], item(code, length))
                                if code or not count:  # a code of 0 ends the list, the rest padding
                                    found = self.extract(kind, area)[0]
                                    listed = found.records if kind == 'records' else found.options
                                    self.assertEqual([int(key) for key, _ in listed.items(multi=True)][1:1 + count],
                                                     [after] * count)

    def test_a_record_short_of_its_address_checks_no_names(self) -> None:
        # ``nrb_record_ipv4`` declaring 3: the Length ends inside the address, so no name follows it.
        found, _, messages = self.extract('records', item(1, 3) + bytes(4))
        self.assertEqual(next(iter(found.records.values()))['__declared__'], item(1, 3))
        self.assertFalse(any('name resolution data' in message for message in messages), messages)

    def test_no_reader_checks_a_length(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        self.assertEqual(re.findall(r'\[(\w+)\] invalid length \(expected', inspect.getsource(PCAPNG)), [])

    def test_the_blocks_are_every_block_holding_an_area(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import BlockType, OptionAreaField

        held = {int(code) for code, schema in BlockType.registry.items()
                if any(isinstance(field, OptionAreaField) for field in schema.__fields__.values())}
        self.assertEqual(held, set(BLOCKS.values()))
        self.assertEqual({BLOCKS[kind] for kind in OPTION_BLOCKS}, held)

    def test_a_well_formed_area_parses(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        area = item(9, 1) + bytes(4)
        found, context, messages = self.extract('idb', area)
        self.assertIsNone(getattr(found, 'options_raw', None))
        self.assertFalse(any(WARNED in message for message in messages), messages)
        self.assertEqual([option.resolution for option in found.options.values() if option.length == 1], [10])
        self.assertNotIn('__declared__', next(iter(found.options.values())))
        with reported():
            rebuilt = PCAPNG.from_data(found, num=1, sct=1, ctx=context).data
        self.assertEqual(rebuilt.hex(), capture('idb', area)['idb'].hex())

    def test_a_structural_length_keeps_the_area(self) -> None:
        # ``if_speed`` declaring 16, more than the area holds: nothing past it can be read.
        area = item(8, 16)[:8] + bytes(4)
        found, _, messages = self.extract('idb', area)
        self.assertEqual(found.options_raw.hex(), area.hex())
        self.assertTrue(any(message.endswith(f'; option area of {len(area)} octet(s) kept as captured')
                            for message in messages), messages)


if __name__ == '__main__':
    unittest.main()
