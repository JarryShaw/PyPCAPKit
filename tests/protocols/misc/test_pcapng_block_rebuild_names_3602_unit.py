# -*- coding: utf-8 -*-
"""GitHub issue #3602: a PCAP-NG block rebuilt from its data model's fields keeps the ones its maker names differently.

A block maker takes its payload as ``packet_data``, a journal's entries as ``entries``
and a timestamp as ``timestamp``, where the data model holds ``packet``, ``data`` or
``entry_raw``, and the exact ``timestamp_epoch`` beside the
:class:`~datetime.datetime` it derives from it. So an Enhanced Packet Block, a Packet
Block, a Simple Packet Block or a :manpage:`systemd(1)` Journal Export Block rebuilt
from the model's fields, or from its ``to_dict()``, lost its payload or entries, and an
EPB, PB or Interface Statistics Block its timestamp below the microsecond. Each case
builds a block under the maker's own keywords, and requires:

* a rebuild from the parsed block's fields, and one from its ``to_dict()``, to give
  the octets built;
* the values under the data model's names alone to build the same octets;
* a value given under both names to be refused with
  :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`, unless the model's name is
  the exact value the other is derived from, which wins.

Every case builds its own blocks in memory and reads no capture.

:mod:`pcapkit` is imported inside each test.

"""

import unittest
import warnings
from decimal import Decimal
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked build -> parse -> rebuild round trips.
__tier__ = 'ALL'

#: A timestamp below the microsecond, which an interface of ``if_tsresol`` 9 keeps.
STAMP = Decimal('1700000000.123456789')


def _cases() -> 'list[tuple[str, dict[str, Any], dict[str, Any]]]':
    """Each block type, its fields under the maker's keywords, and under the data model's names."""
    from pcapkit.corekit.multidict import OrderedMultiDict

    entry = OrderedMultiDict([('MESSAGE', 'a'), ('MESSAGE', 'b'), ('_BINARY', b'\x00\x01')])
    return [
        ('Enhanced_Packet_Block', {'timestamp': STAMP, 'packet_data': b'abcde'},
         {'timestamp_epoch': STAMP, 'packet': b'abcde'}),
        ('Packet_Block', {'timestamp': STAMP, 'packet_data': b'abcde'},
         {'timestamp_epoch': STAMP, 'packet': b'abcde'}),
        ('Simple_Packet_Block', {'packet_data': b'abcde'}, {'packet': b'abcde'}),
        ('Interface_Statistics_Block', {'timestamp': STAMP}, {'timestamp_epoch': STAMP}),
        ('systemd_Journal_Export_Block', {'entries': [entry]}, {'data': (entry,)}),
        ('systemd_Journal_Export_Block', {'entries': b'no entry'}, {'data': (), 'entry_raw': b'no entry'}),
    ]


class PCAPNGBlockRebuildNamesTests(unittest.TestCase):
    """A PCAP-NG block rebuilt from its data model's fields keeps those its maker names differently (#3602)."""

    def setUp(self) -> None:
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.foundation.engines.pcapng import Context
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        header = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
        self.context = Context(header.info)
        interface = PCAPNG.from_fields(num=1, sct=1, ctx=self.context, type=BlockType.Interface_Description_Block,
                                       block={'linktype': 1, 'snaplen': 0x40000,
                                              'options': [(OptionType.if_tsresol, {'resolution': 10 ** 9})]})
        self.context.interfaces.append(interface.info)

    def build(self, name: 'str', block: 'Any') -> 'bytes':
        """The octets of a block of type ``name``, built from ``block``."""
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        with warnings.catch_warnings():
            # the Packet Block's maker warns that the block is obsolete
            warnings.simplefilter('ignore')
            return PCAPNG.from_fields(num=2, sct=1, ctx=self.context, type=BlockType[name], block=block).data

    def parse(self, octets: 'bytes') -> 'Any':
        """The data model of the block in ``octets``."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            return PCAPNG(octets, len(octets), num=2, sct=1, ctx=self.context).info

    def test_a_rebuild_from_the_fields_or_the_dict_gives_the_octets_built(self) -> None:
        """A rebuild from the parsed block's fields, or from its ``to_dict()``, gives the octets built."""
        for name, keyword, _ in _cases():
            with self.subTest(name, keyword=sorted(keyword)):
                octets = self.build(name, keyword)
                info = self.parse(octets)
                self.assertEqual(self.build(name, dict(info)).hex(), octets.hex(), 'from the fields')
                self.assertEqual(self.build(name, info.to_dict()).hex(), octets.hex(), 'from to_dict()')

    def test_the_model_names_build_the_same_octets(self) -> None:
        """The values under the data model's names alone build what the maker's keywords do."""
        for name, keyword, model in _cases():
            with self.subTest(name, model=sorted(model)):
                self.assertEqual(self.build(name, model).hex(), self.build(name, keyword).hex())

    def test_a_value_under_both_names_is_refused(self) -> None:
        """The payload or the entries given under both names are refused, as given twice."""
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for name, block in (('Enhanced_Packet_Block', {'packet': b'ab', 'packet_data': b'ab'}),
                            ('Packet_Block', {'packet': b'ab', 'packet_data': b'ab'}),
                            ('Simple_Packet_Block', {'packet': b'ab', 'packet_data': b'ab'}),
                            ('systemd_Journal_Export_Block', {'data': (), 'entries': b'ab'})):
            with self.subTest(name, block=sorted(block)):
                with self.assertRaisesRegex(UnexpectedKeyword, 'two names of one argument'):
                    self.build(name, block)

    def test_the_exact_value_wins_over_the_one_derived_from_it(self) -> None:
        """The exact ``timestamp_epoch`` wins over its ``datetime``, and ``entry_raw`` over the empty ``data``."""
        for name in ('Enhanced_Packet_Block', 'Packet_Block', 'Interface_Statistics_Block'):
            with self.subTest(name):
                derived = self.parse(self.build(name, {'timestamp': STAMP})).timestamp
                self.assertEqual(self.build(name, {'timestamp': derived, 'timestamp_epoch': STAMP}).hex(),
                                 self.build(name, {'timestamp': STAMP}).hex())
        self.assertEqual(self.build('systemd_Journal_Export_Block', {'entries': [], 'entry_raw': b'no entry'}).hex(),
                         self.build('systemd_Journal_Export_Block', {'entries': b'no entry'}).hex())


if __name__ == '__main__':
    unittest.main()
