# -*- coding: utf-8 -*-
"""An option list refuses octets in place of its options.

GitHub issue #4256. :class:`~pcapkit.corekit.fields.collections.ListField`'s
value carries the :obj:`bytes` an untyped list packs and unpacks, which
:class:`~pcapkit.corekit.fields.collections.OptionField` inherits. Its
:meth:`unpack <pcapkit.corekit.fields.collections.OptionField.unpack>` reads a
list of options alone, so its :meth:`pack
<pcapkit.corekit.fields.collections.OptionField.pack>` refuses a bytes-like
value with :exc:`~pcapkit.utilities.exceptions.FieldValueError`, where it wrote
it as its octets. A list of schema items, as :meth:`ListField.unpack
<pcapkit.corekit.fields.collections.ListField.unpack>` tells them, refuses one
too, where its items' ``pack`` raised :exc:`AttributeError` on each octet. An
untyped list still packs back the octets it unpacks, as
:file:`tests/corekit/test_listfield_untyped_pack_1489_unit.py` pins, and a list
of numbers still packs octets item by item.
"""

import array
import unittest

from pcapkit.corekit.fields.collections import ListField, OptionField
from pcapkit.corekit.fields.misc import SchemaField
from pcapkit.corekit.fields.numbers import UInt8Field
from pcapkit.protocols.internet.icmpv6.schema import MLDv2Report
from pcapkit.protocols.internet.igmpv3.schema import Report
from pcapkit.protocols.internet.ipv4.schema import IPv4, NOPOption, Option
from pcapkit.utilities.exceptions import FieldValueError

#: An IPv4 option area of one word: two NOPs, then EOOL and its padding.
AREA = b'\x01\x01\x00\x00'

#: Bytes-like spellings of :data:`AREA`.
OCTETS = (AREA, bytearray(AREA), memoryview(AREA), array.array('B', AREA), b'')

#: IPv4 packet data with the option area of :data:`AREA`.
PACKET = {'vihl': {'ihl': 6}}


def fields() -> 'dict[str, OptionField]':
    """IPv4's option list, which reads by Length, and the same list without it."""
    framed = IPv4.__fields__['options']
    bare = OptionField(length=lambda pkt: pkt['vihl']['ihl'] * 4 - 20, base_schema=Option,
                       type_name='type', registry=Option.registry, eool=framed.eool)
    bare.name = 'options'
    return {'option_length': framed, 'bare': bare}


class OptionFieldOctetsTests(unittest.TestCase):
    """:meth:`OptionField.pack` takes a list of options, never octets."""

    def test_octets_are_refused(self) -> None:
        for kind, field in fields().items():
            for value in OCTETS:
                with self.subTest(field=kind, value=value):
                    with self.assertRaisesRegex(FieldValueError, 'options has invalid value: octets'):
                        field(PACKET).pack(value, PACKET)

    def test_options_still_pack(self) -> None:
        for kind, field in fields().items():
            with self.subTest(field=kind):
                live = field(PACKET)
                self.assertEqual(live.pack(None, PACKET), b'')
                self.assertEqual(live.pack([], PACKET), b'')
                self.assertEqual(live.pack((NOPOption(type=1),), PACKET), b'\x01')

    def test_parse_rebuild_is_byte_exact(self) -> None:
        for kind, field in fields().items():
            with self.subTest(field=kind):
                live = field(PACKET)
                options = live.unpack(AREA, dict(PACKET))
                self.assertEqual([option.type for option in options], [1, 1, 0])
                # The octet past EOOL is the header's padding, which the schema's PaddingField packs.
                self.assertEqual(live.pack(options, PACKET) + bytes(live.option_padding), AREA)


def schema_lists() -> 'dict[str, ListField]':
    """Lists of schema items: MLDv2's and IGMPv3's records, and a plain list of NOPs."""
    plain = ListField(length=lambda pkt: pkt['__length__'], item_type=SchemaField(schema=NOPOption))
    plain.name = 'nops'
    return {'MLDv2RecordField': MLDv2Report.__fields__['records'],
            'GroupRecordField': Report.__fields__['records'], 'plain': plain}


class SchemaListOctetsTests(unittest.TestCase):
    """:meth:`ListField.pack` of schema items takes a list of them, never octets."""

    def test_octets_are_refused(self) -> None:
        for kind, field in schema_lists().items():
            for value in OCTETS:
                with self.subTest(field=kind, value=value):
                    with self.assertRaisesRegex(FieldValueError, 'has invalid value: octets, not a list of schemas'):
                        field.pack(value, {})

    def test_schema_items_still_pack(self) -> None:
        field = schema_lists()['plain']
        self.assertEqual(field.pack([NOPOption(type=1), NOPOption(type=1)], {}), b'\x01\x01')
        self.assertEqual(field.pack((), {}), b'')
        live = field({'__length__': 2})
        self.assertEqual(live.pack(live.unpack(b'\x01\x01', {}), {}), b'\x01\x01')

    def test_number_items_still_pack_octets(self) -> None:
        field = ListField(length=3, item_type=UInt8Field())
        field.name = 'codes'
        for value in (b'\x01\x02\x03', bytearray(b'\x01\x02\x03'), [1, 2, 3]):
            with self.subTest(value=value):
                self.assertEqual(field({}).pack(value, {}), b'\x01\x02\x03')


if __name__ == '__main__':
    unittest.main()
