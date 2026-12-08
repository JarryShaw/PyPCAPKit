# -*- coding: utf-8 -*-
"""GitHub issue #3434: a ListField subclass ends its list before its octets through ``_reads_on``.

:class:`~pcapkit.corekit.fields.collections.ListField` reads items to the end of its
octets unless ``_reads_on`` says otherwise, and leaves the octets past the items it read
in the field's buffer, as the records of an MLDv2 Report leave its Additional Data. Each
test imports :mod:`pcapkit` itself, after :func:`~tests._support.reimport_once_per_class`.

"""

import unittest

from tests._support import reimport_once_per_class

#: Test tier (#1958): hand-picked cases of one field type.
__tier__ = 'ALL'


class ReadsOnTests(unittest.TestCase):
    """A list reads to its end by default, and a subclass ends it early."""

    def setUp(self) -> None:
        reimport_once_per_class(self)
        from pcapkit.corekit.fields.collections import ListField
        from pcapkit.corekit.fields.misc import SchemaField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
        from pcapkit.protocols.schema import Schema, schema_final

        class Two(ListField):
            """A list of at most two items."""

            def _reads_on(self, items, left, packet):  # type: ignore[no-untyped-def]
                return len(items) < 2

        @schema_final
        class Item(Schema):
            value = UInt16Field()

        @schema_final
        class Holder(Schema):
            items = Two(length=lambda pkt: pkt['__length__'], item_type=SchemaField(schema=Item))

        self.ListField, self.Two, self.UInt8Field, self.Holder = ListField, Two, UInt8Field, Holder

    def test_a_list_reads_to_its_end_by_default(self) -> None:
        field = self.ListField(length=3, item_type=self.UInt8Field())
        self.assertTrue(field._reads_on([], 3, {}))
        self.assertEqual(field.unpack(b'\x01\x02\x03', {}), [1, 2, 3])

    def test_a_subclass_ends_it_and_leaves_the_rest(self) -> None:
        field = self.Two(length=3, item_type=self.UInt8Field())
        self.assertEqual(field.unpack(b'\x01\x02\x03', {}), [1, 2])
        holder = self.Holder.unpack(b'\x00\x01\x00\x02\x00\x03')
        self.assertEqual([item.value for item in holder.items], [1, 2])
        # the octets past the items read stay in the buffer, for the schema to reclaim
        self.assertEqual(holder.__buffer__['items'].hex(), '000100020003')


if __name__ == '__main__':
    unittest.main()
