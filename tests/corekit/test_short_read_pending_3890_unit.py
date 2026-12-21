# -*- coding: utf-8 -*-
"""GitHub issue #3890: a capture cut told by a pending record, and the fields past it by its ``past``.

``carry_cut`` leaves a pending record in a packet, holding the record the packet
held before, which ``cut_pending`` tells and ``cut_at`` reads through, so only a
landed cut counts. ``Schema.unpack`` reads a capture cut from it, and sets the
``past`` of the record for the fields past that cut, clearing it once done; a
``SchemaField`` whose own packet holds one carries it onto the context.

"""

import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Type

    from pcapkit.protocols.schema import Schema

#: Test tier (#1958): no capture, every interpreter.
__tier__ = 'ALL'


def outer(seen: 'list[Any]') -> 'Type[Schema]':
    """A schema the data ends inside, then a nested one told its data ends with the capture."""
    from pcapkit.corekit.fields.misc import SchemaField
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.corekit.schema.short_read import carry_cut, cut_at
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Inner(Schema):
        head: bytes = BytesField(length=2)
        body: bytes = BytesField(length=lambda pkt: seen.append(cut_at(pkt['__packet__'])) or 4)

    @schema_final
    class Outer(Schema):
        kind: int = UInt8Field()
        cut: bytes = BytesField(length=4)
        inner: 'Inner' = SchemaField(length=6, schema=Inner, packet=carry_cut({}))

    return Outer


def watched(seen: 'list[Any]', fail: 'bool' = False) -> 'Type[Schema]':
    """A schema the data ends inside a nested one of, each field noting the record's ``past``.

    With ``fail``, the last field, past the cut, raises once it has noted it.

    """
    from pcapkit.corekit.fields.misc import SchemaField
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.corekit.schema.short_read import cut_at
    from pcapkit.protocols.schema import Schema, schema_final

    def note(name: 'str', pkt: 'dict[str, Any]', length: 'int') -> 'int':
        record = cut_at(pkt)
        seen.append((name, None if record is None else record.past))
        if fail and name == 'tail':
            raise LookupError(name)
        return length

    @schema_final
    class Part(Schema):
        head: bytes = BytesField(length=lambda pkt: note('part', pkt['__packet__'], 2))

    @schema_final
    class Whole(Schema):
        lead: bytes = BytesField(length=lambda pkt: note('lead', pkt, 1))
        part: 'Part' = SchemaField(length=4, schema=Part)
        tail: bytes = BytesField(length=lambda pkt: note('tail', pkt, 0))

    return Whole


class PendingRecordTests(unittest.TestCase):
    """The pending record ``carry_cut`` leaves."""

    def test_a_marked_packet_is_pending_until_its_parse_starts(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_pending

        packet = {}  # type: dict[str, Any]
        self.assertFalse(cut_pending(packet))
        self.assertIs(carry_cut(packet), packet)
        self.assertTrue(cut_pending(packet))
        outer([]).unpack(b'\x01\x02', 11, packet)
        self.assertFalse(cut_pending(packet))

    def test_the_record_held_before_reads_through_it(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, carry_cut, cut_at

        self.assertIsNone(cut_at(carry_cut({})))
        record = Cut('data', 1, 'capture')
        packet = carry_cut(carry_cut({'__short_read__': record}))
        self.assertIs(cut_at(packet), record)


class CaptureCutTests(unittest.TestCase):
    """``Schema.unpack`` given a pending record."""

    def unpack(self, packet: 'dict[str, Any]') -> 'tuple[Schema, list[Any], list[Any]]':
        seen = []  # type: list[Any]
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            schema = outer(seen).unpack(b'\x01\x02', 11, packet)
        return schema, seen, [str(item.message) for item in caught]

    def test_the_cut_is_of_the_capture(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        schema, _, caught = self.unpack(carry_cut({}))
        self.assertEqual((cut_at(schema), cut_at(schema).cause), (('cut', 1), 'capture'))
        self.assertEqual(caught, [])

    def test_a_nested_schema_is_told_through_its_own_packet(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        schema, _, caught = self.unpack(carry_cut({}))
        self.assertEqual((cut_at(schema.inner), cut_at(schema.inner).cause), (('head', 0), 'capture'))
        self.assertEqual(caught, [])

    def test_the_enclosing_record_reads_through_the_merge(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        schema, seen, _ = self.unpack(carry_cut({}))
        self.assertEqual(seen, [cut_at(schema)])
        self.assertIs(seen[0], cut_at(schema))

    def test_past_is_cleared_once_done(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        schema, _, _ = self.unpack(carry_cut({}))
        self.assertFalse(cut_at(schema).past)
        self.assertFalse(cut_at(schema.inner).past)

    def test_past_is_set_for_the_fields_past_the_cut(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut

        # The record lands as the nested schema is read, so its fields see it not yet past.
        seen = []  # type: list[Any]
        watched(seen).unpack(b'\x01\x02', 6, carry_cut({}))
        self.assertEqual(seen, [('lead', None), ('part', False), ('tail', True)])

    def test_past_is_cleared_on_a_raise(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        seen = []  # type: list[Any]
        packet = carry_cut({})
        with self.assertRaisesRegex(LookupError, '^tail$'):
            watched(seen, fail=True).unpack(b'\x01\x02', 6, packet)
        self.assertEqual(seen, [('lead', None), ('part', False), ('tail', True)])
        self.assertEqual((cut_at(packet), cut_at(packet).past), (('part', 1), False))

    def test_an_unmarked_packet_reads_a_declared_cut(self) -> None:
        from pcapkit.corekit.schema.short_read import cut_at

        schema, seen, _ = self.unpack({})
        self.assertEqual((cut_at(schema).cause, cut_at(schema.inner).cause), ('declared', 'capture'))
        self.assertIs(seen[0], cut_at(schema))


if __name__ == '__main__':
    unittest.main()
