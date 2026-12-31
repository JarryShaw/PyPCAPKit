# -*- coding: utf-8 -*-
"""A field wrapped in nested :class:`~pcapkit.corekit.fields.misc.ConditionalField` instances parses as it packs.

Where the outer condition holds and an inner one fails, :meth:`Schema.pack
<pcapkit.protocols.schema.Schema.pack>` wrote no octets, but
:meth:`~pcapkit.protocols.schema.Schema.unpack` read the wrapped field's width and
stored ``NO_VALUE`` (#4400). ``Schema.unpack``, ``Schema.pack``,
``Schema._frame_end_field``, ``OptionField._fields_sized`` and SSL's
``_make_ext_values`` tested only the outer condition and unwrapped one level, and
IPv4's ``quick_start_option_length``, which tests none, unwrapped one level too;
each now goes through every one.

Every case builds its own octets in memory and reads no capture.

"""

import io
import unittest
import warnings

from pcapkit.corekit.fields.collections import ListField, OptionField
from pcapkit.corekit.fields.misc import ConditionalField, SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import UInt8Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.schema.short_read import Cut
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.application.tls.protocol import TLS
from pcapkit.protocols.internet.ipv4.schema import QSOption, quick_start_option_length
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.exceptions import FieldValueError, StructError

#: Test tier (#1958): pure-Python schema behaviour, alike on every interpreter.
__tier__ = 'LATEST'


@schema_final
class Nested(Schema):
    """``deep`` is held unless ``kind`` is 3 (outer condition) or 2 (inner condition)."""

    kind: 'int' = UInt8Field()
    deep: 'int' = ConditionalField(ConditionalField(UInt8Field(), lambda pkt: pkt['kind'] != 2),
                                   lambda pkt: pkt['kind'] != 3)


@schema_final
class Doubly(Schema):
    """``deep`` is held unless ``kind`` is 3, 2 or 1, from the outermost condition in."""

    kind: 'int' = UInt8Field()
    deep: 'int' = ConditionalField(
        ConditionalField(ConditionalField(UInt8Field(), lambda pkt: pkt['kind'] != 1), lambda pkt: pkt['kind'] != 2),
        lambda pkt: pkt['kind'] != 3)
    tail: 'int' = UInt8Field()


@schema_final
class Trailing(Schema):
    """``body`` runs to the end of the frame, before a ``tail`` held as in :class:`Nested`."""

    kind: 'int' = UInt8Field()
    body: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'] - (pkt['kind'] > 3))
    tail: 'int' = ConditionalField(ConditionalField(UInt8Field(), lambda pkt: pkt['kind'] != 2),
                                   lambda pkt: pkt['kind'] != 3)


@schema_final
class Inner(Schema):
    """A schema one octet long, given three."""

    value: 'int' = UInt8Field()


@schema_final
class Wrapped(Schema):
    """``inner`` is held as ``deep`` is in :class:`Nested`, over three octets."""

    kind: 'int' = UInt8Field()
    inner: 'Inner' = ConditionalField(
        ConditionalField(SchemaField(length=3, schema=Inner), lambda pkt: pkt['kind'] != 2),
        lambda pkt: pkt['kind'] != 3)


@schema_final
class Listed(Schema):
    """``items`` runs to the end of the frame, a list held as ``deep`` is in :class:`Nested`."""

    kind: 'int' = UInt8Field()
    items: 'list[int]' = ConditionalField(
        ConditionalField(ListField(length=lambda pkt: pkt['__length__'], item_type=UInt8Field()),
                         lambda pkt: pkt['kind'] != 2),
        lambda pkt: pkt['kind'] != 3)


@schema_final
class NestedTTL(QSOption):
    """A Quick-Start suboption whose ``ttl``, one octet, is under two conditions."""

    ttl: 'int' = ConditionalField(ConditionalField(UInt8Field(), lambda pkt: True), lambda pkt: True)


@schema_final
class NestedSized(QSOption):
    """A Quick-Start suboption whose ``data``, sized by a length callback, is under two conditions."""

    data: 'bytes' = ConditionalField(
        ConditionalField(BytesField(length=lambda pkt: pkt['length'] - 3), lambda pkt: True),
        lambda pkt: True)


@schema_final
class NestedSwitch(QSOption):
    """A Quick-Start suboption whose ``data``, a selection, is under two conditions."""

    data: 'int' = ConditionalField(
        ConditionalField(SwitchField(selector=lambda pkt: UInt8Field()), lambda pkt: True),
        lambda pkt: True)


def parse(schema: 'type[Schema]', data: 'bytes') -> 'tuple[Schema, int, list[str]]':
    """Unpack ``data`` as ``schema``; return it, the octets consumed and the warnings raised."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        stream = io.BytesIO(data)
        parsed = schema.unpack(stream, len(data))
    return parsed, stream.tell(), [f'{item.category.__name__}: {item.message}' for item in caught]


class NestedConditionTests(unittest.TestCase):
    """The inner condition failing at and before the end of the data, and the outer one failing."""

    def test_pack_writes_no_octets_for_the_inner_condition(self) -> 'None':
        self.assertEqual(bytes(Nested(kind=2, deep=5)), b'\x02')

    def test_inner_condition_failing_at_the_end_of_the_data(self) -> 'None':
        parsed, consumed, caught = parse(Nested, b'\x02')
        self.assertIsNone(parsed['deep'])
        self.assertEqual(consumed, 1)
        self.assertEqual(parsed.__buffer__['deep'], b'')
        self.assertEqual(caught, [])

    def test_inner_condition_failing_before_the_end_of_the_data(self) -> 'None':
        parsed, consumed, caught = parse(Nested, b'\x02\xaa')
        self.assertIsNone(parsed['deep'])
        self.assertEqual(consumed, 1)
        self.assertEqual(parsed.__buffer__['deep'], b'')
        self.assertEqual(caught, [])

    def test_outer_condition_failing(self) -> 'None':
        parsed, consumed, caught = parse(Nested, b'\x03\xaa')
        self.assertIsNone(parsed['deep'])
        self.assertEqual(consumed, 1)
        self.assertEqual(caught, [])

    def test_both_conditions_holding(self) -> 'None':
        parsed, consumed, caught = parse(Nested, b'\x04\x05')
        self.assertEqual(parsed['deep'], 5)
        self.assertEqual(consumed, 2)
        self.assertEqual(caught, [])
        self.assertEqual(bytes(parsed), b'\x04\x05')


class DoublyNestedConditionTests(unittest.TestCase):
    """Three conditions deep, each failing in turn, with a field after them."""

    def test_each_condition_failing(self) -> 'None':
        for kind in (1, 2, 3):
            with self.subTest(kind=kind):
                packet = {}  # type: dict[str, object]
                data = bytes(Doubly(kind=kind, deep=5, tail=9))
                self.assertEqual(data, bytes((kind, 9)))
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    parsed = Doubly.unpack(data, len(data), packet)
                self.assertIsNone(parsed['deep'])
                self.assertEqual(parsed['tail'], 9)
                self.assertIs(packet['deep'], NO_VALUE)
                self.assertEqual(bytes(parsed), data)
                self.assertEqual([str(item.message) for item in caught], [])

    def test_every_condition_holding(self) -> 'None':
        parsed, consumed, caught = parse(Doubly, b'\x04\x05\x09')
        self.assertEqual((parsed['deep'], parsed['tail']), (5, 9))
        self.assertEqual(consumed, 3)
        self.assertEqual(caught, [])


class InnermostFieldTests(unittest.TestCase):
    """Where every condition holds, the field innermost is read and packed, as it is under one condition."""

    def test_pack_fills_the_nested_schema_to_its_width(self) -> 'None':
        self.assertEqual(bytes(Wrapped(kind=4, inner=Inner(value=5))), b'\x04\x05\x00\x00')

    def test_unread_octets_of_the_nested_schema_round_trip(self) -> 'None':
        parsed, consumed, caught = parse(Wrapped, b'\x04\x05\xaa\xbb')
        self.assertEqual((parsed['inner']['value'], consumed, caught), (5, 4, []))
        self.assertEqual(bytes(Wrapped(kind=4, inner=parsed['inner'])), b'\x04\x05\xaa\xbb')


class WalkerTests(unittest.TestCase):
    """The frame-end field and an option's field widths skip a field an inner condition leaves absent."""

    def test_frame_end_field_passes_over_it(self) -> 'None':
        for kind, data, expected in ((2, b'\x02\xaa', 'body'), (3, b'\x03\xaa', 'body'), (4, b'\x04\xaa\x09', None)):
            with self.subTest(kind=kind):
                parsed = Trailing.unpack(data, len(data))
                self.assertEqual(bytes(parsed), data)
                self.assertEqual(parsed._frame_end_field(), expected)

    def test_frame_end_field_is_never_a_list_wrapped(self) -> 'None':
        parsed, consumed, caught = parse(Listed, b'\x04\x05\x06')
        self.assertEqual((parsed['items'], consumed, caught), ([5, 6], 3, []))
        self.assertIsNone(parsed._frame_end_field())

    def test_fields_sized_counts_none_of_it(self) -> 'None':
        for kind, zeros in ((2, 2), (4, 3)):
            with self.subTest(kind=kind):
                packet = {'kind': kind, '__short_read__': Cut('tail', 0, 'capture')}
                self.assertEqual(OptionField._fields_sized(Doubly, packet, zeros), zeros)


class MadeExtensionValueTests(unittest.TestCase):
    """SSL's ``_make_ext_values`` checks a number field two conditions hold, and passes over one they do not."""

    def setUp(self) -> 'None':
        self.proto = TLS()

    def test_a_held_number_out_of_range_is_refused(self) -> 'None':
        with self.assertRaisesRegex(StructError, r'^TLS: pack failed$'):
            self.proto._make_ext_values(Nested(kind=4, deep=0x100))  # pylint: disable=protected-access

    def test_a_held_number_is_stored_as_the_int_it_packs(self) -> 'None':
        made = Nested(kind=4, deep=True)
        self.proto._make_ext_values(made)  # pylint: disable=protected-access
        self.assertIs(type(made.__dict__['deep']), int)

    def test_an_absent_number_is_passed_over(self) -> 'None':
        for kind in (2, 3):
            with self.subTest(kind=kind):
                made = Nested(kind=kind, deep=0x100)
                self.proto._make_ext_values(made)  # pylint: disable=protected-access
                self.assertEqual(made.__dict__['deep'], 0x100)


class QuickStartLengthTests(unittest.TestCase):
    """IPv4's ``quick_start_option_length`` checks a field under two conditions as its innermost field."""

    def test_a_fixed_width_field_is_counted(self) -> 'None':
        self.assertEqual(quick_start_option_length(NestedTTL), 4)

    def test_a_variable_width_field_is_refused(self) -> 'None':
        for schema in (NestedSized, NestedSwitch):
            with self.subTest(schema=schema.__name__):
                with self.assertRaisesRegex(FieldValueError, r"'data' is not of a fixed width$"):
                    quick_start_option_length(schema)


if __name__ == '__main__':
    unittest.main()
