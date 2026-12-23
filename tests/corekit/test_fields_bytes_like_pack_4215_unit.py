# -*- coding: utf-8 -*-
"""A field given its octets as any bytes-like value packs those octets.

GitHub issue #4215. :meth:`PaddingField.pack
<pcapkit.corekit.fields.strings.PaddingField.pack>` packed a bytes-like value
other than :obj:`bytes` or :obj:`bytearray`, such as a :obj:`memoryview`, as
zeros, and :class:`~pcapkit.corekit.fields.misc.PayloadField`,
:class:`~pcapkit.corekit.fields.misc.SchemaField` and an untyped
:class:`~pcapkit.corekit.fields.collections.ListField` refused one other than
:obj:`bytes`. Each reads it through
:func:`~pcapkit.corekit.schema.octets.as_octets`, which takes a value of a
format wider than an octet by the octets of its memory, and never hands
:obj:`bytes` a non-buffer value such as an :obj:`int`, which it would read as
that many zero octets.
"""

import array
import unittest

from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.misc import PayloadField, SchemaField
from pcapkit.corekit.fields.numbers import UInt8Field
from pcapkit.corekit.fields.strings import PaddingField
from pcapkit.corekit.schema.octets import as_octets
from pcapkit.protocols.internet.mh.schema import PadOption

OCTETS = b'\x01\x02\x03'

#: Bytes-like spellings of :data:`OCTETS`.
BYTES_LIKE = (
    bytearray(OCTETS),
    memoryview(OCTETS),
    memoryview(bytearray(OCTETS)),
    array.array('B', OCTETS),
    memoryview(b'\x01\xff\x02\xff\x03')[::2],
)

#: Values that are not bytes-like, which a field never reads as octets.
NOT_BYTES_LIKE = (3, 0, None, 'abc', [1, 2, 3], object())


def named(field, name='field'):  # type: ignore[no-untyped-def]
    """Name ``field`` by hand, as a schema would."""
    field.name = name
    return field


class AsOctetsTests(unittest.TestCase):
    """:func:`as_octets` reads a bytes-like value's octets and nothing else."""

    def test_bytes_is_returned_as_is(self) -> None:
        self.assertIs(as_octets(OCTETS), OCTETS)

    def test_bytes_like_gives_its_octets(self) -> None:
        for value in BYTES_LIKE:
            with self.subTest(value=value):
                octets = as_octets(value)
                self.assertIs(type(octets), bytes)
                self.assertEqual(octets, OCTETS)

    def test_wide_format_gives_the_octets_of_its_memory(self) -> None:
        # Native byte order, as ``bytes()`` of the array or of a view of it reads it, not one
        # octet per item.
        wide = array.array('H', [0x0102, 0x0300])
        self.assertEqual(as_octets(wide), wide.tobytes())
        self.assertEqual(as_octets(memoryview(wide)), bytes(memoryview(wide)))
        self.assertEqual(len(as_octets(wide) or b''), 4)

    def test_not_bytes_like_is_none(self) -> None:
        for value in NOT_BYTES_LIKE:
            with self.subTest(value=value):
                self.assertIsNone(as_octets(value))

    def test_released_memoryview_is_none(self) -> None:
        # ``memoryview()`` of a released view raises ValueError, not TypeError.
        view = memoryview(OCTETS)
        view.release()
        self.assertIsNone(as_octets(view))


class PaddingFieldTests(unittest.TestCase):
    """:class:`PaddingField` packs any bytes-like value's octets."""

    def test_bytes_like_packs_its_octets(self) -> None:
        field = named(PaddingField(length=3))
        for value in (OCTETS,) + BYTES_LIKE:
            with self.subTest(value=value):
                self.assertEqual(field.pack(value, {}), OCTETS)

    def test_width_is_counted_in_octets(self) -> None:
        wide = array.array('H', [0x0102, 0x0300, 0x0405])
        self.assertEqual(named(PaddingField(length=3)).pack(wide, {}), wide.tobytes()[:3])
        self.assertEqual(named(PaddingField(length=8)).pack(memoryview(OCTETS), {}),
                         OCTETS + bytes(5))

    def test_not_bytes_like_packs_as_zeros(self) -> None:
        field = named(PaddingField(length=3))
        for value in NOT_BYTES_LIKE + (b'', bytearray(), memoryview(b'')):
            with self.subTest(value=value):
                self.assertEqual(field.pack(value, {}), bytes(3))

    def test_parse_rebuild_is_byte_exact(self) -> None:
        field = named(PaddingField(length=3))
        self.assertEqual(field.pack(field.unpack(OCTETS, {}), {}), OCTETS)

    def test_mh_padn_from_a_memoryview(self) -> None:
        # The report's case: a PadN of three non-zero octets (RFC 6275, section 6.2.2).
        for data in (memoryview(OCTETS), bytearray(OCTETS), OCTETS):
            with self.subTest(data=type(data).__name__):
                built = PadOption(type=1, length=3, data=data).pack()
                self.assertEqual(built.hex(), '0103010203')
                self.assertEqual(PadOption.unpack(built).pack(), built)


class PayloadFieldTests(unittest.TestCase):
    """:class:`PayloadField` packs any bytes-like value's octets."""

    def test_bytes_like_packs_its_octets(self) -> None:
        field = named(PayloadField())
        for value in BYTES_LIKE:
            with self.subTest(value=value):
                self.assertEqual(field.pack(value, {}), OCTETS)

    def test_bytes_like_default_packs_its_octets(self) -> None:
        self.assertEqual(named(PayloadField(default=memoryview(OCTETS))).pack(None, {}), OCTETS)

    def test_parse_rebuild_is_byte_exact(self) -> None:
        field = named(PayloadField(length=3))({})
        self.assertEqual(field.pack(field.unpack(OCTETS, {}), {}), OCTETS)


class SchemaFieldTests(unittest.TestCase):
    """:class:`SchemaField` packs any bytes-like value's octets."""

    RAW = b'\x01\x03' + OCTETS

    def test_bytes_like_packs_its_octets(self) -> None:
        field = named(SchemaField(schema=PadOption))
        for value in (bytearray(self.RAW), memoryview(self.RAW)):
            with self.subTest(value=type(value).__name__):
                self.assertEqual(field.pack(value, {}), self.RAW)

    def test_bytes_like_default_is_read_as_the_schema(self) -> None:
        for default in (self.RAW, bytearray(self.RAW), memoryview(self.RAW)):
            with self.subTest(default=type(default).__name__):
                field = named(SchemaField(schema=PadOption, default=default))
                self.assertIsInstance(field._default, PadOption)  # pylint: disable=protected-access
                self.assertEqual(field.pack(None, {}), self.RAW)

    def test_parse_rebuild_is_byte_exact(self) -> None:
        field = named(SchemaField(length=5, schema=PadOption))({})
        self.assertEqual(field.pack(field.unpack(self.RAW, {}), {}), self.RAW)


class ListFieldTests(unittest.TestCase):
    """An untyped :class:`ListField` packs any bytes-like value's octets."""

    def test_untyped_bytes_like_value_packs_its_octets(self) -> None:
        field = named(ListField(length=3))({})
        for value in BYTES_LIKE:
            with self.subTest(value=value):
                self.assertEqual(field.pack(value, {}), OCTETS)

    def test_bytes_like_items_pack_their_octets(self) -> None:
        items = [bytearray(b'\x01'), memoryview(b'\x02'), b'\x03']
        self.assertEqual(named(ListField())({}).pack(items, {}), OCTETS)
        typed = named(ListField(item_type=UInt8Field()))({})
        self.assertEqual(typed.pack(items, {}), OCTETS)

    def test_schema_and_bytes_like_items_mix(self) -> None:
        raw = b'\x01\x03' + OCTETS
        items = [PadOption.unpack(raw), memoryview(OCTETS)]
        self.assertEqual(named(ListField())({}).pack(items, {}), raw + OCTETS)

    def test_typed_value_still_packs_item_by_item(self) -> None:
        typed = named(ListField(length=3, item_type=UInt8Field()))({})
        for value in (OCTETS, bytearray(OCTETS), [1, 2, 3]):
            with self.subTest(value=value):
                self.assertEqual(typed.pack(value, {}), OCTETS)

    def test_parse_rebuild_is_byte_exact(self) -> None:
        field = named(ListField(length=3))({})
        self.assertEqual(field.pack(field.unpack(OCTETS, {}), {}), OCTETS)


if __name__ == '__main__':
    unittest.main()
