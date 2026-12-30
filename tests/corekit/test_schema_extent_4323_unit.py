# -*- coding: utf-8 -*-
""":class:`~pcapkit.corekit.fields.extent.Extent` declares a schema's extent once (#4323).

Before it, each protocol whose Length leaves octets out kept them in a schema
``trailer`` field, copied it onto its data in ``read``, and gave it back to
``make`` from ``_make_data``. The extent now does all three, so these cases pin
its arguments, the helpers, and each migrated site's trailer through a cut
inside the header, a cut inside the payload, a Length below the minimum, a
Length past the capture, and octets past the Length.

Every case builds its own octets in memory and reads no capture.

"""

import importlib
import importlib.util
import pathlib
import re
import tempfile
import unittest
import warnings

from pcapkit.utilities.exceptions import SchemaError
from tests._support import trailer_warns
from pcapkit.utilities.warnings import TrailerWarning

#: Test tier (#1958): pure-Python schema declarations, alike on every interpreter.
__tier__ = 'ALL'

#: Migrated protocols: module, Length field, its offset, what it covers, minimum
#: and header octets.
SITES = {
    'OSPFv1': ('pcapkit.protocols.application.ospfv1', 'length', 2, 'packet', 24, 24),
    'OSPFv2': ('pcapkit.protocols.application.ospfv2', 'length', 2, 'packet', 24, 24),
    'OSPFv3': ('pcapkit.protocols.application.ospfv3', 'length', 2, 'packet', 16, 16),
    'IPX': ('pcapkit.protocols.internet.ipx', 'len', 2, 'packet', 30, 30),
    'EAPOL': ('pcapkit.protocols.link.eapol', 'length', 2, 'payload', 0, 4),
    'PPPoE': ('pcapkit.protocols.link.pppoe', 'length', 4, 'payload', 0, 6),
}

#: What :func:`~pcapkit.corekit.schema.extent.keep_trailer` warns of the octet past a ``_middles`` pad.
PAST_THE_PAD = 'Test: 1 octet past the Length is kept as a trailer, though no specification places it there'


def _declare(extent: 'object', *, sized_by: 'object' = None) -> type:
    """Return a schema class with a Length, a payload and ``extent`` as its trailer."""
    from pcapkit.corekit.fields.misc import PayloadField
    from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
    from pcapkit.protocols.schema import Schema

    class Sample(Schema):
        kind = UInt8Field()
        length = UInt16Field()
        flags = UInt8Field()
        payload = PayloadField(length=lambda pkt: pkt['length'] - 4, sized_by=sized_by)
        trailer = extent

    return Sample


def _varies(**middle: 'object') -> type:
    """Return a schema class whose ``middle`` fields sit between its Length and its payload."""
    import types

    from pcapkit.corekit.fields.extent import Extent
    from pcapkit.corekit.fields.misc import PayloadField
    from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
    from pcapkit.protocols.schema import Schema

    def body(namespace: 'dict[str, object]') -> None:
        namespace.update(kind=UInt8Field(), length=UInt16Field(), **middle)
        namespace.update(payload=PayloadField(length=lambda pkt: pkt['length']),
                         trailer=Extent('length', 'rest', 0))

    return types.new_class('Varies', (Schema,), exec_body=body)


def _middles() -> 'dict[str, tuple[dict[str, object], bytes, object]]':
    """Fields between the Length and the payload: the octets they read, and the origin they leave."""
    from pcapkit.const.tcp.option import Option as Enum_Option
    from pcapkit.corekit.fields.collections import OptionField
    from pcapkit.corekit.fields.misc import ConditionalField, ForwardMatchField, SwitchField
    from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.protocols.transport.tcp.schema import Option

    return {
        'conditional, absent': ({'extra': ConditionalField(UInt16Field(), lambda pkt: pkt['kind'] == 1)},
                                b'', None),
        'conditional over a callable width': (
            {'extra': ConditionalField(BytesField(length=lambda pkt: pkt['kind']), lambda pkt: pkt['kind'] > 0)},
            b'x', None),
        'callable width': ({'extra': BytesField(length=lambda pkt: pkt['kind'])}, b'x', None),
        'switch to a 2-octet field': ({'extra': SwitchField(lambda pkt: UInt16Field())}, b'\x00\x07', None),
        # NOTE: The read gives back what the area holds past the end of the list.
        'option area of 4 octets, ended at once': (
            {'extra': OptionField(length=4, base_schema=Option, type_name='kind', registry=Option.registry,
                                  eool=Enum_Option.End_of_Option_List)},
            b'\x00', None),
        'forward match, then a 1-octet field': ({'peek': ForwardMatchField(UInt16Field()), 'flags': UInt8Field()},
                                                b'\x09', 4),
    }


class TestExtentArguments(unittest.TestCase):
    """Each argument of ``Extent`` is checked and kept."""

    def test_field(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        self.assertEqual(Extent('length', 'packet', 4).field, 'length')
        with self.assertRaisesRegex(TypeError, 'field must be a str'):
            Extent(b'length', 'packet', 4)  # type: ignore[arg-type]
        with self.assertRaisesRegex(SchemaError, re.escape("no Length field 'size'")):
            _declare(Extent('size', 'packet', 4))

    def test_covers_packet_sizes_the_payload_alone(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        schema = _declare(Extent('length', 'packet', 4))
        self.assertEqual({key: field.sized_by for key, field in schema.__fields__.items()},
                         {'kind': None, 'length': None, 'flags': None, 'payload': 'length', 'trailer': None})

    def test_covers_payload_sizes_every_field_after(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        schema = _declare(Extent('length', 'payload', 0))
        self.assertEqual({key: field.sized_by for key, field in schema.__fields__.items()},
                         {'kind': None, 'length': None, 'flags': 'length', 'payload': 'length', 'trailer': None})

    def test_covers_rest_sizes_the_payload_alone(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        schema = _declare(Extent('length', 'rest', 0))
        self.assertEqual({key: field.sized_by for key, field in schema.__fields__.items()},
                         {'kind': None, 'length': None, 'flags': None, 'payload': 'length', 'trailer': None})

    def test_origin_of_each_covers(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        # NOTE: The packet's start, the end of the Length, and the end of the fixed header.
        for covers, origin in (('packet', 0), ('payload', 3), ('rest', 4)):
            with self.subTest(covers=covers):
                self.assertEqual(_declare(Extent('length', covers, 0)).__extent__.origin, origin)

    def test_origin_where_a_field_before_varies(self) -> None:
        from pcapkit.corekit.fields.collections import ListField

        # NOTE: Only a field of one width whatever the packet fixes the origin; a forward match reads none.
        rows = {label: (middle, origin) for label, (middle, _, origin) in _middles().items()}
        rows['list taking what is left'] = ({'extra': ListField(length=-1)}, None)
        for label, (middle, origin) in rows.items():
            with self.subTest(middle=label):
                self.assertEqual(_varies(**middle).__extent__.origin, origin)

    def test_covers_member_and_value_alike(self) -> None:
        from pcapkit.corekit.fields.extent import Covers, Extent

        self.assertEqual([member.value for member in Covers], ['packet', 'payload', 'rest'])
        for member in Covers:
            with self.subTest(covers=member):
                self.assertIs(Extent('length', member, 4).covers, member)
                self.assertIs(Extent('length', member.value, 4).covers, member)
                sized = [{key: field.sized_by
                          for key, field in _declare(Extent('length', covers, 0)).__fields__.items()}
                         for covers in (member, member.value)]
                self.assertEqual(sized[0], sized[1])

    def test_covers_refused(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        for value in ('header', 'PACKET', ''):
            with self.subTest(covers=value), self.assertRaisesRegex(ValueError, 'covers must be packet, payload or rest'):
                Extent('length', value, 4)  # type: ignore[arg-type]
        for value in (b'packet', 1, None):
            with self.subTest(covers=value), self.assertRaisesRegex(TypeError, 'covers must be a Covers or a str'):
                Extent('length', value, 4)  # type: ignore[arg-type]

    def test_minimum(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        self.assertEqual(Extent('length', 'packet', 24).minimum, 24)
        for value in (True, 4.0, '4'):
            with self.subTest(minimum=value), self.assertRaisesRegex(TypeError, 'minimum must be an int'):
                Extent('length', 'packet', value)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, 'minimum must not be negative'):
            Extent('length', 'packet', -1)

    def test_trailing(self) -> None:
        from pcapkit.corekit.fields.extent import Extent, TrailerBlock

        digest = TrailerBlock('digest', lambda schema: True, 16)
        self.assertEqual(Extent('length', 'packet', 4).trailing, ())
        self.assertEqual(Extent('length', 'packet', 4, (digest,)).trailing, (digest,))
        for value in (16, [digest], (digest, 16)):
            with self.subTest(trailing=value), self.assertRaisesRegex(TypeError, 'trailing must be a tuple of TrailerBlock'):
                Extent('length', 'packet', 4, value)  # type: ignore[arg-type]

    def test_repr(self) -> None:
        from pcapkit.corekit.fields.extent import Covers, Extent

        self.assertEqual(repr(Extent('len', 'packet', 30)), "Extent('len', 'packet', 30)")
        self.assertEqual(repr(Extent('len', Covers.PACKET, 30)), "Extent('len', 'packet', 30)")


class TestExtentDeclaration(unittest.TestCase):
    """Declaring an extent puts the trailer field in the schema."""

    def test_trailer_field(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.fields.misc import PayloadField

        extent = Extent('length', 'packet', 4)
        schema = _declare(extent)
        self.assertIs(schema.__extent__, extent)
        self.assertEqual(extent.name, 'trailer')
        self.assertEqual(list(schema.__fields__)[-1], 'trailer')
        self.assertIsInstance(schema.__fields__['trailer'], PayloadField)
        self.assertIs(schema.trailer, schema.__fields__['trailer'])
        self.assertEqual(schema.__fields__['trailer'].default, b'')

    def test_trailer_where_declared(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
        from pcapkit.protocols.schema import Schema

        class Tail(Schema):
            length = UInt16Field()
            payload = PayloadField(length=lambda pkt: pkt['length'])
            trailer = Extent('length', 'payload', 0)
            tail = UInt8Field()

        self.assertEqual(list(Tail.__fields__), ['length', 'payload', 'trailer', 'tail'])
        self.assertIsNone(Tail.__fields__['tail'].sized_by)

    def test_unpack_and_pack(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        schema = _declare(Extent('length', 'packet', 4))
        parsed = schema.unpack(b'\x01\x00\x06\x00ab\xee\xff')
        self.assertEqual((parsed.payload, parsed.trailer), (b'ab', b'\xee\xff'))
        self.assertEqual(bytes(schema.from_dict(kind=1, length=6, flags=0, payload=b'ab', trailer=b'\xee')),
                         b'\x01\x00\x06\x00ab\xee')

    def test_one_extent_per_schema(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt16Field
        from pcapkit.protocols.schema import Schema

        with self.assertRaisesRegex(SchemaError, re.escape('one extent')):
            class Twice(Schema):  # pylint: disable=unused-variable
                length = UInt16Field()
                payload = PayloadField(length=lambda pkt: pkt['length'])
                trailer = Extent('length', 'payload', 0)
                other = Extent('length', 'payload', 0)

    def test_nothing_after_the_length(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.fields.numbers import UInt16Field
        from pcapkit.protocols.schema import Schema

        with self.assertRaisesRegex(SchemaError, re.escape('counts no field after it')):
            class Bare(Schema):  # pylint: disable=unused-variable
                length = UInt16Field()
                trailer = Extent('length', 'packet', 2)

    def test_sized_by_another_field(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        self.assertEqual(_declare(Extent('length', 'packet', 4), sized_by='length').payload.sized_by, 'length')
        with self.assertRaisesRegex(SchemaError, re.escape("'payload' is sized by 'kind'")):
            _declare(Extent('length', 'packet', 4), sized_by='kind')


class TestExtentRefusals(unittest.TestCase):
    """Each refused declaration raises ``SchemaError`` itself, and leaves the bases as they were."""

    def _base(self) -> type:
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt16Field
        from pcapkit.protocols.schema import Schema

        class Base(Schema):
            length = UInt16Field()
            payload = PayloadField(length=lambda pkt: pkt['length'] - 2)

        return Base

    def test_missing_length_field(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        with self.assertRaises(SchemaError) as ctx:
            _declare(Extent('size', 'packet', 4))
        self.assertIs(type(ctx.exception), SchemaError)
        self.assertIn("no Length field 'size'", str(ctx.exception))

    def test_subclass_over_the_base_fields(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        base = self._base()
        extent = Extent('length', 'packet', 2)

        class Sub(base):  # type: ignore[valid-type,misc]
            trailer = extent

        self.assertIs(Sub.__extent__, extent)
        self.assertEqual(list(Sub.__fields__), ['length', 'payload', 'trailer'])
        self.assertEqual(Sub.__fields__['payload'].sized_by, 'length')
        self.assertIs(Sub.payload, Sub.__fields__['payload'])
        # NOTE: The base's own field stays unsized, and the base gains no extent.
        self.assertIsNone(base.__fields__['payload'].sized_by)
        self.assertIsNone(base.payload.sized_by)
        self.assertEqual(list(base.__fields__), ['length', 'payload'])
        self.assertFalse(hasattr(base, '__extent__'))
        parsed = Sub.unpack(b'\x00\x04ab\xee')
        self.assertEqual((parsed.payload, parsed.trailer), (b'ab', b'\xee'))

    def test_second_extent_in_a_subclass(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        base = self._base()

        class Sub(base):  # type: ignore[valid-type,misc]
            trailer = Extent('length', 'packet', 2)

        with self.assertRaises(SchemaError) as ctx:
            class Again(Sub):  # pylint: disable=unused-variable
                other = Extent('length', 'packet', 2)
        self.assertIs(type(ctx.exception), SchemaError)
        self.assertIn('a base declares', str(ctx.exception))
        self.assertEqual(list(Sub.__fields__), ['length', 'payload', 'trailer'])

    def test_one_extent_in_two_schemas(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        extent = Extent('length', 'packet', 4)
        first = _declare(extent)
        with self.assertRaises(SchemaError) as ctx:
            _declare(extent)
        self.assertIs(type(ctx.exception), SchemaError)
        self.assertIn('is declared in Sample already', str(ctx.exception))
        self.assertIs(extent.owner, first)
        self.assertEqual(extent.name, 'trailer')

    def test_each_refusal_is_a_schema_error(self) -> None:
        from pcapkit.corekit.fields.extent import Extent

        cases = {
            'missing length': lambda: _declare(Extent('size', 'packet', 4)),
            'sized by another': lambda: _declare(Extent('length', 'packet', 4), sized_by='kind'),
        }
        for label, declare in cases.items():
            with self.subTest(refusal=label), self.assertRaises(SchemaError) as ctx:
                declare()
            self.assertIs(type(ctx.exception), SchemaError)

    def test_future_annotations(self) -> None:
        source = '\n'.join([
            'from __future__ import annotations',
            'from pcapkit.corekit.fields.extent import Extent',
            'from pcapkit.corekit.fields.misc import PayloadField',
            'from pcapkit.corekit.fields.numbers import UInt16Field',
            'from pcapkit.protocols.schema import Schema',
            'class Future(Schema):',
            '    length: int = UInt16Field()',
            "    payload: bytes = PayloadField(length=lambda pkt: pkt['length'])",
            "    trailer: bytes = Extent('length', 'payload', 0)",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, 'extent_future_4323.py')
            path.write_text(source + '\n', encoding='utf-8')
            spec = importlib.util.spec_from_file_location('extent_future_4323', path)
            module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
            spec.loader.exec_module(module)  # type: ignore[union-attr]
        schema = module.Future
        self.assertEqual(schema.__annotations__['trailer'], 'bytes')  # type: ignore[attr-defined]
        self.assertEqual(schema.__fields__['payload'].sized_by, 'length')  # type: ignore[attr-defined]
        parsed = schema.unpack(b'\x00\x01a\xee')  # type: ignore[attr-defined]
        self.assertEqual((parsed.payload, parsed.trailer), (b'a', b'\xee'))


class TestExtentHelpers(unittest.TestCase):
    """``extent_of`` finds the declaration, and ``keep_trailer`` the octets."""

    def test_extent_of(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.schema.extent import extent_of
        from pcapkit.protocols.application.ospfv2.schema import OSPFv2
        from pcapkit.protocols.link.vlan.schema import VLAN

        extent = Extent('length', 'packet', 4)
        schema = _declare(extent)
        self.assertIs(extent_of(schema), extent)
        self.assertIs(extent_of(schema.unpack(b'\x01\x00\x04\x00')), extent)
        self.assertIsInstance(extent_of(OSPFv2), Extent)
        for other in (None, VLAN, object()):
            with self.subTest(other=other):
                self.assertIsNone(extent_of(other))

    def test_keep_trailer_counts_the_pad_from_the_origin(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
        from pcapkit.corekit.schema.extent import keep_trailer
        from pcapkit.protocols.link.eapol.data import EAPOL
        from pcapkit.protocols.schema import Schema
        # NOTE: Imported where matched, as a module purge stales an import-time class.
        from pcapkit.utilities.warnings import TrailerWarning  # pylint: disable=redefined-outer-name,reimported

        class Rest(Schema):
            kind = UInt8Field()
            length = UInt16Field()
            flags = UInt8Field()
            payload = PayloadField(length=lambda pkt: pkt['length'])
            trailer = Extent('length', 'rest', 0)

        # A 4-octet header and 2 octets of payload end at 6, so a pad to 8 places 2 zeros.
        packet = b'\x01\x00\x02\x00ab' + bytes(4)
        for padded_to, declared, count in ((8, None, 2), (6, None, 4), (None, None, 4), (8, 0, None), (12, None, None)):
            with self.subTest(padded_to=padded_to, declared=declared):
                data = EAPOL(version=1, type=1, length=0)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always', TrailerWarning)
                    keep_trailer(Rest.unpack(packet), data, alias='Test', length='Length', padded_to=padded_to,
                                 declared=declared)
                self.assertEqual(data.trailer, bytes(4))
                self.assertEqual([str(item.message) for item in caught], [] if count is None else
                                 [f'Test: {count} octets past the Length are kept as a trailer, '
                                  'though no specification places them there'])

    def _pad_warnings(self, label: str, declared: 'object') -> 'list[str]':
        """Keep the trailer of a ``_middles`` row padded 2 octets past its payload, then 1 octet more."""
        from pcapkit.corekit.schema.extent import keep_trailer
        from pcapkit.protocols.link.eapol.data import EAPOL
        # NOTE: Imported where matched, as a module purge stales an import-time class.
        from pcapkit.utilities.warnings import TrailerWarning  # pylint: disable=redefined-outer-name,reimported

        middle, octets, _ = _middles()[label]
        head = (b'\x00' if label == 'conditional, absent' else b'\x01') + b'\x00\x02' + octets
        data = EAPOL(version=1, type=1, length=0)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always', TrailerWarning)
            keep_trailer(_varies(**middle).unpack(head + b'ab' + bytes(2) + b'\xee'), data, alias='Test',
                         length='Length', padded_to=len(head) + 4, declared=declared)
        self.assertEqual(data.trailer, b'\x00\x00\xee')
        return [str(item.message) for item in caught]

    def test_keep_trailer_finds_the_pad_past_a_varying_field(self) -> None:
        for label in _middles():
            with self.subTest(middle=label):
                self.assertEqual(self._pad_warnings(label, None), [PAST_THE_PAD])

    def test_keep_trailer_ignores_declared_without_an_origin(self) -> None:
        for label, (_, _, origin) in _middles().items():
            for declared in (0, 1000) if origin is None else ():
                with self.subTest(middle=label, declared=declared):
                    self.assertEqual(self._pad_warnings(label, declared), [PAST_THE_PAD])

    def test_keep_trailer(self) -> None:
        from pcapkit.corekit.fields.extent import Extent
        from pcapkit.corekit.schema.extent import keep_trailer
        from pcapkit.protocols.link.eapol.data import EAPOL
        from pcapkit.protocols.link.vlan.schema import VLAN

        schema = _declare(Extent('length', 'packet', 4))
        data = EAPOL(version=1, type=1, length=0)
        keep_trailer(schema.unpack(b'\x01\x00\x04\x00'), data, alias='Test', length='Length')
        self.assertNotIn('trailer', data)
        with self.assertWarnsRegex(TrailerWarning, 'Test: 1 octet past the Length is kept'):
            keep_trailer(schema.unpack(b'\x01\x00\x04\x00\xee'), data, alias='Test', length='Length')
        self.assertEqual(data.trailer, b'\xee')
        with self.assertRaisesRegex(TypeError, 'declares no extent'):
            keep_trailer(VLAN.unpack(bytes(4)), data, alias='Test', length='Length')


class TestMigratedSites(unittest.TestCase):
    """Each migrated site declares its extent, and keeps what is past it as before."""

    def _site(self, name: str) -> 'tuple[type, bytes, int, str, int]':
        module, field, at, covers, minimum, header = SITES[name]
        cls = getattr(importlib.import_module(f'{module}.protocol'), name)
        # NOTE: EAPOL-Start, so that the payload is not read as EAP.
        fields = {'type': 1} if name == 'EAPOL' else {}
        return cls, bytes(cls.from_fields(payload=b'abcd', **fields)), at, covers, header

    def test_declared(self) -> None:
        from pcapkit.corekit.fields.extent import Covers
        from pcapkit.corekit.schema.extent import extent_of

        for name, (module, field, _, covers, minimum, _) in SITES.items():
            with self.subTest(site=name):
                schema = getattr(importlib.import_module(f'{module}.schema'), name)
                extent = extent_of(schema)
                self.assertEqual((extent.field, extent.covers, extent.minimum, extent.name),
                                 (field, covers, minimum, 'trailer'))
                self.assertIs(extent.covers, Covers(covers))
                self.assertEqual(schema.__fields__['payload'].sized_by, field)
                self.assertEqual(list(schema.__fields__)[-1], 'trailer')

    def _check(self, name: str, data: bytes, trailer: 'object') -> None:
        cls = self._site(name)[0]
        # NOTE: No site's synthetic data carries a block a specification places.
        with trailer_warns(self, trailer is not None):
            parsed = cls(data)
            self.assertEqual(parsed.info.get('trailer'), trailer)
            self.assertEqual(bytes(cls.from_data(parsed.info)), data)
            self.assertEqual(bytes(cls.from_data(parsed.info.to_dict())), data)

    def test_past_the_length(self) -> None:
        for name in SITES:
            with self.subTest(site=name):
                data = self._site(name)[1]
                self._check(name, data + b'\x00\xee', b'\x00\xee')
                self._check(name, data, None)

    def test_cut_inside_the_header(self) -> None:
        for name in SITES:
            with self.subTest(site=name):
                _, data, _, _, header = self._site(name)
                self._check(name, data[:header - 2], None)

    def test_cut_inside_the_payload(self) -> None:
        for name in SITES:
            with self.subTest(site=name):
                _, data, _, _, header = self._site(name)
                self._check(name, data[:header + 2], None)

    def test_length_below_the_minimum(self) -> None:
        # NOTE: A Length counting the header leaves the payload unsized below it, so no trailer;
        # one counting the payload alone leaves the octets past it.
        for name in SITES:
            with self.subTest(site=name):
                _, data, at, covers, _ = self._site(name)
                below = data[:at] + b'\x00\x01' + data[at + 2:]
                self._check(name, below, None if covers == 'packet' else b'bcd')

    def test_length_past_the_capture(self) -> None:
        for name in SITES:
            with self.subTest(site=name):
                _, data, at, _, _ = self._site(name)
                value = int.from_bytes(data[at:at + 2], 'big') + 10
                self._check(name, data[:at] + value.to_bytes(2, 'big') + data[at + 2:], None)

    def test_caller_trailer_wins(self) -> None:
        for name in SITES:
            with self.subTest(site=name):
                cls, data, _, _, _ = self._site(name)
                with trailer_warns(self):
                    parsed = cls(data + b'\xee')
                    self.assertEqual(bytes(cls.from_data(parsed.info, trailer=b'\xff')), data + b'\xff')

    def test_ospf_family_base(self) -> None:
        from pcapkit.protocols.application.ospf.protocol import OSPF

        for name in ('OSPFv1', 'OSPFv2', 'OSPFv3'):
            with self.subTest(site=name):
                data = self._site(name)[1] + b'\x00\xee'
                with trailer_warns(self):
                    parsed = OSPF(data)
                    self.assertEqual(parsed.info.trailer, b'\x00\xee')
                    self.assertEqual(bytes(OSPF.from_data(parsed.info)), data)


if __name__ == '__main__':
    unittest.main()
