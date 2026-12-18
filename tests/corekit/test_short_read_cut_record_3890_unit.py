# -*- coding: utf-8 -*-
"""GitHub issue #3890: one cut record per parse, read and made through one API, and the cut policy every field takes.

:class:`~pcapkit.corekit.schema.short_read.Cut` holds where the data ended and why, and still
reads as the ``(field, count)`` pair the protocols compare. ``Schema.unpack`` records it with
the cause its packet gives, ``cut_at``, ``field_cut`` and ``record_cut`` read and make it, and
the fields take ``on_cut``, ``sized_by`` and ``refused``. Every protocol holds a parse's warnings
through ``__hold_warnings__`` (#3945), so HIP has no ``unpack`` of its own.

"""

import copy
import io
import pickle
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Type

    from pcapkit.protocols.schema import Schema


def tiny(**policy: 'Any') -> 'Type[Schema]':
    """A schema of two one-octet fields, ``a`` and ``b``, the second taking ``policy``."""
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Tiny(Schema):
        a: int = UInt8Field()
        b: int = UInt8Field(**policy)

    return Tiny


def holding(field: 'Any') -> 'Type[Schema]':
    """A schema of a one-octet field ``a`` and ``field``, as ``b``."""
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Holding(Schema):
        a: int = UInt8Field()
        b: 'Any' = field

    return Holding


def options(**policy: 'Any') -> 'Type[Schema]':
    """A schema of an option list of eight octets taking ``policy``, its options a type, a Length and a value."""
    import collections

    from pcapkit.corekit.fields.collections import OptionField
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Option(Schema):
        type: int = UInt8Field()
        length: int = UInt8Field()
        value: bytes = BytesField(length=lambda pkt: max(pkt['length'] - 2, 0))

    @schema_final
    class Options(Schema):
        options: 'list[Option]' = OptionField(length=lambda pkt: 8, base_schema=Option, type_name='type',
                                              registry=collections.defaultdict(lambda: Option), **policy)

    return Options


#: Two options of four octets each, filling the list.
OPTIONS = bytes([1, 4, 0xAA, 0xBB, 1, 4, 0xCC, 0xDD])


class CutRecordTests(unittest.TestCase):
    """The record and its cause."""

    def test_the_record_reads_and_compares_as_its_pair(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut

        record = Cut('b', 0, 'declared')
        field, count = record
        self.assertEqual((field, count, record.field, record.count, record.cause), ('b', 0, 'b', 0, 'declared'))
        self.assertEqual((record, repr(record), len(record)), (('b', 0), "('b', 0)", 2))
        self.assertIsInstance(record, tuple)

    def test_the_record_keeps_its_cause_through_a_copy_and_a_pickle(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut

        record = Cut('b', 0, 'declared')
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=protocol):
                self.assertEqual(pickle.loads(pickle.dumps(record, protocol)).cause, 'declared')
        self.assertEqual((copy.copy(record).cause, copy.deepcopy(record).cause), ('declared', 'declared'))

    def test_a_cause_outside_the_three_is_refused(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut

        with self.assertRaisesRegex(ValueError, 'capture, declared or framing'):
            Cut('b', 0, 'frame')  # type: ignore[arg-type]

    def test_unpack_records_the_cause_its_packet_gives(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        for packet, cause in (({}, 'declared'), (carry_cut({}), 'capture')):
            with self.subTest(cause=cause), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                schema = tiny().unpack(io.BytesIO(b'\x01'), 2, packet)
                record = cut_at(schema)
                self.assertEqual((record, getattr(record, 'cause', None)), (('b', 0), cause))
                # the fields after the cut find the same record in the packet
                self.assertIs(packet['__short_read__'], schema.__dict__['__short_read__'])

    def test_a_pair_a_protocol_wrote_reads_as_a_capture_cut(self) -> None:
        from pcapkit.corekit.schema.short_read import Cut, cut_at

        schema = tiny().unpack(b'\x01\x02', 2, {})
        self.assertIsNone(cut_at(schema))
        schema.__dict__['__short_read__'] = ('a', 0)
        for holder in (schema, {'__short_read__': ['a', 0]}):
            with self.subTest(holder=type(holder).__name__):
                record = cut_at(holder)
                self.assertIsInstance(record, Cut)
                self.assertEqual((record, getattr(record, 'cause', None)), (('a', 0), 'capture'))

    def test_any_other_mapping_holds_the_record_as_an_item(self) -> None:
        """A read-only view and the fields a builder is handed are read by key, not through ``vars()``."""
        import types

        from pcapkit.corekit.schema.short_read import Cut, cut_at
        from pcapkit.protocols.protocol import _FieldReader

        fields = {'__short_read__': Cut('b', 0, 'declared')}
        reader = _FieldReader(fields)
        for holder in (types.MappingProxyType(fields), reader):
            with self.subTest(holder=type(holder).__name__):
                record = cut_at(holder)
                self.assertEqual((record, getattr(record, 'cause', None)), (('b', 0), 'declared'))
        # reading the record asks the builder's view for it, so its keyword check takes it
        self.assertIn('__short_read__', reader.asked)
        self.assertIsNone(cut_at(types.MappingProxyType({})))
        with self.assertRaises(TypeError):
            cut_at(object())  # type: ignore[arg-type]

    def test_the_info_holds_the_pair_and_a_rebuild_records_its_own_cause(self) -> None:
        """Dumpers write the info's type names, so it keeps the plain pair; a rebuild's parse gives the cause."""
        from pcapkit.protocols.transport.udp import UDP
        from pcapkit.utilities.contextvars import frame_depth

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            info = UDP(b'\x00\x01\x00').info
            for depth, cause in ((0, 'capture'), (1, 'declared')):
                token = frame_depth.set(depth)
                try:
                    rebuilt = UDP.from_data(info)
                finally:
                    frame_depth.reset(token)
                with self.subTest(depth=depth):
                    record = rebuilt.__header__.__dict__['__short_read__']
                    self.assertEqual((record, getattr(record, 'cause', None)), (('dstport', 1), cause))
                    self.assertIs(type(rebuilt.info['__short_read__']), tuple)
        self.assertIs(type(info['__short_read__']), tuple)


class RecordCutTests(unittest.TestCase):
    """Making the record."""

    def test_the_first_cut_stands_unless_replaced(self) -> None:
        from pcapkit.corekit.schema.short_read import record_cut

        schema = tiny().unpack(b'\x01\x02', 2, {})
        packet = {}  # type: dict[str, Any]
        first = record_cut(schema, 'b', 0, cause='declared', packet=packet)
        self.assertIs(record_cut(schema, 'a', 0, packet=packet), first)
        self.assertIs(packet['__short_read__'], first)
        replaced = record_cut(schema, 'a', 0, replace=True)
        self.assertEqual((schema.__dict__['__short_read__'], replaced.cause), (('a', 0), 'capture'))


class FieldCutTests(unittest.TestCase):
    """Telling a check whether its own field was cut."""

    def cut(self, data: 'bytes', length: 'int' = 2, **policy: 'Any') -> 'Schema':
        from pcapkit.corekit.schema.short_read import carry_cut

        return tiny(**policy).unpack(io.BytesIO(data), length, carry_cut({}))

    def test_only_the_check_of_a_field_the_cut_reached_is_waived(self) -> None:
        from pcapkit.corekit.schema.short_read import field_cut

        schema = self.cut(b'\x01')
        self.assertEqual([field_cut(schema), field_cut(schema, 'a'), field_cut(schema, 'b')],
                         [True, False, True])
        self.assertEqual([field_cut(schema, 'b', 0), field_cut(schema, 'b', 1)], [False, True])
        self.assertFalse(field_cut(self.cut(b'\x01\x02')))

    def test_a_cause_filter_counts_only_a_cut_of_that_cause(self) -> None:
        from pcapkit.corekit.schema.short_read import field_cut

        schema = self.cut(b'\x01')
        self.assertEqual([field_cut(schema, 'b', cause='capture'), field_cut(schema, 'b', cause='declared')],
                         [True, False])

    def test_a_cut_inside_a_field_waives_the_check_of_the_field_sizing_it(self) -> None:
        from pcapkit.corekit.schema.short_read import field_cut

        schema = self.cut(b'\x01', sized_by='a')
        self.assertTrue(field_cut(schema, 'a'))
        self.assertFalse(field_cut(self.cut(b'\x01'), 'a'))


class FieldPolicyTests(unittest.TestCase):
    """The cut policy every field takes."""

    def test_every_field_takes_the_policy_and_its_copies_keep_it(self) -> None:
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.fields.strings import BytesField

        def refused(value: 'Any', packet: 'dict[str, Any]') -> 'bool':
            return value == 0

        for field in (UInt8Field(on_cut='refuse', sized_by='len', refused=refused),
                      BytesField(length=2, on_cut='refuse', sized_by='len', refused=refused)):
            with self.subTest(field=type(field).__name__):
                for each in (field, field({})):
                    self.assertEqual((each.on_cut, each.sized_by, each.refused), ('refuse', 'len', refused))
        self.assertEqual((UInt8Field().on_cut, UInt8Field().sized_by, UInt8Field().refused), ('keep', None, None))

    def test_an_on_cut_outside_the_two_is_refused(self) -> None:
        from pcapkit.corekit.fields.numbers import UInt8Field

        with self.assertRaisesRegex(ValueError, 'keep or refuse'):
            UInt8Field(on_cut='rebuild')  # type: ignore[arg-type]

    def test_a_field_refusing_a_cut_refuses_the_data_ending_inside_it(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut
        from pcapkit.utilities.exceptions import ProtocolError

        schema = tiny(on_cut='refuse')
        with self.assertRaisesRegex(ProtocolError, 'field b is cut short: 0 of 1'):
            schema.unpack(io.BytesIO(b'\x01'), 2, carry_cut({}))
        self.assertEqual(schema.unpack(b'\x01\x02', 2, {}).b, 2)

    def test_an_option_list_refusing_a_cut_refuses_the_option_it_lands_inside(self) -> None:
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.internet.hopopt.schema import Option

        kept = OptionField(length=4, base_schema=Option, type_name='type', registry={})
        refused = OptionField(length=4, base_schema=Option, type_name='type', registry={}, on_cut='refuse')
        self.assertEqual([kept._accepts_cut(None), refused._accepts_cut(None)],  # pylint: disable=protected-access
                         [True, False])

    def test_unpack_refuses_an_option_the_cut_lands_inside_a_refusing_list(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.utilities.exceptions import ProtocolError

        for cut in (5, 6, 7):
            with self.subTest(cut=cut), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertEqual(cut_at(options().unpack(io.BytesIO(OPTIONS[:cut]), 8, carry_cut({}))),
                                 ('options', cut))
                with self.assertRaisesRegex(ProtocolError, 'option that runs past the end of the data'):
                    options(on_cut='refuse').unpack(io.BytesIO(OPTIONS[:cut]), 8, carry_cut({}))

    def test_a_refusing_list_the_cut_ends_between_options_records_the_cut(self) -> None:
        """The list decides per option, so the cut is not refused for the list as a whole."""
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            parsed = options(on_cut='refuse').unpack(io.BytesIO(OPTIONS[:4]), 8, carry_cut({}))
        self.assertEqual((cut_at(parsed), len(parsed.options)), (('options', 4), 1))

    def test_a_refusable_schema_field_is_still_given_its_own_refused(self) -> None:
        from pcapkit.corekit.fields.misc import RefusableSchemaField

        def refused(value: 'Any', packet: 'dict[str, Any]') -> 'bool':
            return False

        field = RefusableSchemaField(length=1, schema=tiny(), refused=refused)
        self.assertIs(field.refused, refused)


class WrapperPolicyTests(unittest.TestCase):
    """A wrapper's cut policy is read at one level, the declared field's."""

    def parse(self, field: 'Any') -> 'Any':
        """``field`` as ``b``, the data ending inside it, or the refusal raised."""
        from pcapkit.corekit.schema.short_read import carry_cut
        from pcapkit.utilities.exceptions import ProtocolError

        try:
            return holding(field).unpack(io.BytesIO(b'\x01\x02'), 3, carry_cut({}))
        except ProtocolError as error:
            return str(error)

    def test_a_conditional_field_hands_its_policy_to_the_field_it_yields(self) -> None:
        from pcapkit.corekit.fields.misc import ConditionalField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import field_cut

        def wrap(**policy: 'Any') -> 'ConditionalField':
            return ConditionalField(BytesField(length=2), lambda pkt: True, **policy)

        self.assertEqual(self.parse(wrap(on_cut='refuse')), 'Holding: field b is cut short: 1 of 2 octet(s) present')
        self.assertTrue(field_cut(self.parse(wrap(sized_by='a')), 'a'))
        yielded = wrap(on_cut='refuse', sized_by='a')({}).field
        self.assertEqual((yielded.on_cut, yielded.sized_by), ('refuse', 'a'))

    def test_a_conditional_field_given_none_reports_its_fields_policy(self) -> None:
        from pcapkit.corekit.fields.misc import ConditionalField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import field_cut

        def wrap(**policy: 'Any') -> 'ConditionalField':
            return ConditionalField(BytesField(length=2, **policy), lambda pkt: True)

        self.assertEqual((wrap(on_cut='refuse').on_cut, wrap(sized_by='a').sized_by), ('refuse', 'a'))
        self.assertTrue(field_cut(self.parse(wrap(sized_by='a')), 'a'))
        self.assertEqual(self.parse(wrap(on_cut='refuse')), 'Holding: field b is cut short: 1 of 2 octet(s) present')

    def test_a_switch_field_reads_its_own_policy_and_hands_it_on(self) -> None:
        """The field it selects is chosen per packet, so is not declared, and a policy given to it is not read."""
        from pcapkit.corekit.fields.misc import SwitchField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import cut_at, field_cut

        def switch(own: 'dict[str, Any]', selected: 'dict[str, Any]') -> 'SwitchField':
            return SwitchField(lambda pkt: BytesField(length=2, **selected), **own)

        refused = 'Holding: field b is cut short: 1 of 2 octet(s) present'
        self.assertEqual(self.parse(switch({'on_cut': 'refuse'}, {})), refused)
        self.assertTrue(field_cut(self.parse(switch({'sized_by': 'a'}, {})), 'a'))
        yielded = switch({'on_cut': 'refuse', 'sized_by': 'a'}, {})({}).field
        self.assertEqual((yielded.on_cut, yielded.sized_by), ('refuse', 'a'))
        self.assertEqual(cut_at(self.parse(switch({}, {'on_cut': 'refuse'}))), ('b', 1))
        self.assertFalse(field_cut(self.parse(switch({}, {'sized_by': 'a'})), 'a'))


class HoldDeclarationTests(unittest.TestCase):
    """Holding a parse's warnings by a class-level attribute."""

    def test_hip_holds_by_default_rather_than_overriding_unpack(self) -> None:
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.protocol import Protocol

        self.assertEqual((HIP.__hold_warnings__, Protocol.__hold_warnings__), (True, True))
        self.assertNotIn('unpack', vars(HIP))

    def test_a_held_parse_drops_its_warnings_on_a_raise_and_hands_them_on_once_kept(self) -> None:
        from pcapkit.protocols.protocol import _hold_parse  # pylint: disable=protected-access
        from pcapkit.utilities.warnings import ProtocolWarning, hold_warnings, warn

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with self.assertRaises(KeyError), _hold_parse(True):
                warn('dropped', ProtocolWarning)
                raise KeyError('refused')
            with hold_warnings() as outer:
                with _hold_parse(True):
                    warn('handed on', ProtocolWarning)
                self.assertEqual(len(outer._held), 1)  # pylint: disable=protected-access
            with _hold_parse(False):
                warn('reported', ProtocolWarning)
        self.assertEqual([str(item.message) for item in caught], ['handed on', 'reported'])


if __name__ == '__main__':
    unittest.main()
