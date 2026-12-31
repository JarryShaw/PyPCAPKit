# -*- coding: utf-8 -*-
"""GitHub issue #4068: an option's fields measured past the data behind the field the data ends inside.

Past the cut of a length ending with the data, ``Schema.unpack`` resets ``__length__`` so that a
field there reads nothing (#2848, #2880), and keeps the octets it drops on the ``Cut`` record. So
the ``LengthMismatch`` an ``OptionField`` asks its ``length_site`` of counts every octet the fields
take, and its ``past`` says the data ends before them, as where the data ends inside the last.

"""

import collections
import io
import unittest
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any, Callable, Type

    from pcapkit.protocols.schema import Schema


def keyed() -> 'list[Type[Schema]]':
    """The schemas of #4068: a Key after four octets, then nothing, an empty field, or four octets."""
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Last(Schema):
        head: bytes = BytesField(length=4)
        key: bytes = BytesField(length=16)

    @schema_final
    class Followed(Schema):
        head: bytes = BytesField(length=4)
        key: bytes = BytesField(length=16)
        tail: bytes = BytesField(length=lambda pkt: 0)

    @schema_final
    class Fixed(Schema):
        head: bytes = BytesField(length=4)
        key: bytes = BytesField(length=16)
        tail: bytes = BytesField(length=4)

    return [Last, Followed, Fixed]


def option_list(hook: 'Callable[[Any, Any], Any]') -> 'Type[Schema]':
    """A list of options of that shape, a Type and a Length ahead of the Key, each ending with the data.

    Its ``length_site`` is Wireshark's alone, ``hook`` deciding there.

    """
    from pcapkit.corekit.fields.collections import OptionField
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.corekit.fields.strings import BytesField
    from pcapkit.corekit.schema.short_read import carry_cut
    from pcapkit.protocols.schema import Schema, schema_final
    from pcapkit.utilities.conformance import Rule, RuleSet

    @schema_final
    class Option(Schema):
        type: int = UInt8Field()
        length: int = UInt8Field()
        reserved: bytes = BytesField(length=2)
        key: bytes = BytesField(length=16)
        tail: bytes = BytesField(length=lambda pkt: max(pkt['length'] * 8 - 20, 0))

        @classmethod
        def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
            carry_cut(packet)

    @schema_final
    class Options(Schema):
        options: 'list[Option]' = OptionField(
            length=lambda pkt: pkt['__length__'], base_schema=Option, type_name='type',
            registry=collections.defaultdict(lambda: Option), option_length=lambda option: option.length * 8,
            length_site=RuleSet(Rule('option_length', 'wireshark', hook)).option_length)

    return Options


class DroppedOctetsTests(unittest.TestCase):
    """``Schema.unpack`` keeps on the record the octets a field past the cut does not count."""

    def test_the_record_keeps_what_the_reset_drops(self) -> None:
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at

        # 16 octets of data, 20 or 24 of fields: ``__length__`` and the record hold the rest between them
        for schema, left, dropped in zip(keyed(), (-4, 0, -4), (0, 4, 4)):
            with self.subTest(schema=schema.__name__):
                packet = carry_cut({})
                parsed = schema.unpack(io.BytesIO(bytes(16)), 16, packet)
                record = cut_at(parsed)
                self.assertEqual((record, packet['__length__'], getattr(record, 'dropped', None)),
                                 (('key', 12), left, dropped))
                self.assertIs(packet['__short_read__'], record)
                # past the cut a field still reads no octet
                self.assertEqual(parsed.__buffer__.get('tail', b''), b'')


class MeasureTests(unittest.TestCase):
    """An ``OptionField`` asks its ``length_site`` of the fields' whole measure."""

    def test_a_field_past_the_one_the_data_ends_inside_is_measured(self) -> None:
        from pcapkit.corekit.fields.collections import LengthMismatch
        from pcapkit.utilities.exceptions import ProtocolError

        seen = []  # type: list[LengthMismatch]

        def hook(option: 'Any', mismatch: 'LengthMismatch') -> 'str':  # pylint: disable=unused-argument
            seen.append(mismatch)
            return 'refuse'

        options = option_list(hook)
        # Length 2, 16 octets; its fields take 20, the empty tail after the Key the data ends inside
        head = bytes([1, 2]) + bytes(14)
        for octets in (head, head + b'\x00'):
            seen.clear()
            with self.subTest(octets=len(octets)), mimic('wireshark'):
                with self.assertRaisesRegex(ProtocolError, 'fewer than its fields take'):
                    options.unpack(octets, len(octets), {})
                self.assertEqual(seen, [LengthMismatch(16, 20, True, 0, len(octets))])

    def test_nd_options_on_their_own(self) -> None:
        """The cases of #4068 through ICMPv6's ``nd_option_length`` site, which refuses them for ``past``."""
        from pcapkit.corekit.fields.collections import LengthMismatch
        from pcapkit.protocols.internet.icmpv6.mimic import MIMIC_RULES
        from pcapkit.protocols.internet.icmpv6.schema import NDOption, NDOptionField, nd_option_octets
        from pcapkit.protocols.schema import Schema, schema_final
        from pcapkit.utilities.conformance import Rule, RuleSet
        from pcapkit.utilities.exceptions import ProtocolError

        seen = []  # type: list[tuple[LengthMismatch, Any]]

        def hook(option: 'Any', mismatch: 'LengthMismatch') -> 'Any':
            seen.append((mismatch, MIMIC_RULES.nd_option_length.verdict('wireshark', option, mismatch)))
            return seen[-1][1]

        @schema_final
        class Options(Schema):
            options: 'list[NDOption]' = NDOptionField(
                length=lambda pkt: pkt['__length__'], base_schema=NDOption, type_name='type',
                registry=NDOption.registry, eool=None, option_length=nd_option_octets,
                length_site=RuleSet(Rule('nd_option_length', 'wireshark', hook)).nd_option_length)

        rsa = bytes([12, 2, 0, 0]) + bytes(range(16, 28))
        cases = {
            'Prefix Information, Length 1': (bytes([3, 1, 64, 0xC0]) + bytes(4), LengthMismatch(8, 32, True, 0, 8)),
            'RSA Signature, Length 2': (rsa, LengthMismatch(16, 20, True, 0, 16)),
            'RSA Signature, Length 2, then an octet': (rsa + b'\x05', LengthMismatch(16, 20, True, 0, 17)),
        }
        for case, (octets, mismatch) in cases.items():
            seen.clear()
            with self.subTest(case=case), mimic('wireshark'):
                with self.assertRaisesRegex(ProtocolError, 'fewer than its fields take'):
                    Options.unpack(octets, len(octets), {})
                self.assertEqual(seen, [(mismatch, 'refuse')])


class StandsTests(unittest.TestCase):
    """An option the data ends inside stands where the shared measure fits its fields in the area."""

    def test_an_rsa_signature_stands_as_a_timestamp_does(self) -> None:
        """Each reaches past an area short of its fields, the RSA Signature's empty tail after its Key Hash too."""
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.corekit.schema.short_read import cut_at
        from pcapkit.protocols.internet.icmpv6.schema import NDOption, nd_option_octets
        from pcapkit.protocols.schema import Schema, schema_final
        from pcapkit.utilities.exceptions import ProtocolError

        # a plain list refuses an option reading short, so ``stands`` alone keeps one
        def plain(area: 'int') -> 'Type[Schema]':
            @schema_final
            class Options(Schema):
                options: 'list[NDOption]' = OptionField(length=area, base_schema=NDOption, type_name='type',
                                                        registry=NDOption.registry, option_length=nd_option_octets)

            return Options

        # Length 2 with 12 octets, the data ending inside the Key Hash, its fields 20 octets; Length 1 with 6,
        # the data ending inside the Reserved, its fields 16
        for octets, fields, cut in ((bytes([12, 2, 0, 0]) + bytes(8), 20, 'key_hash'),
                                    (bytes([13, 1]) + bytes(4), 16, 'reserved')):
            for area in range(len(octets) + 1, fields + 3):
                with self.subTest(type=octets[0], area=area):
                    if area < fields:
                        with self.assertRaisesRegex(ProtocolError, 'runs past the end of the data'):
                            plain(area).unpack(octets, area, {})
                    else:
                        option, = plain(area).unpack(octets, area, {}).options
                        self.assertEqual(getattr(cut_at(option), 'field', None), cut)


class PeekTests(unittest.TestCase):
    """Past a ``ForwardMatchField`` at or past the cut the layout is its guess, whose fields drop nothing."""

    def test_a_cut_on_or_before_a_peek_drops_nothing(self) -> None:
        from pcapkit.corekit.fields.misc import ForwardMatchField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.protocols.schema import Schema, schema_final

        @schema_final
        class Peeked(Schema):
            head: bytes = BytesField(length=2)
            peek: bytes = ForwardMatchField(BytesField(length=2))
            body: bytes = BytesField(length=8)
            rest: bytes = BytesField(length=8)
            tail: bytes = BytesField(length=lambda pkt: 0)

        # the data ends inside the head, at the peek, or after a whole peek, where the drops count as before
        for present, record, dropped in ((1, ('head', 1), 0), (2, ('body', 0), 0), (6, ('body', 4), 12)):
            with self.subTest(present=present):
                parsed = Peeked.unpack(io.BytesIO(bytes(present)), max(present, 4), carry_cut({}))
                self.assertEqual((cut_at(parsed), getattr(cut_at(parsed), 'dropped', None)), (record, dropped))

    def test_a_schema_nested_past_a_peek_drops_nothing(self) -> None:
        """One nested in the layout a peek guessed reads the guess off the record; a sibling after it does not."""
        from pcapkit.corekit.fields.misc import ForwardMatchField, SchemaField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.protocols.schema import Schema, schema_final

        dropping = self.dropping()

        @schema_final
        class Peeked(Schema):
            peek: bytes = ForwardMatchField(BytesField(length=2))
            inner: 'Schema' = SchemaField(length=8, schema=dropping, packet=carry_cut({}))

        @schema_final
        class Outer(Schema):
            first: 'Schema' = SchemaField(length=8, schema=Peeked)
            second: 'Schema' = SchemaField(length=8, schema=dropping, packet=carry_cut({}))

        parsed = Outer.unpack(io.BytesIO(b'\x00'), 16, {})
        self.assertEqual([cut_at(each).dropped for each in (parsed.first.inner, parsed.second)], [0, 2])

    def test_a_raised_parse_leaves_no_guess(self) -> None:
        """A parse raising past a peek leaves its packet nothing a later parse reusing it guesses by."""
        from pcapkit.corekit.fields.misc import ForwardMatchField, SchemaField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.protocols.schema import Schema, schema_final

        dropping = self.dropping()

        class Raised(Exception):
            """The parse's own error."""

        def fail(pkt: 'dict[str, Any]') -> 'int':  # pylint: disable=unused-argument
            raise Raised

        @schema_final
        class Raising(Schema):
            peek: bytes = ForwardMatchField(BytesField(length=2))
            head: bytes = BytesField(length=2)
            bad: bytes = BytesField(length=fail)

        @schema_final
        class Nesting(Schema):
            inner: 'Schema' = SchemaField(length=8, schema=dropping, packet=carry_cut({}))

        packet = carry_cut({})
        with self.assertRaises(Raised):
            Raising.unpack(io.BytesIO(b'\x00'), 8, packet)
        reused = [dropping.unpack(io.BytesIO(b'\x00'), 8, carry_cut(packet)),
                  Nesting.unpack(io.BytesIO(b'\x00'), 8, carry_cut(packet)).inner]
        self.assertEqual([cut_at(each).dropped for each in reused], [2, 2])

    def test_the_items_of_a_list_past_a_peek_drop_nothing(self) -> None:
        """An option list read in the layout a peek guessed hands each item the guess, and its caller nothing."""
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.corekit.fields.misc import ForwardMatchField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.protocols.schema import Schema, schema_final
        from pcapkit.utilities.exceptions import ProtocolError

        @schema_final
        class Item(Schema):
            type: int = UInt8Field()
            body: bytes = BytesField(length=8)
            rest: bytes = BytesField(length=4)
            tail: bytes = BytesField(length=lambda pkt: 0)

            @classmethod
            def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
                carry_cut(packet)

        @schema_final
        class Listing(Schema):
            peek: bytes = ForwardMatchField(BytesField(length=2))
            options: 'list[Item]' = OptionField(length=4, base_schema=Item, type_name='type',
                                                registry=collections.defaultdict(lambda: Item))

        packet = {}  # type: dict[str, Any]
        try:
            parsed = Listing.unpack(io.BytesIO(b'\x01'), 4, packet)
        except ProtocolError as error:
            self.fail(f'refused: {error}')
        self.assertEqual([cut_at(item).dropped for item in parsed.options], [0])
        reused = self.dropping().unpack(io.BytesIO(b'\x00'), 8, carry_cut(packet))
        self.assertEqual(cut_at(reused).dropped, 2)

    def test_a_child_read_before_a_guessed_schema_is_cut_drops_nothing(self) -> None:
        """A schema guessed whole hands the guess to a child it reads before a cut of its own."""
        from pcapkit.corekit.fields.misc import ForwardMatchField, SchemaField
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.corekit.schema.short_read import carry_cut, cut_at
        from pcapkit.protocols.schema import Schema, schema_final

        dropping = self.dropping()

        @schema_final
        class Middle(Schema):
            child: 'Schema' = SchemaField(length=8, schema=dropping, packet=carry_cut({}))

        @schema_final
        class Peeked(Schema):
            peek: bytes = ForwardMatchField(BytesField(length=2))
            middle: 'Schema' = SchemaField(length=8, schema=Middle, packet=carry_cut({}))

        parsed = Peeked.unpack(io.BytesIO(b'\x00'), 8, {})
        self.assertEqual(cut_at(parsed.middle.child).dropped, 0)

    @staticmethod
    def dropping() -> 'Type[Schema]':
        """A schema that, read from an octet of data ending with it, drops 2 octets past its cut."""
        from pcapkit.corekit.fields.strings import BytesField
        from pcapkit.protocols.schema import Schema, schema_final

        @schema_final
        class Dropping(Schema):
            a: bytes = BytesField(length=2)
            b: bytes = BytesField(length=8)
            c: bytes = BytesField(length=4)

        return Dropping

    def test_an_mptcp_option_cut_inside_its_subtype_stands(self) -> None:
        """Its subtype cut, the layout read is the zero subtype's, so the option reads short (#3830)."""
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # an ACK of Data Offset 7, its options an 8-octet Multipath TCP option cut after its Kind and Length
        data = bytes.fromhex('0050' 'c350' '00000001' '00000000' '7010' 'ffff' '0000' '0000' '1e08')
        try:
            info = TCP(data, len(data)).info
        except ProtocolError as error:
            self.fail(f'refused: {error}')
        self.assertEqual(info.get('__short_read__'), ('options', 2))
        self.assertEqual(int(next(iter(info.options.keys()))), 30)


if __name__ == '__main__':
    unittest.main()
