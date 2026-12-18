# -*- coding: utf-8 -*-
"""GitHub issue #3834: one schema field holds a body's warnings until its layer keeps or refuses it.

:class:`~pcapkit.corekit.fields.misc.RefusableSchemaField` reads its schema in a
:class:`~pcapkit.utilities.warnings.hold_warnings` block: a body its ``refused`` callable
refuses, or whose read raises, takes the warnings of its read with it, and a body kept hands
them to the enclosing block that holds, for a trial parse to keep or drop with its layer
(#3791, #3798). The Mobility Header's ``MessageField`` and HTTP/2's ``FrameField`` are built
on it with the constructor they had, and a message whose read raises still hands its
warnings on, which MH's own hold drops with its refusal (#3895) and an MH schema unpacked
outside it reports (#3924).

"""

import inspect
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Callable, Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: What the body's read warns.
READ = 'the body was read'
#: What the body's read raises, at octet ``0xff``.
RAISED = 'the body was refused by its own read'


def body_schema() -> 'Any':
    """A one-octet schema whose read warns :data:`READ`, then raises :data:`RAISED` at ``0xff``."""
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.protocols.schema import Schema, schema_final
    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import SchemaWarning, warn

    @schema_final
    class Body(Schema):
        """One octet."""

        value: 'int' = UInt8Field()

        def post_process(self, packet: 'dict[str, Any]') -> 'Schema':
            warn(READ, SchemaWarning)
            if self.value == 0xFF:
                raise ProtocolError(RAISED)
            return self

    return Body


def unpack(refused: 'Callable[[Any, dict[str, Any]], bool]', octet: 'int', *,
           outer: 'Optional[bool]' = None) -> 'tuple[Any, list[str], list[str]]':
    """Unpack ``octet`` with a field of :func:`body_schema` that ``refused`` decides on.

    Args:
        refused: The field's condition.
        octet: The body.
        outer: Whether an enclosing block that holds drops what it holds; :data:`None`
            for no enclosing block.

    Returns:
        The value or the exception raised, the warnings reported before the enclosing
        block is left, and those reported after.

    """
    from pcapkit.corekit.fields.misc import RefusableSchemaField
    from pcapkit.utilities.warnings import hold_warnings

    field = RefusableSchemaField(length=1, schema=body_schema(), refused=refused)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        if outer is None:
            try:
                result = field.unpack(bytes([octet]), {})  # type: Any
            except Exception as exc:  # pylint: disable=broad-except
                result = exc
            inside = [str(item.message) for item in caught]
        else:
            with hold_warnings() as block:
                try:
                    result = field.unpack(bytes([octet]), {})
                except Exception as exc:  # pylint: disable=broad-except
                    result = exc
                inside = [str(item.message) for item in caught]
                block.discard = outer
    return result, inside, [str(item.message) for item in caught][len(inside):]


class RefusableSchemaFieldTests(unittest.TestCase):
    """Where the warnings of a body's read go."""

    def test_a_body_refused_takes_its_warnings_with_it(self) -> None:
        for outer in (None, False):
            with self.subTest(outer=outer):
                value, inside, after = unpack(lambda *_: True, 1, outer=outer)
                self.assertEqual(value.value, 1)
                self.assertEqual((inside, after), ([], []))

    def test_a_body_kept_hands_its_warnings_on(self) -> None:
        # held by the enclosing block, which reports or drops them with its own
        for outer, after in ((False, [READ]), (True, [])):
            with self.subTest(outer=outer):
                value, inside, reported = unpack(lambda *_: False, 1, outer=outer)
                self.assertEqual(value.value, 1)
                self.assertEqual((inside, reported), ([], after))

    def test_a_body_kept_alone_reports_its_warnings(self) -> None:
        value, inside, after = unpack(lambda *_: False, 1)
        self.assertEqual(value.value, 1)
        self.assertEqual((inside, after), ([READ], []))

    def test_a_read_that_raises_takes_its_warnings_with_it(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for outer in (None, False):
            with self.subTest(outer=outer):
                error, inside, after = unpack(lambda *_: False, 0xFF, outer=outer)
                self.assertIsInstance(error, ProtocolError)
                self.assertEqual(str(error), RAISED)
                self.assertEqual((inside, after), ([], []))

    def test_the_condition_reads_the_value_and_the_packet(self) -> None:
        calls = []  # type: list[tuple[Any, dict[str, Any]]]
        packet = {}  # type: dict[str, Any]

        def refused(value: 'Any', context: 'dict[str, Any]') -> 'bool':
            calls.append((value, context))
            return False

        from pcapkit.corekit.fields.misc import RefusableSchemaField

        field = RefusableSchemaField(length=1, schema=body_schema(), refused=refused)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            value = field.unpack(b'\x01', packet)
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][0], value)
        self.assertIs(calls[0][1], packet)

    def test_a_schema_declaring_one_decides_from_its_own_fields(self) -> None:
        """Declared in a schema, the field is copied per packet and given its context."""
        from pcapkit.corekit.fields.misc import RefusableSchemaField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.protocols.schema import Schema, schema_final

        Body = body_schema()

        @schema_final
        class Outer(Schema):
            """A flag, then a body the flag refuses."""

            flag: 'int' = UInt8Field()
            body: 'Any' = RefusableSchemaField(length=1, schema=Body, refused=lambda _, pkt: pkt['flag'] == 1)

        for flag, reported in ((0, [READ]), (1, [])):
            with self.subTest(flag=flag):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    schema = Outer.unpack(bytes([flag, 7]), 2, None)
                self.assertEqual(schema.body.value, 7)
                self.assertEqual([str(item.message) for item in caught], reported)

    def test_refused_is_keyword_only_and_required(self) -> None:
        from pcapkit.corekit.fields.misc import RefusableSchemaField, SchemaField

        base = list(inspect.signature(SchemaField.__init__).parameters.values())
        params = list(inspect.signature(RefusableSchemaField.__init__).parameters.values())
        self.assertEqual([(p.name, p.kind) for p in params[:-1]], [(p.name, p.kind) for p in base])
        self.assertEqual((params[-1].name, params[-1].kind, params[-1].default),
                         ('refused', inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.empty))
        with self.assertRaises(TypeError):
            RefusableSchemaField(length=1, schema=body_schema())  # type: ignore[call-arg]


class LayerFieldTests(unittest.TestCase):
    """The Mobility Header's and HTTP/2's fields, built on it."""

    def test_they_keep_their_constructor(self) -> None:
        from pcapkit.corekit.fields.misc import RefusableSchemaField, SchemaField
        from pcapkit.protocols.application.httpv2.schema import FrameField, GoawayFrame
        from pcapkit.protocols.internet.mh.schema import BindingRefreshRequestMessage, MessageField

        base = [(p.name, p.kind) for p in inspect.signature(SchemaField.__init__).parameters.values()]
        for cls, schema in ((MessageField, BindingRefreshRequestMessage), (FrameField, GoawayFrame)):
            with self.subTest(field=cls.__name__):
                self.assertTrue(issubclass(cls, RefusableSchemaField))
                params = inspect.signature(cls.__init__).parameters.values()
                self.assertEqual([(p.name, p.kind) for p in params], base)
                self.assertIs(cls(length=8, schema=schema).schema, schema)

    def test_a_message_kept_behind_ipv6_hands_its_warnings_on(self) -> None:
        """Behind IPv6, a cut message MH keeps is ``Raw``, its warnings gone with the trial parse."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw

        # a Home Test Init of Header Len 0, whose fields the data ends inside: kept, and warned of
        message = bytes.fromhex('3b0001000000')
        data = (bytes.fromhex('60000000') + len(message).to_bytes(2, 'big') + bytes([135, 64])
                + bytes(15) + b'\x01' + bytes(15) + b'\x02' + message)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = IPv6(data, len(data))
        self.assertIs(type(parsed.payload), Raw)  # type: ignore[attr-defined]
        self.assertEqual([str(item.message) for item in caught], [])

    def test_a_message_whose_read_raises_is_refused_alone(self) -> None:
        """Parsed on its own, MH drops the kept option's warning its raising message hands on (#3895)."""
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        # Binding Refresh Request: a Binding Refresh Advice option whose Length exceeds its
        # fields, which is kept, then a PadN option running past the message, which raises
        data = bytes.fromhex('3b010000' '0000' '0000' '02040001' '0000' '0110')
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with self.assertRaisesRegex(ProtocolError, 'runs past the end of the data'):
                MH(data, len(data))
        self.assertEqual([str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)], [])

    def test_a_message_whose_read_raises_hands_its_warnings_on_outside_mh(self) -> None:
        """Outside MH's hold, an MH schema reports the kept option's warning its raising message hands on (#3924)."""
        from pcapkit.protocols.internet.mh.schema import MH as Schema_MH
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        # the Mobility Header of the test above
        data = bytes.fromhex('3b010000' '0000' '0000' '02040001' '0000' '0110')
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with self.assertRaisesRegex(ProtocolError, 'runs past the end of the data'):
                Schema_MH.unpack(data, len(data), None)
        self.assertEqual([str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)],
                         ['Field options has an option whose Length disagrees with its fields: '
                          '<Option.Binding_Refresh_Advice: 2> at offset 0 of 8 declares 6 octet(s), '
                          'more than its fields take (4)'])


if __name__ == '__main__':
    unittest.main()
