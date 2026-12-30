# -*- coding: utf-8 -*-
""":func:`~pcapkit.corekit.schema.value_rules.check_rules` skips a conditional field the packet does not hold (#4392).

A ruled field a :class:`~pcapkit.corekit.fields.misc.ConditionalField` wraps is
checked only where each condition wrapping it holds on the schema's values, so a
construction giving it a value there, rather than :data:`None`, is neither warned
of nor refused.

Every case builds its own schema in memory and reads no capture.

"""

import contextlib
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Iterator, Optional, Type

    from pcapkit.protocols.schema import Schema

#: Test tier (#1958): pure-Python field rules, the same on every interpreter.
__tier__ = 'LATEST'


@contextlib.contextmanager
def built(how: 'Optional[str]') -> 'Iterator[None]':
    """Check as a layer built ``how`` is, through ``constructing``."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)  # type: ignore[arg-type]
    try:
        yield
    finally:
        constructing.reset(token)


def sample() -> 'Type[Schema]':
    """A schema with a ruled field under one condition, and one under two."""
    from pcapkit.corekit.fields.misc import ConditionalField
    from pcapkit.corekit.fields.numbers import UInt8Field
    from pcapkit.corekit.schema.value_rules import must_be_zero
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Sample(Schema):
        kind: int = UInt8Field()
        maybe: 'Optional[int]' = ConditionalField(UInt8Field(rule=must_be_zero()),
                                                  lambda packet: packet['kind'] == 1)
        # Held unless ``kind`` is 3 (the outer condition) or 2 (the inner one).
        deep: 'Optional[int]' = ConditionalField(
            ConditionalField(UInt8Field(rule=must_be_zero()), lambda packet: packet['kind'] != 2),
            lambda packet: packet['kind'] != 3,
        )

    return Sample


class ConditionalTests(unittest.TestCase):
    """A value given to a field the packet does not hold goes unchecked; one it holds does not."""

    def check(self, kind: 'int', how: 'Optional[str]') -> 'list[str]':
        from pcapkit.corekit.schema.value_rules import check_rules

        schema = sample()(kind=kind, maybe=7, deep=5)
        with collect_protocol_warnings() as messages, built(how):
            check_rules(schema, alias='S')
        return messages

    def test_a_field_the_packet_does_not_hold(self) -> 'None':
        for kind, absent in ((2, 'maybe and the inner condition of deep'), (3, 'maybe and deep')):
            for how in (None, 'data', 'fields'):
                with self.subTest(kind=kind, absent=absent, how=how):
                    self.assertEqual(self.check(kind, how), [])

    def test_a_field_the_packet_holds(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual(self.check(1, None), [
            'S: invalid maybe: reserved bits 0x7, not 0',
            'S: invalid deep: reserved bits 0x5, not 0',
        ])
        with self.assertRaisesRegex(ProtocolError, '^S: invalid maybe: reserved bits 0x7, not 0$'):
            self.check(1, 'fields')

    def test_a_value_of_none_the_packet_holds(self) -> 'None':
        # None packs as zeros, so it is not checked either.
        from pcapkit.corekit.schema.value_rules import check_rules

        with collect_protocol_warnings() as messages, built('fields'):
            check_rules(sample()(kind=1, maybe=None, deep=None), alias='S')
        self.assertEqual(messages, [])

    def test_a_parse_reads_back_as_the_construction_is_checked(self) -> 'None':
        from pcapkit.corekit.schema.value_rules import check_rules

        # Not ``kind`` 2, where the inner condition fails: a parse still reads the outer field's width.
        klass = sample()
        for kind in (1, 3):
            with self.subTest(kind=kind):
                made = klass(kind=kind, maybe=7, deep=5)
                parsed = klass.unpack(bytes(made))
                with collect_protocol_warnings() as expected:
                    check_rules(made, alias='S')
                with collect_protocol_warnings() as messages:
                    check_rules(parsed, alias='S')
                self.assertEqual(messages, expected)


if __name__ == '__main__':
    unittest.main()
