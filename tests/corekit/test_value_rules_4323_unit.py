# -*- coding: utf-8 -*-
"""A field declares its reserved bits as ``rule=must_be_zero(...)`` (#4323).

These cases pin :func:`~pcapkit.corekit.schema.value_rules.must_be_zero`, the
``rule`` keyword every field takes, and
:func:`~pcapkit.corekit.schema.value_rules.check_rules` on a parse, a rebuild and
a construction, under each engine's verdict, with the conditional form; the
refusal of a rule under a selection, which :func:`check_rules` does not check;
and TCP (RFC 9293 section 3.1), the first site, under every
:envvar:`PCAPKIT_MIMIC` value.

Every case builds its own octets in memory and reads no capture.

"""

import contextlib
import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional, Type

    from pcapkit.protocols.schema import Schema

#: Test tier (#1958): pure-Python field rules, the same on every interpreter.
__tier__ = 'LATEST'

ENGINES = (None, 'wireshark', 'dpkt', 'scapy')
#: A 20-octet TCP header with the three Reserved bits set (RFC 9293 section 3.1).
TCP_RESERVED = bytes.fromhex('000100020000000000000000') + b'\x5e\x02\0\0\0\0\0\0'


@contextlib.contextmanager
def built(how: 'Optional[str]') -> 'Iterator[None]':
    """Read as a layer built ``how`` is, through ``constructing``."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)  # type: ignore[arg-type]
    try:
        yield
    finally:
        constructing.reset(token)


def sample() -> 'Type[Schema]':
    """A schema with each form of rule: whole, masked, by subfield, conditional and inside a wrapper."""
    from pcapkit.corekit.fields.misc import ConditionalField
    from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field
    from pcapkit.corekit.fields.strings import BitField, BytesField
    from pcapkit.corekit.schema.value_rules import must_be_zero
    from pcapkit.protocols.schema import Schema, schema_final

    @schema_final
    class Sample(Schema):
        kind: int = UInt8Field()
        whole: int = UInt8Field(rule=must_be_zero())
        masked: int = UInt16Field(rule=must_be_zero(mask=0x00F0))
        bits: 'dict[str, int]' = BitField(length=1, rule=must_be_zero('low'), namespace={
            'high': (0, 4), 'low': (4, 4),
        })
        packed: 'dict[str, int]' = BitField(length=1, rule=must_be_zero(mask=0x0F), namespace={
            'high': (0, 4), 'low': (4, 4),
        })
        lead: bytes = BytesField(length=2, rule=must_be_zero(mask=b'\xff'))
        when: int = UInt8Field(rule=must_be_zero(where=lambda schema: schema['kind'] == 1))
        maybe: 'Optional[int]' = ConditionalField(UInt8Field(rule=must_be_zero()),
                                                  lambda packet: packet['kind'] == 1)

    return Sample


class MustBeZeroTests(unittest.TestCase):
    """The rule's declaration, and the fields it fits."""

    def test_forms(self) -> 'None':
        from pcapkit.corekit.schema.value_rules import MustBeZero, must_be_zero

        self.assertEqual(must_be_zero(), MustBeZero((), None, None))
        self.assertEqual(must_be_zero('a', 'b'), MustBeZero(('a', 'b'), None, None))
        self.assertEqual(must_be_zero(mask=b'\x01').mask, b'\x01')

    def test_refused_declarations(self) -> 'None':
        from pcapkit.corekit.schema.value_rules import must_be_zero

        for args, kwargs, error in (
            ((1,), {}, TypeError), ((), {'mask': True}, TypeError), ((), {'mask': 1.0}, TypeError),
            ((), {'where': 1}, TypeError), (('a',), {'mask': 1}, ValueError), ((), {'mask': 0}, ValueError),
            ((), {'mask': -1}, ValueError), ((), {'mask': b'\0'}, ValueError),
        ):
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(error):
                must_be_zero(*args, **kwargs)

    def test_a_field_takes_only_a_rule_it_fits(self) -> 'None':
        from pcapkit.corekit.fields.ipaddress import IPv4AddressField, IPv4InterfaceField, IPv6InterfaceField
        from pcapkit.corekit.fields.misc import ConditionalField, ForwardMatchField, SwitchField
        from pcapkit.corekit.fields.numbers import UInt8Field, UInt16Field, UInt32Field
        from pcapkit.corekit.fields.strings import BitField, BytesField, StringField
        from pcapkit.corekit.schema.value_rules import must_be_zero

        with self.assertRaisesRegex(TypeError, 'must_be_zero'):
            UInt8Field(rule=0)
        with self.assertRaisesRegex(ValueError, 'no subfields'):
            UInt8Field(rule=must_be_zero('a'))
        with self.assertRaisesRegex(ValueError, r"\['b'\]"):
            BitField(length=1, namespace={'a': (0, 8)}, rule=must_be_zero('b'))
        # A bytes mask on an integer would be read as bytes(int), that many zeros.
        for field in (UInt16Field, UInt32Field, IPv4AddressField):
            with self.subTest(field=field.__name__), self.assertRaisesRegex(ValueError, 'no octets'):
                field(rule=must_be_zero(mask=b'\xff'))
        with self.assertRaisesRegex(TypeError, 'StringField holds no value'):
            StringField(length=2, rule=must_be_zero())
        # An interface holds a network too, so a whole-field rule would pass 0.0.0.0/24.
        for field in (IPv4InterfaceField, IPv6InterfaceField):
            with self.subTest(field=field.__name__), self.assertRaisesRegex(TypeError, 'holds no value'):
                field(rule=must_be_zero())
        with self.assertRaisesRegex(TypeError, 'StringField holds no value'):
            ConditionalField(StringField(length=2), lambda _: True, rule=must_be_zero())
        # No rule under a selection, at any depth of wrapping.
        selections = (
            lambda: SwitchField(lambda _: UInt32Field()),
            lambda: ForwardMatchField(UInt32Field()),
            lambda: ConditionalField(SwitchField(lambda _: UInt32Field()), lambda _: True),
            lambda: ConditionalField(ConditionalField(ForwardMatchField(UInt32Field()), lambda _: True),
                                     lambda _: True),
        )
        for index, selection in enumerate(selections):
            for rule in (must_be_zero(), must_be_zero(mask=b'\xff'), must_be_zero(mask=1)):
                with self.subTest(selection=index, rule=rule), self.assertRaisesRegex(TypeError, 'no rule under a'):
                    wrapper = selection()
                    type(wrapper)(*self.arguments(wrapper), rule=rule)
        ConditionalField(BitField(length=1, namespace={'a': (0, 8)}), lambda _: True, rule=must_be_zero('a'))
        BytesField(length=2, rule=must_be_zero(mask=b'\xff'))
        IPv4AddressField(rule=must_be_zero(mask=0xFF))
        self.assertIsNone(UInt8Field().rule)

    @staticmethod
    def arguments(wrapper: 'Any') -> 'tuple[Any, ...]':
        """The arguments ``wrapper`` was declared with, to declare it again with a rule."""
        from pcapkit.corekit.fields.misc import ConditionalField, SwitchField

        if isinstance(wrapper, ConditionalField):
            return wrapper.field, wrapper._condition  # pylint: disable=protected-access
        if isinstance(wrapper, SwitchField):
            return (wrapper._selector,)  # pylint: disable=protected-access
        return (wrapper.field,)

    def test_a_wrapper_hands_on_its_rule(self) -> 'None':
        from pcapkit.corekit.fields.misc import ConditionalField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.schema.value_rules import must_be_zero

        inner, own = must_be_zero(), must_be_zero(mask=1)
        self.assertIs(ConditionalField(UInt8Field(rule=inner), lambda _: True).rule, inner)
        wrapper = ConditionalField(UInt8Field(rule=inner), lambda _: True, rule=own)
        self.assertIs(wrapper.rule, own)
        self.assertIs(wrapper({}).field.rule, own)
        deep = ConditionalField(ConditionalField(UInt8Field(), lambda _: True), lambda _: True, rule=inner)
        self.assertIs(deep.rule, inner)


class SelectionTests(unittest.TestCase):
    """A ruled field is refused where a selection or a list would yield it, unchecked."""

    def test_a_wrapper_refuses_a_ruled_field_at_declaration(self) -> 'None':
        from pcapkit.corekit.fields.collections import ListField
        from pcapkit.corekit.fields.misc import ConditionalField, ForwardMatchField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.schema.value_rules import must_be_zero

        for label, declare in (
            ('ForwardMatchField', lambda: ForwardMatchField(UInt8Field(rule=must_be_zero()))),
            ('ForwardMatchField(ConditionalField)',
             lambda: ForwardMatchField(ConditionalField(UInt8Field(rule=must_be_zero()), lambda _: True))),
            ('ListField', lambda: ListField(item_type=UInt8Field(rule=must_be_zero()))),
        ):
            with self.subTest(label), self.assertRaisesRegex(TypeError, 'declares a value rule'):
                declare()
        ForwardMatchField(UInt8Field())
        ListField(item_type=UInt8Field())

    def test_a_selection_refuses_a_ruled_field_when_made(self) -> 'None':
        from pcapkit.corekit.fields.misc import ConditionalField, ForwardMatchField, SwitchField
        from pcapkit.corekit.fields.numbers import UInt8Field
        from pcapkit.corekit.schema.value_rules import must_be_zero
        from pcapkit.protocols.schema import Schema, schema_final

        def ruled(kind: 'int') -> 'Any':
            return UInt8Field(rule=must_be_zero()) if kind else UInt8Field()

        nested = (
            ('SwitchField', lambda: SwitchField(lambda pkt: ruled(pkt['kind']))),
            ('ConditionalField(SwitchField)',
             lambda: ConditionalField(SwitchField(lambda pkt: ruled(pkt['kind'])), lambda _: True)),
            ('SwitchField(SwitchField)',
             lambda: SwitchField(lambda _: SwitchField(lambda pkt: ruled(pkt['kind'])))),
            ('SwitchField(ConditionalField)',
             lambda: SwitchField(lambda pkt: ConditionalField(ruled(pkt['kind']), lambda _: True))),
            ('ForwardMatchField(SwitchField)',
             lambda: ForwardMatchField(SwitchField(lambda pkt: ruled(pkt['kind'])))),
        )
        for label, declare in nested:
            @schema_final
            class Switched(Schema):
                kind: int = UInt8Field()
                body: int = declare()

            with self.subTest(label), self.assertRaisesRegex(TypeError, 'declares a value rule'):
                Switched.unpack(b'\1\3')
            with self.subTest(label, ruled=False):
                self.assertEqual(Switched.unpack(b'\0\3')['body'], 3)

    def test_parsed_icmp_schemas_hold_no_rule(self) -> 'None':
        # ICMP's SwitchFields select on fields its reader fills in; check_rules must not re-run them.
        from pcapkit.corekit.schema.value_rules import check_rules
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        cases = (
            (ICMPv4, '0800f7fe00010001'),
            (ICMPv4, '0d00f2fd00010001' + '00' * 12),
            (ICMPv4, '0303fcfc00000000' + '4500001c000000004011' + '0000' + '7f000001' * 2 + '0000000000080000'),
            (ICMPv4, '0900000001020708' + '7f000001' + '00000000'),
            (ICMPv6, '8000000000010001'),
            (ICMPv6, '8600000040000708' + '00' * 8),
        )
        for cls, octets in cases:
            with self.subTest(cls=cls.__name__, octets=octets):
                with collect_protocol_warnings():
                    schema = cls(bytes.fromhex(octets)).__header__
                with collect_protocol_warnings() as messages:
                    check_rules(schema, alias=cls.__name__)
                self.assertEqual(messages, [])


class CheckRulesTests(unittest.TestCase):
    """:func:`check_rules` on a parse, a rebuild and a construction, by verdict."""

    #: Every rule of :func:`sample` broken, with ``kind`` 1 so the conditional ones hold.
    BROKEN = bytes([1, 0x02, 0x12, 0x3F, 0x5A, 0xA5, 0x80, 0xFF, 0x04, 0x07])
    REPORTS = [
        'S: invalid whole: reserved bits 0x2, not 0',
        'S: invalid masked: reserved bits 0x30, not 0',
        'S: invalid low: reserved bits 0xa, not 0',
        'S: invalid packed: reserved bits 0x5, not 0',
        'S: invalid lead: reserved bits 0x80, not 0',
        'S: invalid when: reserved bits 0x4, not 0',
        'S: invalid maybe: reserved bits 0x7, not 0',
    ]

    def check(self, octets: 'bytes', how: 'Optional[str]' = None, verdict: 'Any' = None) -> 'list[str]':
        from pcapkit.corekit.schema.value_rules import check_rules

        schema = sample().unpack(octets)
        with collect_protocol_warnings() as messages, built(how):
            check_rules(schema, alias='S', verdict=verdict)
        return messages

    def test_a_parse_and_a_rebuild_warn_of_each(self) -> 'None':
        for how in (None, 'data'):
            with self.subTest(how=how):
                self.assertEqual(self.check(self.BROKEN, how), self.REPORTS)

    def test_a_tag_leads_the_field(self) -> 'None':
        from pcapkit.corekit.schema.value_rules import check_rules

        with collect_protocol_warnings() as messages:
            check_rules(sample().unpack(self.BROKEN), alias='S', tag='[OptNo 1] ')
        self.assertEqual(messages[0], 'S: [OptNo 1] invalid whole: reserved bits 0x2, not 0')

    def test_a_construction_refuses_the_first(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, '^S: invalid whole: reserved bits 0x2, not 0$'):
            self.check(self.BROKEN, 'fields')

    def test_engine_verdicts(self) -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        for how in (None, 'data', 'fields'):
            with self.subTest(how=how, verdict='accept'):
                self.assertEqual(self.check(self.BROKEN, how, 'accept'), [])
        self.assertEqual(self.check(self.BROKEN, None, 'flag'), self.REPORTS)
        with self.assertRaises(ProtocolError):
            self.check(self.BROKEN, 'fields', 'flag')
        with self.assertRaises(ProtocolError):
            self.check(self.BROKEN, None, 'refuse')
        self.assertEqual(self.check(self.BROKEN, 'data', 'refuse'), self.REPORTS)

    def test_bits_outside_the_rule_and_conditions_not_holding(self) -> 'None':
        # ``kind`` 2: ``when`` is not reserved and ``maybe`` absent; the rest hold only unreserved bits.
        octets = bytes([2, 0, 0x0F, 0x0F, 0xF0, 0xF0, 0, 0x01, 0xFF])
        for how in (None, 'fields'):
            with self.subTest(how=how):
                self.assertEqual(self.check(octets, how), [])


class SiteTests(unittest.TestCase):
    """TCP's Reserved bits, under each engine."""

    def test_a_parse_and_a_rebuild(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        message = 'TCP: invalid reserved: reserved bits 0x7, not 0'
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                with collect_protocol_warnings() as parsed:
                    layer = TCP(TCP_RESERVED)
                with collect_protocol_warnings() as rebuilt:
                    again = TCP.from_data(layer.info)
                self.assertEqual(again.data, TCP_RESERVED)
                expected = [] if engine else [message]
                self.assertEqual(parsed, expected)
                self.assertEqual(rebuilt, expected)

    def test_a_construction(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine):
                if engine is None:
                    with self.assertRaisesRegex(ProtocolError, 'TCP: invalid reserved: reserved bits 0x5'):
                        TCP.from_fields(srcport=1, dstport=2, reserved=0b101)
                    continue
                with collect_protocol_warnings() as messages:
                    layer = TCP.from_fields(srcport=1, dstport=2, reserved=0b101)
                self.assertEqual(messages, [])
                self.assertEqual(layer.data[12] & 0b1110, 0b1010)

    def test_bits_not_reserved_read_silently(self) -> 'None':
        from pcapkit.protocols.transport.tcp.protocol import TCP

        # Bit 7, AE (RFC 9768), and every flag set; none is reserved.
        octets = TCP_RESERVED[:12] + b'\x51\xff' + TCP_RESERVED[14:]
        for engine in ENGINES:
            with self.subTest(engine=engine), mimic(engine), collect_protocol_warnings() as messages:
                TCP.from_data(TCP(octets).info)
                TCP.from_fields(srcport=1, dstport=2)
            self.assertEqual(messages, [])


if __name__ == '__main__':
    unittest.main()
