# -*- coding: utf-8 -*-
"""The ICMP registrars write the registries they name, and nothing else.

``register_icmp_type`` takes the family from the enum its code is a member of,
validates the code against that enum, and writes through the family class's own
``register_type``. The extension object, Experimental Mobility, CARD option and
CXTP message registrars write the maps on the base class, which ICMPv4 reads
(#2983). Each test restores the shipped entry it overrides.

"""

import io
import re
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a handful of hand-picked routing and rejection cases.
__tier__ = 'ALL'


class RegisterICMPTypeTests(unittest.TestCase):
    """Routing and validation of :func:`register_icmp_type`."""

    def test_icmpv4_code_writes_icmpv4_registry_only(self) -> None:
        """An ICMPv4 type lands in ``ICMPv4.__type__`` and nowhere else."""
        from pcapkit.const.icmp.type import Type
        from pcapkit.foundation.registry.protocols import register_icmp_type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # An experiment type, which no format is shipped for (#2983).
        code = Type.RFC3692_style_Experiment_1
        original = ICMPv4.__type__.get(code)
        try:
            register_icmp_type(code, 'none')
            self.assertEqual(ICMPv4.__type__[code], 'none')
            self.assertIsNone(ICMPv6.__type__.get(code))
        finally:
            if original is None:
                ICMPv4.__type__.pop(code, None)
            else:
                ICMPv4.__type__[code] = original

    def test_icmpv6_code_writes_icmpv6_registry_only(self) -> None:
        """An ICMPv6 type lands in ``ICMPv6.__type__`` and nowhere else."""
        from pcapkit.const.icmpv6.type import Type
        from pcapkit.foundation.registry.protocols import register_icmp_type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        # A private-experimentation type (RFC 4443 section 2.1), which no format is shipped for (#3752).
        code = Type.Private_experimentation_200
        original = ICMPv6.__type__.get(code)
        try:
            register_icmp_type(code, 'none')
            self.assertEqual(ICMPv6.__type__[code], 'none')
            self.assertIsNone(ICMPv4.__type__.get(code))
        finally:
            if original is None:
                ICMPv6.__type__.pop(code, None)
            else:
                ICMPv6.__type__[code] = original

    def test_rejects_a_code_that_is_not_an_icmp_type(self) -> None:
        """A bare int, or a member of another enum, leaves both registries untouched."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.registry.protocols import register_icmp_type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import RegistryError

        before = (dict(ICMPv4.__type__), dict(ICMPv6.__type__))
        with self.assertRaises(RegistryError):
            register_icmp_type(8, 'none')  # type: ignore[arg-type]
        with self.assertRaises(RegistryError):
            register_icmp_type(TransType.ICMP, 'none')  # type: ignore[arg-type]
        self.assertEqual(before, (dict(ICMPv4.__type__), dict(ICMPv6.__type__)))

    def test_rejects_a_method_name_with_no_parser(self) -> None:
        """A name with no ``_read_data_type_*`` method is refused before any write."""
        from pcapkit.const.icmp.type import Type
        from pcapkit.foundation.registry.protocols import register_icmp_type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import RegistryError

        code = Type.Timestamp
        original = ICMPv4.__type__.get(code)
        with self.assertRaises(RegistryError):
            register_icmp_type(code, 'no_such_kind')
        self.assertEqual(ICMPv4.__type__.get(code), original)


class RegisterICMPBaseMapTests(unittest.TestCase):
    """The registrars of the maps :class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` keeps (#2983)."""

    def maps(self) -> 'dict[str, tuple[str, Any, str]]':
        """``registrar -> (map, a shipped code, its shipped method name)``."""
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType
        from pcapkit.const.icmp.extension_class import ExtensionClass
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype

        return {
            'register_icmp_object': ('__object__', ExtensionClass.MPLS_Label_Stack_Class, 'mpls_label_stack'),
            'register_icmp_mobility': ('__mobility__', MobilitySubtype.CARD, 'card'),
            'register_icmp_card_option': ('__card_option__', CARDOptionType.CARD_Request_option, 'request'),
            'register_icmp_cxtp_message': ('__cxtp_message__', CXTPMessageType.CTAR, 'ctar'),
            'register_icmp_fmipv4_option': ('__fmipv4_option__',
                                            FMIPv4OptionType.Link_Layer_Address_Option_Format, 'lla'),
        }

    def test_each_writes_the_base_map_and_restores_by_name(self) -> None:
        """An override lands in the base's map, which both members inherit, and the shipped name restores it."""
        from pcapkit.foundation import registry
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.warnings import RegistryWarning

        def parser(*args: 'object', **kwargs: 'object') -> None: ...

        for name, (attr, code, shipped) in self.maps().items():
            with self.subTest(registrar=name):
                table = getattr(ICMP, attr)
                before = dict(table)
                try:
                    with self.assertWarns(RegistryWarning):
                        getattr(registry, name)(code, (parser, parser))
                    self.assertEqual(getattr(ICMPv4, attr)[code], (parser, parser))
                    self.assertEqual(getattr(ICMPv6, attr)[code], (parser, parser))
                    with self.assertWarns(RegistryWarning):
                        getattr(registry, name)(code, shipped)
                    self.assertEqual(dict(table), before)
                    # Registering the entry already there is a silent no-op.
                    with warnings.catch_warnings():
                        warnings.simplefilter('error', RegistryWarning)
                        getattr(registry, name)(code, shipped)
                finally:
                    table.clear()
                    table.update(before)

    def test_each_rejects_a_method_name_with_no_parser(self) -> None:
        from pcapkit.foundation import registry
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.utilities.exceptions import RegistryError

        for name, (attr, code, _) in self.maps().items():
            with self.subTest(registrar=name):
                before = dict(getattr(ICMP, attr))
                with self.assertRaisesRegex(RegistryError, '^method must be a valid '):
                    getattr(registry, name)(code, 'no_such_kind')
                self.assertEqual(dict(getattr(ICMP, attr)), before)

    def test_a_registered_mobility_pair_reads_and_makes_the_body(self) -> None:
        """A ``(parser, constructor)`` pair for a new subtype is what the message reads and makes with."""
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.foundation.registry import register_icmp_mobility
        from pcapkit.protocols.internet.icmp.data import MobilityMessage
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        class Body(MobilityMessage):
            octets: bytes

        def reader(data, *, message):  # pylint: disable=unused-argument
            return Body(octets=data), b''

        def maker(code, message=None, /, **kwargs):  # pylint: disable=unused-argument
            return message.octets if message is not None else bytes(kwargs.get('octets', b''))

        before = dict(ICMP.__mobility__)
        try:
            register_icmp_mobility(MobilitySubtype.get(200), (reader, maker))
            packet = bytes.fromhex('2900' '0000' 'c8000000') + b'body'
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                parsed = ICMPv4(io.BytesIO(packet), len(packet))
            self.assertEqual(parsed.info.body.octets, b'body')
            self.assertEqual(ICMPv4.from_data(parsed.info).data, packet)
            built = ICMPv4.from_fields(type=41, checksum=b'\x00\x00',
                                       body={'subtype': 200, 'body': {'octets': b'made'}})
            self.assertEqual(built.data, bytes.fromhex('2900' '0000' 'c8000000') + b'made')
        finally:
            ICMP.__mobility__.clear()
            ICMP.__mobility__.update(before)

    def test_a_registered_pair_reads_and_makes_each_item(self) -> None:
        """A pair for an object class, a CARD or FMIPv4 option type or a CXTP message type reads and makes it."""
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType
        from pcapkit.const.icmp.extension_class import ExtensionClass
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType
        from pcapkit.foundation import registry
        from pcapkit.protocols.internet.icmp import data, schema
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        class Object(data.ExtensionObject):
            octets: bytes

        class Option(data.CARDOption):
            octets: bytes

        class Message(data.CXTPMessage):
            octets: bytes

        class FMIPv4Option(data.FMIPv4Option):
            octets: bytes

        def read_object(item, *, message):  # pylint: disable=unused-argument
            return Object(length=item.length, class_num=item.class_num, c_type=item.c_type, octets=item.data)

        def make_object(code, message=None, /, **kwargs):
            octets = message.octets if message is not None else kwargs['octets']
            return schema.UnknownObject(length=4 + len(octets), class_num=code, c_type=0, data=octets)

        def read_option(item, *, message):  # pylint: disable=unused-argument
            return Option(type=item.type, length=item.length, octets=item.data)

        def make_option(code, message=None, /, **kwargs):
            octets = message.octets if message is not None else kwargs['octets']
            return schema.UnknownCARDOption(type=code, length=(2 + len(octets)) // 8, data=octets)

        def read_message(item, *, message):  # pylint: disable=unused-argument
            return Message(version=item.header['version'], type=item.header['type'], v=bool(item.header['v']),
                           length=item.length, octets=item.data)

        def make_message(code, message=None, /, **kwargs):
            octets = message.octets if message is not None else kwargs['octets']
            return bytes([0x20 | code, 0x80]) + (4 + len(octets)).to_bytes(2, 'big') + octets

        def read_fmipv4(item, *, message):  # pylint: disable=unused-argument
            return FMIPv4Option(type=item.type, length=item.length, octets=bytes([item.code]) + item.lla)

        def make_fmipv4(code, message=None, /, **kwargs):
            octets = message.octets if message is not None else kwargs['octets']
            return schema.UnknownFMIPv4Option(type=code, length=(2 + len(octets)) // 8, data=octets)

        quoted = bytes.fromhex('4500001c00010000401100000a0000010a000002' '3039003500080000')
        for name, attr, code, pair, packet, octets, body, item in (
                # A Time Exceeded with a structure of one object of Class-Num 200 (RFC 4884 sections 7 and 8).
                ('register_icmp_object', '__object__', ExtensionClass.get(200), (read_object, make_object),
                 bytes.fromhex('0b00' '0000' '0020' '0000') + quoted + bytes(100)
                 + bytes.fromhex('2000' '0000' '0008' 'c800') + b'body', b'body',
                 {'data': quoted, 'extension': {'checksum': b'\x00\x00', 'objects': [
                     {'class_num': 200, 'octets': b'body'}]}},
                 lambda info: info.extension.objects[0]),
                # A CARD message of one option of type 137 (RFC 4066 section 5.1.2): the registrar takes a member
                # alone, each decoded (#3771), so its shipped entries make way for the pair.
                ('register_icmp_card_option', '__card_option__', CARDOptionType.CARD_MN_AR_signature_option,
                 (read_option, make_option),
                 bytes.fromhex('2900' '0000' '0000' '0000' '8901') + b'option', b'option',
                 {'subtype': 0, 'body': {'options': [{'type': 137, 'octets': b'option'}]}},
                 lambda info: info.body.options[0]),
                # A CXTP message of type 9 (RFC 4067 section 2.5).
                ('register_icmp_cxtp_message', '__cxtp_message__', CXTPMessageType.get(9),
                 (read_message, make_message),
                 bytes.fromhex('2900' '0000' '0100' '0000' '2980' '0008') + b'body', b'body',
                 {'subtype': 1, 'body': {'type': 9, 'octets': b'body'}},
                 lambda info: info.body),
                # An HAck message of one Link-Layer Address option, its pair overriding the shipped one, read
                # through the schema of its type (RFC 4988 section 6.1).
                ('register_icmp_fmipv4_option', '__fmipv4_option__',
                 FMIPv4OptionType.Link_Layer_Address_Option_Format, (read_fmipv4, make_fmipv4),
                 bytes.fromhex('2900' '0000' '0900' '0001' '1401') + b'option', b'option',
                 {'subtype': 9, 'body': {'id': 1, 'options': [{'type': 20, 'octets': b'option'}]}},
                 lambda info: info.body.options[0]),
        ):
            table = getattr(ICMP, attr)
            before, schemas = dict(table), dict(schema.CARDOption.registry)
            try:
                if attr == '__card_option__':
                    del table[code], schema.CARDOption.registry[code]
                with self.subTest(registrar=name), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    getattr(registry, name)(code, pair)
                    parsed = ICMPv4(io.BytesIO(packet), len(packet))
                    self.assertEqual(item(parsed.info).octets, octets)
                    self.assertEqual(ICMPv4.from_data(parsed.info).data.hex(), packet.hex())
                    made = ICMPv4.from_fields(type=packet[0], code=0, checksum=b'\x00\x00', body=body)
                    self.assertEqual(made.data.hex(), packet.hex())
            finally:
                table.clear()
                table.update(before)
                schema.CARDOption.registry.clear()
                schema.CARDOption.registry.update(schemas)

    def test_an_option_short_of_its_registered_schema_reads_undecoded(self) -> None:
        """A CARD option ending inside the schema registered for its type is kept as its octets, and warned of."""
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.corekit.fields.numbers import UInt64Field
        from pcapkit.foundation.registry import register_icmp_card_option
        from pcapkit.protocols.internet.icmp import data, schema
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        class Wide(schema.CARDOption):
            value: int = UInt64Field()

        def reader(item, *, message):  # pylint: disable=unused-argument
            raise AssertionError('read the option short of its schema')

        def maker(code, message=None, /, **kwargs):  # pylint: disable=unused-argument
            raise AssertionError('made the option kept as its octets')

        # As an option whose Length ends inside its fields is warned of and read on (#3236).
        message = 'ICMPv4: [TypeNo 41] [CARD 137] invalid option length: 8 octet(s), short of the fields of its type'
        before, schemas = dict(ICMP.__card_option__), dict(schema.CARDOption.registry)
        try:
            # The registrar takes a member alone (#3745), each decoded (#3771), so its shipped entries make way.
            code = CARDOptionType.CARD_MN_AR_signature_option
            del ICMP.__card_option__[code], schema.CARDOption.registry[code]
            register_icmp_card_option(code, (reader, maker), schema=Wide)
            # A CARD message of one option of 8 octets (RFC 4066 section 5.1.2), the schema reading 10.
            packet = bytes.fromhex('2900' '0000' '0000' '0000' '8901') + b'option'
            with collect_protocol_warnings() as messages:
                parsed = ICMPv4(io.BytesIO(packet), len(packet))
            self.assertEqual((parsed.info.body.options, messages),
                             ((data.UnknownCARDOption(type=137, length=1, data=b'option'),), [message]))
            with collect_protocol_warnings() as messages:
                rebuilt = ICMPv4.from_data(parsed.info)
            self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
            with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                ICMPv4.from_fields(type=41, code=0, checksum=b'\x00\x00', body=parsed.info)
        finally:
            ICMP.__card_option__.clear()
            ICMP.__card_option__.update(before)
            schema.CARDOption.registry.clear()
            schema.CARDOption.registry.update(schemas)

    def test_an_fmipv4_option_short_of_its_registered_schema_reads_undecoded(self) -> None:
        """An FMIPv4 option ending inside the schema registered for its type is kept as its octets, and warned of."""
        from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType
        from pcapkit.corekit.fields.numbers import UInt64Field
        from pcapkit.foundation.registry import register_icmp_fmipv4_option
        from pcapkit.protocols.internet.icmp import data, schema
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        class Wide(schema.FMIPv4Option):
            value: int = UInt64Field()

        def reader(item, *, message):  # pylint: disable=unused-argument
            raise AssertionError('read the option short of its schema')

        def maker(code, message=None, /, **kwargs):  # pylint: disable=unused-argument
            raise AssertionError('made the option kept as its octets')

        code = FMIPv4OptionType.Link_Layer_Address_Option_Format
        message = 'ICMPv4: [TypeNo 41] [FMIPv4 20] invalid option length: 8 octet(s), short of the fields of its type'
        before, schemas = dict(ICMP.__fmipv4_option__), dict(schema.FMIPv4Option.registry)
        try:
            # A type with no entry, so the registrar adds one rather than overwrites it.
            del ICMP.__fmipv4_option__[code], schema.FMIPv4Option.registry[code]
            register_icmp_fmipv4_option(code, (reader, maker), schema=Wide)
            # An HAck message of one option of 8 octets (RFC 4988 section 6), the schema reading 10.
            packet = bytes.fromhex('2900' '0000' '0900' '0001' '1401') + b'option'
            with collect_protocol_warnings() as messages:
                parsed = ICMPv4(io.BytesIO(packet), len(packet))
            self.assertEqual((parsed.info.body.options, messages),
                             ((data.UnknownFMIPv4Option(type=20, length=1, data=b'option'),), [message]))
            with collect_protocol_warnings() as messages:
                rebuilt = ICMPv4.from_data(parsed.info)
            self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [message]))
            with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(message)}$'):
                ICMPv4.from_fields(type=41, code=0, checksum=b'\x00\x00', body=parsed.info)
        finally:
            ICMP.__fmipv4_option__.clear()
            ICMP.__fmipv4_option__.update(before)
            schema.FMIPv4Option.registry.clear()
            schema.FMIPv4Option.registry.update(schemas)


if __name__ == '__main__':
    unittest.main()
