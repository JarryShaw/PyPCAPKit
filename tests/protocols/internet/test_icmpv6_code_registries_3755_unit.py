# -*- coding: utf-8 -*-
"""ICMPv6 reads and makes a ``code`` as a member of its type's IANA Code registry. C.f. #3755.

:data:`~pcapkit.protocols.internet.icmpv6.const.CODE_REGISTRIES` names the registry of
each type it keys. A parse resolves the Code octet with the registry's ``get``, and
``make()`` takes the member or an :class:`int`, through ``_make_index``, refusing a name.

"""
from __future__ import annotations

import io
import unittest

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Type -> the registry's module and class, under :mod:`pcapkit.const.icmpv6`, and the
#: CSV its crawler reads, IANA's Code registry of that type.
KEYED = {
    1: ('destination_unreachable_code', 'DestinationUnreachableCode', 'icmpv6-parameters-codes-2.csv'),
    3: ('time_exceeded_code', 'TimeExceededCode', 'icmpv6-parameters-codes-4.csv'),
    4: ('parameter_problem_code', 'ParameterProblemCode', 'icmpv6-parameters-codes-5.csv'),
    138: ('router_renumbering_code', 'RouterRenumberingCode', 'icmpv6-parameters-codes-16.csv'),
    139: ('node_information_query_code', 'NodeInformationQueryCode', 'icmpv6-parameters-codes-17.csv'),
    140: ('node_information_response_code', 'NodeInformationResponseCode', 'icmpv6-parameters-codes-18.csv'),
    144: ('home_agent_address_discovery_request_code', 'HomeAgentAddressDiscoveryRequestCode',
          'icmpv6-parameters-codes-21.csv'),
    145: ('home_agent_address_discovery_reply_code', 'HomeAgentAddressDiscoveryReplyCode',
          'icmpv6-parameters-codes-22.csv'),
    146: ('mobile_prefix_solicitation_code', 'MobilePrefixSolicitationCode', 'icmpv6-parameters-codes-23.csv'),
    147: ('mobile_prefix_advertisement_code', 'MobilePrefixAdvertisementCode', 'icmpv6-parameters-codes-24.csv'),
    160: ('extended_echo_request_code', 'ExtendedEchoRequestCode', 'icmpv6-parameters-codes-type-160.csv'),
    161: ('extended_echo_reply_code', 'ExtendedEchoReplyCode', 'icmpv6-parameters-codes-type-161.csv'),
}


def reply(code: int) -> bytes:
    """An Extended Echo Reply of ``code``: identifier 0x1234, sequence number 1, state 0 and the A and IPv6 bits."""
    return bytes([161, code, 0, 0, 0x12, 0x34, 1, 0b000_00_101])


#: Type -> a message of that type, its Code octet the second.
FRAMES = {
    1: bytes([1, 4, 0, 0, 0, 0, 0, 0]),
    3: bytes([3, 1, 0, 0, 0, 0, 0, 0]),
    4: bytes([4, 2, 0, 0, 0, 0, 0, 0]),
    # A Sequence Number Reset, which carries no message body.
    138: bytes([138, 255, 0, 0, *[0] * 12]),
    # A NOOP Query, its code 1 declaring an empty Subject, and a refused Reply.
    139: bytes([139, 1, 0, 0, *[0] * 12]),
    140: bytes([140, 1, 0, 0, *[0] * 12]),
    144: bytes([144, 0, 0, 0, 0x12, 0x34, 0, 0]),
    145: bytes([145, 0, 0, 0, 0x12, 0x34, 0, 0]),
    146: bytes([146, 0, 0, 0, 0x12, 0x34, 0, 0]),
    147: bytes([147, 0, 0, 0, 0x12, 0x34, 0, 0]),
    # The L bit set, and an Interface Identification Object naming ifIndex 1.
    160: bytes([160, 0, 0, 0, 0x12, 0x34, 1, 1, 0x20, 0, 0xDC, 0xF4, 0, 8, 3, 2, 0, 0, 0, 1]),
    161: reply(2),
}


class CodeRegistryTests(unittest.TestCase):
    """Each keyed type's ``code``, on a parse and in ``make()``."""

    def test_each_type_names_its_registry(self) -> None:
        import importlib

        from pcapkit.protocols.internet.icmpv6.const import CODE_REGISTRIES

        self.assertEqual({int(kind): (registry.__module__, registry.__name__)
                          for kind, registry in CODE_REGISTRIES.items()},
                         {kind: (f'pcapkit.const.icmpv6.{module}', klass) for kind, (module, klass, _) in KEYED.items()})
        for kind, (module, klass, csv) in KEYED.items():
            with self.subTest(type=kind):
                crawler = getattr(importlib.import_module(f'pcapkit.vendor.icmpv6.{module}'), klass)
                self.assertEqual(crawler.LINK, f'https://www.iana.org/assignments/icmpv6-parameters/{csv}')

    def test_each_keyed_type_reads_a_member_of_its_registry(self) -> None:
        import importlib

        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        self.assertEqual(set(FRAMES), set(KEYED))
        for kind, packet in FRAMES.items():
            module, klass, _ = KEYED[kind]
            registry = getattr(importlib.import_module(f'pcapkit.const.icmpv6.{module}'), klass)
            with self.subTest(type=kind):
                info = ICMPv6(io.BytesIO(packet), len(packet)).info
                self.assertIsInstance(info.code, registry)
                self.assertEqual(int(info.code), packet[1])
                self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())

    def test_a_parse_reads_the_member(self) -> None:
        from pcapkit.const.icmpv6.extended_echo_reply_code import ExtendedEchoReplyCode
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for code, name in ((2, 'No_Such_Interface'), (9, 'Unassigned')):
            packet = reply(code)
            with self.subTest(code=code):
                info = ICMPv6(io.BytesIO(packet), len(packet)).info
                self.assertIsInstance(info.code, ExtendedEchoReplyCode)
                self.assertEqual((info.code.name, int(info.code)), (name, code))
                self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())

    def test_a_parse_reads_an_error_or_a_nameless_code(self) -> None:
        from pcapkit.const.icmpv6.destination_unreachable_code import DestinationUnreachableCode
        from pcapkit.const.icmpv6.home_agent_address_discovery_request_code import \
            HomeAgentAddressDiscoveryRequestCode
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        cases = (
            # An error message's code: 4, port unreachable.
            (bytes([1, 4, 0, 0, 0, 0, 0, 0]), DestinationUnreachableCode, 'port_unreachable'),
            # IANA names no code of type 144, so code 0 resolves as unassigned.
            (bytes([144, 0, 0, 0, 0x12, 0x34, 0, 0]), HomeAgentAddressDiscoveryRequestCode, 'Unassigned'),
        )
        for packet, registry, name in cases:
            with self.subTest(packet=packet.hex()):
                info = ICMPv6(io.BytesIO(packet), len(packet)).info
                self.assertIsInstance(info.code, registry)
                self.assertEqual((info.code.name, int(info.code)), (name, packet[1]))
                self.assertEqual(ICMPv6.from_data(info).data.hex(), packet.hex())

    def test_make_takes_the_member_or_an_int(self) -> None:
        from pcapkit.const.icmpv6.extended_echo_reply_code import ExtendedEchoReplyCode
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        body = {'id': 0x1234, 'seq': 1, 'active': True, 'ipv6': True}
        for code in (ExtendedEchoReplyCode.No_Such_Interface, 2):
            with self.subTest(code=code):
                # NOTE: ``from_fields`` hands the schema ``make()`` returns to ``read()``, which keys ``code``
                # again, so only that schema shows ``make()``'s own resolution.
                schema = object.__new__(ICMPv6).make(type=161, code=code, checksum=b'\x00\x00', body=body)
                self.assertIs(schema.code, ExtendedEchoReplyCode.No_Such_Interface)
                made = ICMPv6.from_fields(type=161, code=code, body=body)
                self.assertIs(made.info.code, ExtendedEchoReplyCode.No_Such_Interface)
                self.assertEqual(made.data.hex(), reply(2).hex())

    def test_make_refuses_a_name(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for code in ('No_Such_Interface', True, 256):
            with self.subTest(code=code), self.assertRaises(ProtocolError):
                ICMPv6.from_fields(type=161, code=code, body={'id': 0x1234, 'seq': 1})

    def test_an_unkeyed_type_keeps_an_int(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        made = ICMPv6.from_fields(type=128, code=0, body={'id': 1, 'seq': 1})
        self.assertIs(type(made.info.code), int)


if __name__ == '__main__':
    unittest.main()
