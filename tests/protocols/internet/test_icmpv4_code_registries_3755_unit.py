# -*- coding: utf-8 -*-
"""ICMPv4 reads and makes a ``code`` as a member of its type's IANA Code registry. C.f. #3755.

:data:`~pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES` names the registry of
each type it keys. A parse resolves the Code octet with the registry's ``get``, and
``make()`` takes the member or an :class:`int`, through ``_make_index``, refusing a name.

"""
from __future__ import annotations

import io
import unittest

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Type -> the registry's module and class, under :mod:`pcapkit.const.icmp`, and the
#: CSV its crawler reads, IANA's Code registry of that type.
KEYED = {
    3: ('destination_unreachable_code', 'DestinationUnreachableCode', 'icmp-parameters-codes-3.csv'),
    5: ('redirect_code', 'RedirectCode', 'icmp-parameters-codes-5.csv'),
    6: ('alternate_host_address_code', 'AlternateHostAddressCode', 'icmp-parameters-codes-6.csv'),
    9: ('router_advertisement_code', 'RouterAdvertisementCode', 'icmp-parameters-codes-9.csv'),
    11: ('time_exceeded_code', 'TimeExceededCode', 'icmp-parameters-codes-11.csv'),
    12: ('parameter_problem_code', 'ParameterProblemCode', 'icmp-parameters-codes-12.csv'),
    40: ('photuris_code', 'PhoturisCode', 'icmp-parameters-codes-40.csv'),
    42: ('extended_echo_request_code', 'ExtendedEchoRequestCode', 'icmp-parameters-codes-42.csv'),
    43: ('extended_echo_reply_code', 'ExtendedEchoReplyCode', 'icmp-parameters-codes-43.csv'),
}


def reply(code: int) -> bytes:
    """An Extended Echo Reply of ``code``: identifier 0x1234, sequence number 1, state 0 and the A and IPv4 bits."""
    return bytes([43, code, 0, 0, 0x12, 0x34, 1, 0b000_00_110])


#: Type -> a message of that type, its Code octet the second.
FRAMES = {
    3: bytes([3, 3, 0, 0, 0, 0, 0, 0]),
    # Gateway 192.0.2.1, quoting no datagram.
    5: bytes([5, 1, 0, 0, 192, 0, 2, 1]),
    6: bytes([6, 0, 0, 0, 0, 0, 0, 0]),
    # One router address, 192.0.2.1, at preference 0.
    9: bytes([9, 16, 0, 0, 1, 2, 0, 30, 192, 0, 2, 1, 0, 0, 0, 0]),
    11: bytes([11, 1, 0, 0, 0, 0, 0, 0]),
    12: bytes([12, 2, 0, 0, 0, 0, 0, 0]),
    40: bytes([40, 4, 0, 0, 0, 0, 0, 0]),
    # The L bit set, and an Interface Identification Object naming ifIndex 1.
    42: bytes([42, 0, 0, 0, 0x12, 0x34, 1, 1, 0x20, 0, 0xDC, 0xF4, 0, 8, 3, 2, 0, 0, 0, 1]),
    43: reply(2),
}


class CodeRegistryTests(unittest.TestCase):
    """Each keyed type's ``code``, on a parse and in ``make()``."""

    def test_each_type_names_its_registry(self) -> None:
        import importlib

        from pcapkit.protocols.internet.icmpv4.const import CODE_REGISTRIES

        self.assertEqual({int(kind): (registry.__module__, registry.__name__)
                          for kind, registry in CODE_REGISTRIES.items()},
                         {kind: (f'pcapkit.const.icmp.{module}', klass) for kind, (module, klass, _) in KEYED.items()})
        for kind, (module, klass, csv) in KEYED.items():
            with self.subTest(type=kind):
                crawler = getattr(importlib.import_module(f'pcapkit.vendor.icmp.{module}'), klass)
                self.assertEqual(crawler.LINK, f'https://www.iana.org/assignments/icmp-parameters/{csv}')

    def test_each_keyed_type_reads_a_member_of_its_registry(self) -> None:
        import importlib

        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        self.assertEqual(set(FRAMES), set(KEYED))
        for kind, packet in FRAMES.items():
            module, klass, _ = KEYED[kind]
            registry = getattr(importlib.import_module(f'pcapkit.const.icmp.{module}'), klass)
            with self.subTest(type=kind):
                info = ICMPv4(io.BytesIO(packet), len(packet)).info
                self.assertIsInstance(info.code, registry)
                self.assertEqual(int(info.code), packet[1])
                self.assertEqual(ICMPv4.from_data(info).data.hex(), packet.hex())

    def test_a_parse_reads_the_member(self) -> None:
        from pcapkit.const.icmp.alternate_host_address_code import AlternateHostAddressCode
        from pcapkit.const.icmp.destination_unreachable_code import DestinationUnreachableCode
        from pcapkit.const.icmp.extended_echo_reply_code import ExtendedEchoReplyCode
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        cases = (
            (reply(2), ExtendedEchoReplyCode, 'No_Such_Interface'),
            (reply(9), ExtendedEchoReplyCode, 'Unassigned'),
            # An error message's code: 3, port unreachable.
            (bytes([3, 3, 0, 0, 0, 0, 0, 0]), DestinationUnreachableCode, 'Port_Unreachable'),
            # A type no message model reads, as ``Unknown`` carries it.
            (bytes([6, 0, 0, 0, 0, 0, 0, 0]), AlternateHostAddressCode, 'Alternate_Address_for_Host'),
        )
        for packet, registry, name in cases:
            with self.subTest(packet=packet.hex()):
                info = ICMPv4(io.BytesIO(packet), len(packet)).info
                self.assertIsInstance(info.code, registry)
                self.assertEqual((info.code.name, int(info.code)), (name, packet[1]))
                self.assertEqual(ICMPv4.from_data(info).data.hex(), packet.hex())

    def test_make_takes_the_member_or_an_int(self) -> None:
        from pcapkit.const.icmp.extended_echo_reply_code import ExtendedEchoReplyCode
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        body = {'id': 0x1234, 'seq': 1, 'active': True, 'ipv4': True}
        for code in (ExtendedEchoReplyCode.No_Such_Interface, 2):
            with self.subTest(code=code):
                # NOTE: ``from_fields`` hands the schema ``make()`` returns to ``read()``, which keys ``code``
                # again, so only that schema shows ``make()``'s own resolution.
                schema = object.__new__(ICMPv4).make(type=43, code=code, checksum=b'\x00\x00', body=body)
                self.assertIs(schema.code, ExtendedEchoReplyCode.No_Such_Interface)
                made = ICMPv4.from_fields(type=43, code=code, checksum=b'\x00\x00', body=body)
                self.assertIs(made.info.code, ExtendedEchoReplyCode.No_Such_Interface)
                self.assertEqual(made.data.hex(), reply(2).hex())

    def test_make_refuses_a_name(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for code in ('No_Such_Interface', True, 256):
            with self.subTest(code=code), self.assertRaises(ProtocolError):
                ICMPv4.from_fields(type=43, code=code, body={'id': 0x1234, 'seq': 1})

    def test_an_unkeyed_type_keeps_an_int(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        made = ICMPv4.from_fields(type=8, code=0, body={'id': 1, 'seq': 1})
        self.assertIs(type(made.info.code), int)


if __name__ == '__main__':
    unittest.main()
