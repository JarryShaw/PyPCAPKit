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
    0: ('echo_reply_code', 'EchoReplyCode', 'icmp-parameters-codes-0.csv'),
    3: ('destination_unreachable_code', 'DestinationUnreachableCode', 'icmp-parameters-codes-3.csv'),
    4: ('source_quench_code', 'SourceQuenchCode', 'icmp-parameters-codes-4.csv'),
    5: ('redirect_code', 'RedirectCode', 'icmp-parameters-codes-5.csv'),
    6: ('alternate_host_address_code', 'AlternateHostAddressCode', 'icmp-parameters-codes-6.csv'),
    8: ('echo_code', 'EchoCode', 'icmp-parameters-codes-8.csv'),
    9: ('router_advertisement_code', 'RouterAdvertisementCode', 'icmp-parameters-codes-9.csv'),
    10: ('router_solicitation_code', 'RouterSolicitationCode', 'icmp-parameters-codes-10.csv'),
    11: ('time_exceeded_code', 'TimeExceededCode', 'icmp-parameters-codes-11.csv'),
    12: ('parameter_problem_code', 'ParameterProblemCode', 'icmp-parameters-codes-12.csv'),
    13: ('timestamp_code', 'TimestampCode', 'icmp-parameters-codes-13.csv'),
    14: ('timestamp_reply_code', 'TimestampReplyCode', 'icmp-parameters-codes-14.csv'),
    15: ('information_request_code', 'InformationRequestCode', 'icmp-parameters-codes-15.csv'),
    16: ('information_reply_code', 'InformationReplyCode', 'icmp-parameters-codes-16.csv'),
    17: ('address_mask_request_code', 'AddressMaskRequestCode', 'icmp-parameters-codes-17.csv'),
    18: ('address_mask_reply_code', 'AddressMaskReplyCode', 'icmp-parameters-codes-18.csv'),
    40: ('photuris_code', 'PhoturisCode', 'icmp-parameters-codes-40.csv'),
    42: ('extended_echo_request_code', 'ExtendedEchoRequestCode', 'icmp-parameters-codes-42.csv'),
    43: ('extended_echo_reply_code', 'ExtendedEchoReplyCode', 'icmp-parameters-codes-43.csv'),
}

#: The types whose Code registry IANA serves as one row, code 0, labelled "No Code".
NO_CODE = (0, 4, 8, 10, 13, 14, 15, 16, 17, 18)


def reply(code: int) -> bytes:
    """An Extended Echo Reply of ``code``: identifier 0x1234, sequence number 1, state 0 and the A and IPv4 bits."""
    return bytes([43, code, 0, 0, 0x12, 0x34, 1, 0b000_00_110])


def ident(kind: int, *rest: int) -> bytes:
    """A message of type ``kind`` and code 0: identifier 0x1234, sequence number 1, then ``rest``."""
    return bytes([kind, 0, 0, 0, 0x12, 0x34, 0, 1, *rest])


#: Type -> a message of that type, its Code octet the second.
FRAMES = {
    0: ident(0),
    3: bytes([3, 3, 0, 0, 0, 0, 0, 0]),
    4: bytes([4, 0, 0, 0, 0, 0, 0, 0]),
    # Gateway 192.0.2.1, quoting no datagram.
    5: bytes([5, 1, 0, 0, 192, 0, 2, 1]),
    6: bytes([6, 0, 0, 0, 0, 0, 0, 0]),
    8: ident(8),
    # One router address, 192.0.2.1, at preference 0.
    9: bytes([9, 16, 0, 0, 1, 2, 0, 30, 192, 0, 2, 1, 0, 0, 0, 0]),
    10: bytes([10, 0, 0, 0, 0, 0, 0, 0]),
    11: bytes([11, 1, 0, 0, 0, 0, 0, 0]),
    12: bytes([12, 2, 0, 0, 0, 0, 0, 0]),
    # Originate, receive and transmit timestamps 1, 2 and 3 ms past midnight UT.
    13: ident(13, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3),
    14: ident(14, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3),
    15: ident(15),
    16: ident(16),
    # Address mask 255.255.255.0.
    17: ident(17, 255, 255, 255, 0),
    18: ident(18, 255, 255, 255, 0),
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
        from pcapkit.const.icmp.echo_code import EchoCode
        from pcapkit.const.icmp.extended_echo_reply_code import ExtendedEchoReplyCode
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        cases = (
            (reply(2), ExtendedEchoReplyCode, 'No_Such_Interface'),
            (reply(9), ExtendedEchoReplyCode, 'Unassigned'),
            # An error message's code: 3, port unreachable.
            (bytes([3, 3, 0, 0, 0, 0, 0, 0]), DestinationUnreachableCode, 'Port_Unreachable'),
            # A type no message model reads, as ``Unknown`` carries it.
            (bytes([6, 0, 0, 0, 0, 0, 0, 0]), AlternateHostAddressCode, 'Alternate_Address_for_Host'),
            # A code a "No Code" registry does not list.
            (bytes([8, 1, *ident(8)[2:]]), EchoCode, 'Unassigned'),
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

    def test_a_no_code_type_reads_the_labelled_member(self) -> None:
        """Code 0 is the member named for IANA's "No Code" label, not an unassigned code (ruling B on #3755)."""
        import importlib

        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        for kind in NO_CODE:
            module, klass, _ = KEYED[kind]
            with self.subTest(type=kind):
                registry = getattr(importlib.import_module(f'pcapkit.const.icmp.{module}'), klass)
                info = ICMPv4(io.BytesIO(FRAMES[kind]), len(FRAMES[kind])).info
                self.assertIs(info.code, registry.No_Code)

    def test_make_takes_a_no_code_member_or_zero(self) -> None:
        import importlib

        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for kind in NO_CODE:
            module, klass, _ = KEYED[kind]
            packet = FRAMES[kind]
            with self.subTest(type=kind):
                member = getattr(importlib.import_module(f'pcapkit.const.icmp.{module}'), klass).No_Code
                for code in (member, 0):
                    fields = {'type': kind, 'code': code, 'checksum': b'\x00\x00', 'body': packet[4:]}
                    self.assertIs(object.__new__(ICMPv4).make(**fields).code, member)
                    made = ICMPv4.from_fields(**fields)
                    self.assertIs(made.info.code, member)
                    self.assertEqual(made.data.hex(), packet.hex())
                with self.assertRaises(ProtocolError):
                    ICMPv4.from_fields(type=kind, code='No_Code', checksum=b'\x00\x00', body=packet[4:])

    def test_make_refuses_a_name(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for code in ('No_Such_Interface', True, 256):
            with self.subTest(code=code), self.assertRaises(ProtocolError):
                ICMPv4.from_fields(type=43, code=code, body={'id': 0x1234, 'seq': 1})

    def test_an_unkeyed_type_keeps_an_int(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        # IANA's Code registry of type 37, Domain Name Request, holds no row.
        made = ICMPv4.from_fields(type=37, code=0, body={'id': 1, 'seq': 1})
        self.assertIs(type(made.info.code), int)


if __name__ == '__main__':
    unittest.main()
