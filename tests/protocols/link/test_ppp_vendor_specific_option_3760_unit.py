# -*- coding: utf-8 -*-
"""GitHub issue #3760: the Vendor-Specific option, type 0, in PPP's OSINLCP, ATCP, IPXCP and BACP.

RFC 2153, section 2.1, gives every PPP control protocol the Vendor-Specific option,
type 0. IANA's OSINLCP, ATCP and IPXCP registries do not list it, nor does BACP's
hand-written table (#3704), so the four option tables name it themselves, and the types
they leave unlisted still read as Unassigned. Its data, an OUI, a Kind and a Value, stay
octets, as every option's do. Every octet string here is built by hand, and every layer
rebuilds byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import importlib
import struct
import unittest

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each protocol number, its option table under :mod:`pcapkit.const.ppp`, and the
#: members it held before #3760, which keep their values.
TABLES = (
    (0x8023, 'osinlcp_option', 'OSINLCPOption', {'Align_NPDU': 1}),
    (0x8029, 'atcp_option', 'ATCPOption', {
        'AppleTalk_Address': 1, 'Routing_Protocol': 2, 'Suppress_Broadcasts': 3, 'AT_Compression_Protocol': 4,
        'Reserved_5': 5, 'Server_information': 6, 'Zone_information': 7, 'Default_Router_Address': 8,
    }),
    (0x802B, 'ipxcp_option', 'IPXCPOption', {
        'IPX_Network_Number': 1, 'IPX_Node_Number': 2, 'IPX_Compression_Protocol': 3, 'IPX_Routing_Protocol': 4,
        'IPX_Router_Name': 5, 'IPX_Configuration_Complete': 6,
    }),
    (0xC02B, 'bacp_option', 'BACPOption', {'Favored_Peer': 1}),
)

#: A Vendor-Specific option's data (RFC 2153 Section 2.1): IANA's OUI, Kind 1, a Value.
DATA = bytes.fromhex('00005e' '01' 'ab')
#: A Configure-Request offering it alone, Identifier 9.
PACKET = bytes.fromhex('0109000b' '0007') + DATA


def _tables():  # type: ignore[no-untyped-def]
    for protocol, module, name, members in TABLES:
        yield protocol, getattr(importlib.import_module(f'pcapkit.const.ppp.{module}'), name), members


class TestPPPVendorSpecificOption(unittest.TestCase):
    """Type 0 in each of the four option tables, read, rebuilt and made, and the types they leave unlisted."""

    def test_type_0_is_vendor_specific(self) -> None:
        for _, enum, members in _tables():
            with self.subTest(table=enum.__name__):
                self.assertEqual(enum.__members__['Vendor_Specific'], 0)
                self.assertIs(enum.get(0), enum.Vendor_Specific)
                self.assertEqual({member.name: int(member) for member in enum},
                                 {'Vendor_Specific': 0, **members})

    def test_its_data_stay_octets(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP

        for protocol, enum, _ in _tables():
            frame = b'\xff\x03' + struct.pack('!H', protocol) + PACKET
            with self.subTest(table=enum.__name__):
                ppp = PPP(frame, len(frame))
                (option,) = ppp.info.control_packet.options
                self.assertIs(option.type, enum.Vendor_Specific)
                self.assertEqual((option.length, option.data), (7, DATA))
                for data in (ppp.info, ppp.info.to_dict()):
                    self.assertEqual(PPP.from_data(data).data, frame)

    def test_make_takes_the_member_or_0(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP

        for protocol, enum, _ in _tables():
            frame = b'\xff\x03' + struct.pack('!H', protocol) + PACKET
            for kind in (enum.Vendor_Specific, 0):
                with self.subTest(table=enum.__name__, type=kind):
                    made = PPP.from_fields(protocol=protocol, control_packet={
                        'code': 1, 'identifier': 9, 'options': [(kind, DATA)]})
                    self.assertEqual(made.data, frame)

    def test_an_unlisted_type_stays_unassigned(self) -> None:
        for _, enum, _ in _tables():
            unlisted = set(range(256)) - {int(member) for member in enum}
            for value in (min(unlisted), max(unlisted)):
                with self.subTest(table=enum.__name__, value=value):
                    for member in (enum.get(value), enum(value), enum._missing_(value)):
                        self.assertEqual((member.name, int(member)), ('Unassigned', value))
            for value in (-1, 256):
                for call in (enum, enum._missing_):
                    with self.subTest(table=enum.__name__, value=value), self.assertRaises(ValueError):
                        call(value)


if __name__ == '__main__':
    unittest.main()
