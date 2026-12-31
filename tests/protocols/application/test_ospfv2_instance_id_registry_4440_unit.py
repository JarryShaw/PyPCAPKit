# -*- coding: utf-8 -*-
"""GitHub issue #4440: OSPFv2's Instance ID is a member of the IANA OSPFv2 Instance ID registry.

* :class:`TestRegistry` -- the members RFC 6549 section 8 assigns, and the bare labels of its ranges.
* :class:`TestRead` -- a parse reads the Instance ID as a member, and rebuilds it.
* :class:`TestMake` -- ``make`` takes a member or a code, and refuses a name.

Every case builds its own octets.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses and builds octets in memory, which do not differ by interpreter.
__tier__ = 'LATEST'

#: A Hello body (RFC 2328 A.3.2).
HELLO = b'\xff\xff\xff\0' + b'\0\x0a' + b'\x02' + b'\x01' + b'\0\0\0\x28' + b'\0' * 8
#: The members of RFC 6549 section 8, which Wireshark's ``ospf_instance_id_rvals`` names alike.
ASSIGNED = {0: 'Base_IPv4_Unicast_Instance', 1: 'Base_IPv4_Multicast_Instance',
            2: 'Base_IPv4_In_band_Management_Instance'}


def ospf2(instance: int) -> bytes:
    """An OSPFv2 Hello with the Instance ID ``instance``, AuType 1 and a password."""
    return (bytes([2, 1]) + (24 + len(HELLO)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + b'\0\0'
            + bytes([instance, 1]) + b'secret!!' + HELLO)


def make(**kwargs: object) -> bytes:
    """The octets a construction of that Hello builds from ``kwargs``."""
    from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return bytes(OSPFv2.from_fields(type=1, router_id='1.1.1.1', checksum=b'\0\0', auth_type=1,
                                        auth_data=b'secret!!', payload=HELLO, **kwargs))


def unassigned() -> 'dict[str, int]':
    """The lowest code of each label a code with no member resolves under, derived from the registry."""
    from pcapkit.const.ospf.instance_id import InstanceID

    lowest: 'dict[str, int]' = {}
    for code in range(256):
        if code not in InstanceID._value2member_map_:
            lowest.setdefault(InstanceID(code).name, code)
    return lowest


class TestRegistry(unittest.TestCase):

    def test_members(self) -> None:
        from pcapkit.const.ospf import OSPF_InstanceID
        from pcapkit.const.ospf.instance_id import InstanceID

        self.assertIs(OSPF_InstanceID, InstanceID)
        self.assertEqual({member.value: member.name for member in InstanceID}, ASSIGNED)

    def test_ranges_keep_their_bare_labels(self) -> None:
        """``Private Use`` and ``Unassigned`` are notation, so none is suffixed or minted (#841)."""
        from pcapkit.const.ospf.instance_id import InstanceID

        self.assertEqual(set(unassigned()), {'Private_Use', 'Unassigned'})
        for code in range(256):
            with self.subTest(code=code):
                self.assertEqual(InstanceID.get(code), code)
                self.assertEqual(int(InstanceID(code)), code)
        self.assertEqual(len(InstanceID.__members__), len(ASSIGNED))
        for code in (-1, 256):
            with self.subTest(code=code), self.assertRaises(ValueError):
                InstanceID(code)


class TestRead(unittest.TestCase):

    def test_member(self) -> None:
        from pcapkit.const.ospf.instance_id import InstanceID
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        codes = {**ASSIGNED, **{code: name for name, code in unassigned().items()}}
        for engine in (None, 'wireshark'):
            for code, name in codes.items():
                with self.subTest(engine, code=code), mimic(engine):
                    info = OSPFv2(ospf2(code)).info
                    self.assertIsInstance(info.instance_id, InstanceID)
                    self.assertEqual((info.instance_id, info.instance_id.name), (code, name))
                    for given in (info, info.to_dict()):
                        self.assertEqual(bytes(OSPFv2.from_data(given)), ospf2(code))


class TestMake(unittest.TestCase):

    def test_member_or_code(self) -> None:
        from pcapkit.const.ospf.instance_id import InstanceID
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        self.assertIs(OSPFv2.from_fields(type=1, payload=HELLO).info.instance_id,
                      InstanceID.Base_IPv4_Unicast_Instance)
        for code in ASSIGNED:
            with self.subTest(code=code):
                self.assertEqual(make(instance_id=InstanceID(code)), ospf2(code))
                self.assertEqual(make(instance_id=code), ospf2(code))

    def test_refusals(self) -> None:
        from pcapkit.const.ospf.instance_id import InstanceID
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ('Base_IPv4_Multicast_Instance', True):
            with self.subTest(value=value), self.assertRaisesRegex(ProtocolError, '^OSPF: invalid instance ID'):
                make(instance_id=value)
        for engine in ('dpkt', 'scapy'):
            with self.subTest(engine), mimic(engine):
                self.assertEqual(make(instance_id=InstanceID.Base_IPv4_Unicast_Instance), ospf2(0))
                with self.assertRaisesRegex(ProtocolError, '^OSPF: instance ID 2 needs the 8-bit AuType'):
                    make(instance_id=InstanceID.Base_IPv4_In_band_Management_Instance)


if __name__ == '__main__':
    unittest.main()
