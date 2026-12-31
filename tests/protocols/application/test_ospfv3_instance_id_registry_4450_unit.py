# -*- coding: utf-8 -*-
"""GitHub issue #4450: OSPFv3's Instance ID is a member of the IANA OSPFv3 Instance ID Address Family registry.

* :class:`TestRegistry` -- the members RFC 5838 section 2.1 assigns, and the bare labels of its ranges.
* :class:`TestRead` -- a parse reads the Instance ID as a member, under every engine, and rebuilds it.
* :class:`TestMake` -- ``make`` takes a member or a code, and refuses a name.

Every case builds its own octets.

"""

import unittest
import warnings

from tests._support import mimic

#: Test tier (#1958): parses and builds octets in memory, which do not differ by interpreter.
__tier__ = 'LATEST'

#: A Hello body (RFC 5340 A.3.2), its Options leaving the L-bit and the AT-bit clear.
HELLO = b'\0\0\0\x05' + b'\x01' + b'\0\0\x13' + b'\0\x0a' + b'\0\x28' + b'\0' * 8
#: The members of RFC 5838 section 2.1, which Wireshark's ``ospfv3_instance_id_rvals`` names alike.
ASSIGNED = {0: 'Base_IPv6_Unicast_AF', 32: 'Base_IPv6_Multicast', 64: 'Base_IPv4_Unicast_AF',
            96: 'Base_IPv4_Multicast'}
#: The labels of its ranges, RFC 6969's Private Use among them.
RANGES = {'Base_IPv6_Unicast_AF_dependent_on_local_policy', 'IPv6_Multicast_AFs_dependent_on_local_policy',
          'IPv4_Unicast_AFs_dependent_on_local_policy', 'IPv4_Multicast_AFs_dependent_on_local_policy',
          'Unassigned', 'Reserved_for_Private_Use'}


def ospf3(instance: int) -> bytes:
    """An OSPFv3 Hello with the Instance ID ``instance``."""
    return (bytes([3, 1]) + (16 + len(HELLO)).to_bytes(2, 'big') + b'\1' * 4 + b'\0' * 4 + b'\0\0'
            + bytes([instance, 0]) + HELLO)


def make(**kwargs: object) -> bytes:
    """The octets a construction of that Hello builds from ``kwargs``."""
    from pcapkit.protocols.application.ospfv3.protocol import OSPFv3

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        return bytes(OSPFv3.from_fields(type=1, router_id='1.1.1.1', checksum=b'\0\0', payload=HELLO, **kwargs))


def unassigned() -> 'dict[str, int]':
    """The lowest code of each label a code with no member resolves under, derived from the registry."""
    from pcapkit.const.ospf.v3_instance_id import V3InstanceID

    lowest: 'dict[str, int]' = {}
    for code in range(256):
        if code not in V3InstanceID._value2member_map_:
            lowest.setdefault(V3InstanceID(code).name, code)
    return lowest


class TestRegistry(unittest.TestCase):

    def test_members(self) -> None:
        from pcapkit.const import OSPF_V3InstanceID as Exported
        from pcapkit.const.ospf import OSPF_V3InstanceID
        from pcapkit.const.ospf.instance_id import InstanceID
        from pcapkit.const.ospf.v3_instance_id import V3InstanceID

        self.assertIs(OSPF_V3InstanceID, V3InstanceID)
        self.assertIs(Exported, V3InstanceID)
        self.assertIsNot(V3InstanceID, InstanceID)
        self.assertEqual({member.value: member.name for member in V3InstanceID}, ASSIGNED)

    def test_ranges_keep_their_bare_labels(self) -> None:
        """Each range label is notation or names how a code is picked, so none is suffixed or minted (#841)."""
        from pcapkit.const.ospf.v3_instance_id import V3InstanceID

        self.assertEqual(set(unassigned()), RANGES)
        for code in range(256):
            with self.subTest(code=code):
                self.assertEqual(V3InstanceID.get(code), code)
                self.assertEqual(int(V3InstanceID(code)), code)
        self.assertEqual(len(V3InstanceID.__members__), len(ASSIGNED))
        for code in (-1, 256):
            with self.subTest(code=code), self.assertRaises(ValueError):
                V3InstanceID(code)


class TestRead(unittest.TestCase):

    def test_member(self) -> None:
        from pcapkit.const.ospf.v3_instance_id import V3InstanceID
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3

        codes = {**ASSIGNED, **{code: name for name, code in unassigned().items()}}
        for engine in (None, 'wireshark', 'dpkt', 'scapy'):
            for code, name in codes.items():
                with self.subTest(engine, code=code), mimic(engine):
                    info = OSPFv3(ospf3(code)).info
                    self.assertIsInstance(info.instance_id, V3InstanceID)
                    self.assertEqual((info.instance_id, info.instance_id.name), (code, name))
                    for given in (info, info.to_dict()):
                        self.assertEqual(bytes(OSPFv3.from_data(given)), ospf3(code))


class TestMake(unittest.TestCase):

    def test_member_or_code(self) -> None:
        from pcapkit.const.ospf.v3_instance_id import V3InstanceID
        from pcapkit.protocols.application.ospfv3.protocol import OSPFv3

        self.assertIs(OSPFv3.from_fields(type=1, payload=HELLO).info.instance_id, V3InstanceID.Base_IPv6_Unicast_AF)
        for code in (*ASSIGNED, *unassigned().values()):
            with self.subTest(code=code):
                self.assertEqual(make(instance_id=V3InstanceID(code)), ospf3(code))
                self.assertEqual(make(instance_id=code), ospf3(code))

    def test_refusals(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ('Base_IPv4_Unicast_AF', True, -1, 256):
            with self.subTest(value=value), self.assertRaisesRegex(ProtocolError, '^OSPF: invalid instance ID'):
                make(instance_id=value)


if __name__ == '__main__':
    unittest.main()
