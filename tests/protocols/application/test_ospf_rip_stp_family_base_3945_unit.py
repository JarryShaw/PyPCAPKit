# -*- coding: utf-8 -*-
"""The OSPF, RIP and STP bases dispatch through the versioned-family base. C.f. #3945.

Each declares its members on :class:`~pcapkit.protocols.family.VersionedBase`
rather than writing the dispatch out, so its refusals read as every other family
base's: empty octets, or octets ``length`` cuts to none, name no member; fields
without ``version`` list the ``version`` keywords; and a :obj:`dict` given to
``from_data`` lists the members. OSPF and RIP read their Version octet, RIPv1 taking
a version over 2 (RFC 1058, section 3.4), and STP the BPDU IEEE 802.1Q-2022 clause
14.4 validates. A member given another member's ``version`` on parse names it.

Every case builds its own octets in memory and reads no capture.

"""
from __future__ import annotations

import importlib
import io
import struct
import unittest
import warnings

#: Test tier (#1958): hand-picked refusals and dispatches of three family bases.
__tier__ = 'ALL'

#: Each base, as ``module:Class``, and a member, by family.
BASES = {
    'OSPF': ('pcapkit.protocols.application.ospf.protocol:OSPF',
             'pcapkit.protocols.application.ospfv2.protocol:OSPFv2'),
    'RIP': ('pcapkit.protocols.application.rip.protocol:RIP',
            'pcapkit.protocols.application.ripv2.protocol:RIPv2'),
    'STP': ('pcapkit.protocols.application.stp.protocol:STP',
            'pcapkit.protocols.application.rstp.protocol:RSTP'),
}

#: An OSPFv2 Hello, as RFC 2328 Appendix A.3.2 lays it out.
OSPFV2 = (bytes.fromhex('02010030c000020100000000b69400000000000000000000')
          + bytes.fromhex('ffffff00000a020100000028c000020100000000c0000202'))

#: A RIPv1 Response of one route (RFC 1058, section 3.1).
RIPV1 = bytes((2, 1, 0, 0)) + struct.pack('!HH4sIII', 2, 0, bytes((10, 0, 0, 0)), 0, 0, 1)

#: A TCN BPDU (IEEE 802.1D-2004 clause 9.3.2).
TCN = bytes.fromhex('00000080')

#: A message each base parses, and the member it gives.
MESSAGES = {
    'OSPF': (OSPFV2, 'OSPFv2'),
    'RIP': (RIPV1, 'RIPv1'),
    'STP': (TCN, 'STPv0'),
}


def resolve(path: 'str') -> 'type':
    """Import ``module:Class`` from the current :mod:`pcapkit` import."""
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


class OSPFRIPSTPFamilyBaseTests(unittest.TestCase):
    """OSPF, RIP and STP dispatch and refuse as the shared base does."""

    def test_each_base_is_on_the_shared_base(self) -> None:
        from pcapkit.protocols.family import VersionedBase

        for name, (base, member) in BASES.items():
            with self.subTest(base=name):
                klass, child = resolve(base), resolve(member)
                self.assertTrue(issubclass(klass, VersionedBase))
                self.assertIs(klass._family_base(), klass)  # pylint: disable=protected-access
                self.assertIs(child._family_base(), klass)  # pylint: disable=protected-access

    def test_empty_octets_name_no_member(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (base, _) in BASES.items():
            klass = resolve(base)
            ended = io.BytesIO(b'\xff\xff')
            ended.seek(2)
            for label, source in (('bytes', b''), ('stream', io.BytesIO(b'')), ('stream at its end', ended)):
                with self.subTest(base=name, source=label):
                    with self.assertRaisesRegex(ProtocolError, f'^{name}: an empty packet names no member$'):
                        klass(source)

    def test_length_bounds_the_octets_the_member_is_read_from(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, member) in MESSAGES.items():
            klass = resolve(BASES[name][0])
            with self.subTest(base=name):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(type(klass(io.BytesIO(octets))).__name__, member)
                    self.assertEqual(type(klass(octets, len(octets))).__name__, member)
                with self.assertRaisesRegex(ProtocolError, f'^{name}: an empty packet names no member$'):
                    klass(io.BytesIO(octets), 0)

    def test_fields_without_version_list_the_keywords(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, keywords in (('OSPF', 'version=1 or version=2 or version=3'),
                               ('RIP', 'version=1 or version=2'),
                               ('STP', 'version=0 or version=2 or version=3')):
            klass = resolve(BASES[name][0])
            with self.subTest(base=name):
                with self.assertRaisesRegex(ProtocolError, f'^{name}: no version to build with; pass {keywords}$'):
                    klass()

    def test_from_data_lists_the_members_it_reads_by_model(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, members in (('RIP', 'RIPv1, RIPv2 or RIPng'), ('STP', 'STPv0, RSTP or MSTP')):
            klass = resolve(BASES[name][0])
            with self.subTest(base=name):
                with self.assertRaisesRegex(ProtocolError, f'^{name}: invalid data: must be a data model of {members}$'):
                    klass.from_data({'version': 2})

    def test_a_member_given_another_members_version_names_it(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (base, member) in BASES.items():
            child = resolve(member)
            other = {'OSPF': 3, 'RIP': 1, 'STP': 3}[name]
            octets = {'OSPF': OSPFV2, 'RIP': RIPV1, 'STP': TCN}[name]
            with self.subTest(base=name):
                with self.assertRaisesRegex(ProtocolError, f'^{child.__name__}: version={other} names another member$'):
                    child(octets, version=other)

    def test_an_ospf_member_makes_its_own_version_alone(self) -> None:
        """A built member's ``make`` checks ``version`` itself, past the base's construction check."""
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2
        from pcapkit.utilities.exceptions import ProtocolError

        built = OSPFv2(OSPFV2)
        for version in (1, 3):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ProtocolError, f'^OSPFv2: version={version} names another member$'):
                    built.make(version=version)

    def test_an_ospf_member_is_named_before_it_reads_a_version(self) -> None:
        """``alias`` falls back to the class's name until a parse reads the Version octet (#3719)."""
        from pcapkit.protocols.application.ospfv2.protocol import OSPFv2

        self.assertEqual(OSPFv2.__new__(OSPFv2).alias, 'OSPFv2')
        self.assertEqual(OSPFv2(OSPFV2).alias, 'OSPFv2')

    def test_rip_reads_a_later_version_as_ripv1_but_never_a_float(self) -> None:
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.utilities.exceptions import ProtocolError

        def member(*args: 'object', **kwargs: 'object') -> 'str':
            """The member ``RIP`` gives, or the refusal it raises instead."""
            try:
                return type(RIP(*args, **kwargs)).__name__
            except ProtocolError as error:
                return str(error)

        for version in (3, 255):
            with self.subTest(version=version):
                self.assertEqual(member(RIPV1, version=version), 'RIPv1')
                self.assertEqual(member(RIPV1[:1] + bytes((version,)) + RIPV1[2:]), 'RIPv1')
        for version in (3.0, True, 0, 256):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ProtocolError, f'^RIP: invalid version: {version!r}$'):
                    RIP(RIPV1, version=version)

    def test_stp_refuses_a_bpdu_clause_14_4_discards(self) -> None:
        from pcapkit.protocols.application.stp.protocol import STP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, octets in (('Protocol Identifier', b'\x00\x01' + TCN[2:]), ('BPDU Type', TCN[:3] + b'\x81'),
                              ('cut', TCN[:3])):
            with self.subTest(bpdu=label):
                with self.assertRaisesRegex(ProtocolError,
                                            '^STP: invalid format: no BPDU IEEE 802.1Q-2022 clause 14.4 validates$'):
                    STP(octets)


if __name__ == '__main__':
    unittest.main()
