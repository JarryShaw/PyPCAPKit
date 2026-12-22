# -*- coding: utf-8 -*-
"""The family bases on :class:`~pcapkit.protocols.family.VersionedBase` refuse alike. C.f. #3945.

The shared base writes the dispatch once, so a refusal reads the same in every
family on it: empty octets parsed through the base name no member (#3948), and
octets shorter than the version a family reads name none either. The base stays
a built-in protocol base: it derives
:class:`~pcapkit.protocols.protocol.ProtocolBase`, not the user-facing
:class:`~pcapkit.protocols.protocol.Protocol`, so a subclass of a member is not
named in the by-name registry.

Every case builds its own octets in memory and reads no capture.

"""

import importlib
import importlib.util
import io
import unittest

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: Each family base on the shared base, as ``module:Class``, and a member.
BASES = {
    'ICMP': ('pcapkit.protocols.internet.icmp.protocol:ICMP', 'pcapkit.protocols.internet.icmpv4.protocol:ICMPv4'),
    'IGMP': ('pcapkit.protocols.internet.igmp.protocol:IGMP', 'pcapkit.protocols.internet.igmpv2.protocol:IGMPv2'),
    'IP': ('pcapkit.protocols.internet.ip.protocol:IP', 'pcapkit.protocols.internet.ipv4.protocol:IPv4'),
    'L2TP': ('pcapkit.protocols.link.l2tp.protocol:L2TP', 'pcapkit.protocols.link.l2tpv2.protocol:L2TPv2'),
    'LinuxSLL': ('pcapkit.protocols.link.linux_sll.protocol:LinuxSLL',
                 'pcapkit.protocols.link.linux_sll1.protocol:LinuxSLL1'),
    'SNMP': ('pcapkit.protocols.application.snmp.protocol:SNMP',
             'pcapkit.protocols.application.snmpv1.protocol:SNMPv1'),
}

#: The bases whose octets carry the version, which parse octets without ``version``.
OCTETS_CARRY_THE_VERSION = ('IGMP', 'IP', 'L2TP', 'SNMP')

#: An IPv4 header (DF clear, protocol UDP) and an 8-octet UDP header.
IPV4 = bytes.fromhex('4500001c00010000401100000a0000010a000002') + bytes.fromhex('3039003500080000')


def resolve(path: 'str') -> 'type':
    """Import ``module:Class`` from the current :mod:`pcapkit` import."""
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


class VersionedBaseTests(unittest.TestCase):
    """Each family base dispatches through the shared base, and refuses as it does."""

    def bases(self) -> 'dict[str, type]':
        return {name: resolve(base) for name, (base, _) in BASES.items()
                if name != 'SNMP' or HAS_PYCRATE}

    def test_each_base_is_a_built_in_family_base(self) -> None:
        from pcapkit.protocols.family import VersionedBase
        from pcapkit.protocols.protocol import Protocol, ProtocolBase

        for name, (base, member) in BASES.items():
            with self.subTest(base=name):
                klass, child = resolve(base), resolve(member)
                self.assertTrue(issubclass(klass, VersionedBase))
                self.assertIs(klass._family_base(), klass)  # pylint: disable=protected-access
                self.assertIs(child._family_base(), klass)  # pylint: disable=protected-access
                self.assertFalse(issubclass(klass, Protocol))

                class Probe(child):  # type: ignore[misc,valid-type] # pylint: disable=too-few-public-methods
                    """A subclass of a member, as a user writes one."""

                self.assertNotIn(Probe.__name__.upper(), ProtocolBase.__registry__)

    def test_empty_octets_name_no_member(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, klass in self.bases().items():
            if name not in OCTETS_CARRY_THE_VERSION:
                continue
            for source in (b'', io.BytesIO(b'')):
                with self.subTest(base=name, source=type(source).__name__):
                    with self.assertRaisesRegex(ProtocolError, f'^{name}: an empty packet names no member$'):
                        klass(source)

    def test_a_length_short_of_the_version_names_no_member(self) -> None:
        """``length`` bounds the octets the version is read from, as it bounds the parse."""
        from pcapkit.protocols.link.l2tp.protocol import L2TP
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, '^L2TP: no version in a packet shorter than 2 octets$'):
            L2TP(io.BytesIO(b'\x00\x02' + bytes(4)), 1)

    def test_the_stream_is_read_from_where_it_stands(self) -> None:
        from pcapkit.protocols.internet.ip.protocol import IP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        stream = io.BytesIO(b'\xff' * 3 + IPV4)
        stream.seek(3)
        layer = IP(stream)
        self.assertIs(type(layer), IPv4)
        self.assertEqual(layer.data, IPV4)

    def test_the_version_each_family_reads(self) -> None:
        """IP's Version field, and L2TP's version nibble, where ``9`` is a checksummed L2F packet's."""
        from pcapkit.protocols.internet.ip.protocol import IP
        from pcapkit.protocols.link.l2tp.protocol import L2TP

        self.assertEqual(IP._version_of(b'\x45', None), 4)  # pylint: disable=protected-access
        self.assertEqual(IP._version_of(b'\x60', None), 6)  # pylint: disable=protected-access
        for octets, version in ((b'\x00\x01', 1), (b'\x80\x09', 1), (b'\x00\x02', 2), (b'\x00\x03', 3)):
            with self.subTest(octets=octets.hex()):
                self.assertEqual(L2TP._version_of(octets, None), version)  # pylint: disable=protected-access

    def test_igmp_s_octets_and_version_check_stay_its_own(self) -> None:
        """IGMP classifies the message whole, and checks ``version`` against the one a class states.

        So a subclass outside the version classes takes the ``version`` it states.

        """
        from pcapkit.protocols.internet.igmp.data import IGMP as Data_IGMP
        from pcapkit.protocols.internet.igmp.protocol import IGMP
        from pcapkit.protocols.internet.igmp.schema import IGMP as Schema_IGMP
        from pcapkit.protocols.internet.igmpv2.protocol import IGMPv2
        from pcapkit.utilities.exceptions import ProtocolError

        class Custom(IGMP, schema=Schema_IGMP, data=Data_IGMP):  # type: ignore[type-arg]
            """An IGMPv2-shaped subclass of the base, outside the version classes."""

            @property
            def version(self) -> 'int':
                return 2

        def outcome(call: 'object') -> 'str':
            try:
                return type(call()).__name__  # type: ignore[operator]
            except ProtocolError as error:
                return str(error)

        report = bytes.fromhex('1600f8faef010203')
        query = bytes.fromhex('116400000000000000')
        cases = {
            'v2 report': (lambda: IGMP(report), 'IGMPv2'),
            'one octet': (lambda: IGMP(report[:1]), 'IGMP: unknown version'),
            'query of 9 octets': (lambda: IGMP(query), 'IGMP: unknown version'),
            'v2 report from data': (lambda: IGMP.from_data(IGMPv2(report).info), 'IGMPv2'),
            'its own version': (lambda: Custom.from_fields(type=0x16, version=2), 'Custom'),
            'its own version, parsed': (lambda: Custom(report, version=2), 'Custom'),
            'another version': (lambda: Custom.from_fields(type=0x16, version=1),
                                'Custom: version=1 names another member'),
            'no version class': (lambda: IGMPv2(report, version=4), 'IGMP: invalid version: 4'),
        }
        for label, (call, expected) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(outcome(call), expected)

    @unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
    def test_snmp_names_the_fault_not_the_codec(self) -> None:
        """A cut opening reads as one that is no SNMP message, the codec's error kept as the cause."""
        from pcapkit.protocols.application.snmp.protocol import SNMP
        from pcapkit.utilities.exceptions import ProtocolError

        for octets in (b'\x30', b'\x30\x03\x02'):
            with self.subTest(octets=octets.hex()):
                with self.assertRaisesRegex(ProtocolError, '^SNMP: no version: the message does not open with '
                                                           'a SEQUENCE whose first component is an INTEGER$') as caught:
                    SNMP(octets)
                self.assertIsNotNone(caught.exception.__cause__)


if __name__ == '__main__':
    unittest.main()
