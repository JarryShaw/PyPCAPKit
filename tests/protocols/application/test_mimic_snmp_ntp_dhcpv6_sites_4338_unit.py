# -*- coding: utf-8 -*-
"""GitHub issue #4338: SNMP's, NTP's and DHCPv6's engine choices read their ``mimic`` modules.

Each choice the protocol modules made by Wireshark's 64-bit reading, by
``config.MIMIC`` or by an engine-fact constant is now made in a ``mimic`` module:
the SNMP sites ``_integer_site`` and ``_range_site`` pick, NTPControl's padding,
NTPMessage's trailer split and its extension fields before NTPv4, and DHCPv6's
failover format. Each must give what the old code gave, for every input below and
every :envvar:`PCAPKIT_MIMIC` value. The ``old_*`` functions are the base's
expressions, copied verbatim but for ``config.MIMIC``, which they take as ``engine``.

"""
import itertools
import random
import unittest

from tests._support import VALUES, mimic

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: The engine facts, as the base's ``const`` modules had them.
SNMP_MIMIC_INT64 = 8
SNMPV1_MIMIC_INT64 = 8
NTP_WIRESHARK_MAC_MIN = 20
NTP_WIRESHARK_CONTROL_ALIGN = 8
NTP_SCAPY_DIGESTS = frozenset({16, 20, 32, 48, 64})
NTP_SCAPY_MAC = 20
NTP_EXTENSION_MIN = 16
NTP_CONTROL_HEADER_LENGTH = 12
NTP_CONTROL_ALIGN = 4

#: Content octets of an INTEGER or a counter, at and around Wireshark's 64-bit bound.
# a lead octet and zeros, and a high bit past leading zeros, which a time-stamp too long
# for Wireshark's 64 bits must not read as negative
OCTETS = tuple(bytes([lead]) + bytes(rest) for lead in (0x00, 0x01, 0x7F, 0x80, 0xFF) for rest in range(11)) \
    + (b'\x00\x80' + bytes(7), b'\x00\x00\x80' + bytes(7))


def old_integer_site(octets):
    fits = len(octets) <= SNMP_MIMIC_INT64 or (len(octets) == SNMP_MIMIC_INT64 + 1 and octets[0] == 0)
    return 'integer' if fits else 'integer_long'


def old_range_site(octets, *, signed):
    if len(octets) <= SNMP_MIMIC_INT64 or (not signed and len(octets) == SNMP_MIMIC_INT64 + 1
                                           and octets[0] == 0):
        return 'range'
    return 'range_long'


def old_range_site_v1(octets, syntax=None):
    from pcapkit.protocols.application.snmpv1.protocol import Syntax

    fits = len(octets) <= SNMPV1_MIMIC_INT64 or (len(octets) == SNMPV1_MIMIC_INT64 + 1 and octets[0] == 0)
    if syntax is None:
        negative = fits and int.from_bytes(octets, 'big') >> (8 * SNMPV1_MIMIC_INT64 - 1) == 1
        return 'range_ts_sign' if negative else 'range_ts'
    if len(octets) <= SNMPV1_MIMIC_INT64 or (fits and syntax != Syntax.GAUGE):
        return 'range'
    return 'range_long'


def old_pad_length(engine, count, *, response, opcode):
    from pcapkit.const.ntp.control_opcode import ControlOpcode as Enum_ControlOpcode

    NTP_WIRESHARK_AUTH_OPCODES = frozenset({  # pylint: disable=invalid-name
        Enum_ControlOpcode.Runtime_Configuration, Enum_ControlOpcode.Export_Configuration_to_File,
        Enum_ControlOpcode.Retrieve_Remote_Address_Stats, Enum_ControlOpcode.Retrieve_Ordered_List,
        Enum_ControlOpcode.Request_Client_Specific_Nonce,
    })
    if engine == 'wireshark' and (not response or (count and opcode in NTP_WIRESHARK_AUTH_OPCODES)):
        return -(NTP_CONTROL_HEADER_LENGTH + count) % NTP_WIRESHARK_CONTROL_ALIGN
    return -count % NTP_CONTROL_ALIGN


def old_split_wireshark(trailer):
    sizes = []
    end = 0
    while len(trailer) - end >= NTP_EXTENSION_MIN:
        size = int.from_bytes(trailer[end + 2:end + 4], 'big')
        if size < NTP_EXTENSION_MIN or len(trailer) - end < size:
            break
        sizes.append(size)
        end += size
    rest = trailer[end:]
    if sizes and rest and rest != bytes(4) and len(rest) < NTP_WIRESHARK_MAC_MIN:
        end -= sizes.pop()
    spans = []
    pos = 0
    for size in sizes:
        spans.append(trailer[pos:pos + size])
        pos += size
    return spans, trailer[end:]


def old_split_scapy(alias, trailer):
    if len(trailer) - 4 in NTP_SCAPY_DIGESTS:
        return [], trailer
    if len(trailer) <= NTP_SCAPY_MAC:
        return None
    area, spans = trailer[:-NTP_SCAPY_MAC], []
    while area:
        size = min(int.from_bytes(area[2:4], 'big'), len(area)) or len(area)
        if len(area) < NTP_EXTENSION_MIN:
            size = len(area)
        if size < 4:
            return f'{alias}: invalid extension field: {size} octet(s), short of its Field Type and Length'
        spans.append(area[:size])
        area = area[size:]
    return spans, trailer[-NTP_SCAPY_MAC:]


def old_engine_split(engine, alias, trailer):
    """What the base's ``_split_trailer`` returned before its specification path, or :obj:`None` to reach it."""
    if engine == 'wireshark':
        return old_split_wireshark(trailer)
    if engine == 'scapy':
        return old_split_scapy(alias, trailer)
    return None


def old_dhcpv6_failover(engine, msg_type):
    from pcapkit.protocols.application.dhcpv6.const import FAILOVER_TYPES

    return msg_type in FAILOVER_TYPES and engine != 'wireshark'


def trailers():
    """Trailers of every length to 100 octets: zeros, random octets, and runs of
    extension fields of lengths around the engines' bounds, with and without a MAC."""
    rng = random.Random(4338)
    for size in range(101):
        yield bytes(size)
        yield bytes(rng.randrange(256) for _ in range(size))
    for lengths in itertools.product((0, 3, 4, 12, 16, 17, 20, 24, 28), repeat=2):
        fields = b''.join(b'\x01\x04' + length.to_bytes(2, 'big') + bytes(max(length - 4, 0)) for length in lengths)
        for mac in (b'', bytes(4), bytes(8), bytes(20), bytes(24), bytes(36)):
            yield fields + mac


class TestSNMP(unittest.TestCase):
    """The SNMP sites each member reads, by the octets Wireshark reads, as the base picked them."""

    def test_integer_and_range_sites(self) -> 'None':
        from pcapkit.protocols.application.snmp.mimic import _integer_site, _range_site
        from pcapkit.protocols.application.snmpv2c.protocol import SNMPv2c

        table = SNMPv2c._mimic  # pylint: disable=protected-access
        for octets in OCTETS:
            with self.subTest(octets=octets.hex()):
                self.assertIs(_integer_site(table, octets), table[old_integer_site(octets)])
                for signed in (False, True):
                    self.assertIs(_range_site(table, octets, signed=signed),
                                  table[old_range_site(octets, signed=signed)])

    def test_snmpv1_range_site(self) -> 'None':
        from pcapkit.protocols.application.snmpv1.mimic import _range_site
        from pcapkit.protocols.application.snmpv1.protocol import SNMPv1, Syntax

        table = SNMPv1._mimic  # pylint: disable=protected-access
        for octets in OCTETS:
            with self.subTest(octets=octets.hex()):
                self.assertIs(_range_site(table, octets, timestamp=True), table[old_range_site_v1(octets)])
                for syntax in (Syntax.COUNTER, Syntax.GAUGE, Syntax.TICKS):
                    self.assertIs(_range_site(table, octets, gauge=syntax == Syntax.GAUGE),
                                  table[old_range_site_v1(octets, syntax)])

    def test_the_bound_is_wiresharks(self) -> 'None':
        from pcapkit.protocols.application.snmp.mimic import SNMP_WIRESHARK_INT64
        from pcapkit.protocols.application.snmpv1.mimic import SNMPV1_WIRESHARK_INT64

        self.assertEqual((SNMP_WIRESHARK_INT64, SNMPV1_WIRESHARK_INT64), (SNMP_MIMIC_INT64, SNMPV1_MIMIC_INT64))


class TestNTP(unittest.TestCase):
    """NTPControl's padding and NTPMessage's trailer split and extension fields, as the base read them."""

    def test_control_padding(self) -> 'None':
        from pcapkit.protocols.application.ntp_control.protocol import NTPControl

        pad_length = NTPControl._pad_length  # pylint: disable=protected-access
        for value in VALUES:
            with mimic(value):
                for count, response, opcode in itertools.product(range(20), (False, True), range(32)):
                    with self.subTest(value=value, count=count, response=response, opcode=opcode):
                        self.assertEqual(pad_length(count, response=response, opcode=opcode),
                                         old_pad_length(value, count, response=response, opcode=opcode))

    def test_trailer_split(self) -> 'None':
        from pcapkit.protocols.application.ntp_message.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        cases = tuple(trailers())
        self.assertGreater(len(cases), 500)
        for value in VALUES:
            with mimic(value):
                for trailer in cases:
                    with self.subTest(value=value, trailer=trailer.hex()):
                        self.assertEqual(engine_verdict(MIMIC_RULES.trailer, 'NTPv4', trailer),
                                         old_engine_split(value, 'NTPv4', trailer))

    def test_trailer_split_through_the_reader(self) -> 'None':
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage

        message = NTPMessage(bytes.fromhex('24') + bytes(47))
        for value in VALUES:
            with mimic(value):
                for trailer in tuple(trailers())[::7]:
                    for version in (3, 4):
                        with self.subTest(value=value, version=version, trailer=trailer.hex()):
                            old = old_engine_split(value, message.alias, trailer)
                            split = message._split_trailer(version, trailer)  # pylint: disable=protected-access
                            if old is not None:
                                self.assertEqual(split, old)
                            elif version != 4:
                                self.assertEqual(split, ([], trailer))

    def test_extension_version(self) -> 'None':
        from pcapkit.protocols.application.ntp_message.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                self.assertEqual(engine_verdict(MIMIC_RULES.extension_version) != 'accept',
                                 value not in ('wireshark', 'scapy'))


class TestDHCPv6(unittest.TestCase):
    """Which message types name the failover format, as the base told them."""

    def test_failover(self) -> 'None':
        from pcapkit.protocols.application.dhcpv6.schema import dhcpv6_failover

        for value in VALUES:
            with mimic(value):
                for msg_type in range(256):
                    with self.subTest(value=value, msg_type=msg_type):
                        self.assertEqual(dhcpv6_failover(msg_type), old_dhcpv6_failover(value, msg_type))


class TestPlacement(unittest.TestCase):
    """The engine facts live in the ``mimic`` modules alone, with no alias at their old homes."""

    def test_old_homes(self) -> 'None':
        import importlib

        for module, names in (
                ('snmp.const', ('SNMP_MIMIC', 'SNMP_MIMIC_INT64', 'SNMP_WIRESHARK_INT64')),
                ('snmpv1.const', ('SNMPV1_MIMIC', 'SNMPV1_MIMIC_INT64', 'SNMPV1_WIRESHARK_INT64')),
                ('snmpv3.const', ('SNMPV3_MIMIC', '_SNMPV3_MIMIC')),
                ('ntp.const', ('NTP_WIRESHARK_MAC_MIN', 'NTP_WIRESHARK_CONTROL_ALIGN', 'NTP_WIRESHARK_AUTH_OPCODES',
                               'NTP_SCAPY_DIGESTS', 'NTP_SCAPY_MAC', 'NTP_MIMIC_ACCEPT')),
                ('dhcpv6.const', ('DHCPV6_MIMIC_ACCEPT', 'DHCPV6_MIMIC_FLAG')),
                ('mqttv311.const', ('MQTTV311_MIMIC_ACCEPT',)),
                ('mqttv5.const', ('MQTTV5_MIMIC_ACCEPT',)),
                ('ntp_message.protocol', ('NTP_SCAPY_DIGESTS', 'NTP_SCAPY_MAC', 'NTP_WIRESHARK_MAC_MIN')),
                ('ntp_control.protocol', ('NTP_WIRESHARK_AUTH_OPCODES', 'NTP_WIRESHARK_CONTROL_ALIGN')),
        ):
            loaded = importlib.import_module(f'pcapkit.protocols.application.{module}')
            with self.subTest(module=module):
                self.assertEqual([name for name in names if hasattr(loaded, name)], [])
        from pcapkit.protocols.application.ntp_message.protocol import NTPMessage
        from pcapkit.protocols.application.snmp.protocol import SNMP

        self.assertFalse(any(hasattr(NTPMessage, name) for name in ('_split_wireshark', '_split_scapy')))
        self.assertFalse(any(hasattr(SNMP, name) for name in ('_integer_site', '_range_site')))


if __name__ == '__main__':
    unittest.main()
