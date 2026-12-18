# -*- coding: utf-8 -*-
"""The generator's ICMP and ICMPv6 messages carry their RFC layouts. C.f. #2560.

The ``icmpv4-type`` and ``icmpv6-type`` families of
:file:`examples/generators/options.py` build one message per code of
``ICMPv4.__type__`` and ``ICMPv6.__type__``. A round trip cannot see an entry
retargeted at a method of the same layout: with Time Exceeded mapped to
``destination_unreachable`` the cycle still closes. So :data:`ICMPV4` and
:data:`ICMPV6` spell each type's data model and body out against its
specification rather than reading them from the generator.

This module is unit tier: it builds its messages in memory from the generator's
own cases and reads no capture, so it runs on a fresh checkout.

"""

from __future__ import annotations

import importlib
import importlib.util
import types
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import load_source
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): tests examples/generators/options.py, which make_samples.py runs
#: on every integration leg.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: An Echo body: identifier 0x1234, sequence number 0x5678, then the data.
ECHO = bytes.fromhex('1234' '5678') + b'ping'
#: An IPv4 header (protocol UDP) and its first eight payload octets, a UDP header.
QUOTED4 = (bytes.fromhex('4500001c00010000401100000a0000010a000002')
           + bytes.fromhex('3039003500080000'))
#: An IPv6 header (next header UDP) and a UDP header.
QUOTED6 = (bytes.fromhex('6000000000081140') + bytes(15) + b'\x01' + bytes(15) + b'\x02'
           + bytes.fromhex('3039003500080000'))

#: An IPv4 header (protocol ESP) and the SPI and sequence number of its ESP header.
QUOTED_ESP = (bytes.fromhex('4500003000010000403200000a0000010a000002')
              + bytes.fromhex('00001000' '00000001'))
#: The identifier and sequence number of an ICMP query, and two routers, 10.0.0.254
#: and 10.0.0.253.
IDS = bytes.fromhex('1234' '5678')
ROUTER, ROUTER_2 = bytes([10, 0, 0, 254]), bytes([10, 0, 0, 253])
#: A Maximum-Receive-Unit extension of 1500 octets.
MRU = bytes.fromhex('0e' '02' '05dc')
#: An Identification, and the Home Agent 2001:db8::1 and Care-Of-Address 2001:db8:1::2.
MOBILE = (bytes.fromhex('0102030405060708') + bytes.fromhex('20010db8' + '0' * 22 + '01')
          + bytes.fromhex('20010db80001' + '0' * 18 + '02'))

#: ICMP type -> the data model it parses into, and its body after the 4-octet
#: header (:rfc:`792`, and the specification each entry names).
ICMPV4 = {
    0: ('Echo', ECHO),                                       # Echo Reply
    # unused, a zero Length, unused (RFC 4884 section 4.1)
    3: ('DestinationUnreachable', bytes(4) + QUOTED4),
    4: ('SourceQuench', bytes(4) + QUOTED4),                 # 4 unused octets
    5: ('Redirect', ROUTER + QUOTED4),                       # Gateway Internet Address
    8: ('Echo', ECHO),                                       # Echo
    # Num Addrs 2, Addr Entry Size 2, Lifetime 1800, then each Router Address and its
    # Preference Level, the last a two's complement -1 (RFC 1256 section 3).
    9: ('RouterAdvertisement', bytes.fromhex('02' '02' '0708') + ROUTER + bytes.fromhex('00000001') + ROUTER_2
        + bytes.fromhex('ffffffff')),
    10: ('RouterSolicitation', bytes(4)),                    # Reserved
    # unused, Length 32 words, unused; the datagram zero-padded to 128 octets, then the
    # extension header, version 2, and an MPLS Label Stack object of one entry: label 16,
    # S set, TTL 1 (RFC 4884 sections 4.2 and 7, RFC 4950 section 5).
    11: ('TimeExceeded', bytes.fromhex('00' '20' '0000') + QUOTED4 + bytes(100)
         + bytes.fromhex('2000' 'ddf4' '0008' '01' '01' '00010101')),
    12: ('ParameterProblem', b'\x08' + bytes(3) + QUOTED4),  # Pointer, a zero Length, unused
    # Originate, Receive and Transmit Timestamps, in milliseconds since midnight UT.
    13: ('Timestamp', IDS + bytes.fromhex('02255100' '0225510a' '0225510b')),
    14: ('Timestamp', IDS + bytes.fromhex('02255100' '0225510a' '0225510b')),
    15: ('Information', IDS),
    16: ('Information', IDS),
    17: ('AddressMask', IDS + bytes.fromhex('ffffff00')),    # RFC 950 appendix I
    18: ('AddressMask', IDS + bytes.fromhex('ffffff00')),
    # ID Number, unused, Outbound and Return Hop Counts, Output Link Speed and MTU
    # (RFC 1393 section 2.3).
    30: ('Traceroute', bytes.fromhex('1234' '0000' '0003' '0002' '00bebc20' '000005dc')),
    # A 32-bit pointer, to the quoted header's Protocol (RFC 1475 section 6.2).
    31: ('DatagramConversionError', bytes.fromhex('00000009') + QUOTED4),
    # Reserved, or Sequence Number and LifeTime, then the extensions
    # (draft-simpson-ipv6-discov-formats-02 sections 1.1, 1.2 and 2.8).
    33: ('WhereAreYou', bytes(4) + MRU),
    34: ('IAmHere', bytes.fromhex('0001' '7530') + MRU),
    # unused and LifeTime, then Identification and, in a Request, the Home Agent and
    # Care-Of-Address (draft-simpson-ipv6-discov-formats-01 sections 1.3 and 1.4).
    35: ('MobileRegistrationRequest', bytes.fromhex('0000' '012c') + MOBILE),
    36: ('MobileRegistrationReply', bytes.fromhex('0000' '012c') + MOBILE[:8]),
    37: ('DomainNameRequest', IDS),                          # RFC 1788 section 2
    # Time-To-Live, then the names, every label written (RFC 1788 section 3).
    38: ('DomainNameReply', IDS + bytes.fromhex('00000e10') + b'\x07example\x03com\x00'
         + b'\x03www\x07example\x03com\x00'),
    # Version 1, Protocol TCP and Port 22, then each count and its algorithms
    # (draft-ietf-ipsec-skip-adp-00 section 1).
    39: ('SKIP', bytes.fromhex('10' '06' '0016' '01' '01' '02' '0102' '01' '01' '00')),
    # Reserved, then a pointer to the SPI after the quoted IPv4 header (RFC 2521 section 2).
    40: ('Photuris', bytes.fromhex('0000' '0014') + QUOTED_ESP),
    # Subtype 0, CARD, and Reserved; a CARD Request option: Type 138, Length 1, Version 1
    # and the C flag, Sequence Number 1 (RFC 4065 section 8, RFC 4066 section 5.1.2.1).
    41: ('ExperimentalMobility', bytes.fromhex('00' '000000' '8a' '01' '2800' '00000001')),
    # Identifier, Sequence Number and the L bit; an extension structure holding an
    # Interface Identification Object by name (RFC 8335 sections 2 and 2.1).
    42: ('ExtendedEchoRequest', bytes.fromhex('1234' '01' '01' '2000' '0f52' '0008' '03' '01') + b'eth0'),
    # Identifier, Sequence Number, State 0 and the A and 4 bits (RFC 8335 section 3).
    43: ('ExtendedEchoReply', bytes.fromhex('1234' '01' '06')),
}

#: The MLD group ff02::16 and the source 2001:db8::1.
MLD_GROUP = bytes.fromhex('ff02' + '0' * 24 + '0016')
MLD_SOURCE = bytes.fromhex('20010db8' + '0' * 22 + '01')
#: An MLDv1 Report or Done: Maximum Response Delay, Reserved, then the group (#2812).
MLDV1 = bytes.fromhex('1234' '0000') + MLD_GROUP

#: A Source (1) or Target (2) Link-layer Address option on Ethernet, and the
#: neighbor and the destination a Redirect names (#2934).
ND_LLA = bytes.fromhex('01' '01' '001122334455')
ND_TARGET = bytes.fromhex('fe80' + '0' * 26 + '01')
ND_DESTINATION = bytes.fromhex('20010db8' + '0' * 22 + '01')

#: ICMPv6 type -> the data model it parses into, and its body after the 4-octet
#: header (:rfc:`4443#section-3`, :rfc:`4443#section-4`, :rfc:`2710#section-3`,
#: :rfc:`9777#section-5`, :rfc:`4861#section-4`, :rfc:`3122#section-2`,
#: :rfc:`6275#section-6.5` to :rfc:`6275#section-6.8`, :rfc:`3971#section-6.4`,
#: :rfc:`5568#section-6.1.1`, :rfc:`6775#section-4.4`).
ICMPV6 = {
    # A zero Length, unused (RFC 4884 section 4.4)
    1: ('DestinationUnreachable', bytes(4) + QUOTED6),
    2: ('PacketTooBig', (1280).to_bytes(4, 'big') + QUOTED6),  # 32-bit MTU
    # Length 16 words, unused; the datagram zero-padded to 128 octets, then the
    # extension header, version 2, and an MPLS Label Stack object of one entry: label 16,
    # S set, TTL 1 (RFC 4884 sections 4.5 and 7, RFC 4950 section 5).
    3: ('TimeExceeded', bytes.fromhex('10' '000000') + QUOTED6 + bytes(80)
        + bytes.fromhex('2000' 'ddf4' '0008' '01' '01' '00010101')),
    4: ('ParameterProblem', (6).to_bytes(4, 'big') + QUOTED6),  # 32-bit Pointer
    128: ('Echo', ECHO),                                      # Echo Request
    129: ('Echo', ECHO),                                      # Echo Reply
    # Maximum Response Code, Reserved, group, Flags|S|QRV, QQIC, one source.
    130: ('MLDv2Query', bytes.fromhex('8123' '0000') + MLD_GROUP + bytes.fromhex('5a' '7d' '0001')
          + MLD_SOURCE),
    131: ('MLDv1', MLDV1),                                     # Multicast Listener Report
    132: ('MLDv1', MLDV1),                                     # Multicast Listener Done
    133: ('RouterSolicitation', bytes(4) + ND_LLA),            # Reserved, options
    # Cur Hop Limit 64, M and Prf 1 (High), Router Lifetime, Reachable Time, Retrans Timer.
    134: ('RouterAdvertisement', bytes.fromhex('40' '88' '0708' '00007530' '000003e8') + ND_LLA),
    135: ('NeighborSolicitation', bytes(4) + ND_TARGET + ND_LLA),  # Reserved, target
    # R and S, then 29 reserved bits; a Target Link-layer Address option.
    136: ('NeighborAdvertisement', bytes.fromhex('c0000000') + ND_TARGET + b'\x02' + ND_LLA[1:]),
    # Reserved, target, destination; a Redirected Header option of 6 reserved octets.
    137: ('Redirect', bytes(4) + ND_TARGET + ND_DESTINATION + bytes.fromhex('0407') + bytes(6) + QUOTED6),
    # SequenceNumber, SegmentNumber, the R flag, MaxDelay, reserved; a CHANGE of OpLength
    # 7, Ordinal 1, MatchLen 32, MinLen 32 and MaxLen 64, then a Use-Prefix Part of UseLen
    # 48 and KeepLen 16, lifetimes 86400 and 14400 (RFC 2894 sections 3.1 and 3.2).
    138: ('RouterRenumbering', bytes.fromhex('00000000' '00' '40' '0000' '00000000' '02' '07' '01' '20' '20' '40'
                                             '0000' '20010db8' + '0' * 24 + '30' '10' '00' '00' '00015180'
                                             '00003840' '00000000' '20010db80001' + '0' * 20)),
    # Qtype 3, the G and A flags, the Nonce, then the Subject; the Reply's address after a
    # zero TTL (RFC 4620 sections 4 and 6.3).
    139: ('NodeInformationQuery', bytes.fromhex('0003' '0022') + bytes(range(1, 9)) + ND_DESTINATION),
    140: ('NodeInformationResponse', bytes.fromhex('0003' '0002') + bytes(range(1, 9)) + bytes(4) + ND_DESTINATION),
    # Reserved; Source and Target Link-layer Address options, and the Advertisement's
    # Target Address List of one address.
    141: ('InverseNeighborDiscovery', bytes(4) + ND_LLA + b'\x02' + ND_LLA[1:]),
    142: ('InverseNeighborDiscovery', bytes(4) + ND_LLA + b'\x02' + ND_LLA[1:] + bytes.fromhex('0a03') + bytes(6)
          + ND_DESTINATION),
    # Flags, one record: type 4, one word of aux data, one source.
    143: ('MLDv2Report', bytes.fromhex('8000' '0001' '04' '01' '0001') + MLD_GROUP + MLD_SOURCE
          + b'AUX!'),
    # Identifier, then the R flag and 15 reserved bits; a Reply's one home agent.
    144: ('HomeAgentAddressDiscoveryRequest', bytes.fromhex('1234' '8000')),
    145: ('HomeAgentAddressDiscoveryReply', bytes.fromhex('1234' '8000') + ND_DESTINATION),
    146: ('MobilePrefixSolicitation', bytes.fromhex('1234' '0000')),  # Identifier, Reserved
    # Identifier, M and O; a Prefix Information option: /64, L and A, the lifetimes, a prefix.
    147: ('MobilePrefixAdvertisement', bytes.fromhex('1234' 'c000' '0304' '40' 'c0' '00278d00' '00093a80'
                                                    '00000000' '20010db80001' + '0' * 20)),
    148: ('CertificationPathSolicitation', bytes.fromhex('1234' 'ffff')),  # Identifier, Component
    # Identifier, All Components, Component, Reserved.
    149: ('CertificationPathAdvertisement', bytes.fromhex('1234' '0001' '0000' '0000')),
    # Subtype 0, CARD, and Reserved; a CARD Request option: Type 138, Length 1, Version 1
    # and the C flag, Sequence Number 1 (RFC 4065 section 8, RFC 4066 section 5.1.2.1).
    150: ('ExperimentalMobility', bytes.fromhex('00' '000000' '8a' '01' '2800' '00000001')),
    # Query Interval 125 and Robustness Variable 2, after an Advertisement Interval of
    # 20 in the Code (RFC 4286 section 3.2).
    151: ('MulticastRouterAdvertisement', bytes.fromhex('007d' '0002')),
    152: ('MulticastRouterDiscovery', b''),                   # Multicast Router Solicitation
    153: ('MulticastRouterDiscovery', b''),                   # Multicast Router Termination
    154: ('FMIPv6', bytes.fromhex('02' '00' '1234')),         # Subtype RtSolPr, Reserved, Identifier
    # Num of Locs 1, a Locator Update Advertisement, Reserved; the locator, Preference
    # 10, Lifetime 3600 (RFC 6743 section 2).
    156: ('ILNPv6LocatorUpdate', bytes.fromhex('01' '01' '0000' '20010db800000001' '000a' '0e10')),
    # Status, Reserved, Registration Lifetime 10, an EUI-64 and the Registered Address;
    # a Source Link-layer Address option (RFC 8929 section 3.1). Status 1 in the DAC.
    157: ('DuplicateAddressRequest', bytes.fromhex('00' '00' '000a' '001122fffe334455') + ND_DESTINATION
          + ND_LLA),
    158: ('DuplicateAddressConfirmation', bytes.fromhex('01' '00' '000a' '001122fffe334455') + ND_DESTINATION),
    # min-seqno 1, bm-len 1 and S 0, a buffered message; min-seqno 2, bm-len 0 and S 1,
    # a 16-bit seed-id (RFC 7731 section 6.3).
    159: ('MPLControlMessage', bytes.fromhex('01' '04' '80' '02' '01' '1234')),
    # Identifier, Sequence Number and the L bit; an extension structure holding an
    # Interface Identification Object by name (RFC 8335 sections 2 and 2.1).
    160: ('ExtendedEchoRequest', bytes.fromhex('1234' '01' '01' '2000' '0f52' '0008' '03' '01') + b'eth0'),
    # Identifier, Sequence Number, State 0 and the A and 6 bits (RFC 8335 section 3).
    161: ('ExtendedEchoReply', bytes.fromhex('1234' '01' '05')),
}

#: (family label, type) -> its Code where not zero: a Multicast Router Advertisement's
#: is its Advertisement Interval (:rfc:`4286#section-3.2`).
CODES = {('icmpv6-type', 151): 20}

#: Family label -> (protocol module and class, data module, expected table).
FAMILIES = {
    'icmpv4-type': (('pcapkit.protocols.internet.icmpv4.protocol', 'ICMPv4'),
                    'pcapkit.protocols.internet.icmpv4.data', ICMPV4),
    'icmpv6-type': (('pcapkit.protocols.internet.icmpv6.protocol', 'ICMPv6'),
                    'pcapkit.protocols.internet.icmpv6.data', ICMPV6),
}


def _load_generator() -> 'types.ModuleType':
    """Load :file:`examples/generators/options.py` by path, under a name of its own."""
    return load_source(ROOT / 'examples' / 'generators' / 'options.py',
                       'pcapkit_samples_options_icmp', register=True)


def _ones_complement_sum(octets: bytes) -> int:
    """The :rfc:`1071` sum of ``octets``, an odd last octet padded with a zero."""
    padded = octets + bytes(len(octets) % 2)
    total = sum(int.from_bytes(padded[i:i + 2], 'big') for i in range(0, len(padded), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ICMPGeneratedMessageTests(unittest.TestCase):
    """Each ``icmpv4-type`` and ``icmpv6-type`` case, as the generator builds it."""

    @classmethod
    def setUpClass(cls) -> None:
        options = _load_generator()
        cls.messages = {}  # type: dict[str, dict[int, Any]]
        for label in FAMILIES:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                cls.messages[label] = {
                    int(outcome.case.code): outcome
                    for outcome in options.outcomes((options.FAMILY_MAP[label],))}

    def test_every_type_is_generated(self) -> None:
        """Each family yields exactly the registered types, and each round-trips."""
        for label, (_, _, expected) in FAMILIES.items():
            with self.subTest(family=label):
                self.assertEqual(sorted(self.messages[label]), sorted(expected))
                for code, outcome in self.messages[label].items():
                    with self.subTest(type=code):
                        self.assertEqual(outcome.status, 'OK', outcome.detail)

    def test_each_message_is_laid_out_as_its_rfc_says(self) -> None:
        """Type, its code, the checksum, then the type's own body."""
        for label, (_, _, expected) in FAMILIES.items():
            for code, outcome in self.messages[label].items():
                with self.subTest(family=label, type=code):
                    octets = outcome.octets
                    self.assertEqual(octets[:2], bytes([code, CODES.get((label, code), 0)]))
                    self.assertEqual(octets[4:].hex(), expected[code][1].hex())

    def test_each_icmpv4_checksum_is_the_rfc_1071_sum(self) -> None:
        """The whole message, checksum included, sums to all ones (:rfc:`792`)."""
        for code, outcome in self.messages['icmpv4-type'].items():
            with self.subTest(type=code):
                self.assertEqual(_ones_complement_sum(outcome.octets), 0xFFFF)

    def test_each_message_parses_into_its_types_data_model(self) -> None:
        """The data model is the one :data:`ICMPV4` and :data:`ICMPV6` name.

        This is what a retarget between two types of the same layout changes:
        Time Exceeded parsed by Destination Unreachable's method yields a
        ``DestinationUnreachable``, octets unchanged.

        """
        for label, ((module, name), data_module, expected) in FAMILIES.items():
            protocol = getattr(importlib.import_module(module), name)
            data = importlib.import_module(data_module)
            for code, outcome in self.messages[label].items():
                with self.subTest(family=label, type=code):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        parsed = protocol(outcome.octets, len(outcome.octets))
                    self.assertIs(type(parsed.info), getattr(data, expected[code][0]))


if __name__ == '__main__':
    unittest.main()
