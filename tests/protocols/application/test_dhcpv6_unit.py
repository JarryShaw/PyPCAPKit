# -*- coding: utf-8 -*-
"""DHCPv6 over UDP ports 546 and 547 (#2973).

``DHCPv6`` reads a client/server message (RFC 9915, section 8), a relay agent/server
message (section 9), a DHCPv4-query or DHCPv4-response (RFC 7341, section 6) and a
failover message (RFC 8156, section 5.2), each into its own data model, and the
options ``DHCPv6.__option__`` registers. Each rebuilds byte for byte and builds itself
from its fields. The Reserved and unassigned message types are refused, and on the
DHCPv6 ports kept as ``Raw``. An option whose data its decoder cannot read keeps its
octets, quietly, as does one nested past ``FRAME_LAYER_LIMIT``. A value breaking a
rule its specification sets is read on and warned of, rebuilt as it was, refused on
construction, and follows ``PCAPKIT_MIMIC``; one it allows but an engine flags warns
under that engine and is built. Under a ``DHCPv6Context``, a Reply's reconfigure key is
recorded and a Reconfigure's HMAC-MD5 digest verified (section 20.4); the outcome is
reported, and a digest that does not verify warns and is never raised.

"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import ipaddress
import re
import struct
import unittest
import urllib.parse
import uuid
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_protocol_warnings

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None


def opt(code: 'int', body: 'bytes') -> 'bytes':
    """An option of ``code`` carrying ``body`` (RFC 9915, section 21.1)."""
    return struct.pack('!HH', code, len(body)) + body


#: A Client Identifier option, a DUID-LL of an Ethernet address (RFC 9915,
#: sections 11.4 and 21.2).
CLIENT_ID = opt(1, bytes.fromhex('0003' '0001' '001122334455'))
#: A Server Identifier option, a DUID-LLT of an Ethernet address (sections 11.2 and 21.3).
SERVER_ID = opt(2, bytes.fromhex('0001' '0001' '2a7b3c4d' '66778899aabb'))
#: A Solicit with an Elapsed Time of zero and an Option Request for the DNS options
#: (sections 16.2, 21.7 and 21.9).
SOLICIT = bytes.fromhex('01' '00a1b2') + CLIENT_ID + opt(8, b'\x00\x00') + opt(6, bytes.fromhex('00170018'))
#: A Relay-forward of :data:`SOLICIT`, with an Interface-ID (sections 9 and 21.18).
RELAY = (bytes.fromhex('0c' '00') + ipaddress.IPv6Address('2001:db8::1').packed
         + ipaddress.IPv6Address('fe80::2').packed + opt(18, b'eth0') + opt(9, SOLICIT))
#: A DHCPv4-query with the Unicast flag, carrying a DHCPv4 Message option (RFC 7341,
#: sections 6.2 and 7.1).
QUERY = bytes.fromhex('14' '800000') + opt(87, b'\x01\x01\x06\x00')

#: A DHCPDISCOVER: the BOOTP header, the magic cookie and a DHCP Message Type option
#: (RFC 2131, section 3; RFC 2132, section 9.6).
DISCOVER = bytes([1, 1, 6, 0]) + bytes(232) + bytes.fromhex('63825363') + bytes([53, 1, 1, 255])

#: A reconfigure key, 16 octets (RFC 9915, section 20.4.1).
KEY = bytes(range(16))


def rkap(rkap_type: 'int', value: 'bytes', replay: 'int' = 1) -> 'bytes':
    """An Authentication option of the Reconfiguration Key Authentication Protocol (section 20.4.1)."""
    return opt(11, bytes([3, 1, 0]) + replay.to_bytes(8, 'big') + bytes([rkap_type]) + value)


def reconfigure(key: 'bytes' = KEY) -> 'bytes':
    """A Reconfigure to Renew, its HMAC-MD5 digest computed with ``key`` (section 20.4.2)."""
    body = bytes.fromhex('0a' '000000') + SERVER_ID + CLIENT_ID + opt(19, b'\x05')
    digest = hmac.new(key, body + rkap(2, bytes(16), 2), hashlib.md5).digest()
    return body + rkap(2, digest, 2)


#: A Reply carrying :data:`KEY` (section 20.4.2).
REPLY = bytes.fromhex('07' '00a1b2') + SERVER_ID + CLIENT_ID + rkap(1, KEY)

#: A domain name, uncompressed (RFC 9915, section 10).
NAME = b'\x07example\x03com\x00'
#: The parameters of an MPL Parameter Configuration option after its flags, each 1
#: (RFC 7774, section 2.1).
MPL = bytes.fromhex('01' '0001' '01' '0001' '01' '0001' '01' '0001' '01' '0001')

#: A DER Realm, a GeneralString (RFC 4120, section 5.2.2).
REALM = b'\x1b\x0bEXAMPLE.COM'
#: A DER PrincipalName of the NT-PRINCIPAL type and two names (RFC 4120, section 5.2.2).
PRINCIPAL = bytes.fromhex('3022' 'a003' '020101' 'a11b' '3019' '1b05') + b'alice' + b'\x1b\x10host.example.com'
#: A Kerberos KDC option's data, over TCP, before its realm (RFC 6784, section 3.4).
KDC = bytes.fromhex('000a' '0014' '02' '0058') + ipaddress.IPv6Address('2001:db8::1').packed


def vector(body: 'bytes') -> 'bytes':
    """``body`` after two octets of its length, as the DHCPv6 options lay out a field."""
    return struct.pack('!H', len(body)) + body


def geoloc(latitude: 'int', longitude: 'int', altitude: 'int', datum: 'int', res: 'int' = 0) -> 'bytes':
    """A GeoLoc option of version 1 with no uncertainty, whose coordinates are whole
    degrees and altitude a whole unit (RFC 6225, section 2.1)."""
    value = ((latitude << 25) % (1 << 34) << 88 | (longitude << 25) % (1 << 34) << 48
             | (altitude << 8) % (1 << 30) << 8 | 1 << 6 | res << 3 | datum)
    return value.to_bytes(16, 'big')


class DHCPv6TestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes', **kwargs: 'Any') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw`` quietly, check it rebuilds from its data model and its dict, and return the layer."""
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        with collect_protocol_warnings() as messages:
            dhcpv6 = DHCPv6(raw, len(raw), **kwargs)
            for data in (dhcpv6.info, dhcpv6.info.to_dict()):
                rebuilt = DHCPv6.from_data(data)
                self.assertEqual(rebuilt.data.hex(), raw.hex())
        self.assertEqual(messages, [])
        self.assertEqual((dhcpv6.data, dhcpv6.length), (raw, len(raw)))
        return dhcpv6

    def assertOption(self, code: 'int', body: 'bytes', **expected: 'Any') -> 'Any':  # pylint: disable=invalid-name
        """Check option ``code`` carrying ``body`` reads into ``expected``, rebuilds, and makes from it."""
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        raw = bytes.fromhex('01' '00a1b2') + opt(code, body)
        data = None  # type: Any
        with self.subTest(code=code, body=body.hex()):
            data = self.assertRoundTrip(raw).info.options[0].data
            self.assertNotIsInstance(data, bytes)
            for key, value in expected.items():
                self.assertEqual(data[key], value, key)
            made = DHCPv6.from_fields(msg_type=1, transaction_id=0xA1B2, options=[{'code': code, 'data': data}])
            self.assertEqual(made.data.hex(), raw.hex())
        return data

    def assertKept(self, code: 'int', body: 'bytes') -> 'None':  # pylint: disable=invalid-name
        """Check option ``code`` carrying ``body`` keeps its octets, quietly."""
        raw = bytes.fromhex('01' '00a1b2') + opt(code, body)
        with self.subTest(code=code, body=body.hex()):
            self.assertEqual(self.assertRoundTrip(raw).info.options[0].data, body)

    def assertRefuses(self, message: 'str', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing, with ``message``."""
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaisesRegex(ProtocolError, message):
            DHCPv6.from_fields(**fields)


class MessageTests(DHCPv6TestCase):
    """The four message formats."""

    def test_client_server(self) -> None:
        from pcapkit.const.dhcpv6.message_type import MessageType
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.protocols.application.dhcpv6.data import ClientServerMessage
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        info = self.assertRoundTrip(SOLICIT).info
        self.assertIsInstance(info, ClientServerMessage)
        self.assertIs(info.msg_type, MessageType.SOLICIT)
        self.assertEqual((info.transaction_id, info.remainder), (0xA1B2, b''))
        self.assertEqual([item.code for item in info.options],
                         [Option.OPTION_CLIENTID, Option.OPTION_ELAPSED_TIME, Option.OPTION_ORO])
        self.assertEqual([item.length for item in info.options], [10, 2, 4])
        made = DHCPv6.from_fields(msg_type=MessageType.SOLICIT, transaction_id=0xA1B2, options=[
            {'code': Option.OPTION_CLIENTID, 'data': {'type': 3, 'hardware': 1, 'address': '00:11:22:33:44:55'}},
            {'code': 8, 'data': {'value': 0}},
            {'code': 6, 'length': 4, 'data': {'codes': (Option.OPTION_DNS_SERVERS, 24)}},
        ])
        self.assertEqual(made.data.hex(), SOLICIT.hex())

    def test_relay_agent_server(self) -> None:
        from pcapkit.const.dhcpv6.message_type import MessageType
        from pcapkit.protocols.application.dhcpv6.data import Identifier, RelayAgentMessage, RelayedMessage
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        info = self.assertRoundTrip(RELAY).info
        self.assertIsInstance(info, RelayAgentMessage)
        self.assertIs(info.msg_type, MessageType.RELAY_FORW)
        self.assertEqual((info.hop_count, info.link_address, info.peer_address),
                         (0, ipaddress.IPv6Address('2001:db8::1'), ipaddress.IPv6Address('fe80::2')))
        # Interface-ID is opaque (RFC 9915, section 21.18), so its data model holds its octets
        self.assertEqual(info.options[0].data, Identifier(identifier=b'eth0'))
        self.assertIsInstance(info.options[1].data, RelayedMessage)
        self.assertEqual(info.options[1].data.message, DHCPv6(SOLICIT).info)
        # a Relay-reply nesting the Relay-forward, nesting the Solicit
        outer = bytes.fromhex('0d' '01') + bytes(32) + opt(9, RELAY)
        nested = self.assertRoundTrip(outer).info.options[0].data.message
        self.assertEqual(nested.options[1].data.message.transaction_id, 0xA1B2)
        for message in (DHCPv6(SOLICIT).info, DHCPv6(SOLICIT).info.to_dict(), DHCPv6(SOLICIT)):
            with self.subTest(message=type(message)):
                made = DHCPv6.from_fields(msg_type=12, link_address='2001:db8::1', peer_address='fe80::2',
                                          options=[{'code': 18, 'data': b'eth0'},
                                                   {'code': 9, 'data': {'message': message}}])
                self.assertEqual(made.data.hex(), RELAY.hex())

    def test_dhcpv4_over_dhcpv6(self) -> None:
        from pcapkit.const.dhcpv6.message_type import MessageType
        from pcapkit.protocols.application.dhcpv6.data import DHCPv4Message, QueryFlags
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        info = self.assertRoundTrip(QUERY).info
        self.assertIsInstance(info, DHCPv4Message)
        self.assertEqual(info.flags, QueryFlags(unicast=True, mbz=0))
        self.assertEqual(info.options[0].data, b'\x01\x01\x06\x00')
        self.assertEqual(self.assertRoundTrip(bytes.fromhex('15' '000000') + QUERY[4:]).info.flags, 0)
        for flags in ({'unicast': True}, QueryFlags(unicast=True, mbz=0), 0x800000):
            with self.subTest(flags=flags):
                made = DHCPv6.from_fields(msg_type=MessageType.DHCPV4_QUERY, flags=flags,
                                          options=[{'code': 87, 'data': b'\x01\x01\x06\x00'}])
                self.assertEqual(made.data.hex(), QUERY.hex())

    def test_failover(self) -> None:
        # BNDUPD to CONTACT carry a sent-time after the transaction ID (RFC 8156, section 5.2)
        from pcapkit.const.dhcpv6.message_type import MessageType
        from pcapkit.protocols.application.dhcpv6.data import ClientServerMessage, FailoverMessage
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for msg_type in range(24, 36):
            raw = bytes([msg_type]) + bytes.fromhex('00a1b2' '2a7b3c4d') + opt(8, b'\x00\x00')
            with self.subTest(msg_type=msg_type):
                dhcpv6 = self.assertRoundTrip(raw)
                self.assertIsInstance(dhcpv6.info, FailoverMessage)
                self.assertEqual((dhcpv6.info.transaction_id, dhcpv6.info.sent_time, dhcpv6.length),
                                 (0xA1B2, 0x2A7B3C4D, len(raw)))
                self.assertEqual(dhcpv6.info.options[0].data.value, 0)
                made = DHCPv6.from_fields(msg_type=MessageType.get(msg_type), transaction_id=0xA1B2,
                                          sent_time=0x2A7B3C4D, options=[{'code': 8, 'data': {'value': 0}}])
                self.assertEqual(made.data.hex(), raw.hex())
        # the leasequery, reconfigure-request and address registration types are of the
        # client/server format (RFC 5007, 5460, 6977, 7653 and 9686)
        for msg_type in (14, 15, 16, 17, 18, 19, 22, 23, 36, 37):
            raw = bytes([msg_type]) + bytes.fromhex('00a1b2') + opt(8, b'\x00\x00')
            with self.subTest(msg_type=msg_type):
                self.assertIsInstance(self.assertRoundTrip(raw).info, ClientServerMessage)
        self.assertRefuses(r'sent time', msg_type=24, sent_time=1 << 32)

    def test_an_option_cut_short_is_the_remainder(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for tail in (b'\x00', b'\x00\x08\x00', b'\x00\x08\x00\x02\x00'):
            with self.subTest(tail=tail):
                info = self.assertRoundTrip(SOLICIT + tail).info
                self.assertEqual((len(info.options), info.remainder), (3, tail))
                made = DHCPv6.from_fields(msg_type=1, transaction_id=0xA1B2, options=info.options, remainder=tail)
                self.assertEqual(made.data, SOLICIT + tail)

    def test_index_and_identity(self) -> None:
        from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertIs(DHCPv6.index_member(), AppType_UDP.dhcpv6_client)
        self.assertEqual(DHCPv6.__index__(), 546)
        self.assertEqual(DHCPv6.__index__(), int(AppType_UDP.dhcpv6_client))
        self.assertEqual(DHCPv6.id(), ('DHCPv6',))
        dhcpv6 = DHCPv6(SOLICIT)
        self.assertEqual((dhcpv6.name, dhcpv6.alias, len(dhcpv6)),
                         ('Dynamic Host Configuration Protocol for IPv6', 'DHCPv6', len(SOLICIT)))
        self.assertEqual(DHCPv6.from_fields().data, b'\x01\x00\x00\x00')


class OptionTests(DHCPv6TestCase):
    """The options ``DHCPv6.__option__`` registers, read as their RFCs lay them out."""

    def test_duid(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.dhcpv6.duid_type import DUIDType

        llt = self.assertOption(2, SERVER_ID[4:], type=DUIDType.DUID_LLT, hardware=Hardware.Ethernet,
                                time=0x2A7B3C4D, address='66:77:88:99:aa:bb')
        self.assertEqual(type(llt).__name__, 'DUID_LLT')
        self.assertOption(1, CLIENT_ID[4:], type=DUIDType.DUID_LL, address='00:11:22:33:44:55')
        self.assertOption(1, bytes.fromhex('0002' '00000009') + b'id', type=DUIDType.DUID_EN, enterprise=9,
                          identifier=b'id')
        self.assertOption(53, b'\x00\x04' + bytes(range(16)), type=DUIDType.DUID_UUID,
                          uuid=uuid.UUID(bytes=bytes(range(16))))
        # a hardware type other than Ethernet keeps the address's octets (RFC 9915, section 11.4)
        self.assertOption(1, bytes.fromhex('0003' '0006' '0102'), hardware=Hardware.IEEE_802_Networks,
                          address=b'\x01\x02')
        self.assertOption(1, bytes.fromhex('0003' '0001' '0102'), address=b'\x01\x02')
        # a DUID type no registry assigns keeps its identifier
        self.assertOption(2, b'\x00\x09abc', type=DUIDType.get(9), identifier=b'abc')

    def test_identity_associations(self) -> None:
        from pcapkit.const.dhcpv6.status_code import StatusCode

        status = opt(13, b'\x00\x00ok')
        iaaddr = opt(5, ipaddress.IPv6Address('2001:db8::1').packed + struct.pack('!II', 7200, 10800) + status)
        ia_na = self.assertOption(3, struct.pack('!III', 1, 3600, 5400) + iaaddr, iaid=1, t1=3600, t2=5400)
        address = ia_na.options[0].data
        self.assertEqual((address.address, address.preferred_lifetime, address.valid_lifetime),
                         (ipaddress.IPv6Address('2001:db8::1'), 7200, 10800))
        self.assertEqual((address.options[0].data.status, address.options[0].data.message),
                         (StatusCode.Success, 'ok'))
        self.assertOption(4, struct.pack('!I', 2) + iaaddr, iaid=2)
        iaprefix = opt(26, struct.pack('!IIB', 7200, 10800, 56) + ipaddress.IPv6Address('2001:db8:100::').packed)
        ia_pd = self.assertOption(25, struct.pack('!III', 3, 0, 0) + iaprefix, iaid=3)
        self.assertEqual((ia_pd.options[0].data.prefix_length, ia_pd.options[0].data.prefix),
                         (56, ipaddress.IPv6Address('2001:db8:100::')))
        self.assertOption(3, struct.pack('!III', 1, 0, 0), options=())

    def test_numbers_and_codes(self) -> None:
        from pcapkit.const.dhcpv6.message_type import MessageType
        from pcapkit.const.dhcpv6.option import Option

        self.assertOption(7, b'\xff', value=255)
        self.assertOption(8, b'\x01\x00', value=256)
        self.assertOption(135, b'\x02\x22', value=546)
        for code in (32, 46, 82, 83, 100, 101, 102):
            self.assertOption(code, b'\x00\x01\x51\x80', value=86400)
        for code in (6, 43):
            self.assertOption(code, b'\x00\x17\x00\xc8', codes=(Option.OPTION_DNS_SERVERS, Option.get(200)))
        self.assertOption(6, b'', codes=())
        self.assertOption(19, b'\x05', msg_type=MessageType.RENEW)
        self.assertOption(61, b'\x00\x07\x00\x09', types=(7, 9))
        self.assertOption(62, b'\x01\x03\x0a', type=1, major=3, minor=10)

    def test_addresses(self) -> None:
        one, two = ipaddress.IPv6Address('2001:db8::1'), ipaddress.IPv6Address('2001:db8::2')
        self.assertOption(12, one.packed, address=one)
        for code in (22, 23, 27, 28, 31, 34, 40, 48, 52, 88):
            self.assertOption(code, one.packed + two.packed, addresses=(one, two))
        self.assertOption(23, b'', addresses=())

    def test_names_and_text(self) -> None:
        from pcapkit.protocols.application.dhcpv6.data import FQDNFlags

        names = b'\x07example\x03com\x00' + b'\x03sub\x07example\x03com\x00'
        for code in (21, 24, 33):
            self.assertOption(code, names, names=('example.com.', 'sub.example.com.'))
        for code in (29, 30, 64):
            self.assertOption(code, b'\x04aftr\x07example\x00', name='aftr.example.')
        self.assertOption(64, b'\x00', name='.')
        # a fully qualified name, a partial name and none (RFC 4704, section 4.2)
        self.assertOption(39, b'\x01\x04host\x07example\x00', flags=FQDNFlags(n=False, o=False, s=True, mbz=0),
                          name='host.example.')
        self.assertOption(39, b'\x04\x04host', flags=FQDNFlags(n=True, o=False, s=False, mbz=0), name='host')
        self.assertOption(39, b'\x02', flags=FQDNFlags(n=False, o=True, s=False, mbz=0), name='')
        for code in (41, 42, 59, 103):
            self.assertOption(code, b'http://example.com/', text='http://example.com/')
        self.assertOption(112, b'https://example.com/', text='https://example.com/')
        self.assertOption(13, b'\x00\x05caf\xc3\xa9', message='café')

    def test_text_of_no_encoding_reads_quietly(self) -> None:
        # RFC 4833 names no encoding for the timezones, and RFC 8520 allows any reserved
        # octets after a MUD URL and a space, so none of these breaks a rule
        from pcapkit.utilities import config

        for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
            with mock.patch.object(config, 'MIMIC', mimic):
                for code, body in ((41, b'caf\xc3\xa9'), (42, b'Europe/Z\xfcrich'),
                                   (112, b'https://example.com/mud.json \xff')):
                    with self.subTest(mimic=mimic):
                        self.assertOption(code, body, text=body)
                self.assertOption(112, b'https://example.com/mud.json v2', text='https://example.com/mud.json v2')

    def test_other_layouts(self) -> None:
        from pcapkit.const.arp.hardware import Hardware
        from pcapkit.const.dhcpv6.auth_protocol import AuthProtocol
        from pcapkit.protocols.application.dhcp.data import VendorOption
        from pcapkit.protocols.application.dhcpv6.data import Empty, ReconfigureKey

        for code in (14, 20):
            self.assertEqual(self.assertOption(code, b''), Empty())
        self.assertOption(15, b'\x00\x06office\x00\x00', classes=(b'office', b''))
        self.assertOption(16, b'\x00\x00\x11\x8b\x00\x09docsis3.0', enterprise=4491, classes=(b'docsis3.0',))
        self.assertOption(18, b'eth0', identifier=b'eth0')
        self.assertOption(38, b'\x00\xffsubscriber', identifier=b'\x00\xffsubscriber')
        self.assertOption(80, ipaddress.IPv6Address('2001:db8::').packed, address=ipaddress.IPv6Address('2001:db8::'))
        self.assertEqual(self.assertOption(148, b''), Empty())
        self.assertOption(17, b'\x00\x00\x11\x8b' + opt(1, b'\x01') + opt(2, b''), enterprise=4491,
                          options=(VendorOption(code=1, data=b'\x01'), VendorOption(code=2, data=b'')))
        self.assertOption(17, b'\x00\x00\x11\x8b', options=())
        self.assertOption(37, b'\x00\x00\x11\x8bremote', enterprise=4491, identifier=b'remote')
        self.assertOption(79, b'\x00\x01' + bytes.fromhex('001122334455'), type=Hardware.Ethernet,
                          address='00:11:22:33:44:55')
        self.assertOption(79, b'\x00\x20\x01\x02', type=Hardware.get(32), address=b'\x01\x02')
        self.assertOption(11, rkap(1, KEY)[4:], protocol=AuthProtocol.Reconfigure_Key, algorithm=1, rdm=0,
                          replay=1, info=ReconfigureKey(type=1, value=KEY))
        # other protocols, and an RKAP option of another length, keep their information
        self.assertOption(11, bytes([2, 1, 0]) + bytes(8) + b'abc', protocol=AuthProtocol.Delayed_Authentication,
                          info=b'abc')
        self.assertOption(11, bytes([3, 1, 0]) + bytes(8) + b'\x01' + bytes(15), info=b'\x01' + bytes(15))
        self.assertOption(11, bytes([3, 2, 0]) + bytes(8) + b'\x01' + KEY, info=b'\x01' + KEY)

    def test_mobile_ipv6_and_mobility_services(self) -> None:
        # RFC 6610, section 3, and RFC 5678, sections 4 and 5
        from pcapkit.protocols.application.dhcpv6.data import (Address, HomeNetworkPrefix, MoSAddressSuboption,
                                                               MoSDomainSuboption)

        one, two = ipaddress.IPv6Address('2001:db8::1'), ipaddress.IPv6Address('2001:db8::2')
        name = b'\x02ha\x07example\x00'
        for code in (49, 73):
            self.assertOption(code, name, name='ha.example.')
        self.assertOption(72, one.packed, address=one)
        self.assertOption(71, b'\x40' + ipaddress.IPv6Address('2001:db8::').packed, prefix_length=64,
                          prefix=ipaddress.IPv6Address('2001:db8::'))
        hnp = opt(71, b'\x40' + ipaddress.IPv6Address('2001:db8::').packed)
        for code in (50, 69, 70):
            info = self.assertOption(code, opt(72, one.packed) + hnp)
            self.assertEqual([option.data for option in info.options],
                             [Address(address=one),
                              HomeNetworkPrefix(prefix_length=64, prefix=ipaddress.IPv6Address('2001:db8::'))])
        self.assertOption(50, b'', options=())
        # a sub-option of no server has no addresses (RFC 5678, section 4)
        self.assertOption(54, struct.pack('!HH', 1, 32) + one.packed + two.packed + struct.pack('!HH', 3, 0),
                          suboptions=(MoSAddressSuboption(code=1, addresses=(one, two)),
                                      MoSAddressSuboption(code=3, addresses=())))
        self.assertOption(55, struct.pack('!HH', 2, 2 * len(name)) + name + name,
                          suboptions=(MoSDomainSuboption(code=2, names=('ha.example.', 'ha.example.')),))
        self.assertOption(54, b'', suboptions=())

    def test_access_network_identifiers(self) -> None:
        # RFC 7839, section 5
        self.assertOption(105, b'\x00\x04', reserved=0, att=4)
        for code in (106, 107):
            self.assertOption(code, 'café'.encode(), text='café')
        self.assertOption(108, bytes.fromhex('001122334455'), bssid='00:11:22:33:44:55')
        self.assertOption(109, b'\x00\x00\x11\x8b', value=4491)
        self.assertOption(110, b'EXAMPLE.COM', text='EXAMPLE.COM')

    def test_link_layer_addresses(self) -> None:
        # RFC 8947, section 11
        from pcapkit.const.arp.hardware import Hardware

        lladdr = struct.pack('!HH', 1, 6) + bytes.fromhex('020406080a00') + struct.pack('!II', 3, 3600)
        self.assertOption(139, lladdr, type=Hardware.Ethernet, address='02:04:06:08:0a:00', extra_addresses=3,
                          valid_lifetime=3600, options=())
        self.assertOption(139, struct.pack('!HH', 32, 2) + b'\x01\x02' + struct.pack('!II', 0, 0)
                          + opt(13, b'\x00\x00'), type=Hardware.get(32), address=b'\x01\x02')
        ia_ll = self.assertOption(138, struct.pack('!III', 1, 3600, 5400) + opt(139, lladdr), iaid=1, t1=3600,
                                  t2=5400)
        self.assertEqual(ia_ll.options[0].data.extra_addresses, 3)

    def test_dots_and_homenet_options(self) -> None:
        # RFC 8973, section 5.1, and RFC 9527, section 4
        one = ipaddress.IPv6Address('2001:db8::1')
        name = b'\x04dots\x07example\x03com\x00'
        # the client takes the first of several names (RFC 8973, section 5.1.3)
        self.assertOption(141, name, names=('dots.example.com.',))
        self.assertOption(141, name + name, names=('dots.example.com.', 'dots.example.com.'))
        self.assertOption(142, one.packed, addresses=(one,))
        self.assertOption(145, name, name='dots.example.com.')
        for code in (146, 147):
            self.assertOption(code, b'\x00\x03' + name, transport=3, name='dots.example.com.')

    def test_srv6_locators(self) -> None:
        # RFC 10038, section 4
        locator = struct.pack('!II', 7200, 10800) + bytes([0, 0, 0, 0, 32, 16, 16, 0]) + bytes.fromhex('20010db80001')
        self.assertOption(150, locator, preferred_lifetime=7200, valid_lifetime=10800, algorithm=0, reserved=0,
                          lb_len=32, ln_len=16, fun_len=16, arg_len=0,
                          locator=ipaddress.IPv6Address('2001:db8:1::'), options=())
        # a locator of 44 bits takes six octets, and its options follow
        self.assertOption(150, struct.pack('!II', 0, 0) + bytes([128, 0, 0, 0, 40, 4, 0, 0])
                          + bytes.fromhex('20010db800f0') + opt(13, b'\x00\x00'), algorithm=128, ln_len=4,
                          locator=ipaddress.IPv6Address('2001:db8:f0::'))
        ia = self.assertOption(149, struct.pack('!III', 5, 3600, 5400) + opt(150, locator), iaid=5)
        self.assertEqual(ia.options[0].data.lb_len, 32)

    def test_softwire_options(self) -> None:
        # RFC 7598, section 4, and RFC 8539, section 6.1
        from pcapkit.protocols.application.dhcpv6.data import S46PortParameters

        one = ipaddress.IPv6Address('2001:db8::1')
        portparams = opt(93, bytes([6, 8, 0x34, 0x00]))
        rule = self.assertOption(89, bytes([1, 16, 24, 192, 0, 2, 0, 40]) + bytes.fromhex('20010db800') + portparams,
                                 f=True, reserved=0, ea_len=16, prefix4_len=24,
                                 ipv4_prefix=ipaddress.IPv4Address('192.0.2.0'), prefix6_len=40,
                                 ipv6_prefix=ipaddress.IPv6Address('2001:db8::'))
        self.assertEqual(rule.options[0].data, S46PortParameters(offset=6, psid_len=8, psid=0x3400))
        # a prefix of no bits takes no octets, and the reserved flags are kept
        self.assertOption(89, bytes([0xfe]) + bytes(7), f=False, reserved=0x7f, prefix6_len=0,
                          ipv6_prefix=ipaddress.IPv6Address('::'), options=())
        # the padding past a prefix's length breaks no rule (RFC 7598, section 4.1)
        self.assertOption(89, bytes(7) + bytes([36]) + bytes.fromhex('20010db8ff'), prefix6_len=36,
                          ipv6_prefix=ipaddress.IPv6Address('2001:db8:ff00::'))
        self.assertOption(90, one.packed, address=one)
        for code in (91, 137):
            self.assertOption(code, bytes([64]) + bytes.fromhex('20010db800000001'), prefix6_len=64,
                              ipv6_prefix=ipaddress.IPv6Address('2001:db8:0:1::'))
            self.assertOption(code, bytes([128]) + one.packed, prefix6_len=128, ipv6_prefix=one)
            self.assertOption(code, b'\x00', prefix6_len=0, ipv6_prefix=ipaddress.IPv6Address('::'))
        self.assertOption(92, bytes([192, 0, 2, 1, 56]) + bytes.fromhex('20010db8000100') + portparams,
                          ipv4_address=ipaddress.IPv4Address('192.0.2.1'), prefix6_len=56,
                          ipv6_prefix=ipaddress.IPv6Address('2001:db8:1::'))
        # a PSID length past the 16 bits of its PSID breaks no rule (RFC 7598, section 4.5)
        self.assertOption(93, bytes([15, 17, 0xff, 0xff]), offset=15, psid_len=17, psid=0xffff)

    def test_softwire_containers_and_priority(self) -> None:
        # RFC 7598, sections 5 and 6, RFC 7600, section 4.9, and RFC 8026, section 1.3
        from pcapkit.const.dhcpv6.option import Option

        rule, br = opt(89, bytes([0, 16, 24, 192, 0, 2, 0, 0])), opt(90, bytes(16))
        dmr, bind = opt(91, b'\x00'), opt(92, bytes(5))
        for code, body, codes in ((94, rule + br + br + opt(13, b'\x00\x00'), (89, 90, 90, 13)),
                                  (95, rule + rule + dmr, (89, 89, 91)),
                                  (96, bind + br, (92, 90)), (96, br, (90,))):
            container = self.assertOption(code, body)
            self.assertEqual(tuple(option.code for option in container.options), codes)
        map_rule = bytes([24, 40, 16, 0xff, 192, 0, 2, 0]) + bytes.fromhex('20010db8') + bytes(8)
        self.assertOption(98, map_rule, prefix4_len=24, prefix6_len=40, ea_len=16, w=True, reserved=0x7f,
                          rule_ipv4_prefix=ipaddress.IPv4Address('192.0.2.0'),
                          rule_ipv6_prefix=ipaddress.IPv6Address('2001:db8::'))
        self.assertOption(99, b'\x81\x20\x05\xdc', h=True, reserved=0, t=True, traffic_class=0x20, domain_pmtu=1500)
        fourrd = self.assertOption(97, opt(98, map_rule) + opt(99, b'\x00\x00\x05\x00'))
        self.assertEqual(fourrd.options[1].data.domain_pmtu, 1280)
        self.assertOption(111, struct.pack('!HHH', 96, 94, 95), codes=(Option.OPTION_S46_CONT_LW,
                                                                     Option.OPTION_S46_CONT_MAPE,
                                                                     Option.OPTION_S46_CONT_MAPT))

    def test_a_vendor_class_of_an_enterprise_number_alone(self) -> None:
        # RFC 9915, section 21.16 sets no minimum of vendor-class-data instances
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config

        raw = bytes.fromhex('01' '00a1b2') + opt(16, b'\x00\x00\x01\x37')
        for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                self.assertOption(16, b'\x00\x00\x01\x37', enterprise=311, classes=())
                with collect_protocol_warnings() as messages:
                    made = DHCPv6.from_fields(msg_type=1, transaction_id=0xA1B2,
                                              options=[{'code': 16, 'data': {'enterprise': 311}}])
                self.assertEqual((made.data.hex(), messages), (raw.hex(), []))

    def test_failover_options(self) -> None:
        # RFC 8156, section 5.5
        from pcapkit.const.dhcpv6.binding_status import BindingStatus
        from pcapkit.const.dhcpv6.server_state import ServerState
        from pcapkit.protocols.application.dhcpv6.data import DNSFlags, DomainName
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for value in (0, 1, 8, 9, 255):
            self.assertOption(114, bytes([value]), status=BindingStatus.get(value))
        for value in (0, 2, 10, 11, 255):
            self.assertOption(132, bytes([value]), state=ServerState.get(value))
        self.assertOption(115, b'\x00\x01', f=True, mbz=0)
        self.assertOption(115, b'\x00\x00', f=False, mbz=0)
        removal = self.assertOption(116, opt(117, b'\x04host\x07example\x00') + opt(118, b'\x07example\x00')
                                    + opt(119, b'\x00\x09'))
        self.assertEqual([option.data for option in removal.options],
                         [DomainName(name='host.example.'), DomainName(name='example.'),
                          DNSFlags(u=True, s=False, r=False, f=True, mbz=0)])
        self.assertOption(116, b'', options=())
        # a nested option malformed keeps its own octets, as in the other nesting options
        self.assertEqual(self.assertOption(116, opt(117, b'\x03com')).options[0].data, b'\x03com')
        for value, flags in ((0x0f, (True, True, True, True)), (0x04, (False, True, False, False)),
                             (0x02, (False, False, True, False))):
            self.assertOption(119, bytes([0, value]), u=flags[0], s=flags[1], r=flags[2], f=flags[3], mbz=0)
        for code in range(120, 127):
            self.assertOption(code, b'\x00\x01\x51\x80', value=86400)
        for code in (128, 133, 134):
            self.assertOption(code, b'\xff\xff\xff\xff', value=0xFFFFFFFF)
        self.assertOption(127, b'\x00\x01\x00\x02', major=1, minor=2)
        self.assertOption(129, b'\x00\x00\x00\x05' + KEY, time=5, key=KEY)
        self.assertOption(129, b'\x00\x00\x00\x05', time=5, key=b'')
        self.assertOption(130, 'réseau'.encode(), text='réseau')
        for value, flags in ((0x07, (True, True, True)), (0x04, (True, False, False)), (0x02, (False, True, False)),
                             (0x01, (False, False, True))):
            self.assertOption(131, bytes([value]), a=flags[0], s=flags[1], c=flags[2], mbz=0)
        # each enumeration takes its member or its integer
        for status in (BindingStatus.FREE_BACKUP, 6):
            with self.subTest(status=status):
                made = DHCPv6.from_fields(msg_type=24, options=[{'code': 114, 'data': {'status': status}},
                                                                {'code': 132, 'data': {'state': status}}])
                self.assertEqual(made.data, bytes.fromhex('18' '000000' '00000000') + opt(114, b'\x06')
                                 + opt(132, b'\x06'))
                self.assertEqual(made.info.options[1].data.state, ServerState.RECOVER)

    def test_leasequery(self) -> None:
        # RFC 5007, section 4.1.2
        from pcapkit.const.dhcpv6.query_type import QueryType
        from pcapkit.protocols.application.dhcpv6.data import (ClientData, LeasequeryQuery, LeasequeryRelayData,
                                                               RelayAgentMessage)

        link = ipaddress.IPv6Address('2001:db8::')
        iaaddr = opt(5, ipaddress.IPv6Address('2001:db8::1').packed + bytes(8))
        query = self.assertOption(44, b'\x01' + link.packed + iaaddr, query_type=QueryType.QUERY_BY_ADDRESS,
                                  link_address=link)
        self.assertIsInstance(query, LeasequeryQuery)
        self.assertEqual(query.options[0].data.address, ipaddress.IPv6Address('2001:db8::1'))
        self.assertOption(44, b'\x02' + bytes(16), query_type=QueryType.QUERY_BY_CLIENTID, options=())
        data = self.assertOption(45, CLIENT_ID + opt(46, b'\x00\x00\x02\x58'))
        self.assertIsInstance(data, ClientData)
        self.assertEqual(data.options[1].data.value, 600)
        relayed = self.assertOption(47, ipaddress.IPv6Address('fe80::2').packed + RELAY,
                                    peer_address=ipaddress.IPv6Address('fe80::2'))
        self.assertIsInstance(relayed, LeasequeryRelayData)
        self.assertIsInstance(relayed.message, RelayAgentMessage)
        self.assertEqual(relayed.message.options[1].data.message.transaction_id, 0xA1B2)

    def test_ntp_server(self) -> None:
        # RFC 5908, section 4
        from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption
        from pcapkit.protocols.application.dhcpv6.data import NTPServerSuboption

        server = ipaddress.IPv6Address('2001:db8::123')
        group = ipaddress.IPv6Address('ff05::101')
        for code, body, value in ((1, server.packed, server), (2, group.packed, group),
                                  (3, b'\x03ntp\x07example\x00', 'ntp.example.')):
            self.assertOption(56, opt(code, body), suboptions=(
                NTPServerSuboption(code=NTPSuboption.get(code), length=len(body), data=value),))
        # a suboption with no decoder, and one its decoder cannot read, keeps its octets
        for code, body in ((9, b'\x01'), (1, bytes(15)), (3, b'\x03ntp'), (3, b'\x03ntp\x00\x00')):
            with self.subTest(code=code, body=body):
                data = self.assertOption(56, (opt(3, b'\x00') if code == 9 else b'') + opt(code, body))
                self.assertEqual(data.suboptions[-1].data, body)
        made = self.assertOption(56, opt(3, b'\x03ntp\x00'))
        self.assertEqual(made.suboptions[0].data, 'ntp.')

    def test_dhcpv4_message(self) -> None:
        # RFC 7341, section 7.1: the message is a member of the DHCP family
        from pcapkit.protocols.application.dhcp.protocol import DHCP
        from pcapkit.protocols.application.dhcpv4.data import DHCPv4
        from pcapkit.protocols.application.dhcpv6.data import EncapsulatedDHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.protocols.transport.udp.protocol import UDP

        raw = bytes.fromhex('14' '800000') + opt(87, DISCOVER)
        info = self.assertRoundTrip(raw).info
        data = info.options[0].data
        self.assertIsInstance(data, EncapsulatedDHCPv4)
        self.assertIsInstance(data.message, DHCPv4)
        for message in (data.message, DHCP(DISCOVER, len(DISCOVER))):
            with self.subTest(message=type(message).__name__):
                made = DHCPv6.from_fields(msg_type=20, flags={'unicast': True},
                                          options=[{'code': 87, 'data': {'message': message}}])
                self.assertEqual(made.data.hex(), raw.hex())
        # a message cut short keeps the option its octets, warning of nothing on a parse
        # or a rebuild, on its own or in a datagram
        for body in (b'', DISCOVER[:4], DISCOVER[:235]):
            short = bytes.fromhex('14' '800000') + opt(87, body)
            datagram = struct.pack('!HHHH', 546, 547, 8 + len(short), 0) + short
            with self.subTest(length=len(body)), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                dhcpv6, udp = DHCPv6(short, len(short)), UDP(datagram)
                self.assertEqual((DHCPv6.from_data(dhcpv6.info).data, UDP.from_data(udp.info).data),
                                 (short, datagram))
                self.assertEqual((dhcpv6.info.options[0].data, udp.payload.info.options[0].data), (body, body))
                self.assertEqual([str(item.message) for item in caught], [])

    def test_dhcpv4_message_from_its_to_dict(self) -> None:
        # RFC 7341, section 7.1: the option carries a DHCPv4 message, so the dict its
        # to_dict() holds builds as DHCPv4, which the DHCP base refuses (#3622)
        from pcapkit.protocols.application.dhcp.protocol import DHCP
        from pcapkit.protocols.application.dhcpv4.data import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        raw = bytes.fromhex('14' '800000') + opt(87, DISCOVER)
        option = DHCPv6(raw, len(raw)).info.options[0]
        message = option.to_dict()['data']['message']
        self.assertIsInstance(message, dict)
        for options in ([option.to_dict()], [{'code': 87, 'data': option.data.to_dict()}],
                        [{'code': 87, 'data': {'message': message}}]):
            with self.subTest(options=options):
                made = DHCPv6.from_fields(msg_type=20, flags={'unicast': True}, options=options)
                self.assertEqual(made.data.hex(), raw.hex())
                self.assertIsInstance(made.info.options[0].data.message, DHCPv4)
        with self.assertRaisesRegex(ProtocolError, r'^DHCP: invalid data: must be a data model of BOOTP, DHCPv4 or DHCPv6$'):
            DHCP.from_data(message)

    def test_dhcpv4_message_refuses_a_dict_dhcpv4_cannot_build(self) -> None:
        # a dict DHCPv4 cannot build is the option's invalid message, chained from the
        # failure; a misspelt key keeps its own error
        # since #4074 fills the fields a dict lacks, a partial or empty one meets DHCPv4's own refusal
        from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        def build(message: 'dict[str, Any]') -> 'DHCPv6':
            return DHCPv6.from_fields(msg_type=20, options=[{'code': 87, 'data': {'message': message}}])

        full = DHCPv4(DISCOVER, len(DISCOVER)).info.to_dict()
        untyped = 'DHCPv4: no DHCP Message Type option; build BOOTP for a message without one'
        for label, message, cause, reason in (('partial', {'op': 1, 'htype': 1}, ProtocolError, untyped),
                                              ('empty', {}, ProtocolError, untyped),
                                              ('op out of range', {**full, 'op': 300}, ProtocolError, None)):
            pattern = rf'^DHCPv6: \[Option 87\] invalid message: {re.escape(repr(message))}$'
            with self.subTest(message=label):
                with self.assertRaisesRegex(ProtocolError, pattern) as caught:
                    build(message)
                self.assertIsInstance(caught.exception.__cause__, cause)
                if reason is not None:
                    self.assertEqual(str(caught.exception.__cause__), reason)
        with self.subTest(message='partial with a Message Type'):
            # the header, then Option 87 of 243 octets: BOOTP with op and htype set, the cookie, a DISCOVER's type
            typed = {'op': 1, 'htype': 1, 'options': [{'code': 53, 'data': {'type': 1}}]}
            self.assertEqual(build(typed).data, bytes.fromhex('14000000005700f301010000') + bytes(232)
                             + bytes.fromhex('63825363350101'))
        misspelt = {**full, 'options': [{'code': 53, 'data': {'type': 1, 'tpe': 1}}]}
        with self.assertRaisesRegex(UnexpectedKeyword, r"^DHCPv4: \[Option 53\] unexpected keyword\(s\): 'tpe' "):
            build(misspelt)

    def test_civic_address_and_geolocation(self) -> None:
        # RFC 4776, section 3.2, and RFC 6225, section 2.1
        from pcapkit.protocols.application.dhcpv6.data import CivicAddressElement
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        zurich = 'Zürich'.encode()
        civic = self.assertOption(36, b'\x02CH' + bytes([1, 2]) + b'ZH' + bytes([3, len(zurich)]) + zurich,
                                  what=2, country_code='CH')
        self.assertEqual(civic.elements, (CivicAddressElement(ca_type=1, ca_value='ZH'),
                                          CivicAddressElement(ca_type=3, ca_value='Zürich')))
        self.assertOption(36, b'\x00US', what=0, elements=())
        # the Sears Tower of RFC 6225, appendix B.2: 34-bit coordinates of 25 fractional
        # bits and a 30-bit altitude of 8
        self.assertOption(63, bytes.fromhex('4853c1f7514b50ba5b97278000670041'), lat_unc=18,
                          latitude=0x53C1F751 / 2 ** 25, long_unc=18, longitude=(0x350BA5B97 - 2 ** 34) / 2 ** 25,
                          atype=2, alt_unc=30, altitude=103.0, ver=1, res=0, datum=1)
        self.assertOption(63, geoloc(90, -180, -2, 3), latitude=90.0, longitude=-180.0, altitude=-2.0, datum=3)
        # past 90 degrees under a datum the RFC defines none for breaks no rule
        self.assertOption(63, geoloc(-100, 200, 0, 4, res=5), latitude=-100.0, longitude=200.0, res=5, datum=4)
        # a coordinate is made the nearest value its bits hold (section 2.3), so the
        # longitude is one under that of appendix B.2, which truncates it
        made = DHCPv6.from_fields(options=[{'code': 63, 'data': {'latitude': 41.87884, 'longitude': -87.63602,
                                                                 'altitude': 103}}])
        self.assertEqual(made.data[8:], bytes.fromhex('0053c1f7510350ba5b96000000670041'))

    def test_boot_file_parameters_and_names(self) -> None:
        # RFC 5970, section 3.2; RFC 5223, RFC 5986, RFC 6011 and RFC 6440
        self.assertOption(60, vector(b'-v') + vector(b'') + vector('café'.encode()), parameters=('-v', '', 'café'))
        self.assertOption(60, b'', parameters=())
        for code in (51, 57, 65):
            self.assertOption(code, NAME, name='example.com.')
        self.assertOption(58, NAME + NAME, names=('example.com.', 'example.com.'))
        one = ipaddress.IPv6Address('2001:db8::1')
        for code in (86, 143):
            self.assertOption(code, one.packed, addresses=(one,))

    def test_relay_supplied_options_and_address_selection(self) -> None:
        # RFC 6422, section 3, and RFC 7078, section 2
        from pcapkit.const.dhcpv6.option import Option

        rsoo = self.assertOption(66, opt(37, b'\x00\x00\x00\x09abc') + opt(79, b'\x00\x01' + bytes(6)))
        self.assertEqual(tuple(option.code for option in rsoo.options),
                         (Option.OPTION_REMOTE_ID, Option.OPTION_CLIENT_LINKLAYER_ADDR))
        one = ipaddress.IPv6Address('2001:db8::1')
        table = self.assertOption(85, bytes([1, 40, 32]) + one.packed[:4], label=1, precedence=40, prefix_len=32,
                                  prefix=ipaddress.IPv6Address('2001:db8::'))
        addrsel = self.assertOption(84, b'\x03' + opt(85, bytes([1, 40, 32]) + one.packed[:4]), reserved=0,
                                    a=True, p=True)
        self.assertEqual(addrsel.options[0].data, table)
        self.assertOption(84, b'\x00', a=False, p=False, options=())
        self.assertOption(85, bytes([2, 0, 0]), prefix_len=0, prefix=ipaddress.IPv6Address('::'))
        self.assertOption(85, bytes([2, 0, 128]) + one.packed, prefix_len=128, prefix=one)
        # a bit of the last octet past the prefix length is kept, and breaks no rule
        self.assertOption(85, bytes([2, 0, 31]) + one.packed[:3] + b'\x01', prefix_len=31,
                          prefix=ipaddress.IPv6Address('2001:d01::'))

    def test_prefix_exclude_and_prefix64(self) -> None:
        # RFC 6603, section 4.2, and RFC 8115, section 3
        self.assertOption(67, bytes([72, 0x80]), prefix_len=72, subnet_id=b'\x80')
        self.assertOption(67, bytes([128]) + bytes(16), prefix_len=128, subnet_id=bytes(16))
        asm = bytes([96]) + bytes.fromhex('ff0e0000000000000000ffff')
        ssm = bytes([96]) + bytes.fromhex('ff3e0000000000000000ffff')
        uni = bytes([96]) + bytes.fromhex('0064ff9b0000000000000000')
        self.assertOption(113, asm + ssm + uni, asm_length=96, asm_mprefix64=ipaddress.IPv6Address('ff0e::ffff:0:0'),
                          ssm_length=96, ssm_mprefix64=ipaddress.IPv6Address('ff3e::ffff:0:0'), unicast_length=96,
                          uprefix64=ipaddress.IPv6Address('64:ff9b::'))
        for length in (32, 40, 48, 56, 64):
            self.assertOption(113, bytes([0, 0, length]) + bytes(length // 8), unicast_length=length)

    def test_vss_rdnss_selection_and_radius(self) -> None:
        # RFC 6607, section 3.4; RFC 6731, section 4.2; and RFC 7037, section 4
        from pcapkit.protocols.application.dhcpv6.data import RADIUSAttribute

        self.assertOption(68, b'\x00vpn-a', type=0, information='vpn-a')
        self.assertOption(68, b'\x01' + bytes(range(7)), type=1, information=bytes(range(7)))
        self.assertOption(68, b'\xff', type=255, information=b'')
        # a type no figure lays out keeps its information
        self.assertOption(68, b'\xfe\x01\x02', type=254, information=b'\x01\x02')
        one = ipaddress.IPv6Address('2001:db8::1')
        for prf in (0b00, 0b01, 0b11):
            self.assertOption(74, one.packed + bytes([prf]) + NAME, address=one, reserved=0, prf=prf,
                              names=('example.com.',))
        self.assertOption(81, bytes([1, 6]) + b'user' + bytes([26, 2]), attributes=(
            RADIUSAttribute(type=1, value=b'user'), RADIUSAttribute(type=26, value=b'')))

    def test_mpl_parameters_sztp_quad_and_dnr(self) -> None:
        # RFC 7774, section 2.1; RFC 8572, section 8.2; RFC 8948, section 4.1; and
        # RFC 9463, section 4.1
        from pcapkit.protocols.application.dhcpv6.data import SLAPQuadrant, SvcParam

        parameters = bytes.fromhex('01' '003c' '01' '000a' '05' '0003' '00' '000a' '05' '0003')
        self.assertOption(104, b'\x80' + parameters, p=True, z=0, tunit=1, se_lifetime=60, dm_k=1, dm_imin=10,
                          dm_imax=5, dm_t_exp=3, c_k=0, c_imin=10, c_imax=5, c_t_exp=3, domain_address=None)
        domain = ipaddress.IPv6Address('ff03::fc')
        self.assertOption(104, b'\x00' + parameters + domain.packed, p=False, domain_address=domain)
        uris = RuleTests.SZTP_URIS
        self.assertOption(136, b''.join(vector(uri.encode()) for uri in uris), uris=uris)
        self.assertOption(140, bytes([0, 1, 3, 2]), quadrants=(SLAPQuadrant(quadrant=0, preference=1),
                                                               SLAPQuadrant(quadrant=3, preference=2)))
        one = ipaddress.IPv6Address('2001:db8::1')
        alpn, port = b'\x00\x01' + vector(b'\x02h2'), b'\x00\x03' + vector(b'\x01\xbb')
        self.assertOption(144, b'\x00\x01' + vector(NAME) + vector(one.packed) + alpn + port, service_priority=1,
                          adn='example.com.', addresses=(one,),
                          svc_params=(SvcParam(key=1, value=b'\x02h2'), SvcParam(key=3, value=b'\x01\xbb')))
        # the ADN-only mode carries neither (RFC 9463, section 3.1.6)
        self.assertOption(144, b'\x00\x01' + vector(NAME), adn='example.com.', addresses=None, svc_params=None)

    def test_a_malformed_option_keeps_its_octets(self) -> None:
        cases = (
            (1, b'\x00'),                                    # no DUID type
            (1, b'\x00\x01\x00\x01\x00'),                    # a DUID-LLT short of its time
            (1, b'\x00\x02\x00'),                            # a DUID-EN short of its enterprise number
            (1, b'\x00\x03\x00'),                            # a DUID-LL short of its hardware type
            (1, b'\x00\x04' + bytes(15)),                    # a DUID-UUID short of 16 octets
            (3, bytes(11)),                                  # IA_NA short of IAID, T1 and T2
            (3, bytes(12) + b'\x00\x0d\x00\x05ab'),          # an option runs past IA_NA
            (4, bytes(3)),
            (5, bytes(23)),
            (25, bytes(11)),
            (26, bytes(24)),
            (6, b'\x00'),                                    # an odd Option Request
            (7, b''), (7, b'\x00\x00'), (8, b'\x00'), (32, b'\x00\x00\x00'),
            (11, bytes(10)),
            (12, bytes(15)),
            (13, b'\x00'),                                  # no status code
            (15, b'\x00\x05ab'),                             # a user class running past the option
            (16, b'\x00\x00\x11'),
            (17, b'\x00\x00\x11'), (17, b'\x00\x00\x11\x8b\x00\x01\x00\x05ab'),
            (19, b''), (19, b'\x05\x05'),
            (21, b'\x03com'), (24, b'\xc0\x00'),             # a name with no root, and a compressed one
            (29, b'\x03com\x00\x00'), (64, b''),             # octets after the root, and no name
            (23, bytes(17)),
            (37, bytes(3)),
            (39, b''), (39, b'\x00\x03com\x00\x00'), (39, b'\x00\x05com'),
            (61, b'\x00'),
            (62, b'\x01\x02'), (62, b'\x01\x02\x03\x04'),
            (79, b'\x00'),
            (9, b''), (9, b'\x00\x00\x00\x00'),              # no message, and the Reserved type
            (44, bytes(16)), (44, bytes(17) + b'\x00'),       # short of a link address, and an option past it
            (45, b'\x00'),
            (47, bytes(15)), (47, bytes(16)),                # short of a peer address, and no message
            (56, b'\x00\x01\x00\x10'),                        # a suboption runs past the option
            (87, b''), (87, b'\x01\x01\x06\x00'),             # no DHCPv4 message, and one cut short
            (100, b'\x00\x00\x01'),
            (80, bytes(15)),
            (114, b''), (114, b'\x01\x02'), (132, b''), (132, b'\x01\x02'), (131, b''), (131, b'\x01\x02'),
            (115, b'\x00'), (119, b'\x00\x00\x00'),
            (116, b'\x00\x75\x00\x05ab'),
            (117, b'\x03com'), (118, b'\xc0\x00'),
            (120, bytes(3)), (134, bytes(5)),
            (127, bytes(3)), (127, bytes(5)),
            (129, bytes(3)),
            (71, bytes(16)), (71, bytes(18)),                # short of a prefix, and past it
            (54, b'\x00\x01\x00\x10' + bytes(15)),           # a sub-option running past the option
            (54, b'\x00\x01\x00\x02ab'),                    # addresses not a multiple of 16 octets
            (55, b'\x00\x01\x00\x04\x03com'),               # a name with no root
            (69, b'\x00\x48\x00\x10'),                       # an option running past it
            (105, b'\x00'), (108, bytes(5)), (108, bytes(7)),
            (138, bytes(11)), (149, bytes(11)),
            (139, b'\x00\x01\x00\x06' + bytes(13)),          # short of the lifetime after the address
            (146, b'\x00'), (147, b'\x00\x01'),               # no transport, and no name
            (147, b'\x00\x01\x03com'),
            (150, bytes(15)),
            (150, bytes(12) + bytes([0, 0, 16, 0])),          # a locator of no bits
            (150, bytes(12) + bytes([64, 64, 1, 0]) + bytes(16)),  # a SID over 128 bits
            (150, bytes(12) + bytes([32, 16, 0, 0]) + bytes(5)),   # short of its locator
            (89, bytes(7)),                                  # short of its IPv6 prefix length
            (89, bytes(7) + b'\x81' + bytes(17)),             # an IPv6 prefix length over 128
            (89, bytes(7) + b'\x40' + bytes(7)),              # short of its IPv6 prefix
            (89, bytes(8) + b'\x00\x5d\x00\x04'),             # an option running past it
            (91, b''), (91, b'\x40' + bytes(9)), (137, b'\x81' + bytes(17)),  # and octets past a prefix
            (92, bytes(4)),
            (93, bytes(3)), (93, bytes(5)),
            (94, b'\x00\x59\x00\x08'),
            (98, bytes(19)), (98, bytes(24)), (99, bytes(3)),
            (111, b'\x00'),
            (36, b'\x02U'), (36, b'\x02US\x01'), (36, b'\x02US\x01\x05ab'),
            (60, b'\x00\x05ab'),
            (63, bytes(15)), (63, bytes(15) + b'\x81'), (63, bytes(15) + b'\x01'), (63, geoloc(0, 0, 0, 1) + b'\x00'),
            (66, b'\x00'),
            (67, b'\x40'), (67, bytes(18)),
            (68, b''), (68, b'\x01' + bytes(6)),
            (74, bytes(16)), (74, bytes(17) + b'\x03com'),
            (81, b'\x01'), (81, b'\x01\x01'), (81, b'\x01\x07user'),
            (84, b''), (84, b'\x00\x00'),
            (85, b'\x01\x28'), (85, b'\x01\x28\x81' + bytes(17)), (85, b'\x01\x28\x20' + bytes(3)),
            (85, b'\x01\x28\x20' + bytes(5)),
            (104, bytes(15)), (104, bytes(17)),
            (113, b''), (113, bytes(2)), (113, b'\x81' + bytes(17) + bytes(2)), (113, bytes(3) + b'\x00'),
            (136, b'\x00\x05ab'),
            (140, b'\x00'),
            (144, b'\x00\x01\x00'), (144, b'\x00\x01' + vector(NAME + b'\x00')),
            (144, b'\x00\x01' + vector(NAME) + b'\x00'), (144, b'\x00\x01' + vector(NAME) + vector(bytes(15))),
            (144, b'\x00\x01' + vector(NAME) + vector(bytes(16)) + b'\x00\x01\x00'),
        )
        for code, body in cases:
            self.assertKept(code, body)

    def test_an_option_no_decoder_reads(self) -> None:
        # an option is kept as octets, and makes from them or from no fields
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertKept(35, b'realm')
        self.assertKept(200, b'\x01\x02')
        self.assertEqual(DHCPv6.from_fields(options=[{'code': 200, 'data': {}}]).data, b'\x01\x00\x00\x00' + opt(200, b''))
        self.assertEqual(DHCPv6.from_fields(options=[{'code': 200}]).data, b'\x01\x00\x00\x00' + opt(200, b''))


class KerberosTests(DHCPv6TestCase):
    """The Kerberos options (RFC 6784, section 3), their names read and written
    through pycrate (#3632)."""

    @unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
    def test_names_realms_and_kdc(self) -> None:
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        self.assertOption(75, PRINCIPAL, name_type=1, names=('alice', 'host.example.com'))
        # a negative name type, and no name at all
        self.assertOption(75, bytes.fromhex('300d' 'a004' '0202ff7e' 'a105' '3003' '1b0161'), name_type=-130,
                          names=('a',))
        self.assertOption(75, bytes.fromhex('3009' 'a003' '020101' 'a102' '3000'), name_type=1, names=())
        for code in (76, 77):
            self.assertOption(code, REALM, realm='EXAMPLE.COM')
        self.assertOption(77, b'\x1b\x00', realm='')
        self.assertOption(78, KDC + REALM, priority=10, weight=20, transport_type=2, port=88,
                          address=ipaddress.IPv6Address('2001:db8::1'), realm='EXAMPLE.COM')
        # make() takes the code as a member or an integer, and the KDC's realm as a
        # name or the octets of one
        for code in (Option.OPTION_KRB_PRINCIPAL_NAME, 75):
            with self.subTest(code=code):
                made = DHCPv6.from_fields(options=[{'code': code, 'data': {'names': ('alice', 'host.example.com')}}])
                self.assertEqual(made.data, b'\x01\x00\x00\x00' + opt(75, PRINCIPAL))
        for code, data, body in ((Option.OPTION_KRB_DEFAULT_REALM_NAME, {'realm': 'EXAMPLE.COM'}, REALM),
                                 (77, {}, b'\x1b\x00'),
                                 (Option.OPTION_KRB_KDC, {'priority': 10, 'weight': 20, 'transport_type': 2,
                                                          'address': '2001:db8::1', 'realm': REALM}, KDC + REALM),
                                 (78, {'priority': 10, 'weight': 20, 'transport_type': 2,
                                       'address': '2001:db8::1', 'realm': 'EXAMPLE.COM'}, KDC + REALM)):
            with self.subTest(code=code, data=data):
                self.assertEqual(DHCPv6.from_fields(options=[{'code': code, 'data': data}]).data,
                                 b'\x01\x00\x00\x00' + opt(int(code), body))

    @unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
    def test_what_is_not_der_of_ascii_names_keeps_its_octets(self) -> None:
        # pycrate reads past each of the first three, so only octets it encodes
        # again as they were are DER
        for code, body in ((76, REALM + b'\x00'),                       # an octet after it
                           (76, b'\x1b\x81\x0bEXAMPLE.COM'),           # a long-form length
                           (76, b'\x1b\x05abc'),                       # a string cut short
                           (76, b'\x1b\x02\xc3\xa9'),                   # not ASCII
                           (76, b'\x1b\x08\x1b$B0!\x1b(B'),             # ISO 2022 of a name not ASCII
                           (76, b'\x1b\x03a\x1b\x00'),                 # a name with an escape (#3650)
                           (77, b'\x1b\x03\x1b{/'), (78, KDC + b'\x1b\x02\x1bW'),
                           (75, bytes.fromhex('300d' 'a003' '020101' 'a106' '3004' '1b02') + b'\x1bM'),
                           (76, b'\x16\x01a'),                         # an IA5String, not a GeneralString
                           (77, b''),
                           (75, PRINCIPAL[:-1]), (75, b''),
                           (78, KDC[:22]),                              # cut short of its realm
                           (78, KDC), (78, KDC + REALM + b'\x00')):     # no realm, and a realm not DER
            self.assertKept(code, body)

    @unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
    def test_make_refuses_what_would_not_read_back(self) -> None:
        for code, data, message in (
                # a name with an escape, a designation or not, is refused as it reads back (#3650)
                (76, {'realm': 'a\x1b(Bb'}, r"invalid Realm: b'\\x1b\\x05a\\x1b\(Bb', with an escape$"),
                (77, {'realm': 'a\x1b\x00'}, r"^DHCPv6: \[Option 77\] invalid Realm: b'\\x1b\\x03a\\x1b\\x00', with an "
                                             r"escape$"),
                (75, {'names': ('a', 'b\x1b$B')}, r'invalid PrincipalName: .*, with an escape$'),
                (75, {'names': ('\x1bM',)}, r'invalid PrincipalName: .*, with an escape$'),
                (78, {'realm': b'\x1b\x03a\x1b\x00'}, r'^DHCPv6: \[Option 78\] invalid Realm: .*, with an escape$'),
                (78, {'realm': b'\x1b\x05abc'}, r"^DHCPv6: \[Option 78\] invalid Realm: b'\\x1b\\x05abc', not DER$"),
                (78, {'realm': b'\x1b\x02\xc3\xa9'}, r'^DHCPv6: \[Option 78\] invalid Realm: ')):
            self.assertRefuses(message, options=[{'code': code, 'data': data}])

    @unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
    def test_the_names_need_no_iso_2022_codec(self) -> None:
        # a KerberosString reads as ASCII, so an interpreter lacking the codec
        # pycrate names for a GeneralString, as GraalPy does, reads and builds
        # the names (#3650)
        import codecs

        from pycrate_asn1rt.asnobj_str import STR_GENE

        missing = 'pcapkit-3650-missing'
        with self.assertRaises(LookupError):
            codecs.lookup(missing)
        with mock.patch.object(STR_GENE, '_codec', missing):
            self.assertOption(75, PRINCIPAL, name_type=1, names=('alice', 'host.example.com'))
            for code in (76, 77):
                self.assertOption(code, REALM, realm='EXAMPLE.COM')
            self.assertOption(78, KDC + REALM, realm='EXAMPLE.COM')
            self.assertKept(76, b'\x1b\x03a\x1b\x00')

    @unittest.skipUnless(HAS_PYCRATE, "the optional 'pycrate' dependency is not installed")
    def test_the_shared_pycrate_types_keep_their_constraint(self) -> None:
        # each read and write lets a private copy past KerberosString's empty
        # constraint and reads it as ASCII, never the type pycrate shares
        from pycrate_asn1dir.Kerberos import KerberosV5Spec2

        self.assertOption(75, PRINCIPAL, names=('alice', 'host.example.com'))
        self.assertOption(78, KDC + REALM, realm='EXAMPLE.COM')
        for spec in (KerberosV5Spec2.Realm, KerberosV5Spec2.PrincipalName,
                     KerberosV5Spec2.PrincipalName._cont['name-string']._cont):  # pylint: disable=protected-access
            with self.subTest(spec=spec._name):  # pylint: disable=protected-access
                self.assertNotIn('_SAFE_BND', vars(spec))
                self.assertTrue(spec._SAFE_BND)  # pylint: disable=protected-access
                self.assertNotIn('_codec', vars(spec))

    def test_without_pycrate_the_names_keep_their_octets(self) -> None:
        from pcapkit.protocols.application.dhcpv6 import protocol

        with mock.patch.object(protocol, '_KERBEROS', None):
            for code, body in ((75, PRINCIPAL), (76, REALM), (77, REALM)):
                self.assertKept(code, body)
            # the KDC option's realm alone does, written as given
            self.assertOption(78, KDC + REALM, transport_type=2, port=88, realm=REALM)
            self.assertOption(78, KDC + b'\x1b\x05abc', realm=b'\x1b\x05abc')
            self.assertRefuses(r'^DHCPv6: \[Option 76\] invalid Realm: \'EXAMPLE\.COM\', which needs the optional '
                               r'"pycrate" dependency to make; pip install pypcapkit\[asn1\]$',
                               options=[{'code': 76, 'data': {'realm': 'EXAMPLE.COM'}}])
            self.assertRefuses(r'^DHCPv6: \[Option 78\] invalid Realm: ',
                               options=[{'code': 78, 'data': {'realm': 'EXAMPLE.COM'}}])

    def test_a_failing_import_reads_as_not_installed(self) -> None:
        import sys

        from pcapkit.protocols.application.dhcpv6 import protocol

        with mock.patch.object(protocol, '_KERBEROS', NotImplemented), \
                mock.patch.dict(sys.modules, {'pycrate_asn1dir.Kerberos': None}):
            self.assertIsNone(protocol._kerberos('Realm'))  # pylint: disable=protected-access
            self.assertIsNone(protocol._KERBEROS)  # pylint: disable=protected-access


class NestingTests(DHCPv6TestCase):
    """A relayed message and an encapsulated option list are each a layer of the frame."""

    def test_past_the_limit_the_octets_are_kept(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config

        message = SOLICIT
        for _ in range(4):
            message = bytes.fromhex('0c00') + bytes(32) + opt(9, message)
        status = opt(13, b'\x00\x00')
        options = status
        for _ in range(4):
            options = opt(5, bytes(24) + options)
        ia_na = bytes.fromhex('01' '00a1b2') + opt(3, bytes(12) + options)
        with mock.patch.object(config, 'FRAME_LAYER_LIMIT', 3):
            info = self.assertRoundTrip(message).info
            depth = 0
            while not isinstance(info.options[0].data, bytes):
                info, depth = info.options[0].data.message, depth + 1
            self.assertEqual(depth, 3)
            item = self.assertRoundTrip(ia_na).info.options[0].data
            depth = 0
            while not isinstance(item, bytes):
                item, depth = item.options[0].data, depth + 1
            self.assertEqual(depth, 3)
        with mock.patch.object(config, 'FRAME_LAYER_LIMIT', -1):
            self.assertEqual(DHCPv6(message).info.options[0].data.message.options[0].data.message
                             .options[0].data.message.options[0].data.message.transaction_id, 0xA1B2)


class RefusalTests(DHCPv6TestCase):
    """What DHCPv6 refuses to read and to make."""

    def test_message_types_that_name_no_format(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for msg_type in (0, 38, 255):
            with self.subTest(msg_type=msg_type):
                with self.assertRaisesRegex(ProtocolError, rf'^DHCPv6: invalid message type: {msg_type}, '):
                    DHCPv6(bytes([msg_type]) + SOLICIT[1:])
                self.assertRefuses(rf'^DHCPv6: invalid message type: {msg_type}, ', msg_type=msg_type)

    def test_an_entry_refuses_a_field_its_model_lacks(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for code, data, name, key, field in (
                (36, {'elements': ({'ca_tpe': 1},)}, 'civic address element', 'ca_tpe', 'ca_type'),
                (81, {'attributes': ({'type': 1, 'vale': b'user'},)}, 'attribute', 'vale', 'value'),
                (140, {'quadrants': ({'quadrnt': 0},)}, 'quadrant', 'quadrnt', 'quadrant'),
                (144, {'addresses': ('2001:db8::1',), 'svc_params': ({'ky': 1},)}, 'service parameter', 'ky',
                 'key')):
            message = (rf"^DHCPv6: \[Option {code}\] {name} unexpected keyword\(s\): '{key}' "
                       rf"\(did you mean '{field}'\?\)$")
            with self.subTest(code=code), self.assertRaisesRegex(UnexpectedKeyword, message):
                DHCPv6.from_fields(options=[{'code': code, 'data': data}])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import FieldValueError

        self.assertRefuses(r'^DHCPv6: invalid remainder: it holds a whole option$', remainder=opt(8, b'\x00\x00'))
        self.assertRefuses(r'^DHCPv6: invalid remainder: ', remainder='ab')
        self.assertRefuses(r'^DHCPv6: \[Option 8\] invalid length: 3, where the data is 2 octets$',
                           options=[{'code': 8, 'length': 3, 'data': b'\x00\x00'}])
        self.assertRefuses(r'^DHCPv6: invalid option: ', options=[b'\x00\x08'])
        self.assertRefuses(r'^DHCPv6: invalid option: ', options=[{'data': b''}])
        self.assertRefuses(r'^DHCPv6: \[Option 8\] invalid data: ', options=[{'code': 8, 'data': 0}])
        self.assertRefuses(r'^DHCPv6: no constructor for option ', options=[{'code': 200, 'data': {'a': 1}}])
        self.assertRefuses(r'^DHCPv6: invalid flags: a DHCPV4_RESPONSE defines none$', msg_type=21,
                           flags={'unicast': True})
        self.assertRefuses(r'flags', msg_type=20, flags=1 << 24)
        self.assertRefuses(r'transaction ID', transaction_id=1 << 24)
        self.assertRefuses(r'hop count', msg_type=12, hop_count=256)
        with self.assertRaisesRegex(FieldValueError, r'^DHCPv6: link address: '):
            DHCPv6.from_fields(msg_type=12, link_address='192.0.2.1')
        for code, data, message in (
                (15, {'classes': ()}, r'^DHCPv6: \[Option 15\] invalid classes: none$'),
                (15, {'classes': ('a',)}, r'invalid item: '),
                (61, {'types': ()}, r'^DHCPv6: \[Option 61\] invalid types: none$'),
                (26, {'prefix_length': 129}, r'invalid prefix length: 129, over 128$'),
                (1, {'type': 4, 'uuid': 'x'}, r'invalid UUID: '),
                (1, {'type': 2, 'identifier': 'x'}, r'invalid identifier: '),
                (1, {'type': 3, 'hardware': 32, 'address': '00:11:22:33:44:55'}, r'invalid link-layer address'),
                (11, {'protocol': 2, 'info': {'type': 1, 'value': KEY}}, r'invalid authentication information'),
                (11, {'info': {'type': 1, 'value': KEY[:15]}}, r'invalid authentication information'),
                (13, {'message': 1}, r'invalid status message: '),
                (13, {'message': b'\xff'}, r'invalid status message: .*, not UTF-8$'),
                (17, {'options': (b'',)}, r'invalid vendor option: '),
                (39, {'flags': 1}, r'invalid flags: '),
                (39, {'name': b'host'}, r'invalid name: '),
                (24, {'names': ('a..b',)}, r'empty label'),
                (41, {'text': 'café'}, r'invalid text: '),
                (41, {'text': 1}, r'invalid text: '),
                (59, {'text': b'\xff'}, r'invalid URL: .*, not ASCII$'),
                (112, {'text': b'https://example.com/\xff x'}, r"invalid URL: b'https://example.com/\\xff', "),
                (112, {'text': 'http://example.com/ https://'},
                 r"^DHCPv6: \[Option 112\] invalid URL: b'http://example.com/', not of the https scheme$"),
                (112, {}, r"^DHCPv6: \[Option 112\] invalid URL: b'', not of the https scheme$"),
                (18, {'identifier': 'eth0'}, r'invalid identifier: '),
                (38, {}, r'^DHCPv6: \[Option 38\] invalid length: 0, under its minimum of 1$'),
                (148, {'excess': b'x'}, r'^DHCPv6: \[Option 148\] invalid length: 1, where it carries no data$'),
                (114, {'status': 256}, r'binding status'),
                (132, {'state': -1}, r'server state'),
                (115, {'mbz': 1 << 15}, r'MBZ bits'), (115, {'mbz': 1}, r'invalid flags: 0x0002, MBZ bits set$'),
                (116, {'options': (b'',)}, r'invalid option: '),
                (119, {'mbz': 1 << 12}, r'MBZ bits'), (119, {'mbz': 1}, r'invalid flags: 0x0010, MBZ bits set$'),
                (127, {'major': 1 << 16}, r'major'),
                (129, {'time': 1 << 32}, r'time'), (129, {'key': 'x'}, r'invalid reconfigure key: '),
                (130, {'text': '\ud800'}, r'invalid text: '), (130, {'text': 1}, r'invalid text: '),
                (130, {'text': b'\xff'}, r'not UTF-8$'), (130, {'text': 'name\x00'}, r'null-terminated$'),
                (131, {'mbz': 1 << 5}, r'MBZ bits'), (131, {'mbz': 1}, r'invalid flags: 0x08, MBZ bits set$'),
                (44, {'query_type': 256}, r'query type'),
                (47, {'message': b'\x01'}, r'invalid message: '),
                (56, {'suboptions': (b'',)}, r'invalid suboption: '),
                (56, {'suboptions': ({'code': 9, 'data': 'x'},)}, r'invalid suboption data: '),
                (56, {'suboptions': ({'code': 3, 'length': 1, 'data': b''},)}, r'invalid suboption length: 1, '),
                (56, {'suboptions': ()}, r'0 time sources, not one$'),
                (87, {'message': b'\x01'}, r'invalid message: '),
                (87, {'message': ('op', 1)}, r'invalid message: '),
                (79, {'type': 1, 'address': 1}, r'invalid \[Option 79\] link-layer address: '),
                (64, {'name': b'aftr.'}, r'invalid name: '),
                (54, {'suboptions': (b'',)}, r'invalid sub-option: '),
                (55, {'suboptions': (b'',)}, r'invalid sub-option: '),
                (54, {'suboptions': ({'code': 1 << 16},)}, r'sub-option code'),
                (71, {'prefix_length': 256}, r'prefix length'),
                (105, {'att': 256}, r'att'),
                (106, {'text': b'\xff'}, r'not UTF-8$'),
                (108, {'bssid': '00:11'}, r"^DHCPv6: invalid \[Option 108\] BSSID: '00:11'$"),
                (139, {'address': 1}, r'invalid \[Option 139\] link-layer address: '),
                (146, {'transport': 0}, r'^DHCPv6: \[Option 146\] invalid supported transport: 0x0000, DomTLS not '
                                        r'set$'),
                (150, {}, r'^DHCPv6: \[Option 150\] invalid SID lengths: 0, 0, 0 and 0 bits$'),
                (150, {'lb_len': 32, 'locator': '2001:db8:1::'},
                 r'^DHCPv6: \[Option 150\] invalid locator: 2001:db8:1::, octets set past its 32 bits$'),
                (150, {'lb_len': 32, 'reserved': 1 << 24}, r'reserved bits'),
                (89, {'prefix6_len': 129}, r'^DHCPv6: \[Option 89\] invalid IPv6 prefix length: 129, over 128$'),
                (89, {'reserved': 1 << 7}, r'reserved bits'),
                (91, {'prefix6_len': 32, 'ipv6_prefix': '2001:db8:1::'},
                 r'^DHCPv6: \[Option 91\] invalid IPv6 prefix: 2001:db8:1::, octets set past its 32 bits$'),
                (137, {'prefix6_len': 256}, r'IPv6 prefix length'),
                (92, {'prefix6_len': 129}, r'^DHCPv6: \[Option 92\] invalid IPv6 prefix length: 129, over 128$'),
                (93, {'psid': 1 << 16}, r'\[Option 93\] PSID'),
                (98, {'rule_ipv6_prefix': '2001:db8::1'},
                 r'^DHCPv6: \[Option 98\] invalid rule IPv6 prefix: 2001:db8::1, octets set past its 96 bits$'),
                (99, {'reserved': 1 << 6}, r'reserved bits'),
                (95, {'options': ()}, r'^DHCPv6: \[Option 95\] invalid options: 0 OPTION_S46_RULE, under its '
                                      r'minimum of 1$'),
                (36, {'country_code': 'USA'}, r"invalid country code: b'USA', not two octets$"),
                (36, {'country_code': 'É'}, r'invalid country code: '),
                (36, {'elements': (b'',)}, r'invalid civic address element: '),
                (36, {'elements': ({'ca_value': 1},)}, r'invalid civic address value: '),
                (36, {'elements': ({'ca_value': b'x' * 256},)}, r'CAlength'),
                (60, {'parameters': (1,)}, r'invalid parameter: '),
                (63, {'ver': 0}, r'^DHCPv6: \[Option 63\] invalid version: 0$'),
                (63, {'latitude': True}, r'invalid latitude: True$'),
                (63, {'latitude': '1'}, r'invalid latitude: '),
                (63, {'latitude': float('inf')}, r'invalid latitude: inf$'),
                (63, {'longitude': float('nan')}, r'invalid longitude: nan$'),
                (63, {'altitude': 1 << 22}, r'altitude'),
                (63, {'datum': 8}, r'datum'),
                (67, {'subnet_id': b''}, r"invalid IPv6 subnet ID: b'', not 1 to 16 octets$"),
                (67, {'subnet_id': bytes(17)}, r'invalid IPv6 subnet ID: '),
                (68, {'type': 1, 'information': bytes(6)}, r'invalid VPN-ID: .*, not 7 octets$'),
                (68, {'information': 'é'}, r'invalid VSS information: '),
                (74, {'reserved': 64}, r'reserved bits'),
                (81, {'attributes': (b'',)}, r'invalid attribute: '),
                (81, {'attributes': ({'value': bytes(254)},)}, r'attribute length'),
                (84, {'reserved': 64}, r'reserved bits'),
                (85, {'prefix_len': 129}, r'^DHCPv6: \[Option 85\] invalid prefix length: 129, over 128$'),
                (85, {'prefix_len': 24, 'prefix': '2001:db8::'},
                 r'invalid prefix: 2001:db8::, octets set past its 24 bits$'),
                (104, {'z': 128}, r'Z bits'),
                (104, {'tunit': 256}, r'TUNIT'),
                (113, {'uprefix64': '64:ff9b::'}, r'invalid unicast prefix: '),
                (136, {'uris': ('é',)}, r'invalid URI: '),
                (140, {'quadrants': (b'',)}, r'invalid quadrant: '),
                (75, {'name_type': 1 << 31}, r'^DHCPv6: invalid \[Option 75\] name type: 2147483648$'),
                (75, {'name_type': True}, r'name type'),
                (75, {'names': 'alice'}, r"^DHCPv6: \[Option 75\] invalid names: 'alice'$"),
                (75, {'names': 1}, r'invalid names: '),
                (75, {'names': (b'alice',)}, r"^DHCPv6: \[Option 75\] invalid PrincipalName name: b'alice'$"),
                (76, {'realm': 'EXAMPLE.CAFÉ'}, r"^DHCPv6: \[Option 76\] invalid Realm name: 'EXAMPLE\.CAFÉ'$"),
                (77, {'realm': b'EXAMPLE.COM'}, r'invalid Realm name: '),
                (78, {'realm': 1}, r'invalid realm: '),
                (78, {'realm': REALM, 'transport_type': 256}, r'transport type'),
                (78, {'realm': REALM, 'port': 1 << 16}, r'port'),
                (144, {'svc_params': (b'',)}, r'invalid service parameter: '),
                (144, {'svc_params': ({'value': 'x'},)}, r'invalid SvcParamValue: '),
                (144, {'adn': 'a' * 64 + '.'}, r'label'),
                (9, {'message': b'\x01'}, r'invalid message: ')):
            self.assertRefuses(message, options=[{'code': code, 'data': data}])
        with self.assertRaisesRegex(Exception, 'invalid message type'):
            DHCPv6.from_fields(options=[{'code': 9, 'data': {'message': {'msg_type': 0, 'transaction_id': 0,
                                                                         'options': (), 'remainder': b''}}}])

    def test_a_sub_option_refuses_a_field_its_model_lacks(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for code, suboption, key, field in ((54, {'cod': 1}, 'cod', 'code'),
                                            (55, {'code': 1, 'nmes': ('a.example.',)}, 'nmes', 'names')):
            message = (rf"^DHCPv6: \[Option {code}\] sub-option unexpected keyword\(s\): '{key}' "
                       rf"\(did you mean '{field}'\?\)$")
            with self.subTest(code=code), self.assertRaisesRegex(UnexpectedKeyword, message):
                DHCPv6.from_fields(options=[{'code': code, 'data': {'suboptions': (suboption,)}}])


class RuleTests(DHCPv6TestCase):
    """A value breaking a rule its specification sets: read on and warned of, rebuilt as
    it was, refused on construction, and as ``PCAPKIT_MIMIC`` says (#3234)."""

    #: Each site: the message, the warning it gives, and the engines that accept it.
    CASES = (
        ('prefix_length', bytes.fromhex('07' '00a1b2') + opt(25, bytes(12) + opt(26, bytes(8) + b'\xc8' + bytes(16))),
         r'^DHCPv6: \[Option 26\] invalid prefix length: 200, over 128$', {'wireshark', 'scapy'}),
        ('status_message', bytes.fromhex('07' '00a1b2') + opt(13, b'\x00\x00\xff\xfe'),
         r"^DHCPv6: \[Option 13\] invalid status message: b'\\xff\\xfe', not UTF-8$", {'wireshark', 'scapy'}),
        ('rapid_commit', bytes.fromhex('01' '00a1b2') + opt(14, b'x'),
         r'^DHCPv6: \[Option 14\] invalid length: 1, where it carries no data$', {'wireshark', 'scapy'}),
        ('reconf_accept', bytes.fromhex('01' '00a1b2') + opt(20, b'xy'),
         r'^DHCPv6: \[Option 20\] invalid length: 2, where it carries no data$', {'scapy'}),
        ('user_class', bytes.fromhex('01' '00a1b2') + opt(15, b''),
         r'^DHCPv6: \[Option 15\] invalid classes: none$', {'wireshark', 'scapy'}),
        ('subscriber_id', bytes.fromhex('0c' '00') + bytes(32) + opt(38, b'') + opt(9, SOLICIT),
         r'^DHCPv6: \[Option 38\] invalid length: 0, under its minimum of 1$', {'scapy'}),
        ('url', bytes.fromhex('07' '00a1b2') + opt(59, b'tftp://[2001:db8::1]/caf\xc3\xa9'),
         r"^DHCPv6: \[Option 59\] invalid URL: b'tftp://\[2001:db8::1\]/caf\\xc3\\xa9', not ASCII$",
         {'wireshark', 'scapy'}),
        ('arch_types', bytes.fromhex('01' '00a1b2') + opt(61, b''),
         r'^DHCPv6: \[Option 61\] invalid types: none$', {'scapy'}),
        ('reconf_msg', bytes.fromhex('0a' '000000') + opt(19, b'\x07'),
         r'^DHCPv6: \[Option 19\] invalid message type: 7, not Renew, Rebind or Information-request$',
         {'wireshark', 'scapy'}),
        ('fqdn_mbz', bytes.fromhex('01' '00a1b2') + opt(39, b'\x09\x04host'),
         r'^DHCPv6: \[Option 39\] invalid flags: 0x09, MBZ bits set$', {'wireshark', 'scapy'}),
        ('fqdn_no_update', bytes.fromhex('01' '00a1b2') + opt(39, b'\x05\x04host'),
         r'^DHCPv6: \[Option 39\] invalid flags: 0x05, N set with S$', {'scapy'}),
        ('query_flags', bytes.fromhex('14' '000003') + QUERY[4:],
         r'^DHCPv6: invalid flags: 0x000003, MBZ bits set$', {'wireshark'}),
        ('response_flags', bytes.fromhex('15' '800001') + QUERY[4:],
         r'^DHCPv6: invalid flags: 0x800001, which must be zero$', {'wireshark'}),
        ('dhcpv4_msg', bytes.fromhex('15' '000000') + CLIENT_ID,
         r'^DHCPv6: invalid DHCPV4_RESPONSE: no DHCPv4 Message option, which it must carry$', {'wireshark'}),
        ('mud_scheme', bytes.fromhex('07' '00a1b2') + opt(112, b'http://example.com/mud.json'),
         r"^DHCPv6: \[Option 112\] invalid URL: b'http://example\.com/mud\.json', not of the https scheme$",
         {'wireshark', 'scapy'}),
        ('ntp_server_none', bytes.fromhex('07' '00a1b2') + opt(56, b''),
         r'^DHCPv6: \[Option 56\] invalid suboptions: 0 time sources, not one$', {'scapy'}),
        ('ntp_server_many', bytes.fromhex('07' '00a1b2') + opt(56, opt(1, bytes(16)) + opt(2, bytes(16))),
         r'^DHCPv6: \[Option 56\] invalid suboptions: 2 time sources, not one$', {'wireshark', 'scapy'}),
        ('addr_reg_enable', bytes.fromhex('07' '00a1b2') + opt(148, b'x'),
         r'^DHCPv6: \[Option 148\] invalid length: 1, where it carries no data$', {'wireshark', 'scapy'}),
        ('connect_flags', bytes.fromhex('07' '00a1b2') + opt(115, b'\x80\x01'),
         r'^DHCPv6: \[Option 115\] invalid flags: 0x8001, MBZ bits set$', {'wireshark'}),
        ('dns_flags', bytes.fromhex('07' '00a1b2') + opt(116, opt(119, b'\x00\x10')),
         r'^DHCPv6: \[Option 119\] invalid flags: 0x0010, MBZ bits set$', {'wireshark'}),
        ('relationship_name', bytes.fromhex('07' '00a1b2') + opt(130, b'\xff\xfe'),
         r"^DHCPv6: \[Option 130\] invalid name: b'\\xff\\xfe', not UTF-8$", {'wireshark'}),
        ('relationship_nul', bytes.fromhex('07' '00a1b2') + opt(130, b'name\x00'),
         r"^DHCPv6: \[Option 130\] invalid name: b'name\\x00', null-terminated$", {'wireshark'}),
        ('server_flags', bytes.fromhex('07' '00a1b2') + opt(131, b'\x81'),
         r'^DHCPv6: \[Option 131\] invalid flags: 0x81, MBZ bits set$', {'wireshark'}),
        ('ani_att', bytes.fromhex('0c' '00') + bytes(32) + opt(105, b'\x01\x04') + opt(9, SOLICIT),
         r'^DHCPv6: \[Option 105\] invalid reserved octet: 0x01, which must be zero$', set()),
        ('ani_name', bytes.fromhex('0c' '00') + bytes(32) + opt(106, b'caf\xe9') + opt(9, SOLICIT),
         r"^DHCPv6: \[Option 106\] invalid name: b'caf\\xe9', not UTF-8$", set()),
        ('dist_manager', bytes.fromhex('07' '00a1b2') + opt(146, b'\x00\x02\x02dm\x00'),
         r'^DHCPv6: \[Option 146\] invalid supported transport: 0x0002, DomTLS not set$', {'wireshark'}),
        ('ialocator_reserved', bytes.fromhex('07' '00a1b2')
         + opt(150, bytes(8) + bytes([0, 0, 1, 0, 32, 0, 0, 0]) + bytes(4)),
         r'^DHCPv6: \[Option 150\] invalid reserved bits: 0x000100, which must be zero$', set()),
        ('ialocator_locator', bytes.fromhex('07' '00a1b2')
         + opt(150, bytes(12) + bytes([32, 4, 0, 0]) + bytes.fromhex('20010db8ff')),
         r'^DHCPv6: \[Option 150\] invalid locator: 2001:db8:ff00::, bits set past its 36 bits$', set()),
        ('s46_ea_len', bytes.fromhex('07' '00a1b2') + opt(89, bytes([0, 49]) + bytes(6)),
         r'^DHCPv6: \[Option 89\] invalid EA-bits length: 49, over 48$', {'wireshark'}),
        ('s46_prefix4_len', bytes.fromhex('07' '00a1b2') + opt(89, bytes([0, 0, 33]) + bytes(5)),
         r'^DHCPv6: \[Option 89\] invalid IPv4 prefix length: 33, over 32$', set()),
        ('s46_ipv4_prefix', bytes.fromhex('07' '00a1b2') + opt(89, bytes([0, 0, 24, 192, 0, 2, 1, 0])),
         r'^DHCPv6: \[Option 89\] invalid IPv4 prefix: 192\.0\.2\.1, bits set past its 24 bits$', {'wireshark'}),
        ('s46_psid_offset', bytes.fromhex('07' '00a1b2') + opt(93, bytes([16, 0, 0, 0])),
         r'^DHCPv6: \[Option 93\] invalid PSID offset: 16, over 15$', set()),
        ('s46_container', bytes.fromhex('07' '00a1b2') + opt(94, opt(89, bytes(8))),
         r'^DHCPv6: \[Option 94\] invalid options: 0 OPTION_S46_BR, under its minimum of 1$', {'wireshark'}),
        ('4rd_container', bytes.fromhex('07' '00a1b2') + opt(97, b''),
         r'^DHCPv6: \[Option 97\] invalid options: 0 OPTION_4RD_MAP_RULE, under its minimum of 1$', set()),
        ('4rd_reserved', bytes.fromhex('07' '00a1b2') + opt(99, b'\x02\x00\x05\x00'),
         r'^DHCPv6: \[Option 99\] invalid reserved bits: 0x01, which must be zero$', set()),
        ('4rd_pmtu', bytes.fromhex('07' '00a1b2') + opt(99, b'\x00\x00\x04\xff'),
         r'^DHCPv6: \[Option 99\] invalid domain PMTU: 1279, under its minimum of 1280$', set()),
        ('s46_priority', bytes.fromhex('07' '00a1b2') + opt(111, b''),
         r'^DHCPv6: \[Option 111\] invalid option codes: none$', {'wireshark'}),
        ('civic_country', bytes.fromhex('01' '00a1b2') + opt(36, b'\x02us'),
         r"^DHCPv6: \[Option 36\] invalid country code: b'us', not two capital ASCII letters$", set()),
        ('civic_value', bytes.fromhex('01' '00a1b2') + opt(36, b'\x02US\x01\x01\xff'),
         r"^DHCPv6: \[Option 36\] invalid civic address value: b'\\xff', not UTF-8$", set()),
        ('bootfile_param', bytes.fromhex('07' '00a1b2') + opt(60, vector(b'\xff')),
         r"^DHCPv6: \[Option 60\] invalid parameter: b'\\xff', not UTF-8$", {'wireshark'}),
        ('geoloc_coordinates', bytes.fromhex('07' '00a1b2') + opt(63, geoloc(-100, 0, 0, 1)),
         r'^DHCPv6: \[Option 63\] invalid coordinates: -100\.0, 0\.0, past 90 degrees of latitude or 180 of '
         r'longitude$', set()),
        ('rsoo_options', bytes.fromhex('0c' '00') + bytes(32) + opt(66, b'') + opt(9, SOLICIT),
         r'^DHCPv6: \[Option 66\] invalid options: none$', {'wireshark', 'scapy'}),
        ('pd_exclude_len', bytes.fromhex('07' '00a1b2') + opt(67, b'\x00\x00'),
         r'^DHCPv6: \[Option 67\] invalid prefix length: 0, not 1 to 128$', {'wireshark'}),
        ('vss_ascii', bytes.fromhex('01' '00a1b2') + opt(68, b'\x00\xff'),
         r"^DHCPv6: \[Option 68\] invalid VPN identifier: b'\\xff', not ASCII$", {'wireshark', 'scapy'}),
        ('vss_nul', bytes.fromhex('01' '00a1b2') + opt(68, b'\x00vpn\x00'),
         r"^DHCPv6: \[Option 68\] invalid VPN identifier: b'vpn\\x00', null-terminated$", {'wireshark', 'scapy'}),
        ('vss_global', bytes.fromhex('01' '00a1b2') + opt(68, b'\xff\x01'),
         r"^DHCPv6: \[Option 68\] invalid VSS information: b'\\x01', for the global, default VPN$", {'scapy'}),
        ('rdnss_reserved', bytes.fromhex('07' '00a1b2') + opt(74, bytes(16) + b'\x05' + NAME),
         r'^DHCPv6: \[Option 74\] invalid reserved bits: 0x01, which must be zero$', set()),
        ('rdnss_prf', bytes.fromhex('07' '00a1b2') + opt(74, bytes(16) + b'\x02' + NAME),
         r'^DHCPv6: \[Option 74\] invalid preference: 0b10, reserved$', set()),
        ('rdnss_names', bytes.fromhex('07' '00a1b2') + opt(74, bytes(16) + b'\x01'),
         r'^DHCPv6: \[Option 74\] invalid domains and networks: none$', set()),
        ('krb_transport', bytes.fromhex('07' '00a1b2') + opt(78, KDC[:4] + b'\x00' + KDC[5:] + REALM),
         r'^DHCPv6: \[Option 78\] invalid transport type: 0, reserved$', set()),
        ('radius_attributes', bytes.fromhex('0c' '00') + bytes(32) + opt(81, b'') + opt(9, SOLICIT),
         r'^DHCPv6: \[Option 81\] invalid attributes: none$', set()),
        ('addrsel_reserved', bytes.fromhex('07' '00a1b2') + opt(84, b'\x04'),
         r'^DHCPv6: \[Option 84\] invalid reserved bits: 0x01, which must be zero$', set()),
        ('mpl_reserved', bytes.fromhex('07' '00a1b2') + opt(104, b'\x01' + MPL),
         r'^DHCPv6: \[Option 104\] invalid Z bits: 0x01, which must be zero$', set()),
        ('mpl_value', bytes.fromhex('07' '00a1b2') + opt(104, b'\x00\x00' + MPL[1:]),
         r'^DHCPv6: \[Option 104\] invalid TUNIT: 0, reserved$', set()),
        ('prefix64_length', bytes.fromhex('07' '00a1b2') + opt(113, bytes([0, 0, 33]) + bytes(5)),
         r'^DHCPv6: \[Option 113\] invalid unicast prefix length: 33, not one of 0, 32, 40, 48, 56, 64, 96$',
         set()),
        ('sztp_uri', bytes.fromhex('07' '00a1b2') + opt(136, vector(b'http://example.com')),
         r"^DHCPv6: \[Option 136\] invalid URI: 'http://example\.com', not of the form "
         r'https://<ip-address-or-hostname>\[:<port>\]$', set()),
        ('slap_quadrant', bytes.fromhex('01' '00a1b2') + opt(140, bytes([0, 1, 0, 2])),
         r'^DHCPv6: \[Option 140\] invalid quadrants: 0, 2 times$', {'wireshark'}),
        ('dnr_addresses', bytes.fromhex('07' '00a1b2') + opt(144, b'\x00\x01' + vector(NAME) + vector(b'')
                                                             + b'\x00\x01' + vector(b'\x02h2')),
         r'^DHCPv6: \[Option 144\] invalid IPv6 addresses: none$', {'wireshark'}),
        ('dnr_key_order', bytes.fromhex('07' '00a1b2') + opt(144, b'\x00\x01' + vector(NAME) + vector(bytes(16))
                                                             + b'\x00\x03' + vector(b'\x01\xbb')
                                                             + b'\x00\x01' + vector(b'\x02h2')),
         r'^DHCPv6: \[Option 144\] invalid service parameters: keys \[3, 1\], not strictly increasing$', set()),
        ('dnr_hint', bytes.fromhex('07' '00a1b2') + opt(144, b'\x00\x01' + vector(NAME) + vector(bytes(16))
                                                        + b'\x00\x06' + vector(bytes(16))),
         r'^DHCPv6: \[Option 144\] invalid service parameters: ipv6hint, superseded by its IPv6 addresses$',
         {'wireshark'}),
    )

    def test_each_rule_warns_rebuilds_and_refuses(self) -> None:
        from pcapkit.protocols.application.dhcpv6.const import DHCPV6_MIMIC_ACCEPT
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual({site for site, *_ in self.CASES}, set(DHCPV6_MIMIC_ACCEPT))
        for site, raw, message, accept in self.CASES:
            self.assertEqual(DHCPV6_MIMIC_ACCEPT[site], accept, site)
            for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(site=site, mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                    quiet = mimic in accept
                    with collect_protocol_warnings() as messages:
                        dhcpv6 = DHCPv6(raw, len(raw))
                    self.assertEqual(len(messages), 0 if quiet else 1)
                    for text in messages:
                        self.assertRegex(text, message)
                    with collect_protocol_warnings() as messages:
                        self.assertEqual(DHCPv6.from_data(dhcpv6.info).data.hex(), raw.hex())
                    self.assertEqual(len(messages), 0 if quiet else 1)
                    fields = DHCPv6._make_data(dhcpv6.info)  # pylint: disable=protected-access
                    if quiet:
                        self.assertEqual(DHCPv6.from_fields(**fields).data.hex(), raw.hex())
                    else:
                        with self.assertRaisesRegex(ProtocolError, message):
                            DHCPv6.from_fields(**fields)

    def test_a_mud_url_breaks_the_rule_by_its_url_alone(self) -> None:
        # the reserved octets after a space may be any (RFC 8520, section 10)
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        raw = bytes.fromhex('07' '00a1b2') + opt(112, b'https://example.com/\xff \xfe')
        with collect_protocol_warnings() as messages:
            DHCPv6(raw, len(raw))
        self.assertEqual(messages, ["DHCPv6: [Option 112] invalid URL: b'https://example.com/\\xff', not ASCII"])

    def test_a_mud_url_is_of_the_https_scheme(self) -> None:
        # RFC 8520, sections 1.5 and 10: the URL before a space uses https, a scheme
        # compared case-insensitively (RFC 3986, section 3.1); the reserved octets
        # after the space are never judged
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
            with mock.patch.object(config, 'MIMIC', mimic):
                for body in (b'https://example.com/mud.json', b'HTTPS://example.com/mud.json',
                             b'HtTpS://example.com/mud.json', b'https://example.com/mud.json http://x \xff\x00'):
                    with self.subTest(mimic=mimic):
                        self.assertOption(112, body, text=body if not body.isascii() else body.decode())
                        text = body.decode() if body.isascii() else body
                        made = DHCPv6.from_fields(msg_type=1, transaction_id=0xA1B2,
                                                  options=[{'code': 112, 'data': {'text': text}}])
                        self.assertEqual(made.data, bytes.fromhex('01' '00a1b2') + opt(112, body))
        for url, reserved in ((b'http://example.com/mud.json', b''), (b'HTTP://example.com/mud.json', b''),
                              (b'httpsx://example.com/mud.json', b''), (b'http://example.com/mud.json', b' https://x')):
            raw = bytes.fromhex('01' '00a1b2') + opt(112, url + reserved)
            message = f'DHCPv6: [Option 112] invalid URL: {url!r}, not of the https scheme'
            for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
                with self.subTest(url=url, reserved=reserved, mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                    flagged = [] if mimic in ('wireshark', 'scapy') else [message]
                    with collect_protocol_warnings() as messages:
                        dhcpv6 = DHCPv6(raw, len(raw))
                    self.assertEqual((dhcpv6.info.options[0].data.text, messages),
                                     ((url + reserved).decode(), flagged))
                    for data in (dhcpv6.info, dhcpv6.info.to_dict()):
                        with collect_protocol_warnings() as messages:
                            self.assertEqual(DHCPv6.from_data(data).data.hex(), raw.hex())
                        self.assertEqual(messages, flagged)
                    fields = DHCPv6._make_data(dhcpv6.info)  # pylint: disable=protected-access
                    if flagged:
                        with self.assertRaises(ProtocolError) as caught:
                            DHCPv6.from_fields(**fields)
                        self.assertEqual(str(caught.exception), message)
                    else:
                        self.assertEqual(DHCPv6.from_fields(**fields).data.hex(), raw.hex())

    def test_an_engine_flagged_value_warns_and_builds(self) -> None:
        # RFC 9915, section 21.18 allows an Interface-Id of any length, RFC 7598,
        # section 4.5 bounds a PSID length by no range, RFC 8948, section 4.1 allows
        # a QUAD option of no pair, and RFC 9463, section 4.1 an Encrypted DNS option
        # of no service parameter, but Wireshark flags each, so under it each warns
        # and is built (#3359)
        from pcapkit.protocols.application.dhcpv6.const import DHCPV6_MIMIC_ACCEPT, DHCPV6_MIMIC_FLAG

        self.assertEqual(DHCPV6_MIMIC_FLAG, {'interface_id': frozenset({'wireshark'}),
                                             's46_psid_len': frozenset({'wireshark'}),
                                             'slap_quad_empty': frozenset({'wireshark'}),
                                             'dnr_svc_params': frozenset({'wireshark'})})
        self.assertFalse(set(DHCPV6_MIMIC_FLAG) & set(DHCPV6_MIMIC_ACCEPT))
        for raw, expected in (
                (bytes.fromhex('0c' '00') + bytes(32) + opt(18, b'') + opt(9, SOLICIT),
                 ['DHCPv6: [Option 18] empty interface-id']),
                (bytes.fromhex('07' '00a1b2') + opt(93, b'\x00\x11\x00\x00'),
                 ['DHCPv6: [Option 93] PSID length: 17, past the 16 bits of its PSID']),
                (bytes.fromhex('01' '00a1b2') + opt(140, b''), ['DHCPv6: [Option 140] no quadrant']),
                (bytes.fromhex('07' '00a1b2') + opt(144, b'\x00\x01' + vector(NAME) + vector(bytes(16))),
                 ['DHCPv6: [Option 144] no service parameter'])):
            self.assertFlagged(raw, expected)

    def assertFlagged(self, raw: 'bytes', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """Check ``raw`` warns of ``expected`` under Wireshark alone, and builds under each engine."""
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config

        for mimic in (None, 'wireshark', 'dpkt', 'scapy'):
            with self.subTest(raw=raw.hex(), mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                flagged = expected if mimic == 'wireshark' else []
                with collect_protocol_warnings() as messages:
                    dhcpv6 = DHCPv6(raw, len(raw))
                self.assertNotIsInstance(dhcpv6.info.options[0].data, bytes)
                self.assertEqual(messages, flagged)
                with collect_protocol_warnings() as messages:
                    self.assertEqual(DHCPv6.from_data(dhcpv6.info).data.hex(), raw.hex())
                self.assertEqual(messages, flagged)
                with collect_protocol_warnings() as messages:
                    made = DHCPv6.from_fields(**DHCPv6._make_data(dhcpv6.info))  # pylint: disable=protected-access
                self.assertEqual((made.data.hex(), messages), (raw.hex(), flagged))

    def test_a_container_reports_each_option_out_of_its_bounds(self) -> None:
        # a MAP-T container with a BR and two DMRs breaks its rules twice (RFC 7598, section 6)
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        raw = bytes.fromhex('07' '00a1b2') + opt(95, opt(89, bytes(8)) + opt(90, bytes(16)) + opt(91, b'\x00') * 2)
        with collect_protocol_warnings() as messages:
            DHCPv6(raw, len(raw))
        self.assertEqual(messages, ['DHCPv6: [Option 95] invalid options: 1 OPTION_S46_BR, over its maximum of 0',
                                    'DHCPv6: [Option 95] invalid options: 2 OPTION_S46_DMR, over its maximum of 1'])

    def test_a_kept_option_reports_no_rule(self) -> None:
        # an IA_PD whose IA Prefix breaks a rule, but whose options run past it, keeps
        # its octets and so warns of nothing
        body = bytes(12) + opt(26, bytes(8) + b'\xc8' + bytes(16)) + b'\x00'
        self.assertKept(25, body)
        # nor does a DNS Removal Info option, its flags breaking one, cut short after them
        self.assertKept(116, opt(119, b'\x00\x10') + b'\x00\x75\x00\x05ab')
        # nor an OPTION_GEOCONF_CIVIC option, its country code breaking one, cut short
        # after it
        self.assertKept(36, b'\x02us\x01\x05ab')

    #: SZTP bootstrap server URIs of the form ``https://<ip-address-or-hostname>[:<port>]``
    #: (RFC 8572, section 8.3).
    SZTP_URIS = ('https://sztp.example.com:8443', 'https://[2001:db8::1]', 'https://[2001:db8::1]:443',
                 'https://[::ffff:192.0.2.1]', 'https://192.0.2.1', 'HTTPS://example.com')
    #: As :attr:`SZTP_URIS`, those not of the form. The bracketed hosts, the
    #: ports and the spaces are those ``urlsplit()`` checks differently by the
    #: version of Python, or not at all (#3631).
    SZTP_NONCONFORMING = (
        b'https://u@example.com', b'https://example.com/', b'https://example.com/a', b'https://example.com:',
        b'https://example.com:99999', b'https://example.com:x', b'https://example.com?', b'https://example.com#f',
        b'https://', b'ftp://example.com',
        b'https://[2001:db8:x]', b'https://[2001:db8:]~', b'https://[::1]]', b'https://a[::1]', b'https://[::1',
        b'https://[::1]:', b'https://[192.0.2.1]', b'https://[fe80::1%25eth0]', b'https://[v1.fe]',
        b'https://[::ffff:192.0.2.01]',
        b'https://example.com:+80', b'https://example.com:80:90', b'https://exa\tmple.com', b' https://example.com',
    )

    def test_an_sztp_uri_is_of_its_form(self) -> None:
        # RFC 8572, section 8.3: https://<ip-address-or-hostname>[:<port>], and no
        # URI at all breaks the rule too
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for uri in self.SZTP_NONCONFORMING:
            raw = bytes.fromhex('07' '00a1b2') + opt(136, vector(uri))
            message = (f"DHCPv6: [Option 136] invalid URI: {uri.decode()!r}, not of the form "
                       'https://<ip-address-or-hostname>[:<port>]')
            with self.subTest(uri=uri):
                with collect_protocol_warnings() as messages:
                    dhcpv6 = DHCPv6(raw, len(raw))
                self.assertEqual(messages, [message])
                self.assertEqual(dhcpv6.info.options[0].data.uris, (uri.decode(),))
                with collect_protocol_warnings() as messages:
                    self.assertEqual(DHCPv6.from_data(dhcpv6.info).data.hex(), raw.hex())
                self.assertEqual(messages, [message])
        for body, message in ((b'', 'invalid bootstrap server list: no URI'),
                              (vector(b'\xff'), "invalid URI: b'\\xff', not ASCII")):
            raw = bytes.fromhex('07' '00a1b2') + opt(136, body)
            with self.subTest(body=body), collect_protocol_warnings() as messages:
                DHCPv6(raw, len(raw))
            self.assertEqual(messages, [f'DHCPv6: [Option 136] {message}'])

    def test_an_sztp_uri_is_checked_whatever_urlsplit_checks(self) -> None:
        # Python 3.8's urlsplit() leaves a bracketed host unchecked (#3631); one
        # checking nothing, splitting as RFC 3986, appendix B does, gives the same
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        def urlsplit(url: 'str', scheme: 'str' = '', allow_fragments: 'bool' = True) -> 'Any':
            match = re.fullmatch(r'(?:([^:/?#]+):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?', url, re.DOTALL)
            assert match is not None and (scheme, allow_fragments) == ('', True)
            parts = [part or '' for part in match.groups()]
            return urllib.parse.SplitResult(parts[0].lower(), *parts[1:])

        self.assertEqual(urlsplit('https://[2001:db8:x]').hostname, '2001:db8:x')
        with mock.patch.object(urllib.parse, 'urlsplit', urlsplit):
            for uri in (*(uri.encode() for uri in self.SZTP_URIS), *self.SZTP_NONCONFORMING):
                raw = bytes.fromhex('07' '00a1b2') + opt(136, vector(uri))
                with self.subTest(uri=uri), collect_protocol_warnings() as messages:
                    DHCPv6(raw, len(raw))
                self.assertEqual(len(messages), uri.decode() not in self.SZTP_URIS)

    def test_each_reserved_mpl_parameter_breaks_the_rule(self) -> None:
        # RFC 7774, section 2.1: 0 and the largest value are reserved of each timer
        # parameter but DM_K and C_K
        from pcapkit.protocols.application.dhcpv6.const import MPL_PARAMETERS
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for index, (_, name, size, reserved) in enumerate(MPL_PARAMETERS):
            for value in (0, (1 << 8 * size) - 1):
                body = bytearray(b'\x00')
                for other, (_, _, width, _) in enumerate(MPL_PARAMETERS):
                    body += (value if other == index else 1).to_bytes(width, 'big')
                raw = bytes.fromhex('07' '00a1b2') + opt(104, bytes(body))
                with self.subTest(name=name, value=value), collect_protocol_warnings() as messages:
                    DHCPv6(raw, len(raw))
                self.assertEqual(messages, [f'DHCPv6: [Option 104] invalid {name}: {value}, reserved'] if reserved
                                 else [])

    def test_a_prefix64_length_breaks_the_rule_by_its_prefix(self) -> None:
        # RFC 8115, section 3: the ASM and SSM prefixes are of 0 or 96 bits, and the
        # unicast one of 0 or a length RFC 6052, section 2.2 allows
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        for name, body in (('ASM', bytes([64]) + bytes(8) + bytes(2)), ('SSM', bytes([0, 32]) + bytes(4) + bytes(1))):
            raw = bytes.fromhex('07' '00a1b2') + opt(113, body)
            with self.subTest(name=name), collect_protocol_warnings() as messages:
                DHCPv6(raw, len(raw))
            length = body[0] or body[1]
            self.assertEqual(messages, [f'DHCPv6: [Option 113] invalid {name} prefix length: {length}, not one of '
                                        '0, 96'])

    def test_an_encrypted_dns_option_reports_each_hint(self) -> None:
        # RFC 9463, section 4.1: neither ipv4hint nor ipv6hint, each reported
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

        body = (b'\x00\x01' + vector(NAME) + vector(bytes(16)) + b'\x00\x04' + vector(bytes(4))
                + b'\x00\x06' + vector(bytes(16)))
        raw = bytes.fromhex('07' '00a1b2') + opt(144, body)
        with collect_protocol_warnings() as messages:
            DHCPv6(raw, len(raw))
        self.assertEqual(messages, [f'DHCPv6: [Option 144] invalid service parameters: {name}, superseded by its '
                                    'IPv6 addresses' for name in ('ipv4hint', 'ipv6hint')])

    def test_failover_under_wireshark_is_client_server(self) -> None:
        # dissect_dhcpv6 reads every type but Relay-forward and Relay-reply as client/server
        from pcapkit.protocols.application.dhcpv6.data import ClientServerMessage, FailoverMessage
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities import config

        raw = bytes.fromhex('18' '00a1b2' '00080002') + b'\x00\x00'
        for mimic, klass in ((None, FailoverMessage), ('wireshark', ClientServerMessage),
                             ('dpkt', FailoverMessage), ('scapy', FailoverMessage)):
            with self.subTest(mimic=mimic), mock.patch.object(config, 'MIMIC', mimic):
                dhcpv6 = self.assertRoundTrip(raw)
                self.assertIsInstance(dhcpv6.info, klass)
                made = DHCPv6.from_fields(msg_type=24, transaction_id=0xA1B2, sent_time=0x00080002,
                                          options=dhcpv6.info.options, remainder=dhcpv6.info.remainder)
                self.assertEqual(made.data.hex(), raw.hex())


class AuthenticationTests(DHCPv6TestCase):
    """The Reconfiguration Key Authentication Protocol under a ``DHCPv6Context`` (RFC 9915, section 20.4)."""

    def test_a_reply_records_the_key_and_a_reconfigure_verifies(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6AuthStatus, DHCPv6Context

        context = DHCPv6Context()
        info = self.assertRoundTrip(REPLY, context=context).info
        self.assertEqual((info.auth_status, info.auth_error), (DHCPv6AuthStatus.KEY_RECORDED, None))
        self.assertEqual(context.keys, 1)
        self.assertEqual(context.key(SERVER_ID[4:], CLIENT_ID[4:]), KEY)
        info = self.assertRoundTrip(reconfigure(), context=context).info
        self.assertEqual((info.auth_status, info.auth_error), (DHCPv6AuthStatus.VERIFIED, None))
        # a key registered by hand verifies too
        context = DHCPv6Context()
        context.register(SERVER_ID[4:], CLIENT_ID[4:], KEY)
        self.assertIs(self.assertRoundTrip(reconfigure(), context=context).info.auth_status,
                      DHCPv6AuthStatus.VERIFIED)

    def test_a_digest_that_does_not_verify_warns(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6, DHCPv6AuthStatus, DHCPv6Context
        from pcapkit.utilities.warnings import ProtocolWarning

        context = DHCPv6Context()
        context.register(SERVER_ID[4:], CLIENT_ID[4:], bytes(16))
        raw = reconfigure()
        with self.assertWarnsRegex(ProtocolWarning, r'^DHCPv6: the HMAC-MD5 digest of the Reconfigure does not'):
            info = DHCPv6(raw, len(raw), context=context).info
        self.assertIs(info.auth_status, DHCPv6AuthStatus.AUTH_FAILED)
        self.assertEqual(DHCPv6.from_data(info).data, raw)

    def test_what_is_not_verified_is_reported_quietly(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6, DHCPv6AuthStatus, DHCPv6Context

        reconf = reconfigure()
        for raw, status, error in (
                (reconf, DHCPv6AuthStatus.NO_KEY, r'no reconfigure key for the server and client'),
                (reconf.replace(SERVER_ID, b''), DHCPv6AuthStatus.NO_KEY, r'no reconfigure key'),
                (REPLY.replace(SERVER_ID, b''), DHCPv6AuthStatus.UNSUPPORTED, r'no Server and Client Identifier'),
                (REPLY[:-32] + rkap(2, KEY), DHCPv6AuthStatus.UNSUPPORTED, r'type 2 .* in a REPLY message'),
                (reconf[:-32] + rkap(1, KEY), DHCPv6AuthStatus.UNSUPPORTED, r'type 1 .* in a RECONFIGURE message'),
                (REPLY[:-32] + opt(11, bytes([2, 1, 0]) + bytes(8) + b'abc'), DHCPv6AuthStatus.UNSUPPORTED,
                 r'not of the reconfiguration key authentication protocol'),
                (REPLY[:-32] + opt(11, bytes(10)), DHCPv6AuthStatus.UNSUPPORTED,
                 r'not of the reconfiguration key authentication protocol')):
            with self.subTest(raw=raw.hex()):
                info = self.assertRoundTrip(raw, context=DHCPv6Context()).info
                self.assertIs(info.auth_status, status)
                self.assertRegex(info.auth_error, error)
        # no context, no outcome; nor without an Authentication option
        for raw, context in ((reconf, None), (SOLICIT, DHCPv6Context())):
            info = DHCPv6(raw, len(raw), context=context).info
            self.assertNotIn('auth_status', info)

    def test_without_hmac_md5_the_digest_is_unsupported(self) -> None:
        from pcapkit.protocols.application.dhcpv6 import protocol
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6, DHCPv6AuthStatus, DHCPv6Context

        context = DHCPv6Context()
        context.register(SERVER_ID[4:], CLIENT_ID[4:], KEY)
        raw = reconfigure()
        with mock.patch.object(protocol.hmac, 'new', side_effect=ValueError('unsupported hash type md5')), \
                collect_protocol_warnings() as messages:
            info = DHCPv6(raw, len(raw), context=context).info
        self.assertIs(info.auth_status, DHCPv6AuthStatus.UNSUPPORTED)
        self.assertEqual(messages, ['DHCPv6: HMAC-MD5 is not available to verify the reconfigure key '
                                    'authentication'])

    def test_a_relayed_reconfigure_verifies_under_the_same_context(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6AuthStatus, DHCPv6Context

        context = DHCPv6Context()
        context.register(SERVER_ID[4:], CLIENT_ID[4:], KEY)
        relayed = bytes.fromhex('0d00') + bytes(32) + opt(9, reconfigure())
        info = self.assertRoundTrip(relayed, context=context).info
        self.assertNotIn('auth_status', info)
        self.assertIs(info.options[0].data.message.auth_status, DHCPv6AuthStatus.VERIFIED)

    def test_context(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6Context
        from pcapkit.utilities.exceptions import ProtocolError

        context = DHCPv6Context()
        self.assertEqual(DHCPv6Context.protocol(), ('DHCPv6',))
        self.assertIsNone(context.key(b'a', b'b'))
        context.register(bytearray(b'a'), b'b', bytearray(KEY))
        self.assertEqual(context.key(b'a', b'b'), KEY)
        self.assertEqual(repr(context), '<DHCPv6Context keys=1>')
        self.assertNotIn(KEY.hex(), repr(context))
        for args in (('a', b'b', KEY), (b'a', None, KEY), (b'a', b'b', KEY[:15]), (b'a', b'b', 'k' * 16)):
            with self.subTest(args=args), self.assertRaises(ProtocolError):
                context.register(*args)


class DispatchTests(DHCPv6TestCase):
    """UDP ports 546 and 547 (RFC 9915, section 7.2) dispatch to DHCPv6."""

    @staticmethod
    def _datagram(payload: 'bytes', srcport: 'int' = 546, dstport: 'int' = 547) -> 'bytes':
        return struct.pack('!HHHH', srcport, dstport, 8 + len(payload), 0) + payload

    def test_ports(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.protocols.transport.udp.protocol import UDP

        for payload in (SOLICIT, RELAY, QUERY):
            for ports in ((546, 547), (547, 546), (40000, 547), (547, 547)):
                with self.subTest(payload=payload[:1], ports=ports):
                    udp = UDP(self._datagram(payload, *ports))
                    self.assertEqual(str(udp.protochain), 'UDP:DHCPv6')
                    self.assertIs(type(udp.payload), DHCPv6)
                    self.assertTrue('DHCPv6' in udp)
                    # a member of the DHCP family by name (#3624), but neither BOOTP nor DHCPv4
                    self.assertTrue('DHCP' in udp)
                    self.assertFalse('BOOTP' in udp or 'DHCPv4' in udp)
                    self.assertEqual(UDP.from_data(udp.info).data, self._datagram(payload, *ports))

    def test_refused_datagram_keeps_the_error(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP

        for payload, error in ((b'\x00' + SOLICIT[1:], r'^DHCPv6: invalid message type: 0, '),
                               (b'\x26' + SOLICIT[1:], r'^DHCPv6: invalid message type: 38, '),
                               (SOLICIT[:2], r'^Field options resolved to a negative length; ')):
            with self.subTest(payload=payload[:4]), collect_protocol_warnings() as messages:
                udp = UDP(self._datagram(payload))
                self.assertEqual(str(udp.protochain), 'UDP:Raw')
                self.assertRegex(str(udp.payload.info.error), error)
                self.assertEqual(UDP.from_data(udp.info).data, self._datagram(payload))
            self.assertEqual(messages, [])


class RegistryTests(DHCPv6TestCase):
    """``DHCPv6.__option__`` and its registry function."""

    def test_register_option_warns_on_a_different_entry(self) -> None:
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.warnings import RegistryWarning

        saved = dict(DHCPv6.__option__)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                DHCPv6.register_option(Option.OPTION_PREFERENCE, 'uint8')
            with self.assertWarns(RegistryWarning):
                DHCPv6.register_option(Option.OPTION_PREFERENCE, 'unknown')
            # NOTE: A pair of callables is read and made through as a name is.
            DHCPv6.register_option(Option.Unassigned_35, (lambda code, data: {'raw': data},
                                                          lambda code, data: bytes(data['raw'])))
            built = DHCPv6.from_fields(options=[{'code': 35, 'data': {'raw': b'eth0'}}])
            self.assertEqual(built.data, b'\x01\x00\x00\x00' + opt(35, b'eth0'))
            self.assertEqual(DHCPv6(built.data).info.options[0].data, {'raw': b'eth0'})
        finally:
            DHCPv6.__option__.clear()
            DHCPv6.__option__.update(saved)

    def test_registry_wrapper(self) -> None:
        from pcapkit.const.dhcp.option import Option as DHCP_Option
        from pcapkit.const.dhcpv6.option import Option
        from pcapkit.foundation.registry import register_dhcpv6_option
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import RegistryError

        for code, meth in ((Option.Unassigned_35, 'nosuch'), (DHCP_Option.Subnet_Mask, 'text'),
                           (Option.Unassigned_35, 1)):
            with self.subTest(code=code, meth=meth), self.assertRaises(RegistryError):
                register_dhcpv6_option(code, meth)  # type: ignore[arg-type]
        saved = dict(DHCPv6.__option__)
        try:
            register_dhcpv6_option(Option.Unassigned_35, 'text')
            self.assertEqual(self.assertOption(35, b'eth0').text, 'eth0')
        finally:
            DHCPv6.__option__.clear()
            DHCPv6.__option__.update(saved)


if __name__ == '__main__':
    unittest.main()
