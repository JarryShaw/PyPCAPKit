# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.dhcpv6` crawlers render the committed modules (#2973).

Each crawler is fed rows in the shape IANA's CSV export gives them, split at its CRLF
record separators as :meth:`Vendor.request <pcapkit.vendor.default.Vendor.request>`
splits it. The DHCPv6 registries carry a ``Status`` column, which is folded into the
name, and the Option Codes carry two columns more, which are left out. The failover
binding status and server state have no IANA registry, so their crawlers read
``DATA`` literals transcribed from RFC 8156, section 5.5. Nothing is fetched or
written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``dhcpv6-parameters-1.csv``, the Message Types.
MESSAGE_TYPES = [
    'Value,Description,Status,Reference',
    '0,Reserved,,',
    '1,SOLICIT,,[RFC 9915]',
    '2,ADVERTISE,,[RFC 9915]',
    '3,REQUEST,,[RFC 9915]',
    '4,CONFIRM,,[RFC 9915]',
    '5,RENEW,,[RFC 9915]',
    '6,REBIND,,[RFC 9915]',
    '7,REPLY,,[RFC 9915]',
    '8,RELEASE,,[RFC 9915]',
    '9,DECLINE,,[RFC 9915]',
    '10,RECONFIGURE,,[RFC 9915]',
    '11,INFORMATION-REQUEST,,[RFC 9915]',
    '12,RELAY-FORW,,[RFC 9915]',
    '13,RELAY-REPL,,[RFC 9915]',
    '14,LEASEQUERY,,[RFC 5007]',
    '15,LEASEQUERY-REPLY,,[RFC 5007]',
    '16,LEASEQUERY-DONE,,[RFC 5460]',
    '17,LEASEQUERY-DATA,,[RFC 5460]',
    '18,RECONFIGURE-REQUEST,,[RFC 6977]',
    '19,RECONFIGURE-REPLY,,[RFC 6977]',
    '20,DHCPV4-QUERY,,[RFC 7341]',
    '21,DHCPV4-RESPONSE,,[RFC 7341]',
    '22,ACTIVELEASEQUERY,,[RFC 7653]',
    '23,STARTTLS,,[RFC 7653]',
    '24,BNDUPD,,[RFC 8156]',
    '25,BNDREPLY,,[RFC 8156]',
    '26,POOLREQ,,[RFC 8156]',
    '27,POOLRESP,,[RFC 8156]',
    '28,UPDREQ,,[RFC 8156]',
    '29,UPDREQALL,,[RFC 8156]',
    '30,UPDDONE,,[RFC 8156]',
    '31,CONNECT,,[RFC 8156]',
    '32,CONNECTREPLY,,[RFC 8156]',
    '33,DISCONNECT,,[RFC 8156]',
    '34,STATE,,[RFC 8156]',
    '35,CONTACT,,[RFC 8156]',
    '36,ADDR-REG-INFORM,,[RFC 9686]',
    '37,ADDR-REG-REPLY,,[RFC 9686]',
    '38-255,Unassigned,,',
]

#: IANA's ``dhcpv6-parameters-5.csv``, the Status Codes.
STATUS_CODES = [
    'Code,Name,Status,Reference',
    '0,Success,,[RFC 9915]',
    '1,UnspecFail,,[RFC 9915]',
    '2,NoAddrsAvail,,[RFC 9915]',
    '3,NoBinding,,[RFC 9915]',
    '4,NotOnLink,,[RFC 9915]',
    '5,UseMulticast,Obsolete,[RFC 9915]',
    '6,NoPrefixAvail,,[RFC 3633]; [RFC 9915]',
    '7,UnknownQueryType,,[RFC 5007]',
    '8,MalformedQuery,,[RFC 5007]',
    '9,NotConfigured,,[RFC 5007]',
    '10,NotAllowed,,[RFC 5007]',
    '11,QueryTerminated,,[RFC 5460]',
    '12,DataMissing,,[RFC 7653]',
    '13,CatchUpComplete,,[RFC 7653]',
    '14,NotSupported,,[RFC 7653]',
    '15,TLSConnectionRefused,,[RFC 7653]',
    '16,AddressInUse,,[RFC 8156]',
    '17,ConfigurationConflict,,[RFC 8156]',
    '18,MissingBindingInformation,,[RFC 8156]',
    '19,OutdatedBindingInformation,,[RFC 8156]',
    '20,ServerShuttingDown,,[RFC 8156]',
    '21,DNSUpdateNotSupported,,[RFC 8156]',
    '22,ExcessiveTimeSkew,,[RFC 8156]',
    '23,NoSRv6LocatorAvail,,[RFC 10038]',
    '24-65535,Unassigned,,',
]

#: IANA's ``dhcpv6-parameters-6.csv``, the DUIDs, which list no unassigned range.
DUID_TYPES = [
    'Type,Description,Status,Reference',
    '1,DUID-LLT,,[RFC 9915]',
    '2,DUID-EN,,[RFC 9915]',
    '3,DUID-LL,,[RFC 9915]',
    '4,DUID-UUID,,[RFC 6355]',
]

#: IANA's ``auth-namespaces-1.csv``, the Protocol Name Space Values, which carry no
#: ``Status`` column and list no unassigned range.
AUTH_PROTOCOLS = [
    'Value,Description,Reference',
    '0,configuration token,[RFC 3118]',
    '1,delayed authentication,[RFC 3118]',
    '2,Delayed Authentication (Obsolete),[RFC 9915]',
    '3,Reconfigure Key,[RFC 9915]',
    '4,Split-horizon DNS,[RFC 9704]',
]

#: IANA's ``dhcpv6-parameters-7.csv``, the query types of the OPTION_LQ_QUERY option.
QUERY_TYPES = [
    'Code,Name,Status,Reference',
    '0,Reserved,,',
    '1,QUERY_BY_ADDRESS,,[RFC 5007]',
    '2,QUERY_BY_CLIENTID,,[RFC 5007]',
    '3,QUERY_BY_RELAY_ID,,[RFC 5460]',
    '4,QUERY_BY_LINK_ADDRESS,,[RFC 5460]',
    '5,QUERY_BY_REMOTE_ID,,[RFC 5460]',
    '6-255,Unassigned,,',
]

#: IANA's ``ntp-time-source.csv``, the NTP Time Source Suboptions, which list no
#: unassigned range.
NTP_SUBOPTIONS = [
    'Value,Name,Status,Reference',
    '1,NTP_SUBOPTION_SRV_ADDR,,[RFC 5908]',
    '2,NTP_SUBOPTION_MC_ADDR,,[RFC 5908]',
    '3,NTP_SUBOPTION_SRV_FQDN,,[RFC 5908]',
]


def _render(crawler: 'type', data: 'object' = None) -> 'str':
    """The module ``crawler`` writes, as :meth:`Vendor.__init__ <pcapkit.vendor.default.Vendor.__init__>`
    writes it, from ``data`` or from its own ``DATA``, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    if data is None:
        data = self.request()
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


class DHCPv6CrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.dhcpv6.auth_protocol import AuthProtocol
        from pcapkit.vendor.dhcpv6.binding_status import BindingStatus
        from pcapkit.vendor.dhcpv6.duid_type import DUIDType
        from pcapkit.vendor.dhcpv6.message_type import MessageType
        from pcapkit.vendor.dhcpv6.ntp_suboption import NTPSuboption
        from pcapkit.vendor.dhcpv6.query_type import QueryType
        from pcapkit.vendor.dhcpv6.server_state import ServerState
        from pcapkit.vendor.dhcpv6.status_code import StatusCode

        for crawler, module, data in ((MessageType, 'message_type', MESSAGE_TYPES),
                                      (StatusCode, 'status_code', STATUS_CODES),
                                      (DUIDType, 'duid_type', DUID_TYPES),
                                      (AuthProtocol, 'auth_protocol', AUTH_PROTOCOLS),
                                      (QueryType, 'query_type', QUERY_TYPES),
                                      (NTPSuboption, 'ntp_suboption', NTP_SUBOPTIONS),
                                      (BindingStatus, 'binding_status', None),
                                      (ServerState, 'server_state', None)):
            with self.subTest(crawler=crawler.__name__):
                path = ROOT / 'pcapkit' / 'const' / 'dhcpv6' / f'{module}.py'
                self.assertEqual(_render(crawler, data), path.read_text(encoding='utf-8'))

    def test_data_is_the_rfcs(self) -> None:
        """RFC 8156, sections 5.5.1 and 5.5.16; a value they list none for is unassigned."""
        from pcapkit.const.dhcpv6.binding_status import BindingStatus
        from pcapkit.const.dhcpv6.server_state import ServerState
        from pcapkit.vendor.dhcpv6.binding_status import DATA as STATUSES
        from pcapkit.vendor.dhcpv6.server_state import DATA as STATES

        self.assertEqual(list(STATUSES), list(range(9)))
        self.assertEqual(list(STATES), list(range(11)))
        for enum, unlisted in ((BindingStatus, 9), (ServerState, 11)):
            with self.subTest(enum=enum.__name__):
                self.assertEqual(enum.get(0).name, 'Reserved_0')
                for value in (unlisted, 255):
                    self.assertEqual(enum.get(value).name, 'Unassigned')
                with self.assertRaises(ValueError):
                    enum(256)

    def test_option_folds_its_status_and_drops_its_columns(self) -> None:
        """A status, a name IANA repeats, a section reference and the unassigned range."""
        from pcapkit.vendor.dhcpv6.option import Option

        text = _render(Option, [
            'Value,Description,Client ORO,Singleton Option,Status,Reference',
            '0,Reserved,,,,',
            '1,OPTION_CLIENTID,No,Yes,,[RFC 9915]',
            '4,OPTION_IA_TA,No,No,Obsolete,[RFC 9915]',
            '10,Unassigned,No,Yes,,',
            '35,Unassigned,Yes,Yes,,',
            '145,OPTION_REGISTERED_DOMAIN,Yes,No,,"[RFC 9527, Section 4.1]"',
            '151-65535,Unassigned,,,,',
        ])
        for line in ('    Reserved_0 = 0', '    OPTION_CLIENTID = 1', '#: OPTION_CLIENTID [:rfc:`9915`]',
                     '    OPTION_IA_TA = 4', '#: OPTION_IA_TA (Obsolete) [:rfc:`9915`]',
                     '    Unassigned_10 = 10', '    Unassigned_35 = 35',
                     '    OPTION_REGISTERED_DOMAIN = 145', '#: OPTION_REGISTERED_DOMAIN [:rfc:`9527#section-4.1`]',
                     'if 151 <= value <= 65535:', 'and 0x0000 <= value <= 0xFFFF'):
            with self.subTest(line=line):
                self.assertIn(line, text)
        for column in ('(Yes)', '(No)'):
            with self.subTest(column=column):
                self.assertNotIn(column, text)
        self.assertEqual(text.count("return cls._unregistered_member(value, 'Unassigned')"), 1)

    def test_a_registry_without_a_range_resolves_as_unassigned(self) -> None:
        from pcapkit.vendor.dhcpv6.duid_type import DUIDType
        from pcapkit.vendor.dhcpv6.message_type import MessageType
        from pcapkit.vendor.dhcpv6.ntp_suboption import NTPSuboption

        for crawler, data in ((MessageType, MESSAGE_TYPES[:-1]), (DUIDType, DUID_TYPES),
                              (NTPSuboption, NTP_SUBOPTIONS)):
            with self.subTest(crawler=crawler.__name__):
                text = _render(crawler, data)
                self.assertIn("        return cls._unregistered_member(value, 'Unassigned')", text)
                self.assertNotIn('<= value <= 255:', text)

    def test_links(self) -> None:
        from pcapkit.vendor.dhcpv6.auth_protocol import AuthProtocol
        from pcapkit.vendor.dhcpv6.duid_type import DUIDType
        from pcapkit.vendor.dhcpv6.message_type import MessageType
        from pcapkit.vendor.dhcpv6.ntp_suboption import NTPSuboption
        from pcapkit.vendor.dhcpv6.option import Option
        from pcapkit.vendor.dhcpv6.query_type import QueryType
        from pcapkit.vendor.dhcpv6.status_code import StatusCode

        base = 'https://www.iana.org/assignments/dhcpv6-parameters/dhcpv6-parameters'
        for crawler, link in ((MessageType, f'{base}-1.csv'), (Option, f'{base}-2.csv'),
                              (StatusCode, f'{base}-5.csv'), (DUIDType, f'{base}-6.csv'),
                              (QueryType, f'{base}-7.csv'),
                              (NTPSuboption, 'https://www.iana.org/assignments/dhcpv6-parameters/ntp-time-source.csv'),
                              (AuthProtocol, 'https://www.iana.org/assignments/auth-namespaces/auth-namespaces-1.csv')):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(crawler.LINK, link)

    def test_exports(self) -> None:
        import pcapkit.const.dhcpv6 as const
        import pcapkit.vendor.dhcpv6 as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
