# -*- coding: utf-8 -*-
"""The :mod:`pcapkit.vendor.rserpool` and :mod:`pcapkit.vendor.forces` crawlers render the committed modules (#3010).

The registries are IANA's RSerPool Parameters (RFC 5354, section 5.1, and RFC 5352
and RFC 5353, section 5.1) and ForCES registries (RFC 5810, section 9), fed here as
rows in the shape their CSV exports give them. Nothing is fetched or written.

"""
from __future__ import annotations

import pathlib
import unittest

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: IANA's ``rserpool-parameters-1.csv``, the ASAP Message Types, as its export reads.
ASAP_MESSAGE_TYPES = [
    'Type,Message Name,Reference',
    '0x00,Reserved,[RFC 5352]',
    '0x01,ASAP_REGISTRATION,[RFC 5352]',
    '0x02,ASAP_DEREGISTRATION,[RFC 5352]',
    '0x03,ASAP_REGISTRATION_RESPONSE,[RFC 5352]',
    '0x04,ASAP_DEREGISTRATION_RESPONSE,[RFC 5352]',
    '0x05,ASAP_HANDLE_RESOLUTION,[RFC 5352]',
    '0x06,ASAP_HANDLE_RESOLUTION_RESPONSE,[RFC 5352]',
    '0x07,ASAP_ENDPOINT_KEEP_ALIVE,[RFC 5352]',
    '0x08,ASAP_ENDPOINT_KEEP_ALIVE_ACK,[RFC 5352]',
    '0x09,ASAP_ENDPOINT_UNREACHABLE,[RFC 5352]',
    '0x0a,ASAP_SERVER_ANNOUNCE,[RFC 5352]',
    '0x0b,ASAP_COOKIE,[RFC 5352]',
    '0x0c,ASAP_COOKIE_ECHO,[RFC 5352]',
    '0x0d,ASAP_BUSINESS_CARD,[RFC 5352]',
    '0x0e,ASAP_ERROR,[RFC 5352]',
    '0x0f-0xff,Unassigned,',
]

#: IANA's ``rserpool-parameters-2.csv``, the ENRP Message Types, as its export reads.
ENRP_MESSAGE_TYPES = [
    'Type,Message Name,Reference',
    '0x00,Reserved,[RFC 5353]',
    '0x01,ENRP_PRESENCE,[RFC 5353]',
    '0x02,ENRP_HANDLE_TABLE_REQUEST,[RFC 5353]',
    '0x03,ENRP_HANDLE_TABLE_RESPONSE,[RFC 5353]',
    '0x04,ENRP_HANDLE_UPDATE,[RFC 5353]',
    '0x05,ENRP_LIST_REQUEST,[RFC 5353]',
    '0x06,ENRP_LIST_RESPONSE,[RFC 5353]',
    '0x07,ENRP_INIT_TAKEOVER,[RFC 5353]',
    '0x08,ENRP_INIT_TAKEOVER_ACK,[RFC 5353]',
    '0x09,ENRP_TAKEOVER_SERVER,[RFC 5353]',
    '0x10,ENRP_ERROR,[RFC 5353]',
    '0x0b-0xff,Unassigned,',
]

#: IANA's ``rserpool-parameters-3.csv``, the Update Action Types, as its export reads.
UPDATE_ACTIONS = [
    'Type,Update Action,Reference',
    '0x0000,ADD_PE,[RFC 5353]',
    '0x0001,DEL_PE,[RFC 5353]',
    '0x0002-0xffff,Unassigned,',
]

#: IANA's ``rserpool-parameters-4.csv``, the Parameter Types, as its export reads.
PARAMETER_TYPES = [
    'Value,Parameter Type,Reference',
    '0x0,Reserved,[RFC 5354]',
    '0x1,IPv4 Address,[RFC 5354]',
    '0x2,IPv6 Address,[RFC 5354]',
    '0x3,DCCP Transport,[RFC 5354]',
    '0x4,SCTP Transport,[RFC 5354]',
    '0x5,TCP Transport,[RFC 5354]',
    '0x6,UDP Transport,[RFC 5354]',
    '0x7,UDP-Lite,[RFC 5354]',
    '0x8,Pool Member Selection Policy,[RFC 5354]',
    '0x9,Pool Handle,[RFC 5354]',
    '0xa,Pool Element,[RFC 5354]',
    '0xb,Server Information,[RFC 5354]',
    '0xc,Operation Error,[RFC 5354]',
    '0xd,Cookie,[RFC 5354]',
    '0xe,PE Identifier,[RFC 5354]',
    '0xf,PE Checksum,[RFC 5354]',
    '0x10,Opaque Transport,[RFC 5354]',
    '0x11-0xfffffffe,Unassigned,',
    '0xffffffff,IETF-defined extensions,[RFC 5354]',
]

#: IANA's ``rserpool-parameters-5.csv``, the Error Causes, as its export reads.
ERROR_CAUSES = [
    'Value,Cause Code,Reference',
    '0x0,Unspecified Error,[RFC 5354]',
    '0x1,Unrecognized Parameter,[RFC 5354]',
    '0x2,Unrecognized Message,[RFC 5354]',
    '0x3,Invalid Values,[RFC 5354]',
    '0x4,Non-unique PE Identifier,[RFC 5354]',
    '0x5,Inconsistent Pooling Policy,[RFC 5354]',
    '0x6,Lack of Resources,[RFC 5354]',
    '0x7,Inconsistent Transport Type,[RFC 5354]',
    '0x8,Inconsistent Data/Control Configuration,[RFC 5354]',
    '0x9,Unknown Pool Handle,[RFC 5354]',
    '0xa,Rejected due to security considerations,[RFC 5354]',
    '0xb-0xffff,Unassigned,',
]

#: IANA's ``rserpool-parameters-6.csv``, the Policy Types, as its export reads.
POLICY_TYPES = [
    'Value,Policy,Reference',
    '0x00000000,Reserved,[RFC 5356]',
    '0x00000001,Round Robin,[RFC 5356]',
    '0x00000002,Weighted Round Robin,[RFC 5356]',
    '0x00000003,Random,[RFC 5356]',
    '0x00000004,Weighted Random,[RFC 5356]',
    '0x00000005,Priority,[RFC 5356]',
    '0x00000006-0x3fffffff,Unassigned,',
    '0x40000000,Reserved,[RFC 5356]',
    '0x40000001,Least Used,[RFC 5356]',
    '0x40000002,Least Used with Degradation,[RFC 5356]',
    '0x40000003,Priority Least Used,[RFC 5356]',
    '0x40000004,Randomized Least Used,[RFC 5356]',
    '0x40000005-0x7fffffff,Unassigned,',
    '0x80000000-0xffffffff,Reserved for Private Use,[RFC 5356]',
]

#: IANA's ForCES ``message-types.csv``, the Message Types, as its export reads.
MESSAGE_TYPES = [
    'Value,Name,Reference',
    '0x00,Reserved,[RFC 5810]',
    '0x01,AssociationSetup,[RFC 5810]',
    '0x02,AssociationTeardown,[RFC 5810]',
    '0x03,Config,[RFC 5810]',
    '0x04,Query,[RFC 5810]',
    '0x05,EventNotification,[RFC 5810]',
    '0x06,PacketRedirect,[RFC 5810]',
    '0x07-0x0E,Reserved,[RFC 5810]',
    '0x0F,Heartbeat,[RFC 5810]',
    '0x11,AssociationSetupResponse,[RFC 5810]',
    '0x12,Reserved,[RFC 5810]',
    '0x13,ConfigResponse,[RFC 5810]',
    '0x14,QueryResponse,[RFC 5810]',
    '0x15-0x7F,Unassigned,',
    '0x80-0xFF,Reserved for Private Use,[RFC 5810]',
]

#: IANA's ForCES ``tlv-types.csv``, the TLV Types, as its export reads.
TLV_TYPES = [
    'Value,Name,Reference',
    '0x0000,Reserved,[RFC 5810]',
    '0x0001,REDIRECT-TLV,[RFC 5810]',
    '0x0002-0x000F,Unassigned,',
    '0x0010,ASResult-TLV,[RFC 5810]',
    '0x0011,ASTreason-TLV,[RFC 5810]',
    '0x0012-0x010F,Unassigned,',
    '0x0110,PATH-DATA-TLV,[RFC 5810]',
    '0x0111,KEYINFO-TLV,[RFC 5810]',
    '0x0112,FULLDATA-TLV,[RFC 5810]',
    '0x0113,SPARSEDATA-TLV,[RFC 5810]',
    '0x0114,RESULT-TLV,[RFC 5810]',
    '0x0115,METADATA-TLV,[RFC 5810]',
    '0x0116,REDIRECTDATA-TLV,[RFC 5810]',
    '0x0117,TABLERANGE-TLV,[RFC 7391]',
    '0x0118,EXTENDEDRESULT-TLV,[RFC 7391]',
    '0x0119-0x0FFF,Unassigned,',
    '0x1000,LFBselect-TLV,[RFC 5810]',
    '0x1001-0x7FFF,Unassigned,',
    '0x8000-0xFFFF,Reserved for Private Use,[RFC 5810]',
]

#: IANA's ForCES ``oper-tlv-types.csv``, the OPER-TLV Types, as its export reads.
OPER_TLV_TYPES = [
    'Value,Name,Reference',
    '0x0000,Reserved,[RFC 5810]',
    '0x0001,SET,[RFC 5810]',
    '0x0002,SET-PROP,[RFC 5810]',
    '0x0003,SET-RESPONSE,[RFC 5810]',
    '0x0004,SET-PROP-RESPONSE,[RFC 5810]',
    '0x0005,DEL,[RFC 5810]',
    '0x0006,DEL-RESPONSE,[RFC 5810]',
    '0x0007,GET,[RFC 5810]',
    '0x0008,GET-PROP,[RFC 5810]',
    '0x0009,GET-RESPONSE,[RFC 5810]',
    '0x000A,GET-PROP-RESPONSE,[RFC 5810]',
    '0x000B,REPORT,[RFC 5810]',
    '0x000C,COMMIT,[RFC 5810]',
    '0x000D,COMMIT-RESPONSE,[RFC 5810]',
    '0x000E,TRCOMP,[RFC 5810]',
    '0x000F-0x7FFF,Unassigned,',
    '0x8000-0xFFFF,Reserved for Private Use,[RFC 5810]',
]


def _render(crawler: 'type', data: 'list[str]') -> 'str':
    """The module ``crawler`` writes from ``data``, as :meth:`Vendor.__init__
    <pcapkit.vendor.default.Vendor.__init__>` writes it, with no fetch and no write."""
    self = object.__new__(crawler)
    self.NAME = crawler.__name__
    self.DOCS = crawler.__doc__
    self.record = self.count(data)
    lines = [line.rstrip() for line in self.context(data).splitlines() if not line or line.strip()]
    return '\n'.join(lines) + '\n'


def _committed(package: 'str', module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const` module ``module`` of ``package``."""
    return (ROOT / 'pcapkit' / 'const' / package / f'{module}.py').read_text(encoding='utf-8')


class RSerPoolForCESCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module."""

    def test_crawlers_reproduce_their_modules(self) -> None:
        from pcapkit.vendor.forces.message_type import MessageType
        from pcapkit.vendor.forces.oper_tlv_type import OperTLVType
        from pcapkit.vendor.forces.tlv_type import TLVType
        from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType
        from pcapkit.vendor.rserpool.enrp_message_type import ENRPMessageType
        from pcapkit.vendor.rserpool.error_cause import ErrorCause
        from pcapkit.vendor.rserpool.parameter_type import ParameterType
        from pcapkit.vendor.rserpool.policy_type import PolicyType
        from pcapkit.vendor.rserpool.update_action import UpdateAction

        for crawler, package, module, data in (
                (ASAPMessageType, 'rserpool', 'asap_message_type', ASAP_MESSAGE_TYPES),
                (ENRPMessageType, 'rserpool', 'enrp_message_type', ENRP_MESSAGE_TYPES),
                (UpdateAction, 'rserpool', 'update_action', UPDATE_ACTIONS),
                (ParameterType, 'rserpool', 'parameter_type', PARAMETER_TYPES),
                (ErrorCause, 'rserpool', 'error_cause', ERROR_CAUSES),
                (PolicyType, 'rserpool', 'policy_type', POLICY_TYPES),
                (MessageType, 'forces', 'message_type', MESSAGE_TYPES),
                (TLVType, 'forces', 'tlv_type', TLV_TYPES),
                (OperTLVType, 'forces', 'oper_tlv_type', OPER_TLV_TYPES)):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(_render(crawler, data), _committed(package, module))

    def test_enrp_error_takes_the_rfc_code(self) -> None:
        """IANA lists ENRP_ERROR at 0x10, inside its own 0x0b-0xff Unassigned row;
        RFC 5353, section 2.10, gives 0x0a."""
        from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType as Enum_ENRPMessageType
        from pcapkit.vendor.rserpool.enrp_message_type import ENRPMessageType

        self.assertIn('    ENRP_ERROR = 0x0A', _render(ENRPMessageType, ENRP_MESSAGE_TYPES))
        self.assertIs(Enum_ENRPMessageType(0x0A), Enum_ENRPMessageType.ENRP_ERROR)
        self.assertEqual(Enum_ENRPMessageType(0x10).name, 'Unassigned')

    def test_parameter_type_fits_its_field(self) -> None:
        """IANA's last rows run to 0xffffffff; RFC 5354, section 2, gives a 16-bit
        Parameter Type whose 0xffff is for IETF-defined extensions."""
        from pcapkit.const.rserpool.parameter_type import ParameterType as Enum_ParameterType
        from pcapkit.vendor.rserpool.parameter_type import ParameterType

        text = _render(ParameterType, PARAMETER_TYPES)
        self.assertIn('    IETF_defined_extensions = 0xFFFF', text)
        self.assertIn('if 0x0011 <= value <= 0xFFFE:', text)
        self.assertNotIn('0XFFFFFFFF', text.upper())
        self.assertIs(Enum_ParameterType(0xFFFF), Enum_ParameterType.IETF_defined_extensions)

    def test_forces_codes_are_hexadecimal(self) -> None:
        """The ForCES registries write their codes in base 16, ranges among them."""
        from pcapkit.const.forces.message_type import MessageType as Enum_MessageType

        self.assertIs(Enum_MessageType(0x0F), Enum_MessageType.Heartbeat)
        self.assertIs(Enum_MessageType(0x13), Enum_MessageType.ConfigResponse)
        self.assertEqual(Enum_MessageType(0x20).name, 'Unassigned')
        self.assertEqual(Enum_MessageType(0x90).name, 'Reserved_for_Private_Use')

    def test_each_unassigned_range_resolves(self) -> None:
        from pcapkit.const.forces.tlv_type import TLVType
        from pcapkit.const.rserpool.policy_type import PolicyType

        for member in (TLVType(0x0002), TLVType(0x0012), TLVType(0x0119), TLVType(0x1001),
                       PolicyType(0x00000006), PolicyType(0x40000005)):
            with self.subTest(member=member):
                self.assertEqual(member.name, 'Unassigned')

    def test_a_reference_other_than_an_rfc_is_kept_as_text(self) -> None:
        from pcapkit.vendor.forces.message_type import MessageType
        from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType

        for crawler in (MessageType, ASAPMessageType):
            with self.subTest(crawler=crawler.__name__):
                text = _render(crawler, ['Type,Message Name,Reference', '0x01,Example,[Jane_Doe]'])
                self.assertIn('#: Example [Jane Doe]', text)

    def test_links(self) -> None:
        from pcapkit.vendor.forces.message_type import MessageType
        from pcapkit.vendor.forces.oper_tlv_type import OperTLVType
        from pcapkit.vendor.forces.tlv_type import TLVType
        from pcapkit.vendor.rserpool.asap_message_type import ASAPMessageType
        from pcapkit.vendor.rserpool.enrp_message_type import ENRPMessageType
        from pcapkit.vendor.rserpool.error_cause import ErrorCause
        from pcapkit.vendor.rserpool.parameter_type import ParameterType
        from pcapkit.vendor.rserpool.policy_type import PolicyType
        from pcapkit.vendor.rserpool.update_action import UpdateAction

        for number, crawler in enumerate((ASAPMessageType, ENRPMessageType, UpdateAction, ParameterType,
                                          ErrorCause, PolicyType), start=1):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(crawler.LINK, 'https://www.iana.org/assignments/rserpool-parameters/'
                                               f'rserpool-parameters-{number}.csv')
        for crawler, name in ((MessageType, 'message-types'), (TLVType, 'tlv-types'),
                              (OperTLVType, 'oper-tlv-types')):
            with self.subTest(crawler=crawler.__name__):
                self.assertEqual(crawler.LINK, f'https://www.iana.org/assignments/forces/{name}.csv')

    def test_exports(self) -> None:
        import pcapkit.const.forces as const_forces
        import pcapkit.const.rserpool as const_rserpool
        import pcapkit.vendor.forces as vendor_forces
        import pcapkit.vendor.rserpool as vendor_rserpool

        for vendor, const in ((vendor_rserpool, const_rserpool), (vendor_forces, const_forces)):
            self.assertEqual(vendor.__all__, const.__all__)
            for name in vendor.__all__:
                with self.subTest(name=name):
                    self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
