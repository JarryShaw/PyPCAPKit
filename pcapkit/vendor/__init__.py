# -*- coding: utf-8 -*-
# pylint: disable=unused-import, unused-wildcard-import
"""Vendor Crawlers
=====================

.. module:: pcapkit.vendor

:mod:`pcapkit.vendor` holds the web crawlers that generate the
:mod:`pcapkit.const` enumerations.

The crawlers need the ``vendor`` extra, ``pip install "pypcapkit[vendor]"``.

.. versionchanged:: 1.5.0

   Without ``requests`` or ``beautifulsoup4``, which the crawlers import at
   module scope, importing this package succeeds and imports no crawler.
   Reading any name in its ``__all__``, or
   :class:`~pcapkit.vendor.default.Vendor`, then raises
   :exc:`ModuleNotFoundError` naming the missing packages and the extra to
   install, and :program:`pcapkit-vendor` exits with that message on one line
   (:issue:`1850`). Importing a crawler module directly, such as
   :mod:`pcapkit.vendor.reg`, still raises the missing package's own
   :exc:`ModuleNotFoundError`. Before, importing this package raised it.

"""
from __future__ import annotations

import typing

from pcapkit.utilities.exceptions import stacklevel
from pcapkit.utilities.warnings import VendorWarning, warn

#: list[str]: Distributions of the ``vendor`` extra whose modules the crawlers
#: import at module scope, and which cannot be imported here. While it is not
#: empty no crawler is imported: :func:`__getattr__` raises for their names,
#: and :func:`pcapkit.vendor.__main__.main` exits (:issue:`1850`). :mod:`pcapkit`
#: has already put the conda package's :file:`pcapkit/_extern` on
#: :data:`sys.path` by then, so a package vendored there counts as installed.
_MISSING = []  # type: list[str]

try:
    import requests
except ModuleNotFoundError:
    _MISSING.append('requests')

try:
    import bs4
except ModuleNotFoundError:
    _MISSING.append('beautifulsoup4')

# The ``[socks]`` and ``[html5lib]`` extras of those packages are needed only at
# run time, by a crawler that goes through a SOCKS proxy or parses HTML, so
# their absence stays a warning.
try:
    import socks
except ModuleNotFoundError:
    warn("dependency package 'requests[socks]' not found",
         VendorWarning, stacklevel=stacklevel())

try:
    import html5lib
except ModuleNotFoundError:
    warn("dependency package 'beautifulsoup4[html5lib]' not found",
         VendorWarning, stacklevel=stacklevel())


def _missing_message() -> str:
    """Why no crawler was imported, naming the extra to install.

    Returns:
        The packages in :data:`_MISSING` and the extra that installs them, on
        one line, or an empty string if :data:`_MISSING` is empty.

    """
    if not _MISSING:
        return ''
    return (f"missing dependencies: {', '.join(_MISSING)}; "
            'install the vendor extra: pip install "pypcapkit[vendor]"')


if _MISSING:
    def __getattr__(name: str) -> typing.NoReturn:
        """Raise for a crawler, or for its base class, which were not imported.

        :pep:`562` calls this only for a name missing from this module's
        globals, so it is defined only while :data:`_MISSING` is not empty.

        Raises:
            ModuleNotFoundError: If ``name`` is in ``__all__``, or is
                ``Vendor``, naming the missing packages and the extra.
            AttributeError: For any other name, as without this hook.

        """
        if name == 'Vendor' or name in __all__:
            raise ModuleNotFoundError(f'cannot import {name!r} from {__name__!r}: {_missing_message()}')
        raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
else:
    # base crawler
    from pcapkit.vendor.default import Vendor

    # IANA registration
    from pcapkit.vendor.reg import *

    # Miscellaneous
    from pcapkit.vendor.pcapng import *

    # per protocol
    from pcapkit.vendor.arp import *
    from pcapkit.vendor.bgp import *
    from pcapkit.vendor.bgpv1 import *
    from pcapkit.vendor.bgpv2 import *
    from pcapkit.vendor.bgpv3 import *
    from pcapkit.vendor.cdp import *
    from pcapkit.vendor.dccp import *
    from pcapkit.vendor.dhcp import *
    from pcapkit.vendor.dhcpv6 import *
    from pcapkit.vendor.dns import *
    from pcapkit.vendor.e1ap import *
    from pcapkit.vendor.e2ap import *
    from pcapkit.vendor.eap import *
    from pcapkit.vendor.eapol import *
    from pcapkit.vendor.esp import *
    from pcapkit.vendor.f1ap import *
    from pcapkit.vendor.forces import *
    from pcapkit.vendor.ftp import *
    from pcapkit.vendor.hip import *
    from pcapkit.vendor.hnbap import *
    from pcapkit.vendor.http import *
    from pcapkit.vendor.icmp import *
    from pcapkit.vendor.icmpv6 import *
    from pcapkit.vendor.ieee802_11 import *
    from pcapkit.vendor.igmp import *
    from pcapkit.vendor.imap import *
    from pcapkit.vendor.ipv4 import *
    from pcapkit.vendor.ipv6 import *
    from pcapkit.vendor.ipx import *
    from pcapkit.vendor.l2f import *
    from pcapkit.vendor.l2tp import *
    from pcapkit.vendor.linux import *
    from pcapkit.vendor.llc import *
    from pcapkit.vendor.m2ap import *
    from pcapkit.vendor.m3ap import *
    from pcapkit.vendor.mh import *
    from pcapkit.vendor.mpls import *
    from pcapkit.vendor.mqtt import *
    from pcapkit.vendor.nbap import *
    from pcapkit.vendor.ngap import *
    from pcapkit.vendor.nntp import *
    from pcapkit.vendor.ntp import *
    from pcapkit.vendor.ospf import *
    from pcapkit.vendor.ospfv1 import *
    from pcapkit.vendor.pop3 import *
    from pcapkit.vendor.ppp import *
    from pcapkit.vendor.pppoe import *
    from pcapkit.vendor.radiotap import *
    from pcapkit.vendor.radius import *
    from pcapkit.vendor.rip import *
    from pcapkit.vendor.rna import *
    from pcapkit.vendor.rserpool import *
    from pcapkit.vendor.rsvp import *
    from pcapkit.vendor.rua import *
    from pcapkit.vendor.s1ap import *
    from pcapkit.vendor.sabp import *
    from pcapkit.vendor.sctp import *
    from pcapkit.vendor.smtp import *
    from pcapkit.vendor.snmpv1 import *
    from pcapkit.vendor.snmpv2 import *
    from pcapkit.vendor.ssh import *
    from pcapkit.vendor.sslv2 import *
    from pcapkit.vendor.stp import *
    from pcapkit.vendor.tcp import *
    from pcapkit.vendor.tls import *
    from pcapkit.vendor.udp import *
    from pcapkit.vendor.vlan import *
    from pcapkit.vendor.x2ap import *
    from pcapkit.vendor.xnap import *
    from pcapkit.vendor.xwap import *

# Crawlers only. This list is also the default target list of
# :mod:`pcapkit.vendor.__main__`, which runs every name in it, so the base
# class ``Vendor`` and the warning machinery imported above stay out of it --
# see ``DELIBERATE_NON_EXPORTS`` in :file:`tests/project/test_public_api.py`.
__all__ = [
    # Protocol Registration
    'EtherType', 'LinkType', 'TransType', 'AppType',
    'AppType_TCP', 'AppType_UDP', 'AppType_SCTP', 'AppType_DCCP',
    # ARP
    'ARP_Hardware', 'ARP_Operation',
    # BGP
    'BGP_MessageType', 'BGP_PathAttribute', 'BGP_ErrorCode', 'BGP_MessageHeaderError',
    'BGP_OpenMessageError', 'BGP_UpdateMessageError', 'BGP_FSMError', 'BGP_Cease',
    'BGP_RouteRefreshError', 'BGP_OptionalParameter', 'BGP_Capability', 'BGP_RouteRefreshSubtype',
    'BGP_AFI', 'BGP_SAFI', 'BGP_Origin', 'BGP_ASPathSegment',
    # BGPv1
    'BGPv1_MessageType', 'BGPv1_Opcode', 'BGPv1_UpdateError',
    # BGPv2
    'BGPv2_MessageType', 'BGPv2_PathAttribute', 'BGPv2_ErrorCode', 'BGPv2_OpenMessageError',
    'BGPv2_UpdateMessageError',
    # BGPv3
    'BGPv3_OpenMessageError',
    # CDP
    'CDP_TLVType',
    # DCCP
    'DCCP_PacketType', 'DCCP_ResetCode', 'DCCP_Option', 'DCCP_Feature',
    'DCCP_AckVectorState', 'DCCP_DropCode',
    # DHCP
    'DHCP_Opcode', 'DHCP_Option', 'DHCP_MessageType', 'DHCP_RelayAgentSubOption',
    # DHCPv6
    'DHCPv6_MessageType', 'DHCPv6_Option', 'DHCPv6_StatusCode', 'DHCPv6_DUIDType',
    'DHCPv6_AuthProtocol', 'DHCPv6_QueryType', 'DHCPv6_NTPSuboption', 'DHCPv6_BindingStatus',
    'DHCPv6_ServerState',
    # DNS
    'DNS_RRClass', 'DNS_RRType', 'DNS_Opcode', 'DNS_RCode', 'DNS_Option',
    # E1AP
    'E1AP_ProcedureCode', 'E1AP_ProtocolIE',
    # E2AP
    'E2AP_ProcedureCode', 'E2AP_ProtocolIE',
    # EAP
    'EAP_Code', 'EAP_MethodType',
    # EAPOL
    'EAPOL_PacketType',
    # ESP
    'ESP_Cipher', 'ESP_Integrity',
    # F1AP
    'F1AP_ProcedureCode', 'F1AP_ProtocolIE',
    # ForCES
    'ForCES_MessageType', 'ForCES_TLVType', 'ForCES_OperTLVType',
    # FTP
    'FTP_Command', 'FTP_ReturnCode',
    # HIP
    'HIP_Certificate', 'HIP_Cipher', 'HIP_DITypes', 'HIP_ECDSACurve', 'HIP_ECDSALowCurve',
    'HIP_ESPTransformSuite', 'HIP_Group', 'HIP_HIAlgorithm', 'HIP_HITSuite', 'HIP_NATTraversal',
    'HIP_NotifyMessage', 'HIP_Packet', 'HIP_Parameter', 'HIP_Registration', 'HIP_RegistrationFailure',
    'HIP_Suite', 'HIP_Transport', 'HIP_EdDSACurve',
    # HNBAP
    'HNBAP_ProcedureCode', 'HNBAP_ProtocolIE',
    # HTTP
    'HTTP_ErrorCode', 'HTTP_Frame', 'HTTP_Method', 'HTTP_Setting', 'HTTP_StatusCode',
    # ICMP
    'ICMP_Type', 'ICMP_DestinationUnreachableCode', 'ICMP_TimeExceededCode', 'ICMP_ParameterProblemCode',
    'ICMP_ExtensionClass', 'ICMP_MPLSLabelStackSubtype', 'ICMP_InterfaceInformationSubtype',
    'ICMP_InterfaceRole', 'ICMP_InterfaceIdentificationSubtype', 'ICMP_ExtendedInformationSubtype',
    'ICMP_ReflectAllSubtype', 'ICMP_MobilitySubtype', 'ICMP_CARDOptionType', 'ICMP_CXTPMessageType',
    'ICMP_FMIPv4OptionType', 'ICMP_FMIPv4AddressCode',
    'ICMP_RedirectCode', 'ICMP_AlternateHostAddressCode', 'ICMP_RouterAdvertisementCode',
    'ICMP_PhoturisCode', 'ICMP_ExtendedEchoRequestCode', 'ICMP_ExtendedEchoReplyCode',
    'ICMP_EchoReplyCode', 'ICMP_SourceQuenchCode', 'ICMP_EchoCode', 'ICMP_RouterSolicitationCode',
    'ICMP_TimestampCode', 'ICMP_TimestampReplyCode', 'ICMP_InformationRequestCode',
    'ICMP_InformationReplyCode', 'ICMP_AddressMaskRequestCode', 'ICMP_AddressMaskReplyCode',
    # ICMPv6
    'ICMPv6_Type', 'ICMPv6_DestinationUnreachableCode', 'ICMPv6_TimeExceededCode',
    'ICMPv6_ParameterProblemCode', 'ICMPv6_FMIPv6MessageType', 'ICMPv6_NDOption', 'ICMPv6_RouterPreference',
    'ICMPv6_Qtype', 'ICMPv6_AROStatus', 'ICMPv6_DuplicateAddressRequestCodeSuffix',
    'ICMPv6_DuplicateAddressConfirmationCodeSuffix', 'ICMPv6_PField',
    'ICMPv6_RouterRenumberingCode', 'ICMPv6_NodeInformationQueryCode',
    'ICMPv6_NodeInformationResponseCode', 'ICMPv6_ExtendedEchoRequestCode',
    'ICMPv6_ExtendedEchoReplyCode',
    'ICMPv6_HomeAgentAddressDiscoveryRequestCode', 'ICMPv6_HomeAgentAddressDiscoveryReplyCode',
    'ICMPv6_MobilePrefixSolicitationCode', 'ICMPv6_MobilePrefixAdvertisementCode',
    # IEEE 802.11
    'IEEE802_11_Type', 'IEEE802_11_ManagementSubtype', 'IEEE802_11_ControlSubtype',
    'IEEE802_11_DataSubtype', 'IEEE802_11_ExtensionSubtype', 'IEEE802_11_ElementID',
    'IEEE802_11_ElementIDExtension',
    # IGMP
    'IGMP_Type', 'IGMP_RecordType',
    # IMAP
    'IMAP_Command', 'IMAP_ResponseCode',
    # IPv4
    'IPv4_ClassificationLevel', 'IPv4_OptionClass', 'IPv4_OptionNumber', 'IPv4_ProtectionAuthority',
    'IPv4_QSFunction', 'IPv4_RouterAlert', 'IPv4_ToSDelay', 'IPv4_ToSECN', 'IPv4_ToSPrecedence',
    'IPv4_ToSReliability', 'IPv4_ToSThroughput', 'IPv4_TSFlag',
    # IPv6
    'IPv6_ExtensionHeader', 'IPv6_Option', 'IPv6_QSFunction', 'IPv6_RouterAlert', 'IPv6_Routing',
    'IPv6_SeedID', 'IPv6_SMFDPDMode', 'IPv6_SRHTLV', 'IPv6_TaggerID', 'IPv6_OptionAction',
    # IPX
    'IPX_Packet', 'IPX_Socket',
    # L2F
    'L2F_Protocol', 'L2F_MessageType', 'L2F_ConfSuboption', 'L2F_OpenSuboption',
    'L2F_CloseSuboption', 'L2F_AuthType', 'L2F_CloseReason',
    # L2TP
    'L2TP_SublayerType', 'L2TP_Type',
    # Linux
    'Linux_ARPHRD',
    # LLC
    'LLC_LSAP', 'LLC_SupervisoryFunction', 'LLC_ModifierFunction',
    # M2AP
    'M2AP_ProcedureCode', 'M2AP_ProtocolIE',
    # M3AP
    'M3AP_ProcedureCode', 'M3AP_ProtocolIE',
    # MH
    'MH_Packet', 'MH_Option', 'MH_DNSStatusCode', 'MH_ACKStatusCode',
    'MH_MNIDSubtype', 'MH_StatusCode', 'MH_EnumeratingAlgorithm',
    'MH_AuthSubtype', 'MH_HandoffType', 'MH_AccessType',
    'MH_BindingUpdateFlag', 'MH_BindingACKFlag', 'MH_DSMIPv6HomeAddress',
    'MH_BindingRevocation', 'MH_RevocationTrigger', 'MH_RevocationStatusCode',
    'MH_HomeAddressReply', 'MH_DHCPSupportMode', 'MH_HandoverInitiateFlag',
    'MH_HandoverACKFlag', 'MH_HandoverInitiateStatus', 'MH_HandoverACKStatus',
    'MH_FlowIDStatus', 'MH_FlowIDSuboption', 'MH_TrafficSelector',
    'MH_MNGroupID', 'MH_DSMIP6TLSPacket', 'MH_ANISuboption', 'MH_OperatorID',
    'MH_UpdateNotificationReason', 'MH_UpdateNotificationACKStatus',
    'MH_FlowBindingType', 'MH_FlowBindingIndicationTrigger',
    'MH_FlowBindingACKStatus', 'MH_FlowBindingAction', 'MH_QoSAttribute',
    'MH_LMAControlledMAGSuboption', 'MH_LLACode', 'MH_CGAType',
    'MH_CGAExtension', 'MH_CGASec', 'MH_BindingError',
    # MPLS
    'MPLS_Label', 'MPLS_ExtendedLabel',
    # MQTT
    'MQTT_PacketType', 'MQTT_QoS', 'MQTT_ConnectReturnCode', 'MQTT_SubscribeReturnCode',
    'MQTT_ReasonCode', 'MQTT_PropertyIdentifier', 'MQTT_RetainHandling',
    # NBAP
    'NBAP_ProcedureCode', 'NBAP_ProtocolIE',
    # NGAP
    'NGAP_ProcedureCode', 'NGAP_ProtocolIE',
    # NNTP
    'NNTP_Command', 'NNTP_ResponseCode',
    # NTP
    'NTP_LeapIndicator', 'NTP_Mode', 'NTP_ReferenceID', 'NTP_KissCode', 'NTP_ExtensionField',
    'NTP_ControlOpcode',
    # OSPF
    'OSPF_Authentication', 'OSPF_InstanceID', 'OSPF_Packet', 'OSPF_V3InstanceID',
    # OSPFv1
    'OSPFv1_Authentication', 'OSPFv1_Packet',
    # POP3
    'POP3_Command', 'POP3_ResponseCode',
    # PPP
    'PPP_Protocol', 'PPP_Code', 'PPP_TNCPOption', 'PPP_ECPOption', 'PPP_CCPOption', 'PPP_SDCPOption',
    'PPP_ATCPOption', 'PPP_OSINLCPOption', 'PPP_BVCPOption', 'PPP_BCPOption', 'PPP_IPXCPOption',
    'PPP_NBFCPOption', 'PPP_BACPOption', 'PPP_BAPType', 'PPP_BAPResponseCode', 'PPP_BAPOption',
    'PPP_PPPMuxCPOption', 'PPP_CBCPCode', 'PPP_CBCPOption',
    # PPPoE
    'PPPoE_Code', 'PPPoE_Tag',
    # Radiotap
    'Radiotap_FieldType', 'Radiotap_Flags', 'Radiotap_ChannelFlags', 'Radiotap_RXFlags',
    'Radiotap_TXFlags', 'Radiotap_MCSKnown', 'Radiotap_AMPDUFlags', 'Radiotap_VHTKnown',
    'Radiotap_VHTFlags', 'Radiotap_VHTCoding', 'Radiotap_TimestampFlags', 'Radiotap_HEData1Known',
    'Radiotap_HEData2Known', 'Radiotap_HEMUFlags1Known', 'Radiotap_HEMUFlags2Known',
    'Radiotap_HEMUOtherUserKnown', 'Radiotap_LSIGData1', 'Radiotap_S1GKnown',
    'Radiotap_USIGCommonKnown', 'Radiotap_EHTKnown',
    # RADIUS
    'RADIUS_Code', 'RADIUS_Attribute', 'RADIUS_ExtendedAttribute', 'RADIUS_DataType',
    'RADIUS_ServiceType', 'RADIUS_FramedProtocol', 'RADIUS_FramedRouting', 'RADIUS_FramedCompression',
    'RADIUS_LoginService', 'RADIUS_TerminationAction', 'RADIUS_AcctStatusType', 'RADIUS_AcctAuthentic',
    'RADIUS_AcctTerminateCause', 'RADIUS_NASPortType', 'RADIUS_TunnelType', 'RADIUS_TunnelMediumType',
    'RADIUS_ARAPZoneAccess', 'RADIUS_Prompt', 'RADIUS_ErrorCause', 'RADIUS_OperatorNamespace',
    'RADIUS_LocationProfile', 'RADIUS_EntityType', 'RADIUS_PrivacyFlag', 'RADIUS_LocationCapable',
    'RADIUS_RequestedLocationInfo', 'RADIUS_FramedManagementProtocol', 'RADIUS_ManagementTransportProtection',
    # RIP
    'RIP_Command', 'RIP_AddressFamily', 'RIP_Authentication', 'RIP_RIPngCommand',
    # RNA
    'RNA_ProcedureCode', 'RNA_ProtocolIE',
    # RSerPool
    'RSerPool_ASAPMessageType', 'RSerPool_ENRPMessageType', 'RSerPool_UpdateAction',
    'RSerPool_ParameterType', 'RSerPool_ErrorCause', 'RSerPool_PolicyType',
    # RSVP
    'RSVP_MessageType', 'RSVP_ClassNum', 'RSVP_SessionCType', 'RSVP_RSVPHopCType', 'RSVP_IntegrityCType',
    'RSVP_TimeValuesCType', 'RSVP_ErrorSpecCType', 'RSVP_ScopeCType', 'RSVP_StyleCType', 'RSVP_FlowspecCType',
    'RSVP_FilterSpecCType', 'RSVP_SenderTemplateCType', 'RSVP_SenderTspecCType', 'RSVP_AdspecCType',
    'RSVP_PolicyDataCType', 'RSVP_ResvConfirmCType', 'RSVP_ChallengeCType', 'RSVP_ErrorCode',
    'RSVP_AdmissionControlFailureSubCode', 'RSVP_PolicyControlFailureSubCode',
    'RSVP_TrafficControlErrorSubCode', 'RSVP_RoutingProblemSubCode', 'RSVP_NotifyErrorSubCode',
    'RSVP_DiffservErrorSubCode', 'RSVP_DiffServAwareTEErrorSubCode', 'RSVP_AlarmsSubCode',
    'RSVP_CallManagementSubCode', 'RSVP_UserErrorSpecSubCode', 'RSVP_RerouteSubCode',
    'RSVP_HandoverProcedureFailureSubCode', 'RSVP_RSVPOverMPLSProblemSubCode', 'RSVP_LSPHierarchyIssueSubCode',
    'RSVP_VCATCallManagementSubCode', 'RSVP_OAMProblemSubCode', 'RSVP_FRRBypassAssignmentErrorSubCode',
    'RSVP_IntServService', 'RSVP_IntServParameter', 'RSVP_PType',
    # RUA
    'RUA_ProcedureCode', 'RUA_ProtocolIE',
    # S1AP
    'S1AP_ProcedureCode', 'S1AP_ProtocolIE',
    # SABP
    'SABP_ProcedureCode', 'SABP_ProtocolIE',
    # SCTP
    'SCTP_Chunk', 'SCTP_Parameter', 'SCTP_CauseCode',
    'SCTP_PayloadProtocolIdentifier',
    # SMTP
    'SMTP_Command', 'SMTP_ReplyCode',
    # SNMPv1
    'SNMPv1_PDUType', 'SNMPv1_ErrorStatus', 'SNMPv1_GenericTrap',
    # SNMPv2
    'SNMPv2_PDUType', 'SNMPv2_ErrorStatus',
    # SSH
    'SSH_MessageNumber',
    # SSLv2
    'SSLv2_HandshakeType', 'SSLv2_Version',
    # STP
    'STP_ProtocolVersion', 'STP_BPDUType', 'STP_PortRole',
    # TCP
    'TCP_Checksum', 'TCP_Option', 'TCP_MPTCPOption', 'TCP_Flags', 'TCP_EncryptionProtocol', 'TCP_MPTCPRSTReason',
    'TCP_ExID',
    # TLS
    'TLS_ContentType', 'TLS_HandshakeType', 'TLS_ExtensionType',
    'TLS_ECPointFormat', 'TLS_CertificateStatusType', 'TLS_PskKeyExchangeMode', 'TLS_CertificateCompressionAlgorithm',
    'TLS_HpkeKemId', 'TLS_HpkeKdfId', 'TLS_HpkeAeadId', 'TLS_SupplementalDataType',
    # UDP
    'UDP_Option', 'UDP_ExID',
    # VLAN
    'VLAN_PriorityLevel',
    # X2AP
    'X2AP_ProcedureCode', 'X2AP_ProtocolIE',
    # XnAP
    'XnAP_ProcedureCode', 'XnAP_ProtocolIE',
    # XwAP
    'XwAP_ProcedureCode', 'XwAP_ProtocolIE',
    # PCAPNG
    'PCAPNG_BlockType', 'PCAPNG_OptionType', 'PCAPNG_HashAlgorithm',
    'PCAPNG_VerdictType', 'PCAPNG_RecordType', 'PCAPNG_SecretsType',
    'PCAPNG_FilterType', 'PCAPNG_TLSKeyLabel',
]
