# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""DHCPv6 - Dynamic Host Configuration Protocol for IPv6
===========================================================

.. module:: pcapkit.protocols.application.dhcpv6

:mod:`pcapkit.protocols.application.dhcpv6` holds the dissector,
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`, in
:mod:`~pcapkit.protocols.application.dhcpv6.protocol`, its header schema in
:mod:`~pcapkit.protocols.application.dhcpv6.schema` and its data models in
:mod:`~pcapkit.protocols.application.dhcpv6.data`.

Its schema and data classes are importable as ``Schema_*`` and ``Data_*``.

.. versionadded:: 1.11.0

"""
from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

# Header Schemas
from pcapkit.protocols.application.dhcpv6.schema import DHCPv6 as Schema_DHCPv6

# Data Models
from pcapkit.protocols.application.dhcpv6.data import AccessPointBSSID as Data_AccessPointBSSID
from pcapkit.protocols.application.dhcpv6.data import \
    AccessTechnologyType as Data_AccessTechnologyType
from pcapkit.protocols.application.dhcpv6.data import Address as Data_Address
from pcapkit.protocols.application.dhcpv6.data import Addresses as Data_Addresses
from pcapkit.protocols.application.dhcpv6.data import AddressSelection as Data_AddressSelection
from pcapkit.protocols.application.dhcpv6.data import \
    AddressSelectionTable as Data_AddressSelectionTable
from pcapkit.protocols.application.dhcpv6.data import ArchitectureTypes as Data_ArchitectureTypes
from pcapkit.protocols.application.dhcpv6.data import Authentication as Data_Authentication
from pcapkit.protocols.application.dhcpv6.data import BindingStatus as Data_BindingStatus
from pcapkit.protocols.application.dhcpv6.data import BootFileParameters as Data_BootFileParameters
from pcapkit.protocols.application.dhcpv6.data import \
    CivicAddressElement as Data_CivicAddressElement
from pcapkit.protocols.application.dhcpv6.data import ClientData as Data_ClientData
from pcapkit.protocols.application.dhcpv6.data import ClientFQDN as Data_ClientFQDN
from pcapkit.protocols.application.dhcpv6.data import \
    ClientServerMessage as Data_ClientServerMessage
from pcapkit.protocols.application.dhcpv6.data import ConnectFlags as Data_ConnectFlags
from pcapkit.protocols.application.dhcpv6.data import DHCPv4Message as Data_DHCPv4Message
from pcapkit.protocols.application.dhcpv6.data import DHCPv6 as Data_DHCPv6
from pcapkit.protocols.application.dhcpv6.data import \
    DistributionManager as Data_DistributionManager
from pcapkit.protocols.application.dhcpv6.data import DNSFlags as Data_DNSFlags
from pcapkit.protocols.application.dhcpv6.data import DNSRemovalInfo as Data_DNSRemovalInfo
from pcapkit.protocols.application.dhcpv6.data import DomainList as Data_DomainList
from pcapkit.protocols.application.dhcpv6.data import DomainName as Data_DomainName
from pcapkit.protocols.application.dhcpv6.data import DUID as Data_DUID
from pcapkit.protocols.application.dhcpv6.data import DUID_EN as Data_DUID_EN
from pcapkit.protocols.application.dhcpv6.data import DUID_LL as Data_DUID_LL
from pcapkit.protocols.application.dhcpv6.data import DUID_LLT as Data_DUID_LLT
from pcapkit.protocols.application.dhcpv6.data import DUID_UUID as Data_DUID_UUID
from pcapkit.protocols.application.dhcpv6.data import Empty as Data_Empty
from pcapkit.protocols.application.dhcpv6.data import EncapsulatedDHCPv4 as Data_EncapsulatedDHCPv4
from pcapkit.protocols.application.dhcpv6.data import EncryptedDNS as Data_EncryptedDNS
from pcapkit.protocols.application.dhcpv6.data import FailoverMessage as Data_FailoverMessage
from pcapkit.protocols.application.dhcpv6.data import FourRD as Data_FourRD
from pcapkit.protocols.application.dhcpv6.data import FourRDMapRule as Data_FourRDMapRule
from pcapkit.protocols.application.dhcpv6.data import FourRDNonMapRule as Data_FourRDNonMapRule
from pcapkit.protocols.application.dhcpv6.data import FQDNFlags as Data_FQDNFlags
from pcapkit.protocols.application.dhcpv6.data import GeoconfCivic as Data_GeoconfCivic
from pcapkit.protocols.application.dhcpv6.data import GeoLocation as Data_GeoLocation
from pcapkit.protocols.application.dhcpv6.data import \
    HomeNetworkInformation as Data_HomeNetworkInformation
from pcapkit.protocols.application.dhcpv6.data import HomeNetworkPrefix as Data_HomeNetworkPrefix
from pcapkit.protocols.application.dhcpv6.data import IAAddress as Data_IAAddress
from pcapkit.protocols.application.dhcpv6.data import IALL as Data_IALL
from pcapkit.protocols.application.dhcpv6.data import IALocator as Data_IALocator
from pcapkit.protocols.application.dhcpv6.data import IANA as Data_IANA
from pcapkit.protocols.application.dhcpv6.data import IAPD as Data_IAPD
from pcapkit.protocols.application.dhcpv6.data import IAPrefix as Data_IAPrefix
from pcapkit.protocols.application.dhcpv6.data import IASRv6Locator as Data_IASRv6Locator
from pcapkit.protocols.application.dhcpv6.data import IATA as Data_IATA
from pcapkit.protocols.application.dhcpv6.data import Identifier as Data_Identifier
from pcapkit.protocols.application.dhcpv6.data import KerberosKDC as Data_KerberosKDC
from pcapkit.protocols.application.dhcpv6.data import \
    KerberosPrincipalName as Data_KerberosPrincipalName
from pcapkit.protocols.application.dhcpv6.data import KerberosRealm as Data_KerberosRealm
from pcapkit.protocols.application.dhcpv6.data import LeasequeryQuery as Data_LeasequeryQuery
from pcapkit.protocols.application.dhcpv6.data import \
    LeasequeryRelayData as Data_LeasequeryRelayData
from pcapkit.protocols.application.dhcpv6.data import LinkLayerAddress as Data_LinkLayerAddress
from pcapkit.protocols.application.dhcpv6.data import LinkLayerAddresses as Data_LinkLayerAddresses
from pcapkit.protocols.application.dhcpv6.data import MoSAddresses as Data_MoSAddresses
from pcapkit.protocols.application.dhcpv6.data import \
    MoSAddressSuboption as Data_MoSAddressSuboption
from pcapkit.protocols.application.dhcpv6.data import MoSDomains as Data_MoSDomains
from pcapkit.protocols.application.dhcpv6.data import MoSDomainSuboption as Data_MoSDomainSuboption
from pcapkit.protocols.application.dhcpv6.data import MPLParameters as Data_MPLParameters
from pcapkit.protocols.application.dhcpv6.data import \
    NetworkInterfaceIdentifier as Data_NetworkInterfaceIdentifier
from pcapkit.protocols.application.dhcpv6.data import NTPServer as Data_NTPServer
from pcapkit.protocols.application.dhcpv6.data import NTPServerSuboption as Data_NTPServerSuboption
from pcapkit.protocols.application.dhcpv6.data import Number as Data_Number
from pcapkit.protocols.application.dhcpv6.data import Option as Data_Option
from pcapkit.protocols.application.dhcpv6.data import OptionCodes as Data_OptionCodes
from pcapkit.protocols.application.dhcpv6.data import OptionData as Data_OptionData
from pcapkit.protocols.application.dhcpv6.data import PDExclude as Data_PDExclude
from pcapkit.protocols.application.dhcpv6.data import Prefix64 as Data_Prefix64
from pcapkit.protocols.application.dhcpv6.data import ProtocolVersion as Data_ProtocolVersion
from pcapkit.protocols.application.dhcpv6.data import QueryFlags as Data_QueryFlags
from pcapkit.protocols.application.dhcpv6.data import RADIUS as Data_RADIUS
from pcapkit.protocols.application.dhcpv6.data import RADIUSAttribute as Data_RADIUSAttribute
from pcapkit.protocols.application.dhcpv6.data import RDNSSSelection as Data_RDNSSSelection
from pcapkit.protocols.application.dhcpv6.data import ReconfigureData as Data_ReconfigureData
from pcapkit.protocols.application.dhcpv6.data import ReconfigureKey as Data_ReconfigureKey
from pcapkit.protocols.application.dhcpv6.data import ReconfigureMessage as Data_ReconfigureMessage
from pcapkit.protocols.application.dhcpv6.data import RelayAgentMessage as Data_RelayAgentMessage
from pcapkit.protocols.application.dhcpv6.data import RelayedMessage as Data_RelayedMessage
from pcapkit.protocols.application.dhcpv6.data import \
    RelaySuppliedOptions as Data_RelaySuppliedOptions
from pcapkit.protocols.application.dhcpv6.data import RemoteID as Data_RemoteID
from pcapkit.protocols.application.dhcpv6.data import S46Container as Data_S46Container
from pcapkit.protocols.application.dhcpv6.data import S46PortParameters as Data_S46PortParameters
from pcapkit.protocols.application.dhcpv6.data import S46Prefix as Data_S46Prefix
from pcapkit.protocols.application.dhcpv6.data import S46Rule as Data_S46Rule
from pcapkit.protocols.application.dhcpv6.data import S46V4V6Binding as Data_S46V4V6Binding
from pcapkit.protocols.application.dhcpv6.data import ServerFlags as Data_ServerFlags
from pcapkit.protocols.application.dhcpv6.data import ServerState as Data_ServerState
from pcapkit.protocols.application.dhcpv6.data import SLAPQuadrant as Data_SLAPQuadrant
from pcapkit.protocols.application.dhcpv6.data import SLAPQuadrants as Data_SLAPQuadrants
from pcapkit.protocols.application.dhcpv6.data import StatusCode as Data_StatusCode
from pcapkit.protocols.application.dhcpv6.data import SvcParam as Data_SvcParam
from pcapkit.protocols.application.dhcpv6.data import SZTPRedirect as Data_SZTPRedirect
from pcapkit.protocols.application.dhcpv6.data import Text as Data_Text
from pcapkit.protocols.application.dhcpv6.data import UserClass as Data_UserClass
from pcapkit.protocols.application.dhcpv6.data import VendorClass as Data_VendorClass
from pcapkit.protocols.application.dhcpv6.data import VendorOption as Data_VendorOption
from pcapkit.protocols.application.dhcpv6.data import VendorOptions as Data_VendorOptions
from pcapkit.protocols.application.dhcpv6.data import \
    VirtualSubnetSelection as Data_VirtualSubnetSelection

__all__ = ['DHCPv6']
