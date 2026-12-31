# -*- coding: utf-8 -*-
"""DHCPv6 - Dynamic Host Configuration Protocol for IPv6
===========================================================

.. module:: pcapkit.protocols.application.dhcpv6.protocol

:mod:`pcapkit.protocols.application.dhcpv6.protocol` holds
:class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`, the extractor for
the Dynamic Host Configuration Protocol for IPv6 (DHCPv6) [:rfc:`9915`]. A message
between a client and a server is laid out as below (:rfc:`9915#section-8`):

.. table::

   ====== ===== ============================ ===================================
   Octets Bits  Name                         Description
   ====== ===== ============================ ===================================
   0          0 ``dhcpv6.msg_type``          Message Type
   ------ ----- ---------------------------- -----------------------------------
   1          8 ``dhcpv6.transaction_id``    Transaction ID
   ------ ----- ---------------------------- -----------------------------------
   4         32 ``dhcpv6.options``           Options
   ====== ===== ============================ ===================================

A DHCPv4-query or DHCPv4-response carries ``dhcpv6.flags`` where the
transaction ID is (:rfc:`7341#section-6`), and a failover message carries
``dhcpv6.sent_time`` after it (:rfc:`8156#section-5.2`). A message between a relay
agent and a server is laid out as below (:rfc:`9915#section-9`):

.. table::

   ====== ===== ============================ ===================================
   Octets Bits  Name                         Description
   ====== ===== ============================ ===================================
   0          0 ``dhcpv6.msg_type``          Message Type
   ------ ----- ---------------------------- -----------------------------------
   1          8 ``dhcpv6.hop_count``         Hop Count
   ------ ----- ---------------------------- -----------------------------------
   2         16 ``dhcpv6.link_address``      Link Address
   ------ ----- ---------------------------- -----------------------------------
   18       144 ``dhcpv6.peer_address``      Peer Address
   ------ ----- ---------------------------- -----------------------------------
   34       272 ``dhcpv6.options``           Options
   ====== ===== ============================ ===================================

.. versionadded:: 1.11.0

"""
import collections
import collections.abc
import copy
import enum
import hmac
import ipaddress
import itertools
import urllib.parse
import uuid
from typing import TYPE_CHECKING, cast

from pcapkit.const.arp.hardware import Hardware as Enum_Hardware
from pcapkit.const.dhcpv6.auth_protocol import AuthProtocol as Enum_AuthProtocol
from pcapkit.const.dhcpv6.binding_status import BindingStatus as Enum_BindingStatus
from pcapkit.const.dhcpv6.duid_type import DUIDType as Enum_DUIDType
from pcapkit.const.dhcpv6.message_type import MessageType as Enum_MessageType
from pcapkit.const.dhcpv6.ntp_suboption import NTPSuboption as Enum_NTPSuboption
from pcapkit.const.dhcpv6.option import Option as Enum_Option
from pcapkit.const.dhcpv6.query_type import QueryType as Enum_QueryType
from pcapkit.const.dhcpv6.server_state import ServerState as Enum_ServerState
from pcapkit.const.dhcpv6.status_code import StatusCode as Enum_StatusCode
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.infoclass import Info
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.domain_name import make_name, name_to_text, read_name, text_to_labels
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.protocols.application.dhcp.data import ArchitectureTypes as Data_ArchitectureTypes
from pcapkit.protocols.application.dhcp.data import ClientNDI as Data_ClientNDI
from pcapkit.protocols.application.dhcp.data import Number as Data_Number
from pcapkit.protocols.application.dhcp.data import Option as Data_Option
from pcapkit.protocols.application.dhcp.data import OptionData as Data_OptionData
from pcapkit.protocols.application.dhcp.data import UserClass as Data_UserClass
from pcapkit.protocols.application.dhcp.data import VendorOption as Data_VendorOption
from pcapkit.protocols.application.dhcp.protocol import DHCP
from pcapkit.protocols.application.dhcpv6.const import (CLIENT_SERVER_LENGTH, DHCPV4_TYPES,
                                                        DNR_HINTS, DOMTLS_TRANSPORT,
                                                        FAILOVER_LENGTH, GEOLOC_DATUMS,
                                                        GEOLOC_LENGTH, GEOLOC_VERSION,
                                                        KRB_KDC_LENGTH, KRB_TRANSPORT_RESERVED,
                                                        LQ_QUERY_LENGTH, MIN_DOMAIN_PMTU,
                                                        MPL_PARAMETERS, OPTION_HEADER_LENGTH,
                                                        PREFIX64_MULTICAST_LENGTHS,
                                                        PREFIX64_UNICAST_LENGTHS, RECONFIGURE_TYPES,
                                                        RELAY_LENGTH, RELAY_TYPES, RKAP_ALGORITHM,
                                                        RKAP_HMAC_MD5, RKAP_INFO_LENGTH, RKAP_KEY,
                                                        RKAP_RDM, SOFTWIRE_CONTAINERS, TIME_SOURCES,
                                                        UNICAST_FLAG, VPN_ID_LENGTH, VSS_GLOBAL,
                                                        VSS_NVT_ASCII, VSS_VPN_ID)
from pcapkit.protocols.application.dhcpv6.data import DUID as Data_DUID
from pcapkit.protocols.application.dhcpv6.data import DUID_EN as Data_DUID_EN
from pcapkit.protocols.application.dhcpv6.data import DUID_LL as Data_DUID_LL
from pcapkit.protocols.application.dhcpv6.data import DUID_LLT as Data_DUID_LLT
from pcapkit.protocols.application.dhcpv6.data import DUID_UUID as Data_DUID_UUID
from pcapkit.protocols.application.dhcpv6.data import IALL as Data_IALL
from pcapkit.protocols.application.dhcpv6.data import IANA as Data_IANA
from pcapkit.protocols.application.dhcpv6.data import IAPD as Data_IAPD
from pcapkit.protocols.application.dhcpv6.data import IATA as Data_IATA
from pcapkit.protocols.application.dhcpv6.data import RADIUS as Data_RADIUS
from pcapkit.protocols.application.dhcpv6.data import AccessPointBSSID as Data_AccessPointBSSID
from pcapkit.protocols.application.dhcpv6.data import \
    AccessTechnologyType as Data_AccessTechnologyType
from pcapkit.protocols.application.dhcpv6.data import Address as Data_Address
from pcapkit.protocols.application.dhcpv6.data import Addresses as Data_Addresses
from pcapkit.protocols.application.dhcpv6.data import AddressSelection as Data_AddressSelection
from pcapkit.protocols.application.dhcpv6.data import \
    AddressSelectionTable as Data_AddressSelectionTable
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
from pcapkit.protocols.application.dhcpv6.data import IALocator as Data_IALocator
from pcapkit.protocols.application.dhcpv6.data import IAPrefix as Data_IAPrefix
from pcapkit.protocols.application.dhcpv6.data import IASRv6Locator as Data_IASRv6Locator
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
from pcapkit.protocols.application.dhcpv6.data import NTPServer as Data_NTPServer
from pcapkit.protocols.application.dhcpv6.data import NTPServerSuboption as Data_NTPServerSuboption
from pcapkit.protocols.application.dhcpv6.data import OptionCodes as Data_OptionCodes
from pcapkit.protocols.application.dhcpv6.data import PDExclude as Data_PDExclude
from pcapkit.protocols.application.dhcpv6.data import Prefix64 as Data_Prefix64
from pcapkit.protocols.application.dhcpv6.data import ProtocolVersion as Data_ProtocolVersion
from pcapkit.protocols.application.dhcpv6.data import QueryFlags as Data_QueryFlags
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
from pcapkit.protocols.application.dhcpv6.data import VendorClass as Data_VendorClass
from pcapkit.protocols.application.dhcpv6.data import VendorOptions as Data_VendorOptions
from pcapkit.protocols.application.dhcpv6.data import \
    VirtualSubnetSelection as Data_VirtualSubnetSelection
from pcapkit.protocols.application.dhcpv6.mimic import DHCPV6_MIMIC_FLAG, MIMIC_RULES
from pcapkit.protocols.application.dhcpv6.schema import DHCPv6 as Schema_DHCPv6
from pcapkit.protocols.application.dhcpv6.schema import dhcpv6_failover
from pcapkit.protocols.data import Data
from pcapkit.protocols.protocol import _fields_of
from pcapkit.utilities import config
from pcapkit.utilities.compat import scoped_set
from pcapkit.utilities.conformance import check_length, engine_verdict, report
from pcapkit.utilities.contextvars import beholding, frame_depth
from pcapkit.utilities.exceptions import (CaughtByCaller, ProtocolError, RegistryError,
                                          UnexpectedKeyword)
from pcapkit.utilities.warnings import (ProtocolWarning, RegistryWarning, hold_warnings, warn,
                                        warn_missing_extra)

if TYPE_CHECKING:
    from contextlib import AbstractContextManager
    from contextvars import Token
    from ipaddress import IPv6Address
    from typing import (Any, Callable, DefaultDict, Iterable, Literal, Mapping, Optional, Tuple,
                        Type, Union)

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.protocols.application.dhcpv4.protocol import DHCPv4
    from pcapkit.utilities.conformance import LengthRule, Site

    #: Parser of an option's data, given its code and octets.
    OptionParser = Callable[[Enum_Option, bytes], Union[Data_OptionData, bytes]]
    #: Constructor of an option's data, given its code and fields.
    OptionConstructor = Callable[[Enum_Option, 'Mapping[str, Any]'], bytes]

    #: An option as :meth:`DHCPv6._split_dhcpv6_options` reads it. Its code, its
    #: data and the offset of its option-code in the octets it was read from.
    RawOption = Tuple[int, bytes, int]

__all__ = ['DHCPv6', 'DHCPv6AuthStatus', 'DHCPv6Context']

#: UDP's AppType registry, named lazily so that importing this module does not
#: import it.
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')
#: DHCPv4, the member of the DHCP family :rfc:`7341#section-7.1` names the
#: option's message, as which a :obj:`dict` of one is built, named lazily too.
_DHCPV4: 'ModuleDescriptor[DHCPv4]' = ModuleDescriptor('pcapkit.protocols.application.dhcpv4.protocol', 'DHCPv4')
#: |pycrate|_'s compiled Kerberos specification, ``KerberosV5Spec2``; see
#: :func:`_kerberos`. :data:`NotImplemented` until its import is tried, and
#: :data:`None` where |pycrate|_ is not installed, so a failing import is paid once.
_KERBEROS = NotImplemented  # type: Any


def _kerberos(kind: 'str') -> 'Optional[Any]':
    """A private copy of |pycrate|_'s Kerberos type ``kind`` (:rfc:`4120#section-5.2.2`).

    Args:
        kind: The type, ``Realm`` or ``PrincipalName``.

    Returns:
        The copy, or :data:`None` where |pycrate|_ is not installed.

    Warns:
        MissingExtraWarning: If |pycrate|_ is not installed, the first time the
            ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

    """
    global _KERBEROS  # pylint: disable=global-statement

    if _KERBEROS is NotImplemented:
        try:
            from pycrate_asn1dir.Kerberos import \
                KerberosV5Spec2  # pylint: disable=import-outside-toplevel
        except ImportError:
            _KERBEROS = None
        else:
            _KERBEROS = KerberosV5Spec2
    if _KERBEROS is None:
        warn_missing_extra('asn1', "DHCPv6's Kerberos names need the optional \"pycrate\" dependency, "
                                   'which is not installed')
        return None
    # NOTE: pycrate 0.8.1's KerberosString has an empty value constraint, refusing every name (#3632). The
    # copy, and its name-string items, are let past it; the shared objects keep refusing.
    spec = copy.deepcopy(getattr(_KERBEROS, kind))
    spec._SAFE_BND = False  # pylint: disable=protected-access
    string = spec
    if kind == 'PrincipalName':
        string = spec._cont['name-string']._cont  # pylint: disable=protected-access
        string._SAFE_BND = False  # pylint: disable=protected-access
    # NOTE: a KerberosString is a GeneralString of IA5 characters (RFC 4120, section 5.2.1), so the copy reads
    # it as ASCII, not through the ISO 2022 codec pycrate names, which GraalPy lacks (#3650).
    string._codec = 'ascii'  # pylint: disable=protected-access
    return spec


def _sztp_uri_conforms(uri: 'str') -> 'bool':
    """Whether ``uri`` is of the form ``https://<ip-address-or-hostname>[:<port>]``
    (:rfc:`8572#section-8.3`).

    Its host and port are checked here rather than by :func:`urllib.parse.urlsplit`,
    which checks a bracketed host and a port as strictly only on some versions of
    Python, and on some drops a tab or a newline.

    Args:
        uri: The URI.

    Returns:
        Whether it conforms.

    """
    # NOTE: No URI holds a space or a control character (RFC 3986, section 2).
    if any(char <= ' ' or char == '\x7f' for char in uri):
        return False
    try:
        parts = urllib.parse.urlsplit(uri)
    except ValueError:
        return False
    if (parts.scheme != 'https' or '@' in parts.netloc or parts.path or parts.query or parts.fragment
            or uri.endswith(('?', '#'))):
        return False
    if parts.netloc.startswith('['):
        literal, closed, rest = parts.netloc[1:].partition(']')
        # NOTE: An IPv6address in brackets, no zone ID or IPvFuture (RFC 3986, section 3.2.2), nor a
        # dec-octet with a leading zero, which ipaddress takes before Python 3.8.12 and 3.9.5.
        octets = literal.rpartition(':')[2].split('.') if '.' in literal else ()
        if (not closed or '%' in literal or (rest and not rest.startswith(':'))
                or any(len(octet) > 1 and octet.startswith('0') for octet in octets)):
            return False
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
        colon, port = rest[:1], rest[1:]
    else:
        host, colon, port = parts.netloc.partition(':')
        if not host or '[' in parts.netloc or ']' in parts.netloc:
            return False
    return not colon or (bool(port) and all('0' <= char <= '9' for char in port) and int(port) <= 65535)


##############################################################################
# Verification status.
##############################################################################


class DHCPv6AuthStatus(EnumLookup, enum.IntEnum):
    """Outcome of verifying the Authentication option of a DHCPv6 message.

    ``get`` / ``get_all`` come from :class:`~pcapkit.corekit.enum.EnumLookup`;
    the class defines no ``_missing_``, so an unknown value raises
    :exc:`ValueError`.

    .. versionadded:: 1.11.0

    """

    #: The HMAC-MD5 digest of a Reconfigure verifies.
    VERIFIED = 0
    #: No reconfigure key is known for the message's server and client. This is
    #: the expected state for a capture that starts after the Reply carrying the
    #: key, and is **not** an error.
    NO_KEY = 1
    #: A key is known, but the digest does not verify, which warns with a
    #: :exc:`~pcapkit.utilities.warnings.ProtocolWarning`.
    AUTH_FAILED = 2
    #: The option is not acted on: it is of a protocol other than the
    #: Reconfiguration Key Authentication Protocol, its Type is neither a
    #: Reply's key nor a Reconfigure's digest, or the Reply names no server and
    #: client to record the key for; or, which warns as :attr:`AUTH_FAILED`
    #: does, a key is known but HMAC-MD5 is not available.
    UNSUPPORTED = 3
    #: A Reply carries a reconfigure key, which the context records for its
    #: server and client.
    KEY_RECORDED = 4


##############################################################################
# Reconfigure keys.
##############################################################################


class DHCPv6Context(ProtocolContext):
    """Caller supplied reconfigure keys for :class:`DHCPv6`.

    A key is recorded for a server and a client, each named by the DUID its
    Server or Client Identifier option carries, as the option's octets. Parsing
    a Reply that carries a key records it too (:rfc:`9915#section-20.4.3`).

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def keys(self) -> 'int':
        """Number of reconfigure keys recorded."""
        return len(self.__keys__)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["DHCPv6"]]':
        """Index ID of the protocol this context applies to."""
        return ('DHCPv6',)

    def register(self, server: 'bytes', client: 'bytes', key: 'bytes') -> 'None':
        """Record the reconfigure key of a server for a client.

        Args:
            server: The server's DUID, as its Server Identifier option carries it.
            client: The client's DUID, as its Client Identifier option carries it.
            key: The reconfigure key, 16 octets.

        Raises:
            ProtocolError: If a DUID is no octets, or ``key`` is not 16 octets.

        """
        if not isinstance(server, (bytes, bytearray)) or not isinstance(client, (bytes, bytearray)):
            raise ProtocolError('DHCPv6: a DUID is given as the octets its identifier option carries')
        if not isinstance(key, (bytes, bytearray)) or len(key) != RKAP_INFO_LENGTH - 1:
            raise ProtocolError('DHCPv6: a reconfigure key is 16 octets')
        self.__keys__[(bytes(server), bytes(client))] = bytes(key)

    def key(self, server: 'bytes', client: 'bytes') -> 'Optional[bytes]':
        """Find the reconfigure key of a server for a client.

        Args:
            server: The server's DUID, as :meth:`register` takes it.
            client: The client's DUID, likewise.

        Returns:
            The key, or :data:`None` when none is recorded.

        """
        return self.__keys__.get((bytes(server), bytes(client)))

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self) -> 'None':
        self.__keys__ = {}  # type: dict[tuple[bytes, bytes], bytes]

    def __repr__(self) -> 'str':
        """Representation of the context, free of any key material."""
        return f'<DHCPv6Context keys={len(self.__keys__)}>'


##############################################################################
# Protocol.
##############################################################################


class DHCPv6(DHCP[Data_DHCPv6, Schema_DHCPv6], data=Data_DHCPv6, schema=Schema_DHCPv6):
    """This class implements Dynamic Host Configuration Protocol for IPv6.

    It is a member of the DHCP family, under
    :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`, by name, as
    ICMPv6 is ICMP's (:issue:`3624`). UDP ports 546 and 547 name it, and
    no octets through the family base do, since nothing in a message tells it
    from a BOOTP or a DHCPv4 one; its options and their data share the family's
    data models where its specifications define them as DHCPv4's do.

    A message is of the client/server format (:rfc:`9915#section-8`), of the
    relay agent/server format for Relay-forward and Relay-reply
    (:rfc:`9915#section-9`), a DHCPv4-query or DHCPv4-response
    (:rfc:`7341#section-6`), or of the failover format for BNDUPD to CONTACT
    (:rfc:`8156#section-5.2`), each read into its own data model; the Reserved
    message type and an unassigned one name no format, so they are refused. Its
    options run to the end of the datagram, and an option it ends inside keeps
    its octets as the message's ``remainder``. An option whose data its decoder
    cannot read, as one cut short, keeps its octets quietly, as does an option
    nested deeper than :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
    allows: each option list an option encapsulates, and each message an option
    carries, is a layer of the frame for that limit. A value its specification
    refuses that can be read past, as an IA Prefix option's prefix length over
    128, is read on and warned of, rebuilt as it was, and refused on
    construction (:func:`~pcapkit.utilities.conformance.nonconforming`); the
    Mimic Mode table of its page lists each. A value its specification allows
    that an engine flags, as an empty Interface-Id option is under Wireshark, is
    warned of and built under that engine's
    :data:`~pcapkit.utilities.config.MIMIC`
    (:func:`~pcapkit.utilities.conformance.anomalous`), as that table also lists.

    Given a :class:`DHCPv6Context`, the Authentication option of the
    Reconfiguration Key Authentication Protocol (:rfc:`9915#section-20.4`) is
    acted on: a Reply's reconfigure key is recorded for its server and client,
    and a Reconfigure's HMAC-MD5 digest verified with the key recorded for its
    own, the outcome recorded in the ``auth_status`` and ``auth_error`` keys of
    the message's data model as a :class:`DHCPv6AuthStatus`. A digest that does
    not verify warns and is never raised.

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Octets of the message :meth:`read` read, its header and its options.
    _length = CLIENT_SERVER_LENGTH  # type: int

    #: Option code to method mapping. A :obj:`str` value names the methods
    #: ``_read_opt_${name}`` and ``_make_opt_${name}``, falling back to
    #: :meth:`_read_opt_unknown` and :meth:`_make_opt_unknown`; any other value
    #: is a ``(parser, constructor)`` pair of callables.
    __option__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_Option.OPTION_CLIENTID: 'duid',                        # [RFC 9915]
            Enum_Option.OPTION_SERVERID: 'duid',                        # [RFC 9915]
            Enum_Option.OPTION_IA_NA: 'ia_na',                          # [RFC 9915]
            Enum_Option.OPTION_IA_TA: 'ia_ta',                          # [RFC 8415]
            Enum_Option.OPTION_IAADDR: 'iaaddr',                        # [RFC 9915]
            Enum_Option.OPTION_ORO: 'codes',                            # [RFC 9915]
            Enum_Option.OPTION_PREFERENCE: 'uint8',                     # [RFC 9915]
            Enum_Option.OPTION_ELAPSED_TIME: 'uint16',                  # [RFC 9915]
            Enum_Option.OPTION_RELAY_MSG: 'relay_msg',                  # [RFC 9915]
            Enum_Option.OPTION_AUTH: 'auth',                            # [RFC 9915]
            Enum_Option.OPTION_UNICAST: 'address',                      # [RFC 8415]
            Enum_Option.OPTION_STATUS_CODE: 'status_code',              # [RFC 9915]
            Enum_Option.OPTION_RAPID_COMMIT: 'empty',                   # [RFC 9915]
            Enum_Option.OPTION_USER_CLASS: 'user_class',                # [RFC 9915]
            Enum_Option.OPTION_VENDOR_CLASS: 'vendor_class',            # [RFC 9915]
            Enum_Option.OPTION_VENDOR_OPTS: 'vendor_opts',              # [RFC 9915]
            Enum_Option.OPTION_INTERFACE_ID: 'identifier',              # [RFC 9915]
            Enum_Option.OPTION_RECONF_MSG: 'msg_type',                  # [RFC 9915]
            Enum_Option.OPTION_RECONF_ACCEPT: 'empty',                  # [RFC 9915]
            Enum_Option.OPTION_SIP_SERVER_D: 'domains',                 # [RFC 3319]
            Enum_Option.OPTION_SIP_SERVER_A: 'addresses',               # [RFC 3319]
            Enum_Option.OPTION_DNS_SERVERS: 'addresses',                # [RFC 3646]
            Enum_Option.OPTION_DOMAIN_LIST: 'domains',                  # [RFC 3646]
            Enum_Option.OPTION_IA_PD: 'ia_pd',                          # [RFC 9915]
            Enum_Option.OPTION_IAPREFIX: 'iaprefix',                    # [RFC 9915]
            Enum_Option.OPTION_NIS_SERVERS: 'addresses',                # [RFC 3898]
            Enum_Option.OPTION_NISP_SERVERS: 'addresses',               # [RFC 3898]
            Enum_Option.OPTION_NIS_DOMAIN_NAME: 'domain',               # [RFC 3898]
            Enum_Option.OPTION_NISP_DOMAIN_NAME: 'domain',              # [RFC 3898]
            Enum_Option.OPTION_SNTP_SERVERS: 'addresses',               # [RFC 4075]
            Enum_Option.OPTION_INFORMATION_REFRESH_TIME: 'uint32',      # [RFC 9915]
            Enum_Option.OPTION_BCMCS_SERVER_D: 'domains',               # [RFC 4280]
            Enum_Option.OPTION_BCMCS_SERVER_A: 'addresses',             # [RFC 4280]
            Enum_Option.OPTION_GEOCONF_CIVIC: 'geoconf_civic',          # [RFC 4776]
            Enum_Option.OPTION_REMOTE_ID: 'remote_id',                  # [RFC 4649]
            Enum_Option.OPTION_SUBSCRIBER_ID: 'identifier',             # [RFC 4580]
            Enum_Option.OPTION_CLIENT_FQDN: 'client_fqdn',              # [RFC 4704]
            Enum_Option.OPTION_PANA_AGENT: 'addresses',                 # [RFC 5192]
            Enum_Option.OPTION_NEW_POSIX_TIMEZONE: 'text',              # [RFC 4833]
            Enum_Option.OPTION_NEW_TZDB_TIMEZONE: 'text',               # [RFC 4833]
            Enum_Option.OPTION_ERO: 'codes',                            # [RFC 4994]
            Enum_Option.OPTION_LQ_QUERY: 'lq_query',                    # [RFC 5007]
            Enum_Option.OPTION_CLIENT_DATA: 'client_data',              # [RFC 5007]
            Enum_Option.OPTION_CLT_TIME: 'uint32',                      # [RFC 5007]
            Enum_Option.OPTION_LQ_RELAY_DATA: 'lq_relay_data',          # [RFC 5007]
            Enum_Option.OPTION_LQ_CLIENT_LINK: 'addresses',             # [RFC 5007]
            Enum_Option.OPTION_MIP6_HNIDF: 'domain',                    # [RFC 6610]
            Enum_Option.OPTION_MIP6_VDINF: 'mip6_info',                 # [RFC 6610]
            Enum_Option.OPTION_V6_LOST: 'domain',                       # [RFC 5223]
            Enum_Option.OPTION_CAPWAP_AC_V6: 'addresses',               # [RFC 5417]
            Enum_Option.OPTION_RELAY_ID: 'duid',                        # [RFC 5460]
            Enum_Option.OPTION_IPv6_Address_MoS: 'mos_addresses',       # [RFC 5678]
            Enum_Option.OPTION_IPv6_FQDN_MoS: 'mos_domains',            # [RFC 5678]
            Enum_Option.OPTION_NTP_SERVER: 'ntp_server',                # [RFC 5908]
            Enum_Option.OPTION_V6_ACCESS_DOMAIN: 'domain',              # [RFC 5986]
            Enum_Option.OPTION_SIP_UA_CS_LIST: 'domains',               # [RFC 6011]
            Enum_Option.OPT_BOOTFILE_URL: 'url',                        # [RFC 5970]
            Enum_Option.OPT_BOOTFILE_PARAM: 'bootfile_param',           # [RFC 5970]
            Enum_Option.OPTION_CLIENT_ARCH_TYPE: 'arch_types',          # [RFC 5970]
            Enum_Option.OPTION_NII: 'nii',                              # [RFC 5970]
            Enum_Option.OPTION_GEOLOCATION: 'geolocation',              # [RFC 6225]
            Enum_Option.OPTION_AFTR_NAME: 'domain',                     # [RFC 6334]
            Enum_Option.OPTION_ERP_LOCAL_DOMAIN_NAME: 'domain',         # [RFC 6440]
            Enum_Option.OPTION_RSOO: 'rsoo',                            # [RFC 6422]
            Enum_Option.OPTION_PD_EXCLUDE: 'pd_exclude',                # [RFC 6603]
            Enum_Option.OPTION_VSS: 'vss',                              # [RFC 6607]
            Enum_Option.OPTION_MIP6_IDINF: 'mip6_info',                 # [RFC 6610]
            Enum_Option.OPTION_MIP6_UDINF: 'mip6_info',                 # [RFC 6610]
            Enum_Option.OPTION_MIP6_HNP: 'mip6_hnp',                    # [RFC 6610]
            Enum_Option.OPTION_MIP6_HAA: 'address',                     # [RFC 6610]
            Enum_Option.OPTION_MIP6_HAF: 'domain',                      # [RFC 6610]
            Enum_Option.OPTION_RDNSS_SELECTION: 'rdnss_selection',      # [RFC 6731]
            Enum_Option.OPTION_KRB_PRINCIPAL_NAME: 'krb_principal',     # [RFC 6784]
            Enum_Option.OPTION_KRB_REALM_NAME: 'krb_realm',             # [RFC 6784]
            Enum_Option.OPTION_KRB_DEFAULT_REALM_NAME: 'krb_realm',     # [RFC 6784]
            Enum_Option.OPTION_KRB_KDC: 'krb_kdc',                      # [RFC 6784]
            Enum_Option.OPTION_CLIENT_LINKLAYER_ADDR: 'linklayer_addr',  # [RFC 6939]
            Enum_Option.OPTION_LINK_ADDRESS: 'address',                 # [RFC 6977]
            Enum_Option.OPTION_RADIUS: 'radius',                        # [RFC 7037]
            Enum_Option.OPTION_SOL_MAX_RT: 'uint32',                    # [RFC 9915]
            Enum_Option.OPTION_INF_MAX_RT: 'uint32',                    # [RFC 9915]
            Enum_Option.OPTION_ADDRSEL: 'addrsel',                      # [RFC 7078]
            Enum_Option.OPTION_ADDRSEL_TABLE: 'addrsel_table',          # [RFC 7078]
            Enum_Option.OPTION_V6_PCP_SERVER: 'addresses',              # [RFC 7291]
            Enum_Option.OPTION_DHCPV4_MSG: 'dhcpv4_msg',                # [RFC 7341]
            Enum_Option.OPTION_DHCP4_O_DHCP6_SERVER: 'addresses',       # [RFC 7341]
            Enum_Option.OPTION_S46_RULE: 's46_rule',                    # [RFC 7598]
            Enum_Option.OPTION_S46_BR: 'address',                       # [RFC 7598]
            Enum_Option.OPTION_S46_DMR: 's46_prefix',                   # [RFC 7598]
            Enum_Option.OPTION_S46_V4V6BIND: 's46_v4v6bind',            # [RFC 7598]
            Enum_Option.OPTION_S46_PORTPARAMS: 's46_portparams',        # [RFC 7598]
            Enum_Option.OPTION_S46_CONT_MAPE: 's46_container',          # [RFC 7598]
            Enum_Option.OPTION_S46_CONT_MAPT: 's46_container',          # [RFC 7598]
            Enum_Option.OPTION_S46_CONT_LW: 's46_container',            # [RFC 7598]
            Enum_Option.OPTION_4RD: '4rd',                              # [RFC 7600]
            Enum_Option.OPTION_4RD_MAP_RULE: '4rd_map_rule',            # [RFC 7600]
            Enum_Option.OPTION_4RD_NON_MAP_RULE: '4rd_non_map_rule',    # [RFC 7600]
            Enum_Option.OPTION_LQ_BASE_TIME: 'uint32',                  # [RFC 7653]
            Enum_Option.OPTION_LQ_START_TIME: 'uint32',                 # [RFC 7653]
            Enum_Option.OPTION_LQ_END_TIME: 'uint32',                   # [RFC 7653]
            Enum_Option.DHCP_Captive_Portal: 'url',                     # [RFC 8910]
            Enum_Option.OPTION_MPL_PARAMETERS: 'mpl_parameters',        # [RFC 7774]
            Enum_Option.OPTION_ANI_ATT: 'ani_att',                      # [RFC 7839]
            Enum_Option.OPTION_ANI_NETWORK_NAME: 'ani_name',            # [RFC 7839]
            Enum_Option.OPTION_ANI_AP_NAME: 'ani_name',                 # [RFC 7839]
            Enum_Option.OPTION_ANI_AP_BSSID: 'ani_bssid',               # [RFC 7839]
            Enum_Option.OPTION_ANI_OPERATOR_ID: 'uint32',               # [RFC 7839]
            Enum_Option.OPTION_ANI_OPERATOR_REALM: 'text',              # [RFC 7839]
            Enum_Option.OPTION_S46_PRIORITY: 'codes',                   # [RFC 8026]
            Enum_Option.OPTION_MUD_URL_V6: 'mud_url',                   # [RFC 8520]
            Enum_Option.OPTION_V6_PREFIX64: 'prefix64',                 # [RFC 8115]
            Enum_Option.OPTION_F_BINDING_STATUS: 'binding_status',      # [RFC 8156]
            Enum_Option.OPTION_F_CONNECT_FLAGS: 'connect_flags',        # [RFC 8156]
            Enum_Option.OPTION_F_DNS_REMOVAL_INFO: 'dns_removal_info',  # [RFC 8156]
            Enum_Option.OPTION_F_DNS_HOST_NAME: 'domain',               # [RFC 8156]
            Enum_Option.OPTION_F_DNS_ZONE_NAME: 'domain',               # [RFC 8156]
            Enum_Option.OPTION_F_DNS_FLAGS: 'dns_flags',                # [RFC 8156]
            Enum_Option.OPTION_F_EXPIRATION_TIME: 'uint32',             # [RFC 8156]
            Enum_Option.OPTION_F_MAX_UNACKED_BNDUPD: 'uint32',          # [RFC 8156]
            Enum_Option.OPTION_F_MCLT: 'uint32',                        # [RFC 8156]
            Enum_Option.OPTION_F_PARTNER_LIFETIME: 'uint32',            # [RFC 8156]
            Enum_Option.OPTION_F_PARTNER_LIFETIME_SENT: 'uint32',       # [RFC 8156]
            Enum_Option.OPTION_F_PARTNER_DOWN_TIME: 'uint32',           # [RFC 8156]
            Enum_Option.OPTION_F_PARTNER_RAW_CLT_TIME: 'uint32',        # [RFC 8156]
            Enum_Option.OPTION_F_PROTOCOL_VERSION: 'protocol_version',  # [RFC 8156]
            Enum_Option.OPTION_F_KEEPALIVE_TIME: 'uint32',              # [RFC 8156]
            Enum_Option.OPTION_F_RECONFIGURE_DATA: 'reconfigure_data',  # [RFC 8156]
            Enum_Option.OPTION_F_RELATIONSHIP_NAME: 'relationship_name',  # [RFC 8156]
            Enum_Option.OPTION_F_SERVER_FLAGS: 'server_flags',          # [RFC 8156]
            Enum_Option.OPTION_F_SERVER_STATE: 'server_state',          # [RFC 8156]
            Enum_Option.OPTION_F_START_TIME_OF_STATE: 'uint32',         # [RFC 8156]
            Enum_Option.OPTION_F_STATE_EXPIRATION_TIME: 'uint32',       # [RFC 8156]
            Enum_Option.OPTION_RELAY_PORT: 'uint16',                    # [RFC 8357]
            Enum_Option.OPTION_V6_SZTP_REDIRECT: 'sztp_redirect',       # [RFC 8572]
            Enum_Option.OPTION_S46_BIND_IPV6_PREFIX: 's46_prefix',      # [RFC 8539]
            Enum_Option.OPTION_IA_LL: 'ia_ll',                          # [RFC 8947]
            Enum_Option.OPTION_LLADDR: 'lladdr',                        # [RFC 8947]
            Enum_Option.OPTION_SLAP_QUAD: 'slap_quad',                  # [RFC 8948]
            Enum_Option.OPTION_V6_DOTS_RI: 'domains',                   # [RFC 8973]
            Enum_Option.OPTION_V6_DOTS_ADDRESS: 'addresses',            # [RFC 8973]
            Enum_Option.OPTION_IPv6_Address_ANDSF: 'addresses',         # [RFC 6153]
            Enum_Option.OPTION_V6_DNR: 'dnr',                           # [RFC 9463]
            Enum_Option.OPTION_REGISTERED_DOMAIN: 'domain',             # [RFC 9527]
            Enum_Option.OPTION_FORWARD_DIST_MANAGER: 'dist_manager',    # [RFC 9527]
            Enum_Option.OPTION_REVERSE_DIST_MANAGER: 'dist_manager',    # [RFC 9527]
            Enum_Option.OPTION_ADDR_REG_ENABLE: 'empty',                # [RFC 9686]
            Enum_Option.OPTION_IA_SRV6_LOCATOR: 'ia_srv6_locator',      # [RFC 10038]
            Enum_Option.OPTION_IALOCATOR: 'ialocator',                  # [RFC 10038]
        },
    )  # type: DefaultDict[Enum_Option | int, str | tuple[OptionParser, OptionConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Dynamic Host Configuration Protocol for IPv6"]':
        """Name of current protocol."""
        return 'Dynamic Host Configuration Protocol for IPv6'

    @property
    def alias(self) -> 'Literal["DHCPv6"]':
        """Acronym of current protocol."""
        return 'DHCPv6'

    #: NOTE: Its own, not the base's: ports 546 and 547 tell a consumer the message is DHCPv6's, as 67
    #: and 68 cannot tell BOOTP's from DHCPv4's.
    @property
    def info_name(self) -> 'Literal["dhcpv6"]':  # type: ignore[override]
        """Key name of the :attr:`~pcapkit.protocols.protocol.Protocol.info` dict."""
        return 'dhcpv6'

    @property
    def length(self) -> 'int':
        """Length of the message, its header and its options."""
        return self._length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["DHCPv6"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's own name, as
            :rfc:`9915` gives it.

        """
        return ('DHCPv6',)

    @classmethod
    def register_option(cls, code: 'Enum_Option', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register an option parser.

        Args:
            code: Option code.
            meth: Name of the ``_read_opt_${name}`` and ``_make_opt_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__option__`.

        Raises:
            RegistryError: If ``meth`` names a DHCPv4 option parser, one this
                class inherits from
                :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        """
        if isinstance(meth, str):
            # NOTE: DHCPv6 inherits the DHCPv4 option parsers of the DHCP family's base, and reads none (#3624).
            inherited = getattr(DHCP, f'_read_opt_{meth}', None)
            if inherited is not None and getattr(cls, f'_read_opt_{meth}', None) is inherited:
                raise RegistryError('method must be a valid DHCPv6 option parser function')
        incumbent = cls.__option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'DHCPv6: [Option {code}] option already registered, overwriting', RegistryWarning)
        cls.__option__[code] = meth

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DHCPv6':  # pylint: disable=unused-argument
        """Read Dynamic Host Configuration Protocol for IPv6.

        Structure of a client/server message [:rfc:`9915#section-8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    msg-type   |               transaction-id                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                            options                            .
           .                 (variable number and length)                  .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Structure of a relay agent/server message [:rfc:`9915#section-9`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    msg-type   |   hop-count   |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
           |                         link-address                          |
           |                                                               |
           |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                               |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
           |                         peer-address                          |
           |                                                               |
           |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                               |                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               .
           .            options (variable number and length)   ....        .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Structure of a failover message [:rfc:`8156#section-5.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    msg-type   |               transaction-id                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           sent-time                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               .
           .                            options                            .
           .                           (variable)                          .
           .                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message type is Reserved or unassigned; or, on
                construction, if a value breaks a rule the Mimic Mode table
                lists.

        Warns:
            ProtocolWarning: If, under a :class:`DHCPv6Context`, the HMAC-MD5
                digest of a Reconfigure does not verify, or HMAC-MD5 is not
                available to verify it; or, on a parse or a rebuild, once for each
                value breaking a rule the Mimic Mode table lists, and on a
                construction too for each it lists as one an engine flags.

        """
        schema = self.__header__
        msg_type = self._read_dhcpv6_type(schema.msg_type)
        self._rules = []  # type: list[tuple[str, Site]]  # pylint: disable=attribute-defined-outside-init
        entries, remainder = self._split_dhcpv6_options(schema.options)
        options = self._read_dhcpv6_options(entries)

        dhcpv6 = None  # type: Optional[Data_DHCPv6]
        if msg_type in RELAY_TYPES:
            header = RELAY_LENGTH
            dhcpv6 = Data_RelayAgentMessage(
                msg_type=msg_type,
                hop_count=schema.hop_count,
                link_address=schema.link_address,
                peer_address=schema.peer_address,
                options=options,
                remainder=remainder,
            )
        elif msg_type in DHCPV4_TYPES:
            header = CLIENT_SERVER_LENGTH
            dhcpv6 = Data_DHCPv4Message(
                msg_type=msg_type,
                flags=self._read_dhcpv6_flags(msg_type, schema.flags),
                options=options,
                remainder=remainder,
            )
            if all(option.code != Enum_Option.OPTION_DHCPV4_MSG for option in options):
                self._read_dhcpv6_rule(f'{self.alias}: invalid {msg_type.name}: no DHCPv4 Message option, '
                                       'which it must carry', MIMIC_RULES.dhcpv4_msg)
        elif dhcpv6_failover(msg_type):
            header = FAILOVER_LENGTH
            dhcpv6 = Data_FailoverMessage(
                msg_type=msg_type,
                transaction_id=schema.transaction_id,
                sent_time=schema.sent_time,
                options=options,
                remainder=remainder,
            )
        else:
            header = CLIENT_SERVER_LENGTH
            dhcpv6 = Data_ClientServerMessage(
                msg_type=msg_type,
                transaction_id=schema.transaction_id,
                options=options,
                remainder=remainder,
            )
        self._length = header + len(schema.options)
        for message, site in self._rules:
            report(message, refused=None if site.key in DHCPV6_MIMIC_FLAG else True,
                   verdict=engine_verdict(site))
        self._read_dhcpv6_auth(dhcpv6, header, entries)
        return dhcpv6

    def make(self, *,
             msg_type: 'Enum_MessageType | int' = Enum_MessageType.SOLICIT,
             transaction_id: 'int' = 0,
             sent_time: 'int' = 0,
             flags: 'Mapping[str, Any] | int' = 0,
             hop_count: 'int' = 0,
             link_address: 'IPv6Address | str | bytes | int' = '::',
             peer_address: 'IPv6Address | str | bytes | int' = '::',
             options: 'Iterable[Mapping[str, Any]]' = (),
             remainder: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_DHCPv6':
        """Make (construct) packet data.

        Args:
            msg_type: Message type; its format decides which of the fields below
                are written.
            transaction_id: Transaction ID, of the client/server and failover
                formats.
            sent_time: Sent time, of the failover format.
            flags: Flags of a DHCPv4-query, as their data model or a mapping of
                its keys, or the 24 bits of either DHCPv4 message as an integer.
            hop_count: Hop count, of the relay agent/server format.
            link_address: Link address, likewise.
            peer_address: Peer address, likewise.
            options: Options, each a mapping as
                :class:`~pcapkit.protocols.application.dhcp.data.Option` holds
                it; ``data`` is raw octets or a mapping of the fields of the
                code's data model, and ``length`` is computed when not given.
            remainder: Octets after the last whole option, an option cut short.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If the message type is Reserved or unassigned, a field
                does not fit its width, an option is malformed, or
                ``remainder`` would read back as a whole option.

        """
        msg_type_ = self._make_index(msg_type, Enum_MessageType, bits=8, name='message type')
        self._read_dhcpv6_type(int(msg_type_))
        fields = {
            'msg_type': int(msg_type_),
            'options': self._make_dhcpv6_options(options) + self._make_dhcpv6_remainder(remainder),
        }  # type: dict[str, Any]
        if msg_type_ in RELAY_TYPES:
            fields['hop_count'] = self._make_uint(hop_count, bits=8, name='hop count')
            fields['link_address'] = parse_ip_address(link_address, f'{self.alias}: link address', version=6)
            fields['peer_address'] = parse_ip_address(peer_address, f'{self.alias}: peer address', version=6)
        elif msg_type_ in DHCPV4_TYPES:
            fields['flags'] = self._make_dhcpv6_flags(msg_type_, flags)
        else:
            fields['transaction_id'] = self._make_uint(transaction_id, bits=24, name='transaction ID')
            if dhcpv6_failover(msg_type_):
                fields['sent_time'] = self._make_uint(sent_time, bits=32, name='sent time')
        return Schema_DHCPv6(**fields)

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.dhcpv6_client <pcapkit.const.reg.apptype.udp.UDP.dhcpv6_client>`,
            port 546, the first of the two UDP dispatches it at
            (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.dhcpv6_client  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, a client/server message header's."""
        return CLIENT_SERVER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_DHCPv6') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        # NOTE: Hand-written rather than a table, as the keywords it gives depend on the message type (#4323).
        # NOTE: The message type names the layout, as for a parse: a short read's data model, or
        # one given as a dict, is of no layout's class.
        fields = {
            'msg_type': data['msg_type'],
            'options': data['options'],
            'remainder': data['remainder'],
        }  # type: dict[str, Any]
        if data['msg_type'] in RELAY_TYPES:
            fields.update(hop_count=data['hop_count'], link_address=data['link_address'],
                          peer_address=data['peer_address'])
        elif data['msg_type'] in DHCPV4_TYPES:
            fields['flags'] = data['flags']
        else:
            fields['transaction_id'] = data['transaction_id']
            if dhcpv6_failover(data['msg_type']):
                fields['sent_time'] = data['sent_time']
        return fields

    def _read_dhcpv6_type(self, code: 'int') -> 'Enum_MessageType':
        """Read a message type.

        Args:
            code: Message type, as its octet carries it.

        Returns:
            Its member.

        Raises:
            ProtocolError: If it is Reserved or unassigned, so names no format.

        """
        msg_type = Enum_MessageType.get(code)
        if msg_type is Enum_MessageType.Reserved_0 or msg_type.name not in Enum_MessageType.__members__:
            raise ProtocolError(f'{self.alias}: invalid message type: {code}, which names no format')
        return msg_type

    @staticmethod
    def _split_dhcpv6_options(data: 'bytes') -> 'tuple[tuple[RawOption, ...], bytes]':
        """Split options into their codes and data (:rfc:`9915#section-21.1`).

        Args:
            data: The options' octets.

        Returns:
            Each whole option, and the octets from the first one ``data`` ends
            inside.

        """
        entries = []  # type: list[RawOption]
        pos = 0
        while len(data) - pos >= OPTION_HEADER_LENGTH:
            code = int.from_bytes(data[pos:pos + 2], 'big')
            size = int.from_bytes(data[pos + 2:pos + 4], 'big')
            end = pos + OPTION_HEADER_LENGTH + size
            if end > len(data):
                break
            entries.append((code, data[pos + OPTION_HEADER_LENGTH:end], pos))
            pos = end
        return tuple(entries), data[pos:]

    def _read_dhcpv6_options(self, entries: 'Iterable[RawOption]') -> 'tuple[Data_Option, ...]':
        """Read options.

        Args:
            entries: Options as :meth:`_split_dhcpv6_options` reads them.

        Returns:
            The options, each decoded by :meth:`_read_dhcpv6_data`.

        """
        options = []  # type: list[Data_Option]
        for number, data, _ in entries:
            code = Enum_Option.get(number)
            options.append(Data_Option(code=code, length=len(data), data=self._read_dhcpv6_data(code, data)))
        return tuple(options)

    def _make_dhcpv6_options(self, options: 'Iterable[Mapping[str, Any]]') -> 'bytes':
        """Make options.

        Args:
            options: Each option's ``code``, ``length`` and ``data``, as
                :class:`~pcapkit.protocols.application.dhcp.data.Option` holds
                them.

        Returns:
            The options' octets.

        Raises:
            ProtocolError: If an option is malformed, or its ``length`` is not that
                of its data.
            UnexpectedKeyword: If an option, or the fields of its data, hold a
                key its builder never reads (:issue:`3572`, :issue:`3635`).

        """
        out = bytearray()
        for option in options:
            if not isinstance(option, collections.abc.Mapping) or 'code' not in option:
                raise ProtocolError(f'{self.alias}: invalid option: {option!r}')
            code = self._make_index(option['code'], Enum_Option, bits=16, name='option code')
            with self._read_fields(option, self._make_dhcpv6_options, name=f'[Option {code}]') as entry:
                value, length = entry.get('data', b''), entry.get('length')
            if isinstance(value, (bytes, bytearray)):
                body = bytes(value)
            elif isinstance(value, collections.abc.Mapping):
                meth = self._lookup_registry(self.__option__, code)
                if isinstance(meth, str):
                    maker = cast('OptionConstructor', getattr(self, f'_make_opt_{meth}', self._make_opt_unknown))
                else:
                    maker = meth[1]
                with self._read_fields(value, maker, name=f'[Option {code}]') as fields:
                    body = maker(code, fields)
            else:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid data: {value!r}')
            if length is not None and length != len(body):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid length: {length}, where the '
                                    f'data is {len(body)} octets')
            out += self._make_pack(int(code), size=2)
            out += self._make_pack(self._make_uint(len(body), bits=16, name='option length'), size=2)
            out += body
        return bytes(out)

    def _read_dhcpv6_flags(self, msg_type: 'Enum_MessageType', flags: 'int') -> 'Union[Data_QueryFlags, int]':
        """Read the flags of a DHCPv4 message (:rfc:`7341#section-6`).

        Args:
            msg_type: Message type.
            flags: The flags' 24 bits.

        Returns:
            A DHCPv4-query's flags, or a DHCPv4-response's bits, which
            :rfc:`7341#section-6.4` defines none of. A bit set but the
            DHCPv4-query's Unicast flag breaks a rule, as the Mimic Mode table
            lists.

        """
        if msg_type == Enum_MessageType.DHCPV4_QUERY:
            if flags & ~UNICAST_FLAG:
                self._read_dhcpv6_rule(f'{self.alias}: invalid flags: {flags:#08x}, MBZ bits set', MIMIC_RULES.query_flags)
            return Data_QueryFlags(unicast=bool(flags & UNICAST_FLAG), mbz=flags & ~UNICAST_FLAG)
        if flags:
            self._read_dhcpv6_rule(f'{self.alias}: invalid flags: {flags:#08x}, which must be zero',
                                   MIMIC_RULES.response_flags)
        return flags

    def _make_dhcpv6_flags(self, msg_type: 'Enum_MessageType', flags: 'Any') -> 'int':
        """Make the flags of a DHCPv4 message.

        Args:
            msg_type: Message type.
            flags: A DHCPv4-query's flags, as their data model or a mapping of
                its keys, or the 24 bits as an integer.

        Returns:
            The flags' 24 bits.

        Raises:
            ProtocolError: If ``flags`` is a mapping for a DHCPv4-response, or
                does not fit.
            UnexpectedKeyword: If ``flags`` is a mapping naming a key
                :class:`~pcapkit.protocols.application.dhcpv6.data.QueryFlags`
                lacks (:issue:`3648`).

        """
        if isinstance(flags, collections.abc.Mapping):
            if msg_type != Enum_MessageType.DHCPV4_QUERY:
                raise ProtocolError(f'{self.alias}: invalid flags: a {msg_type.name} defines none')
            with self._read_fields(flags, self._make_dhcpv6_flags, name='flags', model=Data_QueryFlags) as given:
                mbz = self._make_uint(given.get('mbz', 0), bits=23, name='flags MBZ bits')
                return mbz | (UNICAST_FLAG if given.get('unicast', False) else 0)
        return self._make_uint(flags, bits=24, name='flags')

    def _read_dhcpv6_rule(self, message: 'str', site: 'Site') -> 'None':
        """Record a value breaking a rule, which :meth:`read` reports once the
        message is read.

        A rule broken inside an option is reported only where the option is kept
        decoded, so that one keeping its octets warns of none, and a refusal on
        construction is not taken for the option's own (:issue:`2973`). A value
        its specification allows that an engine flags is recorded the same way,
        and reported only under that engine.

        Args:
            message: What is wrong, led by the protocol's alias.
            site: The rule broken, as
                :data:`~pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_ACCEPT`
                keys it, or the value flagged, as
                :data:`~pcapkit.protocols.application.dhcpv6.mimic.DHCPV6_MIMIC_FLAG`
                does.

        """
        self._rules.append((message, site))

    def _read_dhcpv6_auth(self, dhcpv6: 'Data_DHCPv6', header: 'int', entries: 'tuple[RawOption, ...]') -> 'None':
        """Act on the message's Authentication option under a :class:`DHCPv6Context`.

        Args:
            dhcpv6: Data model of the message, to record the outcome in.
            header: Length of the message's header.
            entries: Its options, as :meth:`_split_dhcpv6_options` reads them.

        """
        context = self._get_context(DHCPv6Context)
        if context is None:
            return
        found = [(option, offset) for option, (_, _, offset) in zip(dhcpv6['options'], entries)
                 if option.code == Enum_Option.OPTION_AUTH]
        if not found:
            return
        option, offset = found[0]
        auth = option.data
        if not isinstance(auth, Data_Authentication) or not isinstance(auth.info, Data_ReconfigureKey):
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.UNSUPPORTED,
                                     f'{self.alias}: the authentication option is not of the reconfiguration '
                                     'key authentication protocol')
            return
        idents = {}  # type: dict[int, bytes]
        for code, data, _ in entries:
            idents.setdefault(code, data)
        server, client = idents.get(Enum_Option.OPTION_SERVERID), idents.get(Enum_Option.OPTION_CLIENTID)
        msg_type = dhcpv6['msg_type']
        if auth.info.type == RKAP_KEY and msg_type == Enum_MessageType.REPLY:
            if None in (server, client):
                self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.UNSUPPORTED,
                                         f'{self.alias}: no Server and Client Identifier to record the '
                                         'reconfigure key for')
                return
            context.register(cast('bytes', server), cast('bytes', client), auth.info.value)
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.KEY_RECORDED, None)
            return
        if auth.info.type != RKAP_HMAC_MD5 or msg_type != Enum_MessageType.RECONFIGURE:
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.UNSUPPORTED,
                                     f'{self.alias}: type {auth.info.type} of the reconfigure key '
                                     f'authentication is not acted on in a {msg_type.name} message')
            return
        key = None if None in (server, client) else context.key(cast('bytes', server), cast('bytes', client))
        if key is None:
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.NO_KEY,
                                     f'{self.alias}: no reconfigure key for the server and client')
            return
        # NOTE: The digest is over the whole message with its own field zeroed (RFC 9915, section 20.4.2),
        # which follows the option header and the protocol, algorithm, RDM, replay detection and Type octets.
        start = header + offset + OPTION_HEADER_LENGTH + 12
        message = bytearray(self._data[:self._length])
        message[start:start + len(auth.info.value)] = bytes(len(auth.info.value))
        try:
            digest = hmac.new(key, bytes(message), 'md5').digest()
        except ValueError:
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.UNSUPPORTED,
                                     f'{self.alias}: HMAC-MD5 is not available to verify the reconfigure key '
                                     'authentication', warns=True)
            return
        if hmac.compare_digest(digest, auth.info.value):
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.VERIFIED, None)
        else:
            self._record_dhcpv6_auth(dhcpv6, DHCPv6AuthStatus.AUTH_FAILED,
                                     f'{self.alias}: the HMAC-MD5 digest of the Reconfigure does not verify',
                                     warns=True)

    def _make_dhcpv6_remainder(self, remainder: 'bytes') -> 'bytes':
        """Make the octets after the last whole option.

        Args:
            remainder: The octets.

        Returns:
            ``remainder`` itself.

        Raises:
            ProtocolError: If it is no octets, or it holds a whole option, which
                would read back as one.

        """
        if not isinstance(remainder, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid remainder: {remainder!r}')
        entries, _ = self._split_dhcpv6_options(bytes(remainder))
        if entries:
            raise ProtocolError(f'{self.alias}: invalid remainder: it holds a whole option')
        return bytes(remainder)

    def _read_opt_unknown(self, code: 'Enum_Option', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read an option with no decoder registered: its raw octets.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_opt_duid(self, code: 'Enum_Option', data: 'bytes') -> 'Data_OptionData':
        """Read an option carrying a DUID (:rfc:`9915#section-11`): the Client and
        Server Identifier options and the Relay-ID option (:rfc:`5460#section-5.4.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, by the DUID's type.

        Raises:
            ProtocolError: If ``data`` is shorter than its type's layout, or a
                DUID-UUID is not 16 octets after its type.

        """
        self._read_dhcpv6_size(code, data, 2)
        kind = Enum_DUIDType.get(int.from_bytes(data[:2], 'big'))
        body = data[2:]
        if kind == Enum_DUIDType.DUID_LLT:
            self._read_dhcpv6_size(code, body, 6)
            hardware = Enum_Hardware.get(int.from_bytes(body[:2], 'big'))
            return Data_DUID_LLT(type=kind, hardware=hardware, time=int.from_bytes(body[2:6], 'big'),
                                 address=self._read_dhcpv6_hwaddr(hardware, body[6:]))
        if kind == Enum_DUIDType.DUID_EN:
            self._read_dhcpv6_size(code, body, 4)
            return Data_DUID_EN(type=kind, enterprise=int.from_bytes(body[:4], 'big'), identifier=body[4:])
        if kind == Enum_DUIDType.DUID_LL:
            self._read_dhcpv6_size(code, body, 2)
            hardware = Enum_Hardware.get(int.from_bytes(body[:2], 'big'))
            return Data_DUID_LL(type=kind, hardware=hardware, address=self._read_dhcpv6_hwaddr(hardware, body[2:]))
        if kind == Enum_DUIDType.DUID_UUID:
            self._read_dhcpv6_size(code, body, 16, exact=True)
            return Data_DUID_UUID(type=kind, uuid=uuid.UUID(bytes=body))
        return Data_DUID(type=kind, identifier=body)

    def _read_opt_ia_na(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IANA':
        """Read the Identity Association for Non-temporary Addresses option
        (:rfc:`9915#section-21.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 12 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 12)
        iaid, t1, t2 = self._read_uints(data[:12], size=4, what=f'[Option {code}] field')
        return Data_IANA(iaid=iaid, t1=t1, t2=t2, options=self._read_dhcpv6_nested(code, data[12:]))

    def _read_opt_ia_ta(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IATA':
        """Read the Identity Association for Temporary Addresses option
        (:rfc:`8415#section-21.5`), which :rfc:`9915#section-21.5` obsoletes.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 4 octets, or its options are
                malformed.

        """
        self._read_dhcpv6_size(code, data, 4)
        return Data_IATA(iaid=int.from_bytes(data[:4], 'big'), options=self._read_dhcpv6_nested(code, data[4:]))

    def _read_opt_iaaddr(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IAAddress':
        """Read the IA Address option (:rfc:`9915#section-21.6`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 24 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 24)
        preferred, valid = self._read_uints(data[16:24], size=4, what=f'[Option {code}] lifetime')
        return Data_IAAddress(address=ipaddress.IPv6Address(data[:16]), preferred_lifetime=preferred,
                              valid_lifetime=valid, options=self._read_dhcpv6_nested(code, data[24:]))

    def _read_opt_codes(self, code: 'Enum_Option', data: 'bytes') -> 'Data_OptionCodes':
        """Read an option carrying option codes, two octets each: the Option Request
        option (:rfc:`9915#section-21.7`), the Echo Request option
        (:rfc:`4994#section-4`) and the S46 Priority option (:rfc:`8026#section-1.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An S46 Priority option carrying no option code breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not a multiple of two octets.

        """
        codes = tuple(Enum_Option.get(value) for value in self._read_uints(
            data, size=2, what=f'[Option {code}] option code'))
        if not codes and code == Enum_Option.OPTION_S46_PRIORITY:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid option codes: none', MIMIC_RULES.s46_priority)
        return Data_OptionCodes(codes=codes)

    def _read_opt_uint8(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Number':
        """Read an option carrying an unsigned integer of one octet, such as the
        Preference option (:rfc:`9915#section-21.8`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        return self._read_dhcpv6_uint(code, data, size=1)

    def _read_opt_uint16(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Number':
        """Read an option carrying an unsigned integer of two octets, such as the
        Elapsed Time option (:rfc:`9915#section-21.9`), in hundredths of a second.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not two octets.

        """
        return self._read_dhcpv6_uint(code, data, size=2)

    def _read_opt_relay_msg(self, code: 'Enum_Option', data: 'bytes') -> 'Data_RelayedMessage':
        """Read the Relay Message option (:rfc:`9915#section-21.10`).

        The message is read as one more layer of the frame, under the same
        context.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the message is refused, or it is nested deeper than
                :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` allows.

        """
        return Data_RelayedMessage(message=self._read_dhcpv6_message(code, data))

    def _read_opt_auth(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Authentication':
        """Read the Authentication option (:rfc:`9915#section-21.11`).

        Its authentication information is decoded for the Reconfiguration Key
        Authentication Protocol, of the algorithm and RDM that protocol sets
        (:rfc:`9915#section-20.4.1`), where it is that protocol's 17 octets.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 11 octets.

        """
        self._read_dhcpv6_size(code, data, 11)
        protocol = Enum_AuthProtocol.get(data[0])
        octets = data[11:]
        info = octets  # type: Union[Data_ReconfigureKey, bytes]
        if (protocol == Enum_AuthProtocol.Reconfigure_Key and data[1] == RKAP_ALGORITHM and data[2] == RKAP_RDM
                and len(octets) == RKAP_INFO_LENGTH):
            info = Data_ReconfigureKey(type=octets[0], value=octets[1:])
        return Data_Authentication(protocol=protocol, algorithm=data[1], rdm=data[2],
                                   replay=int.from_bytes(data[3:11], 'big'), info=info)

    def _read_opt_address(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Address':  # type: ignore[override]
        """Read an option carrying one IPv6 address, the Server Unicast option
        (:rfc:`8415#section-21.12`), which :rfc:`9915#section-21.12` obsoletes, and
        the Link Address option (:rfc:`6977#section-5`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not 16 octets.

        """
        self._read_dhcpv6_size(code, data, 16, exact=True)
        return Data_Address(address=ipaddress.IPv6Address(data))

    def _read_opt_status_code(self, code: 'Enum_Option', data: 'bytes') -> 'Data_StatusCode':
        """Read the Status Code option (:rfc:`9915#section-21.13`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A status message that is not UTF-8 is kept as its octets, and breaks a
        rule.

        Raises:
            ProtocolError: If ``data`` is shorter than two octets.

        """
        self._read_dhcpv6_size(code, data, 2)
        message = data[2:]  # type: Union[str, bytes]
        try:
            message = data[2:].decode('utf-8')
        except UnicodeDecodeError:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid status message: {data[2:]!r}, '
                                   'not UTF-8', MIMIC_RULES.status_message)
        return Data_StatusCode(status=Enum_StatusCode.get(int.from_bytes(data[:2], 'big')), message=message)

    def _read_opt_empty(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Empty':
        """Read an option carrying no data, the Rapid Commit option
        (:rfc:`9915#section-21.14`), the Reconfigure Accept option
        (:rfc:`9915#section-21.20`) and the Address Registration option
        (:rfc:`9686#section-4.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, whose ``excess`` keeps any octets ``data`` holds,
            which break a rule.

        """
        empty = Data_Empty()
        if data:
            if code == Enum_Option.OPTION_RAPID_COMMIT:
                site = MIMIC_RULES.rapid_commit
            elif code == Enum_Option.OPTION_RECONF_ACCEPT:
                site = MIMIC_RULES.reconf_accept
            else:
                site = MIMIC_RULES.addr_reg_enable
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid length: {len(data)}, where it '
                                   'carries no data', site)
            empty.__update__([('excess', data)])
        return empty

    def _read_opt_user_class(self, code: 'Enum_Option', data: 'bytes') -> 'Data_UserClass':
        """Read the User Class option (:rfc:`9915#section-21.15`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        No instance breaks a rule.

        Raises:
            ProtocolError: If an instance runs past ``data``.

        """
        classes = self._read_dhcpv6_vectors(code, data)
        if not classes:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid classes: none', MIMIC_RULES.user_class)
        return Data_UserClass(classes=classes)

    def _read_opt_vendor_class(self, code: 'Enum_Option',  # type: ignore[override]
                               data: 'bytes') -> 'Data_VendorClass':
        """Read the Vendor Class option (:rfc:`9915#section-21.16`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than four octets, or an instance
                runs past it.

        """
        self._read_dhcpv6_size(code, data, 4)
        return Data_VendorClass(enterprise=int.from_bytes(data[:4], 'big'),
                                classes=self._read_dhcpv6_vectors(code, data[4:]))

    def _read_opt_vendor_opts(self, code: 'Enum_Option', data: 'bytes') -> 'Data_VendorOptions':
        """Read the Vendor-specific Information option (:rfc:`9915#section-21.17`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than four octets, or an option
                of the vendor's runs past it.

        """
        self._read_dhcpv6_size(code, data, 4)
        entries, remainder = self._split_dhcpv6_options(data[4:])
        if remainder:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid vendor option: {remainder!r}')
        return Data_VendorOptions(enterprise=int.from_bytes(data[:4], 'big'),
                                  options=tuple(Data_VendorOption(code=number, data=body)
                                                for number, body, _ in entries))

    def _read_opt_identifier(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Identifier':
        """Read an option carrying an opaque identifier, the Interface-Id option
        (:rfc:`9915#section-21.18`) and the Relay Agent Subscriber-ID option
        (:rfc:`4580#section-2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An empty Subscriber-ID breaks a rule, its minimum length one octet; an
        Interface-Id is of any length.

        """
        if not data and code == Enum_Option.OPTION_SUBSCRIBER_ID:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid length: 0, under its minimum of 1',
                                   MIMIC_RULES.subscriber_id)
        elif not data and code == Enum_Option.OPTION_INTERFACE_ID:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] empty interface-id', MIMIC_RULES.interface_id)
        return Data_Identifier(identifier=data)

    def _read_opt_msg_type(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ReconfigureMessage':
        """Read the Reconfigure Message option (:rfc:`9915#section-21.19`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A message type but Renew, Rebind and Information-request breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        self._read_dhcpv6_size(code, data, 1, exact=True)
        msg_type = Enum_MessageType.get(data[0])
        if msg_type not in RECONFIGURE_TYPES:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid message type: {data[0]}, not '
                                   'Renew, Rebind or Information-request', MIMIC_RULES.reconf_msg)
        return Data_ReconfigureMessage(msg_type=msg_type)

    def _read_opt_domains(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DomainList':
        """Read an option carrying a list of domain names, uncompressed
        (:rfc:`9915#section-10`), such as the Domain Search List option
        (:rfc:`3646#section-4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If a name is malformed or compressed.

        """
        names = []  # type: list[str]
        pos = 0
        while pos < len(data):
            labels, _, _, pos = read_name(data, pos, compression=False, alias=f'{self.alias}: [Option {code}]')
            names.append(name_to_text(labels))
        return Data_DomainList(names=tuple(names))

    def _read_opt_addresses(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Addresses':  # type: ignore[override]
        """Read an option carrying a list of IPv6 addresses, such as the DNS
        Recursive Name Server option (:rfc:`3646#section-3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not a multiple of 16 octets.

        """
        self._check_dhcpv6_length(code, data, (range(0, 0x10000, 16),))
        return Data_Addresses(addresses=tuple(ipaddress.IPv6Address(data[index:index + 16])
                                              for index in range(0, len(data), 16)))

    def _read_opt_ia_pd(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IAPD':
        """Read the Identity Association for Prefix Delegation option
        (:rfc:`9915#section-21.21`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 12 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 12)
        iaid, t1, t2 = self._read_uints(data[:12], size=4, what=f'[Option {code}] field')
        return Data_IAPD(iaid=iaid, t1=t1, t2=t2, options=self._read_dhcpv6_nested(code, data[12:]))

    def _read_opt_iaprefix(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IAPrefix':
        """Read the IA Prefix option (:rfc:`9915#section-21.22`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A prefix length over 128 bits breaks a rule.

        Raises:
            ProtocolError: If ``data`` is shorter than 25 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 25)
        preferred, valid = self._read_uints(data[:8], size=4, what=f'[Option {code}] lifetime')
        if data[8] > 128:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid prefix length: {data[8]}, over 128',
                                   MIMIC_RULES.prefix_length)
        return Data_IAPrefix(preferred_lifetime=preferred, valid_lifetime=valid, prefix_length=data[8],
                             prefix=ipaddress.IPv6Address(data[9:25]),
                             options=self._read_dhcpv6_nested(code, data[25:]))

    def _read_opt_domain(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DomainName':
        """Read an option carrying one domain name, uncompressed
        (:rfc:`9915#section-10`), such as the AFTR-Name option
        (:rfc:`6334#section-3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the name is malformed or compressed, or does not
                fill ``data``.

        """
        labels, _, _, end = read_name(data, 0, compression=False, alias=f'{self.alias}: [Option {code}]')
        if end != len(data):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid name: octets after the root label')
        return Data_DomainName(name=name_to_text(labels))

    def _read_opt_uint32(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Number':
        """Read an option carrying an unsigned integer of four octets, such as the
        Information Refresh Time option (:rfc:`9915#section-21.23`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not four octets.

        """
        return self._read_dhcpv6_uint(code, data, size=4)

    def _read_opt_geoconf_civic(self, code: 'Enum_Option', data: 'bytes') -> 'Data_GeoconfCivic':
        """Read the OPTION_GEOCONF_CIVIC option (:rfc:`4776#section-3.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, its country code kept as its octets where they
            are not ASCII, and a civic address value where they are not UTF-8.

        A country code that is not two capital ASCII letters breaks a rule
        (:rfc:`4776#section-3.1`), as does a civic address value that is not
        UTF-8 (:rfc:`4776#section-3.4`).

        Raises:
            ProtocolError: If ``data`` is shorter than three octets, or a civic
                address element runs past it.

        """
        self._read_dhcpv6_size(code, data, 3)
        country = data[1:3]
        if not (country.isalpha() and country.isupper()):
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid country code: {country!r}, not two '
                                   'capital ASCII letters', MIMIC_RULES.civic_country)
        elements = []  # type: list[Data_CivicAddressElement]
        pos = 3
        while pos < len(data):
            value, end = self._read_vector(data, pos + 1, size=1, what=f'[Option {code}] civic address value')
            elements.append(Data_CivicAddressElement(
                ca_type=data[pos], ca_value=self._read_dhcpv6_string(code, value, encoding='UTF-8',
                                                                     name='civic address value', site=MIMIC_RULES.civic_value)))
            pos = end
        return Data_GeoconfCivic(what=data[0], country_code=country.decode('ascii') if country.isascii() else country,
                                 elements=tuple(elements))

    def _read_opt_remote_id(self, code: 'Enum_Option', data: 'bytes') -> 'Data_RemoteID':
        """Read the Relay Agent Remote-ID option (:rfc:`4649#section-3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than four octets.

        """
        self._read_dhcpv6_size(code, data, 4)
        return Data_RemoteID(enterprise=int.from_bytes(data[:4], 'big'), identifier=data[4:])

    def _read_opt_client_fqdn(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ClientFQDN':  # type: ignore[override]
        """Read the Client FQDN option (:rfc:`4704#section-4`).

        The domain name is uncompressed, and may be partial, without the root
        label, or empty (:rfc:`4704#section-4.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An MBZ bit set, and the N bit set with the S bit, each break a rule
        (:rfc:`4704#section-4.1`).

        Raises:
            ProtocolError: If ``data`` is empty, or the domain name is malformed.

        """
        self._read_dhcpv6_size(code, data, 1)
        flags = data[0]
        if flags >> 3:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid flags: {flags:#04x}, MBZ bits set',
                                   MIMIC_RULES.fqdn_mbz)
        if flags & 0x04 and flags & 0x01:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid flags: {flags:#04x}, N set with S',
                                   MIMIC_RULES.fqdn_no_update)
        return Data_ClientFQDN(
            flags=Data_FQDNFlags(n=bool(flags & 0x04), o=bool(flags & 0x02), s=bool(flags & 0x01), mbz=flags >> 3),
            name=self._read_dhcpv6_fqdn(code, data[1:]),
        )

    def _read_opt_text(self, code: 'Enum_Option',  # type: ignore[override]  # pylint: disable=unused-argument
                       data: 'bytes') -> 'Data_Text':
        """Read an option carrying text of no encoding its specification names,
        the New POSIX Timezone and New TZDB Timezone options
        (:rfc:`4833#section-3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, the text kept as its octets where they are not
            ASCII.

        """
        try:
            return Data_Text(text=data.decode('ascii'))
        except UnicodeDecodeError:
            return Data_Text(text=data)

    def _read_opt_lq_query(self, code: 'Enum_Option', data: 'bytes') -> 'Data_LeasequeryQuery':
        """Read the OPTION_LQ_QUERY option (:rfc:`5007#section-4.1.2.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 17 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, LQ_QUERY_LENGTH)
        return Data_LeasequeryQuery(query_type=Enum_QueryType.get(data[0]),
                                    link_address=ipaddress.IPv6Address(data[1:LQ_QUERY_LENGTH]),
                                    options=self._read_dhcpv6_nested(code, data[LQ_QUERY_LENGTH:]))

    def _read_opt_client_data(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ClientData':
        """Read the OPTION_CLIENT_DATA option (:rfc:`5007#section-4.1.2.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If its options are malformed.

        """
        return Data_ClientData(options=self._read_dhcpv6_nested(code, data))

    def _read_opt_lq_relay_data(self, code: 'Enum_Option', data: 'bytes') -> 'Data_LeasequeryRelayData':
        """Read the OPTION_LQ_RELAY_DATA option (:rfc:`5007#section-4.1.2.4`).

        The message is read as the Relay Message option's is.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 16 octets, or the message
                is refused or nested too deep.

        """
        self._read_dhcpv6_size(code, data, 16)
        return Data_LeasequeryRelayData(peer_address=ipaddress.IPv6Address(data[:16]),
                                        message=self._read_dhcpv6_message(code, data[16:]))

    def _read_opt_mip6_info(self, code: 'Enum_Option', data: 'bytes') -> 'Data_HomeNetworkInformation':
        """Read an option carrying the options of a home network, the Visited,
        Identified and Unrestricted Home Network Information options
        (:rfc:`6610#section-3.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If its options are malformed.

        """
        return Data_HomeNetworkInformation(options=self._read_dhcpv6_nested(code, data))

    def _read_opt_mos_addresses(self, code: 'Enum_Option', data: 'bytes') -> 'Data_MoSAddresses':
        """Read the MoS IPv6 Address option (:rfc:`5678#section-4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If a sub-option runs past ``data``, or its addresses
                are not a multiple of 16 octets.

        """
        suboptions = []  # type: list[Data_MoSAddressSuboption]
        for number, body in self._read_dhcpv6_suboptions(code, data):
            suboptions.append(Data_MoSAddressSuboption(code=number,
                                                       addresses=self._read_opt_addresses(code, body).addresses))
        return Data_MoSAddresses(suboptions=tuple(suboptions))

    def _read_opt_mos_domains(self, code: 'Enum_Option', data: 'bytes') -> 'Data_MoSDomains':
        """Read the MoS Domain Name List option (:rfc:`5678#section-5`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If a sub-option runs past ``data``, or a name is
                malformed or compressed.

        """
        suboptions = []  # type: list[Data_MoSDomainSuboption]
        for number, body in self._read_dhcpv6_suboptions(code, data):
            suboptions.append(Data_MoSDomainSuboption(code=number, names=self._read_opt_domains(code, body).names))
        return Data_MoSDomains(suboptions=tuple(suboptions))

    def _read_opt_ntp_server(self, code: 'Enum_Option', data: 'bytes') -> 'Data_NTPServer':
        """Read the NTP Server option (:rfc:`5908#section-4`).

        Each suboption keeps its octets where its decoder cannot read them, and a
        suboption code with no decoder keeps them too. Other than one time source
        suboption breaks a rule.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If a suboption runs past ``data``.

        """
        entries, remainder = self._split_dhcpv6_options(data)
        if remainder:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid suboptions: {remainder!r} ends them')
        suboptions = []  # type: list[Data_NTPServerSuboption]
        for number, body, _ in entries:
            kind = Enum_NTPSuboption.get(number)
            suboptions.append(Data_NTPServerSuboption(code=kind, length=len(body),
                                                      data=self._read_dhcpv6_ntp_suboption(code, kind, body)))
        sources = sum(1 for suboption in suboptions if suboption.code in TIME_SOURCES)
        if sources != 1:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid suboptions: {sources} time sources, '
                                   'not one', MIMIC_RULES.ntp_server_none if not sources else MIMIC_RULES.ntp_server_many)
        return Data_NTPServer(suboptions=tuple(suboptions))

    def _read_opt_url(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Text':
        """Read an option carrying a URL, the Boot File URL option
        (:rfc:`5970#section-3.1`) and the Captive Portal option
        (:rfc:`8910#section-2.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, the URL kept as its octets where they are not
            ASCII, which breaks a rule: a URL is a URI of :rfc:`3986#section-2`.

        """
        try:
            return Data_Text(text=data.decode('ascii'))
        except UnicodeDecodeError:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid URL: {data!r}, not ASCII', MIMIC_RULES.url)
        return Data_Text(text=data)

    def _read_opt_bootfile_param(self, code: 'Enum_Option', data: 'bytes') -> 'Data_BootFileParameters':
        """Read the Boot File Parameters option (:rfc:`5970#section-3.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, a parameter kept as its octets where they are not
            UTF-8, which breaks a rule.

        Raises:
            ProtocolError: If a parameter runs past ``data``.

        """
        return Data_BootFileParameters(parameters=tuple(
            self._read_dhcpv6_string(code, value, encoding='UTF-8', name='parameter', site=MIMIC_RULES.bootfile_param)
            for value in self._read_dhcpv6_vectors(code, data)))

    def _read_opt_arch_types(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ArchitectureTypes':
        """Read the Client System Architecture Type option (:rfc:`5970#section-3.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        No type breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not a multiple of two octets.

        """
        types = self._read_uints(data, size=2, what=f'[Option {code}] type')
        if not types:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid types: none', MIMIC_RULES.arch_types)
        return Data_ArchitectureTypes(types=types)

    def _read_opt_nii(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ClientNDI':
        """Read the Client Network Interface Identifier option (:rfc:`5970#section-3.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not three octets.

        """
        self._read_dhcpv6_size(code, data, 3, exact=True)
        return Data_ClientNDI(type=data[0], major=data[1], minor=data[2])

    def _read_opt_geolocation(self, code: 'Enum_Option', data: 'bytes') -> 'Data_GeoLocation':
        """Read the GeoLoc option (:rfc:`6225#section-2.1`).

        Its latitude and longitude are fixed-point numbers of 25 fractional bits,
        and its altitude of 8 (:rfc:`6225#section-2.3`, :rfc:`6225#section-2.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A latitude past 90 degrees or a longitude past 180 breaks a rule, under a
        map datum its specification defines.

        Raises:
            ProtocolError: If ``data`` is shorter than 16 octets, is of a version
                other than 1, or is longer.

        """
        self._read_dhcpv6_size(code, data, GEOLOC_LENGTH)
        value = int.from_bytes(data[:GEOLOC_LENGTH], 'big')
        if value >> 6 & 0x03 != GEOLOC_VERSION:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid version: {value >> 6 & 0x03}')
        self._read_dhcpv6_size(code, data, GEOLOC_LENGTH, exact=True)
        geoloc = Data_GeoLocation(
            lat_unc=value >> 122, latitude=self._read_dhcpv6_fixed(value >> 88, bits=34, fraction=25),
            long_unc=value >> 82 & 0x3F, longitude=self._read_dhcpv6_fixed(value >> 48, bits=34, fraction=25),
            atype=value >> 44 & 0x0F, alt_unc=value >> 38 & 0x3F,
            altitude=self._read_dhcpv6_fixed(value >> 8, bits=30, fraction=8),
            ver=GEOLOC_VERSION, res=value >> 3 & 0x07, datum=value & 0x07,
        )
        if geoloc.datum in GEOLOC_DATUMS and (abs(geoloc.latitude) > 90 or abs(geoloc.longitude) > 180):
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid coordinates: {geoloc.latitude}, '
                                   f'{geoloc.longitude}, past 90 degrees of latitude or 180 of longitude',
                                   MIMIC_RULES.geoloc_coordinates)
        return geoloc

    def _read_opt_rsoo(self, code: 'Enum_Option', data: 'bytes') -> 'Data_RelaySuppliedOptions':
        """Read the Relay-Supplied Options option (:rfc:`6422#section-3`).

        Whether an option it carries is RSOO-enabled (:rfc:`6422#section-4`) is
        not checked, since the registry naming them is not vendored.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        No option breaks a rule.

        Raises:
            ProtocolError: If its options are malformed.

        """
        options = self._read_dhcpv6_nested(code, data)
        if not options:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid options: none', MIMIC_RULES.rsoo_options)
        return Data_RelaySuppliedOptions(options=options)

    def _read_opt_pd_exclude(self, code: 'Enum_Option', data: 'bytes') -> 'Data_PDExclude':
        """Read the Prefix Exclude option (:rfc:`6603#section-4.2`).

        Its IPv6 subnet ID is kept as its octets, since the bits it holds start
        at the prefix length of the IA Prefix option carrying it.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A prefix length of none or over 128 breaks a rule, since it is one more
        than that of the IA Prefix option at the least.

        Raises:
            ProtocolError: If ``data`` is not 2 to 17 octets.

        """
        self._check_dhcpv6_length(code, data, (range(2, 1 + 16 + 1),))
        if not 0 < data[0] <= 128:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid prefix length: {data[0]}, not 1 to 128',
                                   MIMIC_RULES.pd_exclude_len)
        return Data_PDExclude(prefix_len=data[0], subnet_id=data[1:])

    def _read_opt_vss(self, code: 'Enum_Option', data: 'bytes') -> 'Data_VirtualSubnetSelection':
        """Read the Virtual Subnet Selection option (:rfc:`6607#section-3.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, a VPN identifier of type 0 kept as its octets
            where they are not ASCII.

        A VPN identifier that is not ASCII breaks a rule, as does one ending in
        a zero octet, and VSS information for the global, default VPN
        (:rfc:`6607#section-3.5`).

        Raises:
            ProtocolError: If ``data`` is empty, or a VPN-ID is not 7 octets.

        """
        self._read_dhcpv6_size(code, data, 1)
        kind, octets = data[0], data[1:]
        info = octets  # type: Union[str, bytes]
        if kind == VSS_NVT_ASCII:
            if octets.endswith(b'\x00'):
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid VPN identifier: {octets!r}, '
                                       'null-terminated', MIMIC_RULES.vss_nul)
            info = self._read_dhcpv6_string(code, octets, encoding='ASCII', name='VPN identifier', site=MIMIC_RULES.vss_ascii)
        elif kind == VSS_VPN_ID and len(octets) != VPN_ID_LENGTH:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid VPN-ID: {octets!r}, not '
                                f'{VPN_ID_LENGTH} octets')
        elif kind == VSS_GLOBAL and octets:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid VSS information: {octets!r}, for the '
                                   'global, default VPN', MIMIC_RULES.vss_global)
        return Data_VirtualSubnetSelection(type=kind, information=info)

    def _read_opt_mip6_hnp(self, code: 'Enum_Option', data: 'bytes') -> 'Data_HomeNetworkPrefix':
        """Read the MIPv6 Home Network Prefix option (:rfc:`6610#section-3.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not a prefix length and an IPv6
                prefix of 16 octets.

        """
        self._read_dhcpv6_size(code, data, 17, exact=True)
        return Data_HomeNetworkPrefix(prefix_length=data[0], prefix=ipaddress.IPv6Address(data[1:]))

    def _read_opt_rdnss_selection(self, code: 'Enum_Option', data: 'bytes') -> 'Data_RDNSSSelection':
        """Read the RDNSS Selection option (:rfc:`6731#section-4.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A reserved bit set breaks a rule, as do the reserved preference and no
        domain or network.

        Raises:
            ProtocolError: If ``data`` is shorter than 17 octets, or a name is
                malformed or compressed.

        """
        self._read_dhcpv6_size(code, data, 17)
        reserved, prf = data[16] >> 2, data[16] & 0x03
        names = self._read_opt_domains(code, data[17:]).names
        if reserved:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid reserved bits: {reserved:#04x}, which '
                                   'must be zero', MIMIC_RULES.rdnss_reserved)
        if prf == 0b10:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid preference: 0b10, reserved', MIMIC_RULES.rdnss_prf)
        if not names:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid domains and networks: none',
                                   MIMIC_RULES.rdnss_names)
        return Data_RDNSSSelection(address=ipaddress.IPv6Address(data[:16]), reserved=reserved, prf=prf,
                                   names=names)

    def _read_opt_krb_principal(self, code: 'Enum_Option', data: 'bytes') -> 'Data_KerberosPrincipalName':
        """Read the Kerberos Principal Name option (:rfc:`6784#section-3.1`).

        Args:
            code: Option code.
            data: Option data, a DER ``PrincipalName`` (:rfc:`4120#section-5.2.2`).

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or ``data`` is not the
                DER encoding of a ``PrincipalName`` of ASCII names without an
                escape.

        """
        value = self._read_dhcpv6_kerberos(code, data, kind='PrincipalName')
        if value is None:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid PrincipalName: {data!r}, which needs the '
                                'optional "pycrate" dependency to read; pip install pypcapkit[asn1]')
        return Data_KerberosPrincipalName(name_type=value['name-type'], names=tuple(value['name-string']))

    def _read_opt_krb_realm(self, code: 'Enum_Option', data: 'bytes') -> 'Data_KerberosRealm':
        """Read the Kerberos Realm Name and Default Realm Name options
        (:rfc:`6784#section-3.2`, :rfc:`6784#section-3.3`).

        Args:
            code: Option code.
            data: Option data, a DER ``Realm`` (:rfc:`4120#section-5.2.2`).

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or ``data`` is not the
                DER encoding of an ASCII ``Realm`` without an escape.

        """
        value = self._read_dhcpv6_kerberos(code, data, kind='Realm')
        if value is None:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid Realm: {data!r}, which needs the optional '
                                '"pycrate" dependency to read; pip install pypcapkit[asn1]')
        return Data_KerberosRealm(realm=value)

    def _read_opt_krb_kdc(self, code: 'Enum_Option', data: 'bytes') -> 'Data_KerberosKDC':
        """Read the Kerberos KDC option (:rfc:`6784#section-3.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, its realm kept as its octets where |pycrate|_ is
            not installed.

        A reserved transport type breaks a rule.

        Raises:
            ProtocolError: If ``data`` is shorter than 23 octets, or with
                |pycrate|_ its realm is not the DER encoding of an ASCII
                ``Realm`` without an escape.

        """
        self._read_dhcpv6_size(code, data, KRB_KDC_LENGTH)
        transport = data[4]
        if transport in KRB_TRANSPORT_RESERVED:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid transport type: {transport}, reserved',
                                   MIMIC_RULES.krb_transport)
        octets = data[KRB_KDC_LENGTH:]
        realm = self._read_dhcpv6_kerberos(code, octets, kind='Realm')
        return Data_KerberosKDC(priority=int.from_bytes(data[:2], 'big'), weight=int.from_bytes(data[2:4], 'big'),
                                transport_type=transport, port=int.from_bytes(data[5:7], 'big'),
                                address=ipaddress.IPv6Address(data[7:KRB_KDC_LENGTH]),
                                realm=octets if realm is None else realm)

    def _read_opt_linklayer_addr(self, code: 'Enum_Option', data: 'bytes') -> 'Data_LinkLayerAddress':
        """Read the Client Link-Layer Address option (:rfc:`6939#section-4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than two octets.

        """
        self._read_dhcpv6_size(code, data, 2)
        hardware = Enum_Hardware.get(int.from_bytes(data[:2], 'big'))
        return Data_LinkLayerAddress(type=hardware, address=self._read_dhcpv6_hwaddr(hardware, data[2:]))

    def _read_opt_radius(self, code: 'Enum_Option', data: 'bytes') -> 'Data_RADIUS':
        """Read the OPTION_RADIUS option (:rfc:`7037#section-4`).

        Its attributes are laid out as :rfc:`2865#section-5` lays them out, each
        kept as its type and value. Whether one is permitted in the option is not
        checked, since the registry naming them is not vendored.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        No attribute breaks a rule.

        Raises:
            ProtocolError: If an attribute is shorter than its type and length,
                or runs past ``data``.

        """
        attributes = []  # type: list[Data_RADIUSAttribute]
        pos = 0
        while pos < len(data):
            self._read_dhcpv6_size(code, data, pos + 2)
            end = pos + data[pos + 1]
            if end < pos + 2 or end > len(data):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid attribute length: {data[pos + 1]}')
            attributes.append(Data_RADIUSAttribute(type=data[pos], value=data[pos + 2:end]))
            pos = end
        if not attributes:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid attributes: none', MIMIC_RULES.radius_attributes)
        return Data_RADIUS(attributes=tuple(attributes))

    def _read_opt_addrsel(self, code: 'Enum_Option', data: 'bytes') -> 'Data_AddressSelection':
        """Read the Address Selection option (:rfc:`7078#section-2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A reserved bit set breaks a rule.

        Raises:
            ProtocolError: If ``data`` is empty, or its options are malformed.

        """
        self._read_dhcpv6_size(code, data, 1)
        reserved = data[0] >> 2
        if reserved:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid reserved bits: {reserved:#04x}, which '
                                   'must be zero', MIMIC_RULES.addrsel_reserved)
        return Data_AddressSelection(reserved=reserved, a=bool(data[0] & 0x02), p=bool(data[0] & 0x01),
                                     options=self._read_dhcpv6_nested(code, data[1:]))

    def _read_opt_addrsel_table(self, code: 'Enum_Option', data: 'bytes') -> 'Data_AddressSelectionTable':
        """Read the Address Selection Policy Table option (:rfc:`7078#section-2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not three octets and the fewest its
                prefix length takes, or the prefix length is over 128.

        """
        self._read_dhcpv6_size(code, data, 3)
        prefix_len, prefix, end = self._read_dhcpv6_length_prefix(code, data, 2, name='prefix')
        self._read_dhcpv6_size(code, data, end, exact=True)
        return Data_AddressSelectionTable(label=data[0], precedence=data[1], prefix_len=prefix_len, prefix=prefix)

    def _read_opt_dhcpv4_msg(self, code: 'Enum_Option', data: 'bytes') -> 'Data_EncapsulatedDHCPv4':
        """Read the DHCPv4 Message option (:rfc:`7341#section-7.1`).

        The message is read as the member of
        :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP` its octets
        give, BOOTP or DHCPv4, as one more layer of the frame, under the same
        context.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the message is refused, as one shorter than the
                BOOTP header is, or it is nested deeper than
                :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` allows.

        .. versionchanged:: 1.13.0

           A message kept hands its warnings to an enclosing
           :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds,
           rather than reporting them past it (:issue:`3945`).

        """
        # NOTE: A message refused, as a short one is, leaves the option its octets, so its
        # warnings go with it (#2308, #2973); one kept hands them to this layer's hold (#3945).
        with self._enter_dhcpv6_layer(code), scoped_set(beholding, True):
            with hold_warnings(hand_on=True, discard_on_error=True):
                message = DHCP(data, len(data), context=self._exctx)  # type: ignore[abstract]
        return Data_EncapsulatedDHCPv4(message=message.info)

    def _read_opt_s46_rule(self, code: 'Enum_Option', data: 'bytes') -> 'Data_S46Rule':
        """Read the S46 Rule option (:rfc:`7598#section-4.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An EA-bits length over 48 breaks a rule, as do an IPv4 prefix length
        over 32 and a bit set in the IPv4 prefix past its length.

        Raises:
            ProtocolError: If ``data`` is shorter than its IPv6 prefix and the 8
                octets before it, its IPv6 prefix length is over 128, or its
                options are malformed.

        """
        self._read_dhcpv6_size(code, data, 8)
        flags, ea_len, prefix4_len = data[:3]
        ipv4_prefix = ipaddress.IPv4Address(data[3:7])
        prefix6_len, ipv6_prefix, end = self._read_dhcpv6_length_prefix(code, data, 7)
        if ea_len > 48:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid EA-bits length: {ea_len}, over 48',
                                   MIMIC_RULES.s46_ea_len)
        if prefix4_len > ipaddress.IPV4LENGTH:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid IPv4 prefix length: {prefix4_len}, '
                                   f'over {ipaddress.IPV4LENGTH}', MIMIC_RULES.s46_prefix4_len)
        elif int(ipv4_prefix) & ((1 << (ipaddress.IPV4LENGTH - prefix4_len)) - 1):
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid IPv4 prefix: {ipv4_prefix}, bits set '
                                   f'past its {prefix4_len} bits', MIMIC_RULES.s46_ipv4_prefix)
        return Data_S46Rule(f=bool(flags & 0x01), reserved=flags >> 1, ea_len=ea_len, prefix4_len=prefix4_len,
                            ipv4_prefix=ipv4_prefix, prefix6_len=prefix6_len, ipv6_prefix=ipv6_prefix,
                            options=self._read_dhcpv6_nested(code, data[end:]))

    def _read_opt_s46_prefix(self, code: 'Enum_Option', data: 'bytes') -> 'Data_S46Prefix':
        """Read an option carrying an IPv6 prefix of a softwire, the S46 DMR option
        (:rfc:`7598#section-4.3`) and the Softwire Source Binding Prefix Hint
        option (:rfc:`8539#section-6.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not a prefix length and the fewest
                octets that length takes, or the prefix length is over 128.

        """
        self._read_dhcpv6_size(code, data, 1)
        prefix6_len, ipv6_prefix, end = self._read_dhcpv6_length_prefix(code, data, 0)
        self._read_dhcpv6_size(code, data, end, exact=True)
        return Data_S46Prefix(prefix6_len=prefix6_len, ipv6_prefix=ipv6_prefix)

    def _read_opt_s46_v4v6bind(self, code: 'Enum_Option', data: 'bytes') -> 'Data_S46V4V6Binding':
        """Read the S46 IPv4/IPv6 Address Binding option (:rfc:`7598#section-4.4`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than its IPv6 prefix and the 5
                octets before it, its IPv6 prefix length is over 128, or its
                options are malformed.

        """
        self._read_dhcpv6_size(code, data, 5)
        prefix6_len, ipv6_prefix, end = self._read_dhcpv6_length_prefix(code, data, 4)
        return Data_S46V4V6Binding(ipv4_address=ipaddress.IPv4Address(data[:4]), prefix6_len=prefix6_len,
                                   ipv6_prefix=ipv6_prefix, options=self._read_dhcpv6_nested(code, data[end:]))

    def _read_opt_s46_portparams(self, code: 'Enum_Option', data: 'bytes') -> 'Data_S46PortParameters':
        """Read the S46 Port Parameters option (:rfc:`7598#section-4.5`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A PSID offset over 15 breaks a rule. A PSID length over the 16 bits of
        its PSID breaks none, but is flagged under an engine that flags it.

        Raises:
            ProtocolError: If ``data`` is not four octets.

        """
        self._read_dhcpv6_size(code, data, 4, exact=True)
        offset, psid_len = data[:2]
        if offset > 15:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid PSID offset: {offset}, over 15',
                                   MIMIC_RULES.s46_psid_offset)
        if psid_len > 16:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] PSID length: {psid_len}, past the 16 bits of '
                                   'its PSID', MIMIC_RULES.s46_psid_len)
        return Data_S46PortParameters(offset=offset, psid_len=psid_len, psid=int.from_bytes(data[2:], 'big'))

    def _read_opt_s46_container(self, code: 'Enum_Option', data: 'bytes') -> 'Data_S46Container':
        """Read an option grouping the options of a softwire domain, the S46 MAP-E,
        MAP-T and Lightweight 4over6 Container options (:rfc:`7598#section-5`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An option its mechanism needs that it lacks, or one it carries more
        often than its mechanism permits, breaks a rule (:rfc:`7598#section-6`).

        Raises:
            ProtocolError: If its options are malformed.

        """
        return Data_S46Container(options=self._read_dhcpv6_container(code, data, MIMIC_RULES.s46_container))

    def _read_opt_4rd(self, code: 'Enum_Option', data: 'bytes') -> 'Data_FourRD':
        """Read the OPTION_4RD option (:rfc:`7600#section-4.9`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        No OPTION_4RD_MAP_RULE option breaks a rule, as does more than one
        OPTION_4RD_NON_MAP_RULE option.

        Raises:
            ProtocolError: If its options are malformed.

        """
        return Data_FourRD(options=self._read_dhcpv6_container(code, data, MIMIC_RULES['4rd_container']))

    def _read_opt_4rd_map_rule(self, code: 'Enum_Option', data: 'bytes') -> 'Data_FourRDMapRule':
        """Read the OPTION_4RD_MAP_RULE option (:rfc:`7600#section-4.9`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not 20 octets.

        """
        self._read_dhcpv6_size(code, data, 20, exact=True)
        return Data_FourRDMapRule(prefix4_len=data[0], prefix6_len=data[1], ea_len=data[2], w=bool(data[3] & 0x80),
                                  reserved=data[3] & 0x7F, rule_ipv4_prefix=ipaddress.IPv4Address(data[4:8]),
                                  rule_ipv6_prefix=self._read_dhcpv6_prefix(data[8:], 96)[0])

    def _read_opt_4rd_non_map_rule(self, code: 'Enum_Option', data: 'bytes') -> 'Data_FourRDNonMapRule':
        """Read the OPTION_4RD_NON_MAP_RULE option (:rfc:`7600#section-4.9`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A bit set of the six its figure lays out as zero breaks a rule, as does a
        domain PMTU under 1280 octets (:rfc:`7600#section-4.2`).

        Raises:
            ProtocolError: If ``data`` is not four octets.

        """
        self._read_dhcpv6_size(code, data, 4, exact=True)
        reserved = data[0] >> 1 & 0x3F
        pmtu = int.from_bytes(data[2:], 'big')
        if reserved:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid reserved bits: {reserved:#04x}, which '
                                   'must be zero', MIMIC_RULES['4rd_reserved'])
        if pmtu < MIN_DOMAIN_PMTU:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid domain PMTU: {pmtu}, under its minimum '
                                   f'of {MIN_DOMAIN_PMTU}', MIMIC_RULES['4rd_pmtu'])
        return Data_FourRDNonMapRule(h=bool(data[0] & 0x80), reserved=reserved, t=bool(data[0] & 0x01),
                                     traffic_class=data[1], domain_pmtu=pmtu)

    def _read_opt_mpl_parameters(self, code: 'Enum_Option', data: 'bytes') -> 'Data_MPLParameters':
        """Read the MPL Parameter Configuration option (:rfc:`7774#section-2.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A ``Z`` bit set breaks a rule, as does a parameter of the value 0 or of
        the largest its octets hold where those are reserved.

        Raises:
            ProtocolError: If ``data`` is neither 16 nor 32 octets.

        """
        self._check_dhcpv6_length(code, data, ((16, 16 + 16),))
        if data[0] & 0x7F:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid Z bits: {data[0] & 0x7F:#04x}, which '
                                   'must be zero', MIMIC_RULES.mpl_reserved)
        fields = {}  # type: dict[str, int]
        pos = 1
        for key, name, size, reserved in MPL_PARAMETERS:
            fields[key] = int.from_bytes(data[pos:pos + size], 'big')
            pos += size
            if reserved and fields[key] in (0, (1 << 8 * size) - 1):
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid {name}: {fields[key]}, reserved',
                                       MIMIC_RULES.mpl_value)
        return Data_MPLParameters(p=bool(data[0] & 0x80), z=data[0] & 0x7F, **fields,
                                  domain_address=ipaddress.IPv6Address(data[16:]) if data[16:] else None)

    def _read_opt_ani_att(self, code: 'Enum_Option', data: 'bytes') -> 'Data_AccessTechnologyType':
        """Read the Access-Technology-Type option (:rfc:`7839#section-5.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A reserved octet that is not zero breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not two octets.

        """
        self._read_dhcpv6_size(code, data, 2, exact=True)
        if data[0]:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid reserved octet: {data[0]:#04x}, '
                                   'which must be zero', MIMIC_RULES.ani_att)
        return Data_AccessTechnologyType(reserved=data[0], att=data[1])

    def _read_opt_ani_name(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Text':
        """Read an option carrying a name of the access network, the
        Network-Name and Access-Point-Name options (:rfc:`7839#section-5.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, the name kept as its octets where they are not
            UTF-8, which breaks a rule.

        """
        try:
            return Data_Text(text=data.decode('utf-8'))
        except UnicodeDecodeError:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid name: {data!r}, not UTF-8', MIMIC_RULES.ani_name)
        return Data_Text(text=data)

    def _read_opt_ani_bssid(self, code: 'Enum_Option', data: 'bytes') -> 'Data_AccessPointBSSID':
        """Read the Access-Point-BSSID option (:rfc:`7839#section-5.2.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not a MAC address.

        """
        self._read_dhcpv6_size(code, data, len(self._make_mac_addr('00:00:00:00:00:00')), exact=True)
        return Data_AccessPointBSSID(bssid=self._read_mac_addr(data))

    def _read_opt_mud_url(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Text':
        """Read the MUD URL option (:rfc:`8520#section-10`).

        Its MUDstring is a URL, then, where a space follows it, reserved octets of
        any value. The URL uses the ``https`` scheme (:rfc:`8520#section-1.5`),
        compared case-insensitively (:rfc:`3986#section-3.1`). Its limit of 255
        octets is not enforced: :rfc:`8520#section-10` states it in the IPv4
        option's paragraph, where ``len`` is one octet, and again for the LLDP
        TLV, while this option's length is 16-bit.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, the MUDstring kept as its octets where they are
            not ASCII. A URL that is not ASCII breaks a rule, as for
            :meth:`_read_opt_url`, as does one of another scheme.

        """
        url = data.split(b' ', 1)[0]
        if not url.isascii():
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid URL: {url!r}, not ASCII', MIMIC_RULES.url)
        if url[:6].lower() != b'https:':
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid URL: {url!r}, not of the https scheme',
                                   MIMIC_RULES.mud_scheme)
        try:
            return Data_Text(text=data.decode('ascii'))
        except UnicodeDecodeError:
            return Data_Text(text=data)

    def _read_opt_prefix64(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Prefix64':
        """Read the OPTION_V6_PREFIX64 option (:rfc:`8115#section-3`).

        Each prefix follows its length, in the fewest octets that takes.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An ASM or SSM prefix length other than 0 and 96 breaks a rule, as does a
        unicast one other than 0 and those of :rfc:`6052#section-2.2`.

        Raises:
            ProtocolError: If a prefix runs past ``data`` or octets follow the
                last, or a prefix length is over 128.

        """
        fields = {}  # type: dict[str, Any]
        pos = 0
        for name, length_key, prefix_key, lengths in (
                ('ASM', 'asm_length', 'asm_mprefix64', PREFIX64_MULTICAST_LENGTHS),
                ('SSM', 'ssm_length', 'ssm_mprefix64', PREFIX64_MULTICAST_LENGTHS),
                ('unicast', 'unicast_length', 'uprefix64', PREFIX64_UNICAST_LENGTHS)):
            self._read_dhcpv6_size(code, data, pos + 1)
            length, prefix, pos = self._read_dhcpv6_length_prefix(code, data, pos, name=f'{name} prefix')
            if length not in lengths:
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid {name} prefix length: {length}, not '
                                       f'one of {", ".join(map(str, sorted(lengths)))}', MIMIC_RULES.prefix64_length)
            fields[length_key], fields[prefix_key] = length, prefix
        self._read_dhcpv6_size(code, data, pos, exact=True)
        return Data_Prefix64(**fields)

    def _read_opt_binding_status(self, code: 'Enum_Option', data: 'bytes') -> 'Data_BindingStatus':
        """Read the OPTION_F_BINDING_STATUS option (:rfc:`8156#section-5.5.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        self._read_dhcpv6_size(code, data, 1, exact=True)
        return Data_BindingStatus(status=Enum_BindingStatus.get(data[0]))

    def _read_opt_connect_flags(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ConnectFlags':
        """Read the OPTION_F_CONNECT_FLAGS option (:rfc:`8156#section-5.5.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An MBZ bit set breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not two octets.

        """
        self._read_dhcpv6_size(code, data, 2, exact=True)
        flags = int.from_bytes(data, 'big')
        if flags >> 1:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid flags: {flags:#06x}, MBZ bits set',
                                   MIMIC_RULES.connect_flags)
        return Data_ConnectFlags(f=bool(flags & 0x0001), mbz=flags >> 1)

    def _read_opt_dns_removal_info(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DNSRemovalInfo':
        """Read the OPTION_F_DNS_REMOVAL_INFO option (:rfc:`8156#section-5.5.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If its options are malformed.

        """
        return Data_DNSRemovalInfo(options=self._read_dhcpv6_nested(code, data))

    def _read_opt_dns_flags(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DNSFlags':
        """Read the OPTION_F_DNS_FLAGS option (:rfc:`8156#section-5.5.3.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An MBZ bit set breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not two octets.

        """
        self._read_dhcpv6_size(code, data, 2, exact=True)
        flags = int.from_bytes(data, 'big')
        if flags >> 4:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid flags: {flags:#06x}, MBZ bits set',
                                   MIMIC_RULES.dns_flags)
        return Data_DNSFlags(u=bool(flags & 0x0008), s=bool(flags & 0x0004), r=bool(flags & 0x0002),
                             f=bool(flags & 0x0001), mbz=flags >> 4)

    def _read_opt_protocol_version(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ProtocolVersion':
        """Read the OPTION_F_PROTOCOL_VERSION option (:rfc:`8156#section-5.5.11`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not four octets.

        """
        self._read_dhcpv6_size(code, data, 4, exact=True)
        return Data_ProtocolVersion(major=int.from_bytes(data[:2], 'big'), minor=int.from_bytes(data[2:], 'big'))

    def _read_opt_reconfigure_data(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ReconfigureData':
        """Read the OPTION_F_RECONFIGURE_DATA option (:rfc:`8156#section-5.5.13`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than four octets.

        """
        self._read_dhcpv6_size(code, data, 4)
        return Data_ReconfigureData(time=int.from_bytes(data[:4], 'big'), key=data[4:])

    def _read_opt_relationship_name(self, code: 'Enum_Option', data: 'bytes') -> 'Data_Text':
        """Read the OPTION_F_RELATIONSHIP_NAME option (:rfc:`8156#section-5.5.14`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, the name kept as its octets where they are not
            UTF-8, which breaks a rule, as a name ending in a null does.

        """
        if data.endswith(b'\x00'):
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid name: {data!r}, null-terminated',
                                   MIMIC_RULES.relationship_nul)
        try:
            return Data_Text(text=data.decode('utf-8'))
        except UnicodeDecodeError:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid name: {data!r}, not UTF-8',
                                   MIMIC_RULES.relationship_name)
        return Data_Text(text=data)

    def _read_opt_server_flags(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ServerFlags':
        """Read the OPTION_F_SERVER_FLAGS option (:rfc:`8156#section-5.5.15`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        An MBZ bit set breaks a rule.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        self._read_dhcpv6_size(code, data, 1, exact=True)
        flags = data[0]
        if flags >> 3:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid flags: {flags:#04x}, MBZ bits set',
                                   MIMIC_RULES.server_flags)
        return Data_ServerFlags(a=bool(flags & 0x04), s=bool(flags & 0x02), c=bool(flags & 0x01), mbz=flags >> 3)

    def _read_opt_server_state(self, code: 'Enum_Option', data: 'bytes') -> 'Data_ServerState':
        """Read the OPTION_F_SERVER_STATE option (:rfc:`8156#section-5.5.16`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        self._read_dhcpv6_size(code, data, 1, exact=True)
        return Data_ServerState(state=Enum_ServerState.get(data[0]))

    def _read_opt_sztp_redirect(self, code: 'Enum_Option', data: 'bytes') -> 'Data_SZTPRedirect':
        """Read the DHCPv6 SZTP Redirect option (:rfc:`8572#section-8.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data, a URI kept as its octets where they are not
            ASCII.

        A URI that is not ASCII breaks a rule, as does one not of the form
        ``https://<ip-address-or-hostname>[:<port>]`` (:rfc:`8572#section-8.3`)
        and no URI.

        Raises:
            ProtocolError: If a URI runs past ``data``.

        """
        uris = []  # type: list[Union[str, bytes]]
        for value in self._read_dhcpv6_vectors(code, data):
            uri = self._read_dhcpv6_string(code, value, encoding='ASCII', name='URI', site=MIMIC_RULES.sztp_uri)
            if isinstance(uri, str) and not _sztp_uri_conforms(uri):
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid URI: {uri!r}, not of the form '
                                       'https://<ip-address-or-hostname>[:<port>]', MIMIC_RULES.sztp_uri)
            uris.append(uri)
        if not uris:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid bootstrap server list: no URI', MIMIC_RULES.sztp_uri)
        return Data_SZTPRedirect(uris=tuple(uris))

    def _read_opt_ia_ll(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IALL':
        """Read the Identity Association for Link-Layer Addresses option
        (:rfc:`8947#section-11.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 12 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 12)
        iaid, t1, t2 = self._read_uints(data[:12], size=4, what=f'[Option {code}] field')
        return Data_IALL(iaid=iaid, t1=t1, t2=t2, options=self._read_dhcpv6_nested(code, data[12:]))

    def _read_opt_lladdr(self, code: 'Enum_Option', data: 'bytes') -> 'Data_LinkLayerAddresses':
        """Read the Link-Layer Addresses option (:rfc:`8947#section-11.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than its link-layer address
                and the 12 octets around it, or its options are malformed.

        """
        self._read_dhcpv6_size(code, data, 4)
        hardware = Enum_Hardware.get(int.from_bytes(data[:2], 'big'))
        end = 4 + int.from_bytes(data[2:4], 'big')
        self._read_dhcpv6_size(code, data, end + 8)
        extra, valid = self._read_uints(data[end:end + 8], size=4, what=f'[Option {code}] field')
        return Data_LinkLayerAddresses(type=hardware, address=self._read_dhcpv6_hwaddr(hardware, data[4:end]),
                                       extra_addresses=extra, valid_lifetime=valid,
                                       options=self._read_dhcpv6_nested(code, data[end + 8:]))

    def _read_opt_slap_quad(self, code: 'Enum_Option', data: 'bytes') -> 'Data_SLAPQuadrants':
        """Read the QUAD option (:rfc:`8948#section-4.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A quadrant appearing more than once breaks a rule. No quadrant breaks
        none, but is flagged under an engine that flags it.

        Raises:
            ProtocolError: If ``data`` is not a multiple of two octets.

        """
        self._check_dhcpv6_length(code, data, (range(0, 0x10000, 2),))
        quadrants = tuple(Data_SLAPQuadrant(quadrant=data[pos], preference=data[pos + 1])
                          for pos in range(0, len(data), 2))
        for quadrant, count in collections.Counter(item.quadrant for item in quadrants).items():
            if count > 1:
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid quadrants: {quadrant}, {count} '
                                       'times', MIMIC_RULES.slap_quadrant)
        if not quadrants:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] no quadrant', MIMIC_RULES.slap_quad_empty)
        return Data_SLAPQuadrants(quadrants=quadrants)

    def _read_opt_dnr(self, code: 'Enum_Option', data: 'bytes') -> 'Data_EncryptedDNS':
        """Read the DHCPv6 Encrypted DNS option (:rfc:`9463#section-4.1`).

        Its service parameters are laid out as :rfc:`9460#section-2.2` lays them
        out, each kept as its key and value. Where neither its IPv6 addresses nor
        its service parameters are present, it is in the ADN-only mode
        (:rfc:`9463#section-3.1.6`), and both are :obj:`None`.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Where they are present, no IPv6 address breaks a rule, as do service
        parameters whose keys do not strictly increase, or include an
        ``ipv4hint`` or ``ipv6hint`` (:rfc:`9463#section-3.1.8`). No service
        parameter breaks none, but is flagged under an engine that flags it.

        Raises:
            ProtocolError: If ``data`` ends inside a field, the authentication
                domain name is malformed, compressed, or does not fill its
                length, or the IPv6 addresses are not a multiple of 16 octets.

        """
        self._read_dhcpv6_size(code, data, 4)
        adn, pos = self._read_vector(data, 2, size=2, what=f'[Option {code}] authentication domain name')
        priority, name = int.from_bytes(data[:2], 'big'), self._read_opt_domain(code, adn).name
        if pos == len(data):
            return Data_EncryptedDNS(service_priority=priority, adn=name, addresses=None, svc_params=None)
        octets, pos = self._read_vector(data, pos, size=2, what=f'[Option {code}] IPv6 addresses')
        addresses = self._read_opt_addresses(code, octets).addresses
        params = []  # type: list[Data_SvcParam]
        while pos < len(data):
            self._read_dhcpv6_size(code, data, pos + 4)
            value, end = self._read_vector(data, pos + 2, size=2, what=f'[Option {code}] SvcParamValue')
            params.append(Data_SvcParam(key=int.from_bytes(data[pos:pos + 2], 'big'), value=value))
            pos = end
        keys = [param.key for param in params]
        if not addresses:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid IPv6 addresses: none', MIMIC_RULES.dnr_addresses)
        if any(later <= earlier for earlier, later in itertools.pairwise(keys)):
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid service parameters: keys {keys}, not '
                                   'strictly increasing', MIMIC_RULES.dnr_key_order)
        for key in keys:
            if key in DNR_HINTS:
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid service parameters: '
                                       f'{DNR_HINTS[key]}, superseded by its IPv6 addresses', MIMIC_RULES.dnr_hint)
        if not params:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] no service parameter', MIMIC_RULES.dnr_svc_params)
        return Data_EncryptedDNS(service_priority=priority, adn=name, addresses=addresses, svc_params=tuple(params))

    def _read_opt_dist_manager(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DistributionManager':
        """Read an option naming a distribution manager, the Forward and Reverse
        Distribution Manager options (:rfc:`9527#section-4.2`,
        :rfc:`9527#section-4.3`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        A Supported Transport without the DomTLS bit breaks a rule.

        Raises:
            ProtocolError: If ``data`` is shorter than two octets, or the name is
                malformed or compressed, or does not fill the rest.

        """
        self._read_dhcpv6_size(code, data, 2)
        transport = int.from_bytes(data[:2], 'big')
        if not transport & DOMTLS_TRANSPORT:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid supported transport: {transport:#06x}, '
                                   'DomTLS not set', MIMIC_RULES.dist_manager)
        return Data_DistributionManager(transport=transport, name=self._read_opt_domain(code, data[2:]).name)

    def _read_opt_ia_srv6_locator(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IASRv6Locator':
        """Read the Identity Association for SRv6 Locator option
        (:rfc:`10038#section-4.1`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is shorter than 12 octets, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 12)
        iaid, t1, t2 = self._read_uints(data[:12], size=4, what=f'[Option {code}] field')
        return Data_IASRv6Locator(iaid=iaid, t1=t1, t2=t2, options=self._read_dhcpv6_nested(code, data[12:]))

    def _read_opt_ialocator(self, code: 'Enum_Option', data: 'bytes') -> 'Data_IALocator':
        """Read the IA Locator option (:rfc:`10038#section-4.2`).

        Args:
            code: Option code.
            data: Option data.

        Returns:
            Parsed option data.

        Reserved bits set break a rule, as do bits set in the locator's last
        octet past its locator block and node.

        Raises:
            ProtocolError: If ``data`` is shorter than its locator and the 16
                octets before it, its SID lengths are invalid, or its options
                are malformed.

        """
        self._read_dhcpv6_size(code, data, 16)
        preferred, valid = self._read_uints(data[:8], size=4, what=f'[Option {code}] lifetime')
        reserved = int.from_bytes(data[9:12], 'big')
        lb_len, ln_len, fun_len, arg_len = data[12:16]
        bits = self._read_dhcpv6_sid(code, lb_len, ln_len, fun_len, arg_len)
        end = 16 + (bits + 7) // 8
        self._read_dhcpv6_size(code, data, end)
        locator, trailing = self._read_dhcpv6_prefix(data[16:end], bits)
        if reserved:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid reserved bits: {reserved:#08x}, '
                                   'which must be zero', MIMIC_RULES.ialocator_reserved)
        if trailing:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid locator: {locator}, bits set past its '
                                   f'{bits} bits', MIMIC_RULES.ialocator_locator)
        return Data_IALocator(preferred_lifetime=preferred, valid_lifetime=valid, algorithm=data[8],
                              reserved=reserved, lb_len=lb_len, ln_len=ln_len, fun_len=fun_len, arg_len=arg_len,
                              locator=locator, options=self._read_dhcpv6_nested(code, data[end:]))

    def _make_opt_unknown(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option with no constructor registered.

        Args:
            code: Option code.
            data: Option fields; none can be written.

        Returns:
            Empty option data, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: no constructor for option {code!r}; give its octets')
        return b''

    def _make_opt_duid(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying a DUID.

        Args:
            code: Option code.
            data: Option fields, i.e. ``type`` and those of its data model:
                ``hardware``, ``time`` and ``address`` for a DUID-LLT,
                ``enterprise`` and ``identifier`` for a DUID-EN, ``hardware`` and
                ``address`` for a DUID-LL, ``uuid`` for a DUID-UUID, and
                ``identifier`` for any other type.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a field does not fit.

        """
        kind = self._make_index(data.get('type', Enum_DUIDType.DUID_LL), Enum_DUIDType, bits=16, name='DUID type')
        out = self._make_pack(int(kind), size=2)
        if kind in (Enum_DUIDType.DUID_LLT, Enum_DUIDType.DUID_LL):
            hardware = self._make_index(data.get('hardware', Enum_Hardware.Ethernet), Enum_Hardware, bits=16,
                                        name='hardware type')
            out += self._make_pack(int(hardware), size=2)
            if kind == Enum_DUIDType.DUID_LLT:
                out += self._make_pack(self._make_uint(data.get('time', 0), bits=32, name='DUID time'), size=4)
            return out + self._make_dhcpv6_hwaddr(hardware, data.get('address', b''), name='link-layer address')
        if kind == Enum_DUIDType.DUID_EN:
            out += self._make_pack(self._make_uint(data.get('enterprise', 0), bits=32, name='enterprise number'),
                                   size=4)
            return out + self._make_dhcpv6_octets(code, data.get('identifier', b''), name='identifier')
        if kind == Enum_DUIDType.DUID_UUID:
            value = data.get('uuid')
            if not isinstance(value, uuid.UUID):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid UUID: {value!r}')
            return out + value.bytes
        return out + self._make_dhcpv6_octets(code, data.get('identifier', b''), name='identifier')

    def _make_opt_ia_na(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Identity Association for Non-temporary Addresses option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid``, ``t1``, ``t2`` and ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_ia(code, data) + self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_ia_ta(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the Identity Association for Temporary Addresses option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid`` and ``options``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('iaid', 0), bits=32, name='IAID'), size=4)
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_iaaddr(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the IA Address option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``address``, ``preferred_lifetime``,
                ``valid_lifetime`` and ``options``.

        Returns:
            Option data.

        """
        return (parse_ip_address(data.get('address', '::'), f'{self.alias}: [Option {code}] address',
                                 version=6).packed
                + self._make_pack(self._make_uint(data.get('preferred_lifetime', 0), bits=32,
                                                  name='preferred lifetime'), size=4)
                + self._make_pack(self._make_uint(data.get('valid_lifetime', 0), bits=32,
                                                  name='valid lifetime'), size=4)
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_codes(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an option carrying option codes.

        Args:
            code: Option code.
            data: Option fields, i.e. ``codes``.

        Returns:
            Option data.

        """
        return b''.join(self._make_pack(int(self._make_index(value, Enum_Option, bits=16,
                                                             name='requested option code')), size=2)
                        for value in data.get('codes', ()))

    def _make_opt_uint8(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying an unsigned integer of one octet.

        Args:
            code: Option code.
            data: Option fields, i.e. ``value``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('value', 0), bits=8, name=f'[Option {code}] value'), size=1)

    def _make_opt_uint16(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying an unsigned integer of two octets.

        Args:
            code: Option code.
            data: Option fields, i.e. ``value``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('value', 0), bits=16, name=f'[Option {code}] value'), size=2)

    def _make_opt_relay_msg(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Relay Message option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``message``: a message's data model, or
                its :obj:`dict`, or a :class:`DHCPv6` instance.

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``message`` is none of these.

        """
        return self._make_dhcpv6_message(code, data.get('message'))

    def _make_opt_auth(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Authentication option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``protocol``, ``algorithm``, ``rdm``,
                ``replay`` and ``info``, the last octets or a mapping of the keys
                of :class:`~pcapkit.protocols.application.dhcpv6.data.ReconfigureKey`.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a field does not fit, or ``info`` is a mapping where
                the fields are not of the Reconfiguration Key Authentication
                Protocol, or its Value is not 16 octets.
            UnexpectedKeyword: If ``info`` is a mapping naming a key
                :class:`~pcapkit.protocols.application.dhcpv6.data.ReconfigureKey`
                lacks (:issue:`3635`).

        """
        protocol = self._make_index(data.get('protocol', Enum_AuthProtocol.Reconfigure_Key), Enum_AuthProtocol,
                                    bits=8, name='authentication protocol')
        algorithm = self._make_uint(data.get('algorithm', RKAP_ALGORITHM), bits=8, name='algorithm')
        rdm = self._make_uint(data.get('rdm', RKAP_RDM), bits=8, name='RDM')
        info = data.get('info', b'')
        if isinstance(info, collections.abc.Mapping):
            self._check_dhcpv6_entry(code, info, Data_ReconfigureKey, name='authentication information')
            value = self._make_dhcpv6_octets(code, info.get('value', bytes(RKAP_INFO_LENGTH - 1)), name='value')
            if (protocol != Enum_AuthProtocol.Reconfigure_Key or algorithm != RKAP_ALGORITHM or rdm != RKAP_RDM
                    or len(value) != RKAP_INFO_LENGTH - 1):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid authentication information: '
                                    'a reconfigure key Type and Value for that protocol alone')
            info_ = self._make_pack(self._make_uint(info.get('type', RKAP_KEY), bits=8, name='RKAP type'),
                                    size=1) + value
        else:
            info_ = self._make_dhcpv6_octets(code, info, name='authentication information')
        return (self._make_pack(int(protocol), size=1) + self._make_pack(algorithm, size=1)
                + self._make_pack(rdm, size=1)
                + self._make_pack(self._make_uint(data.get('replay', 0), bits=64, name='replay detection'), size=8)
                + info_)

    def _make_opt_address(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying one IPv6 address.

        Args:
            code: Option code.
            data: Option fields, i.e. ``address``.

        Returns:
            Option data.

        """
        return parse_ip_address(data.get('address', '::'), f'{self.alias}: [Option {code}] address',
                                version=6).packed

    def _make_opt_status_code(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Status Code option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``status`` and ``message``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``message`` is neither a :obj:`str` nor octets.

        """
        status = self._make_index(data.get('status', Enum_StatusCode.Success), Enum_StatusCode, bits=16,
                                  name='status code')
        message = data.get('message', '')
        if isinstance(message, str):
            message = message.encode('utf-8')
        return self._make_pack(int(status), size=2) + self._make_dhcpv6_octets(code, message, name='status message')

    def _make_opt_empty(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an option carrying no data.

        Args:
            code: Option code.
            data: Option fields, of which there are none but ``excess``, the
                octets it carries all the same.

        Returns:
            Option data, ``excess`` or none.

        """
        return self._make_dhcpv6_octets(code, data.get('excess', b''), name='excess')

    def _make_opt_user_class(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the User Class option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``classes``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_vectors(code, data.get('classes', ()))

    def _make_opt_vendor_class(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Vendor Class option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``enterprise`` and ``classes``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('enterprise', 0), bits=32, name='enterprise number'),
                                size=4)
                + self._make_dhcpv6_vectors(code, data.get('classes', ())))

    def _make_opt_vendor_opts(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Vendor-specific Information option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``enterprise`` and ``options``, each a
                mapping of ``code`` and ``data``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If an option of the vendor's is malformed.
            UnexpectedKeyword: If an option of the vendor's names a key
                :class:`~pcapkit.protocols.application.dhcp.data.VendorOption`
                lacks (:issue:`3635`).

        """
        out = bytearray(self._make_pack(self._make_uint(data.get('enterprise', 0), bits=32,
                                                        name='enterprise number'), size=4))
        for option in data.get('options', ()):
            self._check_dhcpv6_entry(code, option, Data_VendorOption, name='vendor option')
            body = self._make_dhcpv6_octets(code, option.get('data', b''), name='vendor option data')
            out += self._make_pack(self._make_uint(option.get('code', 0), bits=16, name='vendor option code'), size=2)
            out += self._make_pack(self._make_uint(len(body), bits=16, name='vendor option length'), size=2)
            out += body
        return bytes(out)

    def _make_opt_identifier(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying an opaque identifier.

        Args:
            code: Option code.
            data: Option fields, i.e. ``identifier``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_octets(code, data.get('identifier', b''), name='identifier')

    def _make_opt_msg_type(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the Reconfigure Message option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``msg_type``.

        Returns:
            Option data.

        """
        return self._make_pack(int(self._make_index(data.get('msg_type', Enum_MessageType.RENEW), Enum_MessageType,
                                                    bits=8, name='message type')), size=1)

    def _make_opt_domains(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying a list of domain names.

        Args:
            code: Option code.
            data: Option fields, i.e. ``names``.

        Returns:
            Option data.

        """
        return b''.join(self._make_dhcpv6_name(code, name) for name in data.get('names', ()))

    def _make_opt_addresses(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying a list of IPv6 addresses.

        Args:
            code: Option code.
            data: Option fields, i.e. ``addresses``.

        Returns:
            Option data.

        """
        return b''.join(parse_ip_address(address, f'{self.alias}: [Option {code}] address', version=6).packed
                        for address in data.get('addresses', ()))

    def _make_opt_ia_pd(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Identity Association for Prefix Delegation option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid``, ``t1``, ``t2`` and ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_ia(code, data) + self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_iaprefix(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the IA Prefix option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``preferred_lifetime``, ``valid_lifetime``,
                ``prefix_length``, ``prefix`` and ``options``.

        Returns:
            Option data.

        """
        prefix_length = self._make_uint(data.get('prefix_length', 0), bits=8, name='prefix length')
        return (self._make_pack(self._make_uint(data.get('preferred_lifetime', 0), bits=32,
                                                name='preferred lifetime'), size=4)
                + self._make_pack(self._make_uint(data.get('valid_lifetime', 0), bits=32,
                                                  name='valid lifetime'), size=4)
                + self._make_pack(prefix_length, size=1)
                + parse_ip_address(data.get('prefix', '::'), f'{self.alias}: [Option {code}] prefix',
                                   version=6).packed
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_domain(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying one domain name.

        Args:
            code: Option code.
            data: Option fields, i.e. ``name``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_name(code, data.get('name', '.'))

    def _make_opt_uint32(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying an unsigned integer of four octets.

        Args:
            code: Option code.
            data: Option fields, i.e. ``value``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('value', 0), bits=32, name=f'[Option {code}] value'), size=4)

    def _make_opt_geoconf_civic(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_GEOCONF_CIVIC option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``what``, ``country_code``, an ASCII
                :obj:`str` or octets, and ``elements``, each a mapping of
                ``ca_type`` and ``ca_value``, a :obj:`str` written as UTF-8 or
                octets.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the country code is not two octets, or an element
                is malformed.
            UnexpectedKeyword: If an element names a field its data model lacks.

        """
        country = self._make_dhcpv6_string(code, data.get('country_code', 'US'), encoding='ASCII',
                                           name='country code')
        if len(country) != 2:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid country code: {country!r}, not two octets')
        out = bytearray((self._make_uint(data.get('what', 2), bits=8, name=f'[Option {code}] what'),))
        out += country
        for element in data.get('elements', ()):
            self._check_dhcpv6_entry(code, element, Data_CivicAddressElement, name='civic address element')
            value = self._make_dhcpv6_string(code, element.get('ca_value', b''), encoding='UTF-8',
                                             name='civic address value')
            out.append(self._make_uint(element.get('ca_type', 0), bits=8, name=f'[Option {code}] CAtype'))
            out.append(self._make_uint(len(value), bits=8, name=f'[Option {code}] CAlength'))
            out += value
        return bytes(out)

    def _make_opt_remote_id(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Relay Agent Remote-ID option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``enterprise`` and ``identifier``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('enterprise', 0), bits=32, name='enterprise number'),
                                size=4)
                + self._make_dhcpv6_octets(code, data.get('identifier', b''), name='remote ID'))

    def _make_opt_client_fqdn(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Client FQDN option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``flags``, a mapping of the keys of
                :class:`~pcapkit.protocols.application.dhcpv6.data.FQDNFlags`, and
                ``name``, ending in ``.`` where it is fully qualified.

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``flags`` is no mapping, or ``name`` no :obj:`str`.
            UnexpectedKeyword: If ``flags`` names a key
                :class:`~pcapkit.protocols.application.dhcpv6.data.FQDNFlags` lacks
                (:issue:`3635`).

        """
        flags = data.get('flags', {})
        self._check_dhcpv6_entry(code, flags, Data_FQDNFlags, name='flags')
        octet = (self._make_uint(flags.get('mbz', 0), bits=5, name='FQDN flags MBZ bits') << 3
                 | (0x04 if flags.get('n', False) else 0) | (0x02 if flags.get('o', False) else 0)
                 | (0x01 if flags.get('s', False) else 0))
        name = data.get('name', '')
        if not isinstance(name, str):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid name: {name!r}')
        if not name:
            return self._make_pack(octet, size=1)
        if name.endswith('.'):
            return self._make_pack(octet, size=1) + self._make_dhcpv6_name(code, name)
        return self._make_pack(octet, size=1) + self._make_dhcpv6_name(code, f'{name}.')[:-1]

    def _make_opt_text(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying text, a :obj:`str` written as ASCII.

        Args:
            code: Option code.
            data: Option fields, i.e. ``text``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``text`` is neither an ASCII :obj:`str` nor octets.

        """
        text = data.get('text', '')
        if isinstance(text, str):
            try:
                return text.encode('ascii')
            except UnicodeEncodeError:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid text: {text!r}') from None
        return self._make_dhcpv6_octets(code, text, name='text')

    def _make_opt_lq_query(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_LQ_QUERY option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``query_type``, ``link_address`` and
                ``options``.

        Returns:
            Option data.

        """
        query_type = self._make_index(data.get('query_type', Enum_QueryType.QUERY_BY_ADDRESS), Enum_QueryType,
                                      bits=8, name='query type')
        return (self._make_pack(int(query_type), size=1)
                + parse_ip_address(data.get('link_address', '::'), f'{self.alias}: [Option {code}] link address',
                                   version=6).packed
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_client_data(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the OPTION_CLIENT_DATA option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_lq_relay_data(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_LQ_RELAY_DATA option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``peer_address`` and ``message``, as the
                Relay Message option takes it.

        Returns:
            Option data.

        """
        return (parse_ip_address(data.get('peer_address', '::'), f'{self.alias}: [Option {code}] peer address',
                                 version=6).packed
                + self._make_dhcpv6_message(code, data.get('message')))

    def _make_opt_mip6_info(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an option carrying the options of a home network.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_mos_addresses(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the MoS IPv6 Address option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``suboptions``, each a mapping of ``code``
                and ``addresses``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a sub-option is no mapping.
            UnexpectedKeyword: If a sub-option holds a key that is no field of
                its data model (:issue:`3572`).

        """
        return self._make_dhcpv6_suboptions(code, data.get('suboptions', ()), Data_MoSAddressSuboption,
                                            lambda suboption: self._make_opt_addresses(
                                                code, {'addresses': suboption.get('addresses', ())}))

    def _make_opt_mos_domains(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the MoS Domain Name List option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``suboptions``, each a mapping of ``code``
                and ``names``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a sub-option is no mapping.
            UnexpectedKeyword: If a sub-option holds a key that is no field of
                its data model (:issue:`3572`).

        """
        return self._make_dhcpv6_suboptions(code, data.get('suboptions', ()), Data_MoSDomainSuboption,
                                            lambda suboption: self._make_opt_domains(
                                                code, {'names': suboption.get('names', ())}))

    def _make_opt_ntp_server(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the NTP Server option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``suboptions``, each a mapping of ``code``,
                ``data`` and, where given, ``length``. ``data`` is an IPv6
                address for a server or multicast address, a domain name for a
                server FQDN, or the octets.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a suboption is malformed, or its ``length`` is not
                that of its data.
            UnexpectedKeyword: If a suboption names a key
                :class:`~pcapkit.protocols.application.dhcpv6.data.NTPServerSuboption`
                lacks (:issue:`3635`).

        """
        out = bytearray()
        for suboption in data.get('suboptions', ()):
            self._check_dhcpv6_entry(code, suboption, Data_NTPServerSuboption, name='suboption')
            if 'code' not in suboption:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid suboption: {suboption!r}')
            kind = self._make_index(suboption['code'], Enum_NTPSuboption, bits=16, name='suboption code')
            value = suboption.get('data', b'')
            if isinstance(value, (bytes, bytearray)):
                body = bytes(value)
            elif kind == Enum_NTPSuboption.NTP_SUBOPTION_SRV_FQDN:
                body = self._make_dhcpv6_name(code, value)
            elif kind in TIME_SOURCES:
                body = parse_ip_address(value, f'{self.alias}: [Option {code}] suboption address', version=6).packed
            else:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid suboption data: {value!r}')
            length = suboption.get('length')
            if length is not None and length != len(body):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid suboption length: {length}, where the '
                                    f'data is {len(body)} octets')
            out += self._make_pack(int(kind), size=2)
            out += self._make_pack(self._make_uint(len(body), bits=16, name='suboption length'), size=2)
            out += body
        return bytes(out)

    def _make_opt_url(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying a URL, as :meth:`_make_opt_text` does.

        Args:
            code: Option code.
            data: Option fields, i.e. ``text``.

        Returns:
            Option data.

        """
        return self._make_opt_text(code, data)

    def _make_opt_bootfile_param(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Boot File Parameters option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``parameters``, each a :obj:`str` written as
                UTF-8 or octets.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a parameter is neither, or longer than 65535 octets.

        """
        return self._make_dhcpv6_vectors(code, [self._make_dhcpv6_string(code, value, encoding='UTF-8',
                                                                         name='parameter')
                                                for value in data.get('parameters', ())])

    def _make_opt_arch_types(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the Client System Architecture Type option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``types``.

        Returns:
            Option data.

        """
        return b''.join(self._make_pack(self._make_uint(value, bits=16, name='architecture type'), size=2)
                        for value in data.get('types', ()))

    def _make_opt_nii(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Client Network Interface Identifier option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``type``, ``major`` and ``minor``.

        Returns:
            Option data.

        """
        return bytes(self._make_uint(data.get(key, 0), bits=8, name=f'[Option {code}] {key}')
                     for key in ('type', 'major', 'minor'))

    def _make_opt_geolocation(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the GeoLoc option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``lat_unc``, ``latitude``, ``long_unc``,
                ``longitude``, ``atype``, ``alt_unc``, ``altitude``, ``ver``,
                ``res`` and ``datum``, the three coordinates :obj:`int` or
                :obj:`float`, each rounded to the nearest value of its bits.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a coordinate does not fit in its bits, or the
                version is not 1.

        """
        if self._make_uint(data.get('ver', GEOLOC_VERSION), bits=2, name=f'[Option {code}] version') != GEOLOC_VERSION:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid version: {data.get("ver")!r}')
        value = 0
        for key, bits, fraction, name in (('lat_unc', 6, None, 'latitude uncertainty'),
                                          ('latitude', 34, 25, 'latitude'),
                                          ('long_unc', 6, None, 'longitude uncertainty'),
                                          ('longitude', 34, 25, 'longitude'), ('atype', 4, None, 'altitude type'),
                                          ('alt_unc', 6, None, 'altitude uncertainty'),
                                          ('altitude', 30, 8, 'altitude')):
            if fraction is None:
                field = self._make_uint(data.get(key, 0), bits=bits, name=f'[Option {code}] {name}')
            else:
                field = self._make_dhcpv6_fixed(code, data.get(key, 0), bits=bits, fraction=fraction, name=name)
            value = value << bits | field
        value = (value << 2 | GEOLOC_VERSION) << 6
        value |= (self._make_uint(data.get('res', 0), bits=3, name=f'[Option {code}] reserved bits') << 3
                  | self._make_uint(data.get('datum', 1), bits=3, name=f'[Option {code}] datum'))
        return self._make_pack(value, size=GEOLOC_LENGTH)

    def _make_opt_rsoo(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the Relay-Supplied Options option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_pd_exclude(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Prefix Exclude option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``prefix_len`` and ``subnet_id``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the IPv6 subnet ID is not 1 to 16 octets.

        """
        subnet_id = self._make_dhcpv6_octets(code, data.get('subnet_id', b'\x00'), name='IPv6 subnet ID')
        if not 0 < len(subnet_id) <= 16:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid IPv6 subnet ID: {subnet_id!r}, not 1 to 16 '
                                'octets')
        return bytes((self._make_uint(data.get('prefix_len', 64), bits=8, name=f'[Option {code}] prefix length'),
                      )) + subnet_id

    def _make_opt_vss(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Virtual Subnet Selection option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``type`` and ``information``, an ASCII
                :obj:`str` or octets.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a VPN-ID is not 7 octets.

        """
        kind = self._make_uint(data.get('type', VSS_GLOBAL), bits=8, name=f'[Option {code}] type')
        info = self._make_dhcpv6_string(code, data.get('information', b''), encoding='ASCII', name='VSS information')
        if kind == VSS_VPN_ID and len(info) != VPN_ID_LENGTH:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid VPN-ID: {info!r}, not '
                                f'{VPN_ID_LENGTH} octets')
        return bytes((kind,)) + info

    def _make_opt_mip6_hnp(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the MIPv6 Home Network Prefix option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``prefix_length`` and ``prefix``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('prefix_length', 0), bits=8,
                                                name=f'[Option {code}] prefix length'), size=1)
                + parse_ip_address(data.get('prefix', '::'), f'{self.alias}: [Option {code}] prefix',
                                   version=6).packed)

    def _make_opt_rdnss_selection(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the RDNSS Selection option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``address``, ``reserved``, ``prf`` and
                ``names``.

        Returns:
            Option data.

        """
        flags = (self._make_uint(data.get('reserved', 0), bits=6, name=f'[Option {code}] reserved bits') << 2
                 | self._make_uint(data.get('prf', 0), bits=2, name=f'[Option {code}] preference'))
        return (parse_ip_address(data.get('address', '::'), f'{self.alias}: [Option {code}] address',
                                 version=6).packed
                + bytes((flags,)) + b''.join(self._make_dhcpv6_name(code, name) for name in data.get('names', ())))

    def _make_opt_krb_principal(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Kerberos Principal Name option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``name_type``, a signed 32-bit integer,
                and ``names``, each an ASCII :obj:`str`.

        Returns:
            Option data, a DER ``PrincipalName`` (:rfc:`4120#section-5.2.2`).

        Raises:
            ProtocolError: If |pycrate|_ is not installed, the name type does not
                fit in 32 bits, or a name is not an ASCII :obj:`str` without an
                escape.

        """
        name_type = data.get('name_type', 1)
        self._make_sint(name_type, bits=32, name=f'[Option {code}] name type')
        names = data.get('names', ())
        if isinstance(names, (str, bytes)) or not isinstance(names, collections.abc.Iterable):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid names: {names!r}')
        return self._make_dhcpv6_kerberos(code, {'name-type': name_type, 'name-string': list(names)},
                                          kind='PrincipalName')

    def _make_opt_krb_realm(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Kerberos Realm Name and Default Realm Name options.

        Args:
            code: Option code.
            data: Option fields, i.e. ``realm``, an ASCII :obj:`str`.

        Returns:
            Option data, a DER ``Realm`` (:rfc:`4120#section-5.2.2`).

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or the realm is not an
                ASCII :obj:`str` without an escape.

        """
        return self._make_dhcpv6_kerberos(code, data.get('realm', ''), kind='Realm')

    def _make_opt_krb_kdc(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Kerberos KDC option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``priority``, ``weight``,
                ``transport_type``, ``port``, ``address`` and ``realm``, an ASCII
                :obj:`str`, or the octets of a DER ``Realm``
                (:rfc:`4120#section-5.2.2`), written as given.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a field does not fit, the realm is a :obj:`str`
                and |pycrate|_ is not installed, it is not ASCII or it holds an
                escape, or with |pycrate|_ its octets are not the DER encoding
                of an ASCII ``Realm`` without an escape.

        """
        realm = data.get('realm', '')
        if isinstance(realm, str):
            octets = self._make_dhcpv6_kerberos(code, realm, kind='Realm')
        else:
            octets = self._make_dhcpv6_octets(code, realm, name='realm')
            self._read_dhcpv6_kerberos(code, octets, kind='Realm')
        return (self._make_pack(self._make_uint(data.get('priority', 0), bits=16, name=f'[Option {code}] priority'),
                                size=2)
                + self._make_pack(self._make_uint(data.get('weight', 0), bits=16, name=f'[Option {code}] weight'),
                                  size=2)
                + self._make_pack(self._make_uint(data.get('transport_type', 1), bits=8,
                                                  name=f'[Option {code}] transport type'), size=1)
                + self._make_pack(self._make_uint(data.get('port', 88), bits=16, name=f'[Option {code}] port'),
                                  size=2)
                + parse_ip_address(data.get('address', '::'), f'{self.alias}: [Option {code}] KDC IPv6 address',
                                   version=6).packed
                + octets)

    def _make_opt_linklayer_addr(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Client Link-Layer Address option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``type`` and ``address``.

        Returns:
            Option data.

        """
        hardware = self._make_index(data.get('type', Enum_Hardware.Ethernet), Enum_Hardware, bits=16,
                                    name='link-layer type')
        return self._make_pack(int(hardware), size=2) + self._make_dhcpv6_hwaddr(
            hardware, data.get('address', b''), name=f'[Option {code}] link-layer address')

    def _make_opt_radius(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_RADIUS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``attributes``, each a mapping of ``type``
                and ``value``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If an attribute is malformed, or its value is longer
                than 253 octets.
            UnexpectedKeyword: If an attribute names a field its data model lacks.

        """
        out = bytearray()
        for attribute in data.get('attributes', ()):
            self._check_dhcpv6_entry(code, attribute, Data_RADIUSAttribute, name='attribute')
            value = self._make_dhcpv6_octets(code, attribute.get('value', b''), name='attribute value')
            out.append(self._make_uint(attribute.get('type', 0), bits=8, name=f'[Option {code}] attribute type'))
            out.append(self._make_uint(len(value) + 2, bits=8, name=f'[Option {code}] attribute length'))
            out += value
        return bytes(out)

    def _make_opt_addrsel(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Address Selection option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``reserved``, ``a``, ``p`` and ``options``.

        Returns:
            Option data.

        """
        flags = (self._make_uint(data.get('reserved', 0), bits=6, name=f'[Option {code}] reserved bits') << 2
                 | (0x02 if data.get('a', False) else 0) | (0x01 if data.get('p', False) else 0))
        return bytes((flags,)) + self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_addrsel_table(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Address Selection Policy Table option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``label``, ``precedence``, ``prefix_len``
                and ``prefix``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the prefix length is over 128, or the prefix has an
                octet set past those it takes.

        """
        return (bytes((self._make_uint(data.get('label', 0), bits=8, name=f'[Option {code}] label'),
                       self._make_uint(data.get('precedence', 0), bits=8, name=f'[Option {code}] precedence')))
                + self._make_dhcpv6_length_prefix(code, data.get('prefix_len', 0), data.get('prefix', '::'),
                                                  name='prefix'))

    def _make_opt_dhcpv4_msg(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the DHCPv4 Message option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``message``: a member's data model, or an
                instance of a member, of
                :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP` but
                DHCPv6, or the :obj:`dict` of a DHCPv4 message, as the option's
                ``to_dict()`` holds it, built as
                :class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`
                (:rfc:`7341#section-7.1`; :issue:`3622`).

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``message`` is none of these, or a :obj:`dict`
                DHCPv4 cannot build, chained from the failure.
            UnexpectedKeyword: If an option of a :obj:`dict` ``message`` holds a
                key that is no field of it, as DHCPv4 raises it (:issue:`3572`).

        """
        message = data.get('message')
        # NOTE: DHCPv6 is a member of the family too, but the option carries a DHCPv4 message (RFC 7341,
        # section 7.1).
        if isinstance(message, DHCP) and not isinstance(message, DHCPv6):
            return message.data
        if isinstance(message, Data) and not isinstance(message, Data_DHCPv6):
            return DHCP.from_data(message).data
        if isinstance(message, dict):
            # NOTE: The DHCP base refuses a dict, as no key picks its member (#2959); the option names
            # DHCPv4's.
            try:
                built = _DHCPV4.klass.from_data(message)
            except UnexpectedKeyword:
                raise
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid message: {message!r}') from error
            return built.data
        raise ProtocolError(f'{self.alias}: [Option {code}] invalid message: {message!r}')

    def _make_opt_s46_rule(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the S46 Rule option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``f``, ``reserved``, ``ea_len``,
                ``prefix4_len``, ``ipv4_prefix``, ``prefix6_len``,
                ``ipv6_prefix`` and ``options``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the IPv6 prefix length is over 128, or the IPv6
                prefix has an octet set past those it takes.

        """
        flags = (self._make_uint(data.get('reserved', 0), bits=7, name=f'[Option {code}] reserved bits') << 1
                 | (0x01 if data.get('f', False) else 0))
        return (bytes((flags,
                       self._make_uint(data.get('ea_len', 0), bits=8, name=f'[Option {code}] EA-bits length'),
                       self._make_uint(data.get('prefix4_len', 0), bits=8,
                                       name=f'[Option {code}] IPv4 prefix length')))
                # NOTE: bandit's B104 takes ``'0.0.0.0'`` for a bind to all interfaces;
                # here it is the IPv4 prefix built when the data leaves it out (#4004).
                + parse_ip_address(data.get('ipv4_prefix', '0.0.0.0'),  # nosec B104
                                   f'{self.alias}: [Option {code}] IPv4 prefix', version=4).packed
                + self._make_dhcpv6_length_prefix(code, data.get('prefix6_len', 0), data.get('ipv6_prefix', '::'))
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_s46_prefix(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying an IPv6 prefix of a softwire.

        Args:
            code: Option code.
            data: Option fields, i.e. ``prefix6_len`` and ``ipv6_prefix``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the prefix length is over 128, or the prefix has
                an octet set past those it takes.

        """
        return self._make_dhcpv6_length_prefix(code, data.get('prefix6_len', 0), data.get('ipv6_prefix', '::'))

    def _make_opt_s46_v4v6bind(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the S46 IPv4/IPv6 Address Binding option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``ipv4_address``, ``prefix6_len``,
                ``ipv6_prefix`` and ``options``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the IPv6 prefix length is over 128, or the IPv6
                prefix has an octet set past those it takes.

        """
        # NOTE: bandit's B104 takes ``'0.0.0.0'`` for a bind to all interfaces;
        # here it is the IPv4 address built when the data leaves it out (#4004).
        return (parse_ip_address(data.get('ipv4_address', '0.0.0.0'),  # nosec B104
                                 f'{self.alias}: [Option {code}] IPv4 address', version=4).packed
                + self._make_dhcpv6_length_prefix(code, data.get('prefix6_len', 0), data.get('ipv6_prefix', '::'))
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_s46_portparams(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the S46 Port Parameters option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``offset``, ``psid_len`` and ``psid``.

        Returns:
            Option data.

        """
        return (bytes((self._make_uint(data.get('offset', 0), bits=8, name=f'[Option {code}] PSID offset'),
                       self._make_uint(data.get('psid_len', 0), bits=8, name=f'[Option {code}] PSID length')))
                + self._make_pack(self._make_uint(data.get('psid', 0), bits=16, name=f'[Option {code}] PSID'),
                                  size=2))

    def _make_opt_s46_container(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make an option grouping the options of a softwire domain.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_4rd(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the OPTION_4RD option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_4rd_map_rule(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_4RD_MAP_RULE option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``prefix4_len``, ``prefix6_len``,
                ``ea_len``, ``w``, ``reserved``, ``rule_ipv4_prefix`` and
                ``rule_ipv6_prefix``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the rule IPv6 prefix has an octet set past the 12
                it is carried in.

        """
        lengths = [self._make_uint(data.get(key, 0), bits=8, name=f'[Option {code}] {name}')
                   for key, name in (('prefix4_len', 'IPv4 prefix length'), ('prefix6_len', 'IPv6 prefix length'),
                                     ('ea_len', 'EA-bits length'))]
        flags = ((0x80 if data.get('w', False) else 0)
                 | self._make_uint(data.get('reserved', 0), bits=7, name=f'[Option {code}] reserved bits'))
        return (bytes((*lengths, flags))
                # NOTE: bandit's B104 takes ``'0.0.0.0'`` for a bind to all interfaces;
                # here it is the rule IPv4 prefix built when the data leaves it out (#4004).
                + parse_ip_address(data.get('rule_ipv4_prefix', '0.0.0.0'),  # nosec B104
                                   f'{self.alias}: [Option {code}] rule IPv4 prefix', version=4).packed
                + self._make_dhcpv6_prefix(code, data.get('rule_ipv6_prefix', '::'), 96, name='rule IPv6 prefix'))

    def _make_opt_4rd_non_map_rule(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_4RD_NON_MAP_RULE option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``h``, ``reserved``, ``t``,
                ``traffic_class`` and ``domain_pmtu``.

        Returns:
            Option data.

        """
        flags = ((0x80 if data.get('h', False) else 0)
                 | self._make_uint(data.get('reserved', 0), bits=6, name=f'[Option {code}] reserved bits') << 1
                 | (0x01 if data.get('t', False) else 0))
        return (bytes((flags, self._make_uint(data.get('traffic_class', 0), bits=8,
                                              name=f'[Option {code}] traffic class')))
                + self._make_pack(self._make_uint(data.get('domain_pmtu', MIN_DOMAIN_PMTU), bits=16,
                                                  name=f'[Option {code}] domain PMTU'), size=2))

    def _make_opt_mpl_parameters(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the MPL Parameter Configuration option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``p``, ``z``, each parameter, ``1`` by
                default where 0 is reserved, and ``domain_address``, none for
                :obj:`None`.

        Returns:
            Option data.

        """
        out = bytearray(((0x80 if data.get('p', False) else 0)
                         | self._make_uint(data.get('z', 0), bits=7, name=f'[Option {code}] Z bits'),))
        for key, name, size, reserved in MPL_PARAMETERS:
            out += self._make_pack(self._make_uint(data.get(key, int(reserved)), bits=8 * size,
                                                   name=f'[Option {code}] {name}'), size=size)
        address = data.get('domain_address')
        if address is not None:
            out += parse_ip_address(address, f'{self.alias}: [Option {code}] MPL Domain Address', version=6).packed
        return bytes(out)

    def _make_opt_ani_att(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Access-Technology-Type option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``reserved`` and ``att``.

        Returns:
            Option data.

        """
        return bytes(self._make_uint(data.get(key, 0), bits=8, name=f'[Option {code}] {key}')
                     for key in ('reserved', 'att'))

    def _make_opt_ani_name(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option carrying a name of the access network, as
        :meth:`_make_opt_relationship_name` does.

        Args:
            code: Option code.
            data: Option fields, i.e. ``text``.

        Returns:
            Option data.

        """
        return self._make_opt_relationship_name(code, data)

    def _make_opt_ani_bssid(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Access-Point-BSSID option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``bssid``.

        Returns:
            Option data.

        """
        return self._make_mac_addr(data.get('bssid', '00:00:00:00:00:00'), name=f'[Option {code}] BSSID')

    def _make_opt_mud_url(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the MUD URL option, as :meth:`_make_opt_text` does.

        Args:
            code: Option code.
            data: Option fields, i.e. ``text``, the MUDstring.

        Returns:
            Option data.

        """
        return self._make_opt_text(code, data)

    def _make_opt_prefix64(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_V6_PREFIX64 option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``asm_length``, ``asm_mprefix64``,
                ``ssm_length``, ``ssm_mprefix64``, ``unicast_length`` and
                ``uprefix64``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a prefix length is over 128, or its prefix has an
                octet set past those it takes.

        """
        return b''.join(self._make_dhcpv6_length_prefix(code, data.get(length, 0), data.get(prefix, '::'),
                                                        name=f'{name} prefix')
                        for name, length, prefix in (('ASM', 'asm_length', 'asm_mprefix64'),
                                                     ('SSM', 'ssm_length', 'ssm_mprefix64'),
                                                     ('unicast', 'unicast_length', 'uprefix64')))

    def _make_opt_binding_status(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the OPTION_F_BINDING_STATUS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``status``.

        Returns:
            Option data.

        """
        return self._make_pack(int(self._make_index(data.get('status', Enum_BindingStatus.ACTIVE), Enum_BindingStatus,
                                                    bits=8, name='binding status')), size=1)

    def _make_opt_connect_flags(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_CONNECT_FLAGS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``f`` and ``mbz``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('mbz', 0), bits=15, name=f'[Option {code}] MBZ bits') << 1
                               | (0x0001 if data.get('f', False) else 0), size=2)

    def _make_opt_dns_removal_info(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the OPTION_F_DNS_REMOVAL_INFO option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_dns_flags(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_DNS_FLAGS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``u``, ``s``, ``r``, ``f`` and ``mbz``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('mbz', 0), bits=12, name=f'[Option {code}] MBZ bits') << 4
                               | (0x0008 if data.get('u', False) else 0) | (0x0004 if data.get('s', False) else 0)
                               | (0x0002 if data.get('r', False) else 0) | (0x0001 if data.get('f', False) else 0),
                               size=2)

    def _make_opt_protocol_version(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_PROTOCOL_VERSION option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``major`` and ``minor``.

        Returns:
            Option data.

        """
        return b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=16, name=f'[Option {code}] {key}'),
                                        size=2) for key in ('major', 'minor'))

    def _make_opt_reconfigure_data(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_RECONFIGURE_DATA option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``time`` and ``key``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('time', 0), bits=32, name=f'[Option {code}] time'), size=4)
                + self._make_dhcpv6_octets(code, data.get('key', b''), name='reconfigure key'))

    def _make_opt_relationship_name(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_RELATIONSHIP_NAME option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``text``, a :obj:`str` written as UTF-8.

        Returns:
            Option data.

        Raises:
            ProtocolError: If ``text`` is neither a :obj:`str` UTF-8 can write nor
                octets.

        """
        text = data.get('text', '')
        if isinstance(text, str):
            try:
                return text.encode('utf-8')
            except UnicodeEncodeError:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid text: {text!r}') from None
        return self._make_dhcpv6_octets(code, text, name='text')

    def _make_opt_server_flags(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the OPTION_F_SERVER_FLAGS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``a``, ``s``, ``c`` and ``mbz``.

        Returns:
            Option data.

        """
        return self._make_pack(self._make_uint(data.get('mbz', 0), bits=5, name=f'[Option {code}] MBZ bits') << 3
                               | (0x04 if data.get('a', False) else 0) | (0x02 if data.get('s', False) else 0)
                               | (0x01 if data.get('c', False) else 0), size=1)

    def _make_opt_server_state(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the OPTION_F_SERVER_STATE option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``state``.

        Returns:
            Option data.

        """
        return self._make_pack(int(self._make_index(data.get('state', Enum_ServerState.NORMAL), Enum_ServerState,
                                                    bits=8, name='server state')), size=1)

    def _make_opt_sztp_redirect(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the DHCPv6 SZTP Redirect option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``uris``, each an ASCII :obj:`str` or
                octets.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a URI is neither, or longer than 65535 octets.

        """
        return self._make_dhcpv6_vectors(code, [self._make_dhcpv6_string(code, uri, encoding='ASCII', name='URI')
                                                for uri in data.get('uris', ())])

    def _make_opt_ia_ll(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Identity Association for Link-Layer Addresses option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid``, ``t1``, ``t2`` and ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_ia(code, data) + self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_lladdr(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Link-Layer Addresses option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``type``, ``address``, ``extra_addresses``,
                ``valid_lifetime`` and ``options``.

        Returns:
            Option data.

        """
        hardware = self._make_index(data.get('type', Enum_Hardware.Ethernet), Enum_Hardware, bits=16,
                                    name='link-layer type')
        address = self._make_dhcpv6_hwaddr(hardware, data.get('address', b''),
                                           name=f'[Option {code}] link-layer address')
        return (self._make_pack(int(hardware), size=2)
                + self._make_pack(self._make_uint(len(address), bits=16, name='link-layer length'), size=2)
                + address
                + b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=32, name=f'[Option {code}] {key}'),
                                           size=4) for key in ('extra_addresses', 'valid_lifetime'))
                + self._make_dhcpv6_options(data.get('options', ())))

    def _make_opt_slap_quad(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the QUAD option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``quadrants``, each a mapping of
                ``quadrant`` and ``preference``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a quadrant is malformed.
            UnexpectedKeyword: If a quadrant names a field its data model lacks.

        """
        out = bytearray()
        for item in data.get('quadrants', ()):
            self._check_dhcpv6_entry(code, item, Data_SLAPQuadrant, name='quadrant')
            out.append(self._make_uint(item.get('quadrant', 0), bits=8, name=f'[Option {code}] quadrant'))
            out.append(self._make_uint(item.get('preference', 0), bits=8, name=f'[Option {code}] preference'))
        return bytes(out)

    def _make_opt_dnr(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the DHCPv6 Encrypted DNS option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``service_priority``, ``adn``,
                ``addresses`` and ``svc_params``, each a mapping of ``key`` and
                ``value``; with neither of the last two, or both :obj:`None`, it
                is in the ADN-only mode.

        Returns:
            Option data.

        Raises:
            ProtocolError: If a field is longer than 65535 octets, or a service
                parameter is malformed.
            UnexpectedKeyword: If a service parameter names a field its data
                model lacks.

        """
        out = bytearray(self._make_pack(self._make_uint(data.get('service_priority', 0), bits=16,
                                                        name=f'[Option {code}] service priority'), size=2))
        out += self._make_dhcpv6_vectors(code, (self._make_dhcpv6_name(code, data.get('adn', '.')),))
        addresses, params = data.get('addresses'), data.get('svc_params')
        if addresses is None and params is None:
            return bytes(out)
        out += self._make_dhcpv6_vectors(code, (self._make_opt_addresses(code, {'addresses': addresses or ()}),))
        for param in params or ():
            self._check_dhcpv6_entry(code, param, Data_SvcParam, name='service parameter')
            out += self._make_pack(self._make_uint(param.get('key', 0), bits=16, name=f'[Option {code}] SvcParamKey'),
                                   size=2)
            out += self._make_dhcpv6_vectors(code, (self._make_dhcpv6_octets(code, param.get('value', b''),
                                                                             name='SvcParamValue'),))
        return bytes(out)

    def _make_opt_dist_manager(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an option naming a distribution manager.

        Args:
            code: Option code.
            data: Option fields, i.e. ``transport`` and ``name``.

        Returns:
            Option data.

        """
        return (self._make_pack(self._make_uint(data.get('transport', DOMTLS_TRANSPORT), bits=16,
                                                name=f'[Option {code}] supported transport'), size=2)
                + self._make_dhcpv6_name(code, data.get('name', '.')))

    def _make_opt_ia_srv6_locator(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Identity Association for SRv6 Locator option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid``, ``t1``, ``t2`` and ``options``.

        Returns:
            Option data.

        """
        return self._make_dhcpv6_ia(code, data) + self._make_dhcpv6_options(data.get('options', ()))

    def _make_opt_ialocator(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the IA Locator option.

        Args:
            code: Option code.
            data: Option fields, i.e. ``preferred_lifetime``, ``valid_lifetime``,
                ``algorithm``, ``reserved``, ``lb_len``, ``ln_len``, ``fun_len``,
                ``arg_len``, ``locator`` and ``options``.

        Returns:
            Option data.

        Raises:
            ProtocolError: If the SID lengths are invalid, or the locator has an
                octet set past those of its locator block and node.

        """
        lengths = [self._make_uint(data.get(key, 0), bits=8, name=f'[Option {code}] {key}')
                   for key in ('lb_len', 'ln_len', 'fun_len', 'arg_len')]
        bits = self._read_dhcpv6_sid(code, *lengths)
        return (b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=32, name=f'[Option {code}] {key}'),
                                         size=4) for key in ('preferred_lifetime', 'valid_lifetime'))
                + self._make_pack(self._make_uint(data.get('algorithm', 0), bits=8,
                                                  name=f'[Option {code}] algorithm'), size=1)
                + self._make_pack(self._make_uint(data.get('reserved', 0), bits=24,
                                                  name=f'[Option {code}] reserved bits'), size=3)
                + bytes(lengths)
                + self._make_dhcpv6_prefix(code, data.get('locator', '::'), bits, name='locator')
                + self._make_dhcpv6_options(data.get('options', ())))

    def _read_dhcpv6_data(self, code: 'Enum_Option', data: 'bytes') -> 'Union[Data_OptionData, bytes]':
        """Decode an option's data, by the parser :attr:`__option__` registers
        for its code.

        Args:
            code: Option code.
            data: Option data.

        Returns:
            The decoded data, or ``data`` itself where the parser refuses it,
            dropping the rules it found broken, which the octets break none of.

        """
        meth = self._lookup_registry(self.__option__, code)
        if isinstance(meth, str):
            parser = cast('OptionParser', getattr(self, f'_read_opt_{meth}', self._read_opt_unknown))
        else:
            parser = meth[0]
        mark = len(self._rules)
        try:
            with CaughtByCaller(ProtocolError):
                return parser(code, data)
        except ProtocolError:
            del self._rules[mark:]
            return data

    @staticmethod
    def _record_dhcpv6_auth(dhcpv6: 'Data_DHCPv6', status: 'DHCPv6AuthStatus', error: 'Optional[str]', *,
                            warns: 'bool' = False) -> 'None':
        """Record the outcome of acting on the Authentication option in ``dhcpv6``.

        Args:
            dhcpv6: Data model to record it in.
            status: Outcome.
            error: Why the digest did not verify, or :data:`None` where nothing failed.
            warns: Whether the outcome warns.

        """
        if warns:
            warn(cast('str', error), ProtocolWarning)
        dhcpv6.__update__(auth_status=status, auth_error=error)

    def _read_dhcpv6_size(self, code: 'Enum_Option', data: 'bytes', size: 'int', *, exact: 'bool' = False) -> 'None':
        """Check the length of an option's data, or of a part of it.

        Args:
            code: Option code.
            data: The octets.
            size: The least octets of the layout, or with ``exact``, its octets.
            exact: Whether ``data`` is ``size`` octets exactly.

        Raises:
            ProtocolError: If ``data`` is shorter, or with ``exact`` longer, as
                :meth:`_check_dhcpv6_length` refuses it.

        """
        self._check_dhcpv6_length(code, data, (size, exact))

    def _check_dhcpv6_length(self, code: 'Enum_Option', data: 'bytes', rule: 'LengthRule') -> 'None':
        """Refuse an option's data of a Length its reader does not decode.

        Args:
            code: Option code.
            data: The octets.
            rule: The Lengths the reader decodes, the fields of a
                :class:`~pcapkit.utilities.conformance.Length`; a multiple
                is bounded by the 16-bit Option Length.

        Raises:
            ProtocolError: If ``data`` breaks ``rule``, under every engine, as
                :func:`~pcapkit.utilities.conformance.check_length`
                refuses a structural Length (:issue:`3945`).

        """
        check_length(len(data), rule, None, name=f'{self.alias}: [Option {code}]', structural=True,
                     message='{name} invalid length: {length}')

    def _read_dhcpv6_hwaddr(self, hardware: 'Enum_Hardware', data: 'bytes') -> 'Union[str, bytes]':
        """Read a link-layer address.

        Args:
            hardware: Hardware type.
            data: The address's octets.

        Returns:
            A MAC address for an Ethernet or IEEE 802 type of six octets, the
            octets otherwise.

        """
        if hardware in (Enum_Hardware.Ethernet, Enum_Hardware.IEEE_802_Networks) and len(data) == 6:
            return self._read_mac_addr(data)
        return data

    def _make_dhcpv6_hwaddr(self, hardware: 'Enum_Hardware', value: 'Any', *, name: 'str') -> 'bytes':
        """Make a link-layer address.

        Args:
            hardware: Hardware type.
            value: A MAC address for an Ethernet or IEEE 802 type, or the octets.
            name: Name of the address, for the error message.

        Returns:
            The address's octets.

        Raises:
            ProtocolError: If ``value`` is neither.

        """
        if isinstance(value, str):
            if hardware in (Enum_Hardware.Ethernet, Enum_Hardware.IEEE_802_Networks):
                return self._make_mac_addr(value, size=None, name=name)
        elif isinstance(value, (bytes, bytearray)):
            return bytes(value)
        raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')

    def _read_dhcpv6_nested(self, code: 'Enum_Option', data: 'bytes') -> 'tuple[Data_Option, ...]':
        """Read the options an option encapsulates, as one more layer of the frame.

        Args:
            code: Option code.
            data: The options' octets.

        Returns:
            The options.

        Raises:
            ProtocolError: If an option runs past ``data``, or they are nested
                deeper than :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
                allows.

        """
        with self._enter_dhcpv6_layer(code):
            entries, remainder = self._split_dhcpv6_options(data)
            if remainder:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid options: {remainder!r} ends them')
            return self._read_dhcpv6_options(entries)

    def _enter_dhcpv6_layer(self, code: 'Enum_Option') -> 'AbstractContextManager[Token[int]]':
        """Count one more layer of the frame, for an option's nested contents.

        Args:
            code: Option code.

        Returns:
            The block :data:`~pcapkit.utilities.contextvars.frame_depth` counts the layer
            for, through :func:`~pcapkit.utilities.compat.scoped_set` (:issue:`4277`).

        Raises:
            ProtocolError: If the layer is past :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`.

        """
        depth = frame_depth.get() + 1
        limit = config.FRAME_LAYER_LIMIT
        if limit != -1 and depth > limit:
            raise ProtocolError(f'{self.alias}: [Option {code}] nested past the limit of {limit} layers')
        return scoped_set(frame_depth, depth)

    def _read_dhcpv6_uint(self, code: 'Enum_Option', data: 'bytes', *, size: 'int') -> 'Data_Number':
        """Read an option carrying one unsigned integer.

        Args:
            code: Option code.
            data: Option data.
            size: Octets of the integer.

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``data`` is not ``size`` octets.

        """
        self._read_dhcpv6_size(code, data, size, exact=True)
        return Data_Number(value=int.from_bytes(data, 'big'))

    def _read_dhcpv6_vectors(self, code: 'Enum_Option', data: 'bytes') -> 'tuple[bytes, ...]':
        """Read a run of vectors, each two octets of length and that many octets,
        as the User Class and Vendor Class options carry
        (:rfc:`9915#section-21.15`, :rfc:`9915#section-21.16`).

        Args:
            code: Option code.
            data: The vectors' octets.

        Returns:
            The vectors, in order; none for no octets.

        Raises:
            ProtocolError: If a vector runs past ``data``.

        """
        vectors = []  # type: list[bytes]
        pos = 0
        while pos < len(data):
            value, pos = self._read_vector(data, pos, size=2, what=f'[Option {code}] item')
            vectors.append(value)
        return tuple(vectors)

    def _make_dhcpv6_vectors(self, code: 'Enum_Option', vectors: 'Iterable[Any]') -> 'bytes':
        """Make a run of vectors, each two octets of length and that many octets.

        Args:
            code: Option code.
            vectors: The vectors.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If one is no octets or longer than 65535.

        """
        out = bytearray()
        for value in vectors:
            if not isinstance(value, (bytes, bytearray)) or len(value) > 0xFFFF:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid item: {value!r}')
            out += self._make_vector(bytes(value), size=2)
        return bytes(out)

    def _read_dhcpv6_fqdn(self, code: 'Enum_Option', data: 'bytes') -> 'str':
        """Read the domain name of the Client FQDN option, uncompressed.

        Args:
            code: Option code.
            data: The name's octets.

        Returns:
            The name in presentation form, ending in ``.`` where the root label
            ends it, i.e. where it is fully qualified; empty for no octets.

        Raises:
            ProtocolError: If a label runs past ``data``, or octets follow the
                root label.

        """
        if not data:
            return ''
        # NOTE: A root label appended reads a partial name, which has none, whole.
        labels, _, _, end = read_name(data + b'\x00', 0, compression=False, alias=f'{self.alias}: [Option {code}]')
        if end == len(data) + 1:
            return name_to_text(labels)[:-1]
        if end != len(data):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid name: octets after the root label')
        return name_to_text(labels)

    def _make_dhcpv6_ia(self, code: 'Enum_Option', data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the IAID, T1 and T2 of an identity association.

        Args:
            code: Option code.
            data: Option fields, i.e. ``iaid``, ``t1`` and ``t2``.

        Returns:
            Their octets.

        """
        return b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=32, name=name), size=4)
                        for key, name in (('iaid', 'IAID'), ('t1', 'T1'), ('t2', 'T2')))

    def _make_dhcpv6_octets(self, code: 'Enum_Option', value: 'Any', *, name: 'str') -> 'bytes':
        """Make octets of an option.

        Args:
            code: Option code.
            value: The octets.
            name: Name of the field, for the error message.

        Returns:
            ``value`` as :obj:`bytes`.

        Raises:
            ProtocolError: If ``value`` is no octets.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {value!r}')
        return bytes(value)

    def _make_dhcpv6_name(self, code: 'Enum_Option', name: 'Any') -> 'bytes':
        """Make a domain name, uncompressed.

        Args:
            code: Option code.
            name: The name in presentation form.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``name`` is no :obj:`str`, or malformed.

        """
        if not isinstance(name, str):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid name: {name!r}')
        alias = f'{self.alias}: [Option {code}]'
        return make_name(text_to_labels(name, alias=alias), alias=alias)

    def _read_dhcpv6_message(self, code: 'Enum_Option', data: 'bytes') -> 'Data_DHCPv6':
        """Read the DHCPv6 message an option carries, as one more layer of the
        frame, under the same context.

        Args:
            code: Option code.
            data: The message's octets.

        Returns:
            The message's data model.

        Raises:
            ProtocolError: If the message is refused, or it is nested deeper than
                :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` allows.

        """
        with self._enter_dhcpv6_layer(code):
            message = DHCPv6(data, len(data), context=self._exctx)
        return message.info

    def _make_dhcpv6_message(self, code: 'Enum_Option', message: 'Any') -> 'bytes':
        """Make the DHCPv6 message an option carries.

        Args:
            code: Option code.
            message: A message's data model, or its :obj:`dict`, or a
                :class:`DHCPv6` instance.

        Returns:
            The message's octets.

        Raises:
            ProtocolError: If ``message`` is none of these.

        """
        if isinstance(message, DHCPv6):
            return message.data
        if isinstance(message, (Data_DHCPv6, dict)):
            return DHCPv6.from_data(message).data
        raise ProtocolError(f'{self.alias}: [Option {code}] invalid message: {message!r}')

    def _read_dhcpv6_ntp_suboption(self, code: 'Enum_Option', kind: 'Enum_NTPSuboption',
                                   data: 'bytes') -> 'Union[IPv6Address, str, bytes]':
        """Read the data of a suboption of the NTP Server option (:rfc:`5908#section-4`).

        Args:
            code: Option code.
            kind: Suboption code.
            data: Suboption data.

        Returns:
            The address of a server or multicast address suboption of 16 octets,
            the domain name of a server FQDN suboption, uncompressed and filling
            ``data``, ending in ``.``; the octets otherwise.

        """
        if kind == Enum_NTPSuboption.NTP_SUBOPTION_SRV_FQDN:
            try:
                with CaughtByCaller(ProtocolError):
                    labels, _, _, end = read_name(data, 0, compression=False, alias=f'{self.alias}: [Option {code}]')
            except ProtocolError:
                return data
            return name_to_text(labels) if end == len(data) else data
        if kind in TIME_SOURCES and len(data) == 16:
            return ipaddress.IPv6Address(data)
        return data

    def _read_dhcpv6_suboptions(self, code: 'Enum_Option', data: 'bytes') -> 'tuple[tuple[int, bytes], ...]':
        """Read the sub-options of an option, each two octets of code, two of
        length and that many octets, as the MoS options carry them
        (:rfc:`5678#section-4`).

        Args:
            code: Option code.
            data: The sub-options' octets.

        Returns:
            Each sub-option's code and data, in order.

        Raises:
            ProtocolError: If a sub-option runs past ``data``.

        """
        entries, remainder = self._split_dhcpv6_options(data)
        if remainder:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid sub-options: {remainder!r} ends them')
        return tuple((number, body) for number, body, _ in entries)

    def _make_dhcpv6_suboptions(self, code: 'Enum_Option', suboptions: 'Iterable[Any]', model: 'Type[Info]',
                                maker: 'Callable[[Mapping[str, Any]], bytes]') -> 'bytes':
        """Make the sub-options of an option, each two octets of code, two of
        length and that many octets.

        Args:
            code: Option code.
            suboptions: Sub-options, each a mapping of ``code`` and the fields of
                ``model``.
            model: Data model of a sub-option.
            maker: Maker of a sub-option's data, given the sub-option.

        Returns:
            The sub-options' octets.

        Raises:
            ProtocolError: If a sub-option is no mapping.
            UnexpectedKeyword: If a sub-option holds a key that is no field of
                ``model``, which the maker would drop (:issue:`3572`).

        """
        out = bytearray()
        for suboption in suboptions:
            self._check_dhcpv6_entry(code, suboption, model, name='sub-option')
            body = maker(suboption)
            out += self._make_pack(self._make_uint(suboption.get('code', 0), bits=16,
                                                   name=f'[Option {code}] sub-option code'), size=2)
            out += self._make_pack(self._make_uint(len(body), bits=16, name=f'[Option {code}] sub-option length'),
                                   size=2)
            out += body
        return bytes(out)

    @staticmethod
    def _read_dhcpv6_prefix(data: 'bytes', length: 'int') -> 'tuple[IPv6Address, bool]':
        """Read an IPv6 prefix carried in the fewest octets its length takes.

        Args:
            data: The prefix's octets.
            length: Prefix length, in bits.

        Returns:
            The prefix, zero-filled to an IPv6 address, and whether a bit of its
            last octet past ``length`` is set.

        """
        spare = len(data) * 8 - length
        return (ipaddress.IPv6Address(data.ljust(16, b'\x00')),
                bool(int.from_bytes(data, 'big') & ((1 << spare) - 1)))

    def _make_dhcpv6_prefix(self, code: 'Enum_Option', value: 'Any', length: 'int', *, name: 'str') -> 'bytes':
        """Make an IPv6 prefix carried in the fewest octets its length takes.

        Args:
            code: Option code.
            value: The prefix, an IPv6 address.
            length: Prefix length, in bits.
            name: Name of the prefix, for the error message.

        Returns:
            The prefix's octets.

        Raises:
            ProtocolError: If ``value`` has an octet set past those ``length``
                takes, which would not read back.

        """
        address = parse_ip_address(value, f'{self.alias}: [Option {code}] {name}', version=6)
        size = (length + 7) // 8
        if any(address.packed[size:]):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {address}, octets set past its '
                                f'{length} bits')
        return address.packed[:size]

    def _read_dhcpv6_sid(self, code: 'Enum_Option', lb_len: 'int', ln_len: 'int', fun_len: 'int',
                         arg_len: 'int') -> 'int':
        """Check the SID lengths of an IA Locator option (:rfc:`10038#section-4.2`).

        Args:
            code: Option code.
            lb_len: Locator block length, in bits.
            ln_len: Locator node length, in bits.
            fun_len: Function length, in bits.
            arg_len: Arguments length, in bits.

        Returns:
            The locator's length, its block and node, in bits.

        Raises:
            ProtocolError: If the locator has no bits, or the SID over 128,
                which mark the option invalid.

        """
        bits = lb_len + ln_len
        if not bits or bits + fun_len + arg_len > 128:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid SID lengths: {lb_len}, {ln_len}, {fun_len} '
                                f'and {arg_len} bits')
        return bits

    def _read_dhcpv6_length_prefix(self, code: 'Enum_Option', data: 'bytes', offset: 'int', *,
                                   name: 'str' = 'IPv6 prefix') -> 'tuple[int, IPv6Address, int]':
        """Read an IPv6 prefix after the octet of its length, in the fewest octets
        that length takes.

        Args:
            code: Option code.
            data: Option data.
            offset: Offset of the prefix length in ``data``.
            name: Name of the prefix, for the error message.

        Returns:
            The prefix length, the prefix, zero-filled to an IPv6 address with its
            bits past that length kept, and the offset past it.

        Raises:
            ProtocolError: If the prefix length is over 128, or ``data`` is
                shorter than the prefix.

        """
        length = data[offset]
        if length > 128:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name} length: {length}, over 128')
        end = offset + 1 + (length + 7) // 8
        self._read_dhcpv6_size(code, data, end)
        return length, self._read_dhcpv6_prefix(data[offset + 1:end], length)[0], end

    def _make_dhcpv6_length_prefix(self, code: 'Enum_Option', length: 'Any', value: 'Any', *,
                                   name: 'str' = 'IPv6 prefix') -> 'bytes':
        """Make an IPv6 prefix after the octet of its length, in the fewest octets
        that length takes.

        Args:
            code: Option code.
            length: Prefix length, in bits.
            value: The prefix, an IPv6 address.
            name: Name of the prefix, for the error message.

        Returns:
            The prefix length's octet, then the prefix's octets.

        Raises:
            ProtocolError: If the prefix length is over 128, or the prefix has an
                octet set past those it takes.

        """
        length = self._make_uint(length, bits=8, name=f'[Option {code}] {name} length')
        if length > 128:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name} length: {length}, over 128')
        return self._make_pack(length, size=1) + self._make_dhcpv6_prefix(code, value, length, name=name)

    def _read_dhcpv6_container(self, code: 'Enum_Option', data: 'bytes', site: 'Site') -> 'tuple[Data_Option, ...]':
        """Read the options of a softwire container option, each of which it
        carries a bounded number of, as
        :data:`~pcapkit.protocols.application.dhcpv6.const.SOFTWIRE_CONTAINERS`
        says.

        Args:
            code: Option code.
            data: Option data.
            site: The rule a number out of its bounds breaks.

        Returns:
            The options.

        Raises:
            ProtocolError: If an option runs past ``data``.

        """
        options = self._read_dhcpv6_nested(code, data)
        for number, (least, most) in SOFTWIRE_CONTAINERS[code].items():
            count, name = sum(option.code == number for option in options), Enum_Option.get(number).name
            if count < least:
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid options: {count} {name}, '
                                       f'under its minimum of {least}', site)
            elif most is not None and count > most:
                self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid options: {count} {name}, '
                                       f'over its maximum of {most}', site)
        return options

    def _read_dhcpv6_string(self, code: 'Enum_Option', data: 'bytes', *, encoding: 'str', name: 'str',
                            site: 'Site') -> 'Union[str, bytes]':
        """Read text of an option, in the encoding its specification names.

        Args:
            code: Option code.
            data: The text's octets.
            encoding: The encoding, ``UTF-8`` or ``ASCII``.
            name: Name of the text, for the message.
            site: The rule octets not in ``encoding`` break.

        Returns:
            The text, or its octets where they are not in ``encoding``.

        """
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            self._read_dhcpv6_rule(f'{self.alias}: [Option {code}] invalid {name}: {data!r}, not {encoding}', site)
        return data

    def _make_dhcpv6_string(self, code: 'Enum_Option', value: 'Any', *, encoding: 'str', name: 'str') -> 'bytes':
        """Make text of an option, a :obj:`str` written in ``encoding``, or octets.

        Args:
            code: Option code.
            value: The text.
            encoding: The encoding, ``UTF-8`` or ``ASCII``.
            name: Name of the text, for the error message.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``value`` is neither a :obj:`str` ``encoding`` can
                write nor octets.

        """
        if isinstance(value, str):
            try:
                return value.encode(encoding)
            except UnicodeEncodeError:
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {value!r}') from None
        return self._make_dhcpv6_octets(code, value, name=name)

    def _read_dhcpv6_fixed(self, value: 'int', *, bits: 'int', fraction: 'int') -> 'float':
        """Read a two's-complement fixed-point number, the low bits of ``value``.

        Args:
            value: The bits, the number in its lowest ``bits``.
            bits: Width of the number, in bits.
            fraction: Of those, its fractional bits.

        Returns:
            The number.

        """
        return self._read_sint(value & ((1 << bits) - 1), bits) / (1 << fraction)

    def _make_dhcpv6_fixed(self, code: 'Enum_Option', value: 'Any', *, bits: 'int', fraction: 'int',
                           name: 'str') -> 'int':
        """Make a two's-complement fixed-point number, rounded to the nearest of
        its bits.

        Args:
            code: Option code.
            value: The number, an :obj:`int` or a :obj:`float`.
            bits: Width of the number, in bits.
            fraction: Of those, its fractional bits.
            name: Name of the number, for the error message.

        Returns:
            Its bits, as an unsigned integer.

        Raises:
            ProtocolError: If ``value`` is no number, or does not fit in ``bits``.

        """
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {value!r}')
        try:
            scaled = round(value * (1 << fraction))
        except (OverflowError, ValueError):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {value!r}') from None
        return self._make_sint(scaled, bits=bits, name=f'[Option {code}] {name}')

    def _read_dhcpv6_kerberos(self, code: 'Enum_Option', data: 'bytes', *, kind: 'str') -> 'Optional[Any]':
        """Read a Kerberos ``Realm`` or ``PrincipalName`` (:rfc:`4120#section-5.2.2`)
        through |pycrate|_.

        Args:
            code: Option code.
            data: Its DER encoding.
            kind: The type, ``Realm`` or ``PrincipalName``.

        Returns:
            The value as |pycrate|_ gives it, a :obj:`str` realm, or a mapping of
            ``name-type`` and ``name-string``; :data:`None` where |pycrate|_ is
            not installed.

        Raises:
            ProtocolError: If ``data`` is not the DER encoding of one, or a name
                in it is not ASCII or holds an escape.

        """
        spec = _kerberos(kind)
        if spec is None:
            return None
        try:
            spec.from_der(data)
            value, der = spec.get_val(), spec.to_der()
        except Exception as exc:
            # NOTE: `Exception` on purpose, as in the AP family: pycrate raises `ASN1Err`, a codec error, or
            # `IndexError` cut short, none a pcapkit exception.
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {kind}: {data!r}') from exc
        # NOTE: pycrate reads past trailing octets, a long-form length and a string cut short, so
        # only octets it encodes again as they were are DER.
        if der != data:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {kind}: {data!r}, not DER')
        # NOTE: in a GeneralString an escape designates a character set (RFC 4120, section 5.2.1), and IA5
        # characters need none, so a name with one is not a KerberosString.
        if any('\x1b' in name for name in ((value,) if kind == 'Realm' else value['name-string'])):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {kind}: {data!r}, with an escape')
        return value

    def _make_dhcpv6_kerberos(self, code: 'Enum_Option', value: 'Any', *, kind: 'str') -> 'bytes':
        """Make a Kerberos ``Realm`` or ``PrincipalName`` (:rfc:`4120#section-5.2.2`)
        through |pycrate|_.

        Args:
            code: Option code.
            value: The value as |pycrate|_ takes it, a :obj:`str` realm, or a
                mapping of ``name-type`` and ``name-string``.
            kind: The type, ``Realm`` or ``PrincipalName``.

        Returns:
            Its DER encoding.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or a name is not an
                ASCII :obj:`str`, or does not read back.

        """
        for name in ((value,) if kind == 'Realm' else value['name-string']):
            if not (isinstance(name, str) and name.isascii()):
                raise ProtocolError(f'{self.alias}: [Option {code}] invalid {kind} name: {name!r}')
        spec = _kerberos(kind)
        if spec is None:
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {kind}: {value!r}, which needs the optional '
                                '"pycrate" dependency to make; pip install pypcapkit[asn1]')
        spec.set_val(value)
        der = spec.to_der()  # type: bytes
        # NOTE: reading it back refuses a name with an escape, as on a parse.
        self._read_dhcpv6_kerberos(code, der, kind=kind)
        return der

    def _check_dhcpv6_entry(self, code: 'Enum_Option', entry: 'Any', model: 'Type[Info]', *, name: 'str') -> 'None':
        """Check an entry of an option's fields, such as a RADIUS attribute or a
        sub-option (see :meth:`_make_dhcpv6_suboptions`), is a mapping of the
        fields of its data model.

        Args:
            code: Option code.
            entry: The entry.
            model: Its data model.
            name: Name of the entry, for the error message.

        Raises:
            ProtocolError: If ``entry`` is no mapping.
            UnexpectedKeyword: If ``entry`` names a field ``model`` lacks, as
                :meth:`~pcapkit.protocols.protocol.ProtocolBase._check_entry`
                raises, taking the metadata keys too.

        """
        if not isinstance(entry, collections.abc.Mapping):
            raise ProtocolError(f'{self.alias}: [Option {code}] invalid {name}: {entry!r}')
        # NOTE: A parsed entry holds its own fields; one whose model's source cannot be read is not checked.
        if not isinstance(entry, Info) and _fields_of(model) is not None:
            self._check_entry(entry, model, name=f'[Option {code}] {name}', metadata=True)
