# -*- coding: utf-8 -*-
"""ICMPv6 - Internet Control Message Protocol for IPv6
=========================================================

.. module:: pcapkit.protocols.internet.icmpv6.protocol

:mod:`pcapkit.protocols.internet.icmpv6.protocol` contains
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` only,
which implements the extractor for Internet Control
Message Protocol for IPv6 (ICMPv6) [*]_, whose structure
is described as below:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``icmpv6.type``           Type
  1           8   ``icmpv6.code``           Code
  2          16   ``icmpv6.checksum``       Checksum
  4          32   ``icmpv6.data``           Message Body
======= ========= ======================= ===================================

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol_for_IPv6

.. versionadded:: 1.6.0

"""
import collections.abc
import hashlib
import ipaddress
import operator
from typing import TYPE_CHECKING, cast

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmpv6.aro_status import AROStatus as Enum_AROStatus
from pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix import \
    DuplicateAddressConfirmationCodeSuffix as Enum_DuplicateAddressConfirmationCodeSuffix
from pcapkit.const.icmpv6.duplicate_address_request_code_suffix import \
    DuplicateAddressRequestCodeSuffix as Enum_DuplicateAddressRequestCodeSuffix
from pcapkit.const.icmpv6.fmipv6_message_type import FMIPv6MessageType as Enum_FMIPv6MessageType
from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.icmpv6.p_field import PField as Enum_PField
from pcapkit.const.icmpv6.qtype import Qtype as Enum_Qtype
from pcapkit.const.icmpv6.router_preference import RouterPreference as Enum_RouterPreference
from pcapkit.const.icmpv6.type import Type as Enum_Type
from pcapkit.const.igmp.record_type import RecordType as Enum_RecordType
from pcapkit.const.ipv6.seed_id import SeedID as Enum_SeedID
from pcapkit.const.mh.cga_extension import CGAExtension as Enum_CGAExtension
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.cga.data import CGAExtension as Data_CGAExtension
from pcapkit.corekit.cga.reader import read_extension_fields
from pcapkit.corekit.cga.schema import MultiPrefixExtension as Schema_MultiPrefixExtension
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import Checksum, Context, Cover, compute_declared, no_ipv6_pseudo
from pcapkit.corekit.const.domain_name import NAME_LIMIT
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.declared_length import check_declared, declared_octets, keep_declared
from pcapkit.corekit.schema.der import EMPTY_SPKI, der_size, spki_shaped
from pcapkit.corekit.schema.domain_name import (make_name, name_length, name_to_text, read_name,
                                                text_to_labels)
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.short_read import carry_cut, cut_at, field_cut, hoist_short_read
from pcapkit.protocols.data import Data
from pcapkit.protocols.internet.icmp.data import Extension as Data_Extension
from pcapkit.protocols.internet.icmp.data import MobilityMessage as Data_MobilityMessage
from pcapkit.protocols.internet.icmp.protocol import ICMP
from pcapkit.protocols.internet.icmpv6.const import (_WIRESHARK_MAX_DNAME_LEN, CODE_REGISTRIES,
                                                     DUPLICATE_ADDRESS_OPTIONS_OFFSET,
                                                     DUPLICATE_ADDRESS_ROVR_LENGTH,
                                                     FMIPV6_OPTIONS_OFFSET, IND_REQUIRED_OPTIONS,
                                                     MIPV6_FIXED_LENGTH, MLD_FIXED_LENGTH,
                                                     MLDV2_QUERY_SOURCES_OFFSET, MPL_SEED_ID_LENGTH,
                                                     ND_MESSAGE_TYPES, ND_OPTIONS_OFFSET, NI_FLAGS,
                                                     PREF64_PREFIX_LENGTH, RESERVED_BITS,
                                                     RESERVED_MIMIC, RESERVED_WHERE,
                                                     SEND_OPTIONS_OFFSET, SPARE_BITS,
                                                     TRUST_ANCHOR_EXPERIMENTAL,
                                                     TRUST_ANCHOR_SKI_HASHES)
from pcapkit.protocols.internet.icmpv6.data import AddressListOption as Data_AddressListOption
from pcapkit.protocols.internet.icmpv6.data import \
    AddressRegistrationOption as Data_AddressRegistrationOption
from pcapkit.protocols.internet.icmpv6.data import \
    AdvertisementIntervalOption as Data_AdvertisementIntervalOption
from pcapkit.protocols.internet.icmpv6.data import \
    AuthoritativeBorderRouterOption as Data_AuthoritativeBorderRouterOption
from pcapkit.protocols.internet.icmpv6.data import CaptivePortalOption as Data_CaptivePortalOption
from pcapkit.protocols.internet.icmpv6.data import CertificateOption as Data_CertificateOption
from pcapkit.protocols.internet.icmpv6.data import \
    CertificationPathAdvertisement as Data_CertificationPathAdvertisement
from pcapkit.protocols.internet.icmpv6.data import \
    CertificationPathSolicitation as Data_CertificationPathSolicitation
from pcapkit.protocols.internet.icmpv6.data import CGAOption as Data_CGAOption
from pcapkit.protocols.internet.icmpv6.data import CGAParameters as Data_CGAParameters
from pcapkit.protocols.internet.icmpv6.data import CompressedName as Data_CompressedName
from pcapkit.protocols.internet.icmpv6.data import \
    CryptoIDParametersOption as Data_CryptoIDParametersOption
from pcapkit.protocols.internet.icmpv6.data import \
    DestinationUnreachable as Data_DestinationUnreachable
from pcapkit.protocols.internet.icmpv6.data import DNSSLOption as Data_DNSSLOption
from pcapkit.protocols.internet.icmpv6.data import \
    DuplicateAddressConfirmation as Data_DuplicateAddressConfirmation
from pcapkit.protocols.internet.icmpv6.data import \
    DuplicateAddressRequest as Data_DuplicateAddressRequest
from pcapkit.protocols.internet.icmpv6.data import Echo as Data_Echo
from pcapkit.protocols.internet.icmpv6.data import ExperimentalMobility as Data_ExperimentalMobility
from pcapkit.protocols.internet.icmpv6.data import ExtendedEchoReply as Data_ExtendedEchoReply
from pcapkit.protocols.internet.icmpv6.data import ExtendedEchoRequest as Data_ExtendedEchoRequest
from pcapkit.protocols.internet.icmpv6.data import FMIPv6 as Data_FMIPv6
from pcapkit.protocols.internet.icmpv6.data import FMIPv6Message as Data_FMIPv6Message
from pcapkit.protocols.internet.icmpv6.data import \
    HomeAgentAddressDiscoveryReply as Data_HomeAgentAddressDiscoveryReply
from pcapkit.protocols.internet.icmpv6.data import \
    HomeAgentAddressDiscoveryRequest as Data_HomeAgentAddressDiscoveryRequest
from pcapkit.protocols.internet.icmpv6.data import \
    HomeAgentInformationOption as Data_HomeAgentInformationOption
from pcapkit.protocols.internet.icmpv6.data import ICMPv6 as Data_ICMPv6
from pcapkit.protocols.internet.icmpv6.data import ILNPLocator as Data_ILNPLocator
from pcapkit.protocols.internet.icmpv6.data import ILNPv6LocatorUpdate as Data_ILNPv6LocatorUpdate
from pcapkit.protocols.internet.icmpv6.data import \
    InverseNeighborDiscovery as Data_InverseNeighborDiscovery
from pcapkit.protocols.internet.icmpv6.data import \
    LinkLayerAddressOption as Data_LinkLayerAddressOption
from pcapkit.protocols.internet.icmpv6.data import MatchReport as Data_MatchReport
from pcapkit.protocols.internet.icmpv6.data import MLDv1 as Data_MLDv1
from pcapkit.protocols.internet.icmpv6.data import MLDv2Query as Data_MLDv2Query
from pcapkit.protocols.internet.icmpv6.data import MLDv2Report as Data_MLDv2Report
from pcapkit.protocols.internet.icmpv6.data import \
    MobilePrefixAdvertisement as Data_MobilePrefixAdvertisement
from pcapkit.protocols.internet.icmpv6.data import \
    MobilePrefixSolicitation as Data_MobilePrefixSolicitation
from pcapkit.protocols.internet.icmpv6.data import MPLControlMessage as Data_MPLControlMessage
from pcapkit.protocols.internet.icmpv6.data import MPLSeedInfo as Data_MPLSeedInfo
from pcapkit.protocols.internet.icmpv6.data import MTUOption as Data_MTUOption
from pcapkit.protocols.internet.icmpv6.data import \
    MulticastAddressRecord as Data_MulticastAddressRecord
from pcapkit.protocols.internet.icmpv6.data import \
    MulticastRouterAdvertisement as Data_MulticastRouterAdvertisement
from pcapkit.protocols.internet.icmpv6.data import \
    MulticastRouterDiscovery as Data_MulticastRouterDiscovery
from pcapkit.protocols.internet.icmpv6.data import NDOption as Data_NDOption
from pcapkit.protocols.internet.icmpv6.data import NDPSignatureOption as Data_NDPSignatureOption
from pcapkit.protocols.internet.icmpv6.data import \
    NeighborAdvertisement as Data_NeighborAdvertisement
from pcapkit.protocols.internet.icmpv6.data import NeighborSolicitation as Data_NeighborSolicitation
from pcapkit.protocols.internet.icmpv6.data import NodeAddress as Data_NodeAddress
from pcapkit.protocols.internet.icmpv6.data import NodeInformationQuery as Data_NodeInformationQuery
from pcapkit.protocols.internet.icmpv6.data import \
    NodeInformationResponse as Data_NodeInformationResponse
from pcapkit.protocols.internet.icmpv6.data import NodeName as Data_NodeName
from pcapkit.protocols.internet.icmpv6.data import NonceOption as Data_NonceOption
from pcapkit.protocols.internet.icmpv6.data import PacketTooBig as Data_PacketTooBig
from pcapkit.protocols.internet.icmpv6.data import ParameterProblem as Data_ParameterProblem
from pcapkit.protocols.internet.icmpv6.data import PREF64Option as Data_PREF64Option
from pcapkit.protocols.internet.icmpv6.data import \
    PrefixControlOperation as Data_PrefixControlOperation
from pcapkit.protocols.internet.icmpv6.data import \
    PrefixInformationOption as Data_PrefixInformationOption
from pcapkit.protocols.internet.icmpv6.data import \
    RAFlagsExtensionOption as Data_RAFlagsExtensionOption
from pcapkit.protocols.internet.icmpv6.data import RawName as Data_RawName
from pcapkit.protocols.internet.icmpv6.data import RDNSSOption as Data_RDNSSOption
from pcapkit.protocols.internet.icmpv6.data import Redirect as Data_Redirect
from pcapkit.protocols.internet.icmpv6.data import \
    RedirectedHeaderOption as Data_RedirectedHeaderOption
from pcapkit.protocols.internet.icmpv6.data import \
    RouteInformationOption as Data_RouteInformationOption
from pcapkit.protocols.internet.icmpv6.data import RouterAdvertisement as Data_RouterAdvertisement
from pcapkit.protocols.internet.icmpv6.data import RouterRenumbering as Data_RouterRenumbering
from pcapkit.protocols.internet.icmpv6.data import RouterSolicitation as Data_RouterSolicitation
from pcapkit.protocols.internet.icmpv6.data import SignatureOption as Data_SignatureOption
from pcapkit.protocols.internet.icmpv6.data import \
    SixLoWPANCapabilityIndicationOption as Data_SixLoWPANCapabilityIndicationOption
from pcapkit.protocols.internet.icmpv6.data import \
    SixLoWPANContextOption as Data_SixLoWPANContextOption
from pcapkit.protocols.internet.icmpv6.data import TimeExceeded as Data_TimeExceeded
from pcapkit.protocols.internet.icmpv6.data import TimestampOption as Data_TimestampOption
from pcapkit.protocols.internet.icmpv6.data import TrustAnchorOption as Data_TrustAnchorOption
from pcapkit.protocols.internet.icmpv6.data import Unknown as Data_Unknown
from pcapkit.protocols.internet.icmpv6.data import UnknownOption as Data_UnknownOption
from pcapkit.protocols.internet.icmpv6.data import UsePrefixPart as Data_UsePrefixPart
from pcapkit.protocols.internet.icmpv6.schema import AddressListOption as Schema_AddressListOption
from pcapkit.protocols.internet.icmpv6.schema import \
    AddressRegistrationOption as Schema_AddressRegistrationOption
from pcapkit.protocols.internet.icmpv6.schema import \
    AdvertisementIntervalOption as Schema_AdvertisementIntervalOption
from pcapkit.protocols.internet.icmpv6.schema import \
    AuthoritativeBorderRouterOption as Schema_AuthoritativeBorderRouterOption
from pcapkit.protocols.internet.icmpv6.schema import \
    CaptivePortalOption as Schema_CaptivePortalOption
from pcapkit.protocols.internet.icmpv6.schema import CertificateOption as Schema_CertificateOption
from pcapkit.protocols.internet.icmpv6.schema import \
    CertificationPathAdvertisement as Schema_CertificationPathAdvertisement
from pcapkit.protocols.internet.icmpv6.schema import \
    CertificationPathSolicitation as Schema_CertificationPathSolicitation
from pcapkit.protocols.internet.icmpv6.schema import CGAOption as Schema_CGAOption
from pcapkit.protocols.internet.icmpv6.schema import \
    CryptoIDParametersOption as Schema_CryptoIDParametersOption
from pcapkit.protocols.internet.icmpv6.schema import \
    DestinationUnreachable as Schema_DestinationUnreachable
from pcapkit.protocols.internet.icmpv6.schema import DNSSLOption as Schema_DNSSLOption
from pcapkit.protocols.internet.icmpv6.schema import DuplicateAddress as Schema_DuplicateAddress
from pcapkit.protocols.internet.icmpv6.schema import Echo as Schema_Echo
from pcapkit.protocols.internet.icmpv6.schema import \
    ExperimentalMobility as Schema_ExperimentalMobility
from pcapkit.protocols.internet.icmpv6.schema import ExtendedEchoReply as Schema_ExtendedEchoReply
from pcapkit.protocols.internet.icmpv6.schema import \
    ExtendedEchoRequest as Schema_ExtendedEchoRequest
from pcapkit.protocols.internet.icmpv6.schema import FMIPv6 as Schema_FMIPv6
from pcapkit.protocols.internet.icmpv6.schema import \
    HomeAgentAddressDiscoveryReply as Schema_HomeAgentAddressDiscoveryReply
from pcapkit.protocols.internet.icmpv6.schema import \
    HomeAgentAddressDiscoveryRequest as Schema_HomeAgentAddressDiscoveryRequest
from pcapkit.protocols.internet.icmpv6.schema import \
    HomeAgentInformationOption as Schema_HomeAgentInformationOption
from pcapkit.protocols.internet.icmpv6.schema import ICMPv6 as Schema_ICMPv6
from pcapkit.protocols.internet.icmpv6.schema import ICMPv6Type as Schema_ICMPv6Type
from pcapkit.protocols.internet.icmpv6.schema import \
    ILNPv6LocatorUpdate as Schema_ILNPv6LocatorUpdate
from pcapkit.protocols.internet.icmpv6.schema import \
    InverseNeighborDiscovery as Schema_InverseNeighborDiscovery
from pcapkit.protocols.internet.icmpv6.schema import \
    LinkLayerAddressOption as Schema_LinkLayerAddressOption
from pcapkit.protocols.internet.icmpv6.schema import MLDQuery as Schema_MLDQuery
from pcapkit.protocols.internet.icmpv6.schema import MLDv1 as Schema_MLDv1
from pcapkit.protocols.internet.icmpv6.schema import \
    MLDv2QueryExtension as Schema_MLDv2QueryExtension
from pcapkit.protocols.internet.icmpv6.schema import MLDv2Report as Schema_MLDv2Report
from pcapkit.protocols.internet.icmpv6.schema import \
    MobilePrefixAdvertisement as Schema_MobilePrefixAdvertisement
from pcapkit.protocols.internet.icmpv6.schema import \
    MobilePrefixSolicitation as Schema_MobilePrefixSolicitation
from pcapkit.protocols.internet.icmpv6.schema import MPLControlMessage as Schema_MPLControlMessage
from pcapkit.protocols.internet.icmpv6.schema import MTUOption as Schema_MTUOption
from pcapkit.protocols.internet.icmpv6.schema import \
    MulticastAddressRecord as Schema_MulticastAddressRecord
from pcapkit.protocols.internet.icmpv6.schema import \
    MulticastRouterAdvertisement as Schema_MulticastRouterAdvertisement
from pcapkit.protocols.internet.icmpv6.schema import \
    MulticastRouterDiscovery as Schema_MulticastRouterDiscovery
from pcapkit.protocols.internet.icmpv6.schema import NDOption as Schema_NDOption
from pcapkit.protocols.internet.icmpv6.schema import NDPSignatureOption as Schema_NDPSignatureOption
from pcapkit.protocols.internet.icmpv6.schema import \
    NeighborAdvertisement as Schema_NeighborAdvertisement
from pcapkit.protocols.internet.icmpv6.schema import \
    NeighborSolicitation as Schema_NeighborSolicitation
from pcapkit.protocols.internet.icmpv6.schema import NodeInformation as Schema_NodeInformation
from pcapkit.protocols.internet.icmpv6.schema import NonceOption as Schema_NonceOption
from pcapkit.protocols.internet.icmpv6.schema import PacketTooBig as Schema_PacketTooBig
from pcapkit.protocols.internet.icmpv6.schema import ParameterProblem as Schema_ParameterProblem
from pcapkit.protocols.internet.icmpv6.schema import PREF64Option as Schema_PREF64Option
from pcapkit.protocols.internet.icmpv6.schema import \
    PrefixInformationOption as Schema_PrefixInformationOption
from pcapkit.protocols.internet.icmpv6.schema import \
    RAFlagsExtensionOption as Schema_RAFlagsExtensionOption
from pcapkit.protocols.internet.icmpv6.schema import RDNSSOption as Schema_RDNSSOption
from pcapkit.protocols.internet.icmpv6.schema import Redirect as Schema_Redirect
from pcapkit.protocols.internet.icmpv6.schema import \
    RedirectedHeaderOption as Schema_RedirectedHeaderOption
from pcapkit.protocols.internet.icmpv6.schema import \
    RouteInformationOption as Schema_RouteInformationOption
from pcapkit.protocols.internet.icmpv6.schema import \
    RouterAdvertisement as Schema_RouterAdvertisement
from pcapkit.protocols.internet.icmpv6.schema import RouterRenumbering as Schema_RouterRenumbering
from pcapkit.protocols.internet.icmpv6.schema import RouterSolicitation as Schema_RouterSolicitation
from pcapkit.protocols.internet.icmpv6.schema import SignatureOption as Schema_SignatureOption
from pcapkit.protocols.internet.icmpv6.schema import \
    SixLoWPANCapabilityIndicationOption as Schema_SixLoWPANCapabilityIndicationOption
from pcapkit.protocols.internet.icmpv6.schema import \
    SixLoWPANContextOption as Schema_SixLoWPANContextOption
from pcapkit.protocols.internet.icmpv6.schema import TimeExceeded as Schema_TimeExceeded
from pcapkit.protocols.internet.icmpv6.schema import TimestampOption as Schema_TimestampOption
from pcapkit.protocols.internet.icmpv6.schema import TrustAnchorOption as Schema_TrustAnchorOption
from pcapkit.protocols.internet.icmpv6.schema import Unknown as Schema_Unknown
from pcapkit.protocols.internet.icmpv6.schema import UnknownOption as Schema_UnknownOption
from pcapkit.protocols.internet.icmpv6.schema import (_mldv2_record_overrun,
                                                      _wireshark_additional_data,
                                                      duplicate_address_edar,
                                                      fmipv6_message_present, nd_option_octets)
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _computes
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.compat import scoped_set
from pcapkit.utilities.conformance import (Rule, RuleSet, anomalous, engine_verdict, nonconforming,
                                           report)
from pcapkit.utilities.contextvars import (constructing, frame_depth, scapy_nd_option_reader,
                                           scapy_reads_captured)
from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, hold_warnings, warn

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import (Any, Callable, DefaultDict, Dict, Iterable, List, Literal, Mapping,
                        Optional, Tuple, Union)

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.protocols.internet.icmpv6.schema import DuplicateAddressStatus, EDARFlags
    from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
    from pcapkit.utilities.conformance import Verdict

    TypeParser = Callable[[Schema_ICMPv6Type, NamedArg(Schema_ICMPv6, 'header'), NamedArg(int, 'length')],
                          Data_ICMPv6]
    TypeConstructor = Callable[[Enum_Type, DefaultArg(Optional[Data_ICMPv6]), KwArg(Any)], Schema_ICMPv6Type]

    NDOptions = OrderedMultiDict[Enum_NDOption, Data_NDOption]
    NDOptionsLike = Union[NDOptions, List[Union[Schema_NDOption, Tuple[Union[Enum_NDOption, int], Dict[str, Any]],
                                                bytes]]]
    OptionParser = Callable[[Schema_NDOption, NamedArg(NDOptions, 'options')], Data_NDOption]
    OptionConstructor = Callable[[Enum_NDOption, DefaultArg(Optional[Data_NDOption]), KwArg(Any)],
                                 Schema_NDOption]

__all__ = ['ICMPv6']


def _read_cover(layer: 'ICMPv6', octets: 'bytes', schema: 'Schema_ICMPv6',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The message, behind the pseudo-header; or
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
        where :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` has it.

    """
    if no_ipv6_pseudo(context):
        return ChecksumStatus.NO_PSEUDO_HEADER
    return Cover(octets)


def _make_cover(layer: 'ICMPv6', octets: 'bytes', schema: 'Schema_ICMPv6',  # pylint: disable=unused-argument
                context: 'Context') -> 'Optional[Cover]':
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the message built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The message, behind the pseudo-header; or :data:`None` where
        :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` has it.

    """
    if no_ipv6_pseudo(context):
        return None
    return Cover(octets)


def _wireshark_additional_data_short(schema: 'Schema_MLDv2Report') -> 'bool':
    """Whether Wireshark ends an MLDv2 Report "Malformed Packet" over its Additional Data.

    Args:
        schema: The Report, which its data holds whole.

    Returns:
        :data:`True` where ``dissect_mldrv2`` reads a record past the end of the
        message, as :func:`~pcapkit.protocols.internet.icmpv6.schema._wireshark_additional_data`
        counts it (:issue:`3434`).

    """
    return _wireshark_additional_data(schema.__buffer__['records'] + schema.data, schema.num_records) >= 0


def _wireshark_record_overrun(start: 'int', end: 'int', length: 'int') -> 'bool':
    """Whether Wireshark refuses an MLDv2 Report whose Number of Records or Aux Data Len runs past it.

    Args:
        start: The octet the record starts at, past the 8 ahead of the records.
        end: The octet past the field the message ends inside, counted alike.
        length: The message's length.

    Returns:
        :data:`True` where the message ends past the record's start and inside
        that field, where ``dissect_mldrv2`` throws; :data:`False` otherwise
        (:issue:`3444`).

    """
    return 8 + start < length < 8 + end


def _wireshark_cga_parameters(field: 'bytes') -> 'bool':
    """Whether Wireshark refuses CGA Parameters that hold no whole fields.

    Args:
        field: The option's CGA Parameters and Padding.

    Returns:
        :data:`True` where they end before the public key's DER length, or hold
        no DER encoding there; :data:`False` otherwise, as unset.

    """
    return len(field) < 27 or der_size(field[25:])[0] is None


def _wireshark_public_key(tag: 'int') -> 'bool':
    """Whether Wireshark accepts a CGA public key that is not one DER SEQUENCE.

    Args:
        tag: The key's first octet.

    Returns:
        :data:`True` for a SEQUENCE's tag, whose length DER bars; :data:`False`
        for any other, as unset.

    """
    return tag == 0x30


def _wireshark_domain_name(name: 'bytes') -> 'bool':
    """Whether Wireshark flags a Trust Anchor Name of Name Type 2.

    Args:
        name: The Name.

    Returns:
        :data:`True` for one with a nonzero octet past its first zero, as ASCII,
        each octet over 0x7F read as U+FFFD's 3 octets, up to the Name's length,
        which tshark flags (:file:`proto.c`), so it is as unset (:issue:`3316`);
        :data:`False` otherwise.

    """
    text = name.decode('ascii', 'replace').encode()
    zero = text.find(b'\0')
    return zero >= 0 and any(text[zero:len(name)])


def _wireshark_aro_length(layer: 'ICMPv6', schema: 'Schema_AddressRegistrationOption') -> 'bool':
    """Whether Wireshark refuses an ARO whose Length is not 2.

    Args:
        layer: The ICMPv6 layer reading the option.
        schema: The option's schema.

    Returns:
        :data:`True` for a Length of 1 whose EUI-64 runs past the option, as
        :meth:`ICMPv6._aro_eui64_short` tells; :data:`False` otherwise, as unset.

    """
    if schema.length == 1 and layer._aro_eui64_short(schema):  # pylint: disable=protected-access
        return True
    return False


def _wireshark_capability_bits(length: 'int') -> 'bool':
    """Whether Wireshark accepts a 6CIO's unassigned bits set.

    Args:
        length: The option's Length.

    Returns:
        :data:`True` for a Length of 1; :data:`False` for a longer one, as unset.

    """
    return length <= 1


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmpv6` (:issue:`4198`).
_MIMIC_RULES = RuleSet(
    # A message the data ends inside the fixed part of, or a Node Information message short of its
    # Flags, structural refusals; and one its frame declares short of its fixed part.
    Rule('fixed_part_short', 'scapy', 'refuse'),
    Rule('node_information_short', 'scapy', 'refuse'),
    Rule('fixed_part_declared', 'wireshark', 'flag'),
    # A Neighbor Discovery or Inverse ND message's code, and an Inverse ND message missing a
    # required option.
    Rule('nd_code', ('wireshark', 'scapy'), 'accept'),
    Rule('ind_options', ('wireshark', 'scapy'), 'accept'),
    # A Router Renumbering Prefix Control Operation.
    Rule('prefix_control', 'wireshark', 'accept'),
    # A Router Renumbering Command whose Use-Prefix Parts end inside one, a structural refusal.
    Rule('use_prefix_part', 'wireshark', 'refuse'),
    # A Node Information TTL, octets past a Reply's whole addresses, and a Subject or reply name.
    Rule('node_information_ttl', ('wireshark', 'scapy'), 'accept'),
    Rule('node_addresses', 'wireshark', 'refuse'),
    Rule('node_addresses', 'scapy', 'accept'),
    Rule('subject_pointer', ('wireshark', 'scapy'), 'accept'),
    Rule('node_name_limit', ('wireshark', 'scapy'), 'accept'),
    # A Node Information Query's Qtype and a Reply's Code, outside those Scapy dissects.
    Rule('node_information_qtype', 'scapy', 'refuse'),
    Rule('node_information_code', 'scapy', 'refuse'),
    # A Subject Address, given the octets held, and a TTL the Data holds no whole one of, structural
    # refusals.
    Rule('subject_short', 'wireshark', 'accept', when=operator.not_),
    Rule('ttl_short', 'scapy', 'accept'),
    # Octets past a Home Agent Address Discovery Reply's whole addresses.
    Rule('haad_addresses', 'wireshark', 'refuse'),
    Rule('haad_addresses', 'scapy', 'accept'),
    # A Certification Path Solicitation or Advertisement's code, and a Solicitation's Identifier.
    Rule('cp_code', ('wireshark', 'dpkt'), 'accept'),
    Rule('cps_identifier', 'wireshark', 'accept'),
    # A Multicast Router Advertisement's interval.
    Rule('mra_interval', ('wireshark', 'scapy'), 'accept'),
    # A deprecated FMIPv6 subtype.
    Rule('fmipv6_subtype', 'wireshark', 'accept'),
    # An ILNPv6 Locator Update with no locator.
    Rule('ilnp_locators', 'wireshark', 'accept'),
    # A Duplicate Address Request or Confirmation breaking a rule.
    Rule('duplicate_address', 'wireshark', 'accept'),
    # An MPL Control Message's code but 0.
    Rule('mpl_code', 'wireshark', 'flag'),
    # An Address List or RDNSS option length, a Trust Anchor pad length, and a DNSSL domain name
    # over its limit.
    Rule('address_list_length', ('wireshark', 'scapy'), 'accept'),
    Rule('trust_anchor_pad', 'wireshark', 'refuse'),
    Rule('rdnss_length', ('wireshark', 'scapy'), 'accept'),
    Rule('dnssl_name_length', 'scapy', 'accept'),
    # MLDv2 sources past the message.
    Rule('mld_num_sources', 'wireshark', 'refuse'),
    Rule('mld_num_sources', 'scapy', 'accept'),
    Rule('mld_record_overrun', 'wireshark', 'refuse', when=_wireshark_record_overrun),
    Rule('mld_record_overrun', 'wireshark', 'accept'),
    # MLDv2 records counted past the octets built, given where the first starts and their size, which
    # Wireshark builds from their end on.
    Rule('mld_records_built', 'wireshark', 'accept', when=operator.eq),
    # MLDv2 Additional Data that holds no whole records.
    Rule('mld_additional_data', 'wireshark', 'flag', when=_wireshark_additional_data_short),
    # A CGA option's Pad Length, Extension Fields, CGA Parameters, collision count and public key.
    Rule('cga_pad', 'wireshark', 'refuse'),
    Rule('cga_extensions', 'wireshark', 'accept'),
    Rule('cga_parameters', 'wireshark', 'refuse', when=_wireshark_cga_parameters),
    Rule('cga_collision_count', 'wireshark', 'accept'),
    Rule('cga_public_key', 'wireshark', 'accept', when=_wireshark_public_key),
    # A Trust Anchor option's Name of each Name Type.
    Rule('trust_anchor_der', 'wireshark', 'refuse'),
    Rule('trust_anchor_sequence', 'wireshark', 'accept'),
    Rule('trust_anchor_domain_name', 'wireshark', 'flag', when=_wireshark_domain_name),
    Rule('trust_anchor_domain_name', 'wireshark', 'accept'),
    Rule('trust_anchor_ski', 'wireshark', 'accept'),
    Rule('trust_anchor_name_type', 'wireshark', 'accept'),
    # A Certificate option's X.509 certificate.
    Rule('certificate_der', 'wireshark', 'refuse'),
    Rule('certificate_length', 'wireshark', 'accept'),
    # An ARO's prefix length, status, I field and Length.
    Rule('aro_prefix_length', 'wireshark', 'accept'),
    Rule('aro_status', 'wireshark', 'accept'),
    Rule('aro_i_field', 'wireshark', 'accept'),
    Rule('aro_length', 'wireshark', 'refuse', when=_wireshark_aro_length),
    # A 6LoWPAN Context option's Context Length and Length, and a 6CIO's bits and Length.
    Rule('context_length', 'wireshark', 'accept'),
    Rule('context_option_length', 'wireshark', 'accept'),
    Rule('capability_bits', 'wireshark', 'accept', when=_wireshark_capability_bits),
    Rule('capability_length', 'wireshark', 'flag'),
)


class ICMPv6(ICMP[Data_ICMPv6, Schema_ICMPv6],
             schema=Schema_ICMPv6, data=Data_ICMPv6):
    """This class implements Internet Control Message Protocol for IPv6.

    This class parses the following ICMPv6 message
    types, which are registered in the
    :attr:`self.__type__ <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__type__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Type
         - Data Parser
         - Data Constructor
       * - Destination Unreachable
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_destination_unreachable`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_destination_unreachable`
       * - Packet Too Big
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_packet_too_big`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_packet_too_big`
       * - Time Exceeded
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_time_exceeded`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_time_exceeded`
       * - Parameter Problem
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_parameter_problem`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_parameter_problem`
       * - Echo Request / Echo Reply
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_echo`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_echo`
       * - Multicast Listener Query
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mld_query`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mld_query`
       * - Multicast Listener Report / Multicast Listener Done
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv1`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mldv1`
       * - Router Solicitation
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_solicitation`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_router_solicitation`
       * - Router Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_router_advertisement`
       * - Neighbor Solicitation
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_neighbor_solicitation`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_neighbor_solicitation`
       * - Neighbor Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_neighbor_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_neighbor_advertisement`
       * - Redirect Message
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_redirect`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_redirect`
       * - Router Renumbering
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_router_renumbering`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_router_renumbering`
       * - ICMP Node Information Query
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_node_information_query`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_node_information_query`
       * - ICMP Node Information Response
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_node_information_response`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_node_information_response`
       * - Inverse Neighbor Discovery Solicitation / Inverse Neighbor Discovery Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_inverse_neighbor_discovery`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_inverse_neighbor_discovery`
       * - Version 2 Multicast Listener Report
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mldv2_report`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mldv2_report`
       * - Home Agent Address Discovery Request
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_haad_request`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_haad_request`
       * - Home Agent Address Discovery Reply
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_haad_reply`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_haad_reply`
       * - Mobile Prefix Solicitation
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mp_solicitation`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mp_solicitation`
       * - Mobile Prefix Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mp_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mp_advertisement`
       * - Certification Path Solicitation
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_cp_solicitation`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_cp_solicitation`
       * - Certification Path Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_cp_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_cp_advertisement`
       * - Experimental Mobility
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_experimental_mobility`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_experimental_mobility`
       * - Multicast Router Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_multicast_router_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_multicast_router_advertisement`
       * - Multicast Router Solicitation and Termination
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_multicast_router_discovery`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_multicast_router_discovery`
       * - FMIPv6 Messages
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_fmipv6`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_fmipv6`
       * - ILNPv6 Locator Update
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_ilnpv6_locator_update`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_ilnpv6_locator_update`
       * - Duplicate Address Request / Duplicate Address Confirmation
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_duplicate_address`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_duplicate_address`
       * - MPL Control Message
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_mpl_control_message`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_mpl_control_message`
       * - Extended Echo Request
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_extended_echo_request`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_extended_echo_request`
       * - Extended Echo Reply
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_data_type_extended_echo_reply`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_data_type_extended_echo_reply`

    Any other type is kept as its raw message body, see
    :meth:`_read_data_type_none` and :meth:`_make_data_type_none`.

    The Neighbor Discovery (:rfc:`4861#section-4`), Inverse Neighbor Discovery
    (:rfc:`3122#section-2`), Mobile Prefix (:rfc:`6275#section-6.7`,
    :rfc:`6275#section-6.8`), Certification Path (:rfc:`3971#section-6.4`) and
    FMIPv6 (:rfc:`5568#section-6.1`) messages end in options,
    whose parsers are registered in the
    :attr:`self.__option__ <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__option__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Option
         - Option Parser
         - Option Constructor
       * - Source and Target Link-layer Address
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_link_layer_address`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_link_layer_address`
       * - Prefix Information
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_prefix_information`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_prefix_information`
       * - Redirected Header
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_redirected_header`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_redirected_header`
       * - MTU
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_mtu`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_mtu`
       * - Advertisement Interval
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_advertisement_interval`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_advertisement_interval`
       * - Home Agent Information
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_home_agent_information`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_home_agent_information`
       * - Source and Target Address List
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_address_list`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_address_list`
       * - CGA
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_cga`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_cga`
       * - RSA Signature and Proxy Signature
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_signature`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_signature`
       * - Timestamp
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_timestamp`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_timestamp`
       * - Nonce
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_nonce`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_nonce`
       * - Trust Anchor
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_trust_anchor`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_trust_anchor`
       * - Certificate
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_certificate`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_certificate`
       * - Route Information
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_route_information`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_route_information`
       * - Recursive DNS Server
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_rdnss`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_rdnss`
       * - RA Flags Extension
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_ra_flags_extension`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_ra_flags_extension`
       * - DNS Search List
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_dnssl`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_dnssl`
       * - Address Registration
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_address_registration`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_address_registration`
       * - 6LoWPAN Context
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_sixlowpan_context`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_sixlowpan_context`
       * - Authoritative Border Router
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_authoritative_border_router`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_authoritative_border_router`
       * - 6LoWPAN Capability Indication
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_sixlowpan_capability`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_sixlowpan_capability`
       * - Captive-Portal
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_captive_portal`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_captive_portal`
       * - PREF64
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_pref64`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_pref64`
       * - Crypto-ID Parameters
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_crypto_id_parameters`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_crypto_id_parameters`
       * - NDP Signature
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_opt_ndp_signature`
         - :meth:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._make_opt_ndp_signature`

    Any other option is kept as its raw data, see :meth:`_read_opt_none` and
    :meth:`_make_opt_none`.

    .. versionchanged:: 1.6.0

       The checksum is computed when :meth:`make` is given none, over the
       ``pseudo`` it is given or by the enclosing IPv6 layer, and verified by
       that layer under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
       (:issue:`2470`).

    .. versionchanged:: 1.7.0

       Decodes Multicast Listener Discovery, MLDv1 (:rfc:`2710`) and MLDv2
       (:rfc:`9777`).

    .. versionchanged:: 1.9.0

       Decodes Neighbor Discovery (:rfc:`4861`) and its options.

    .. versionchanged:: 1.10.0

       Decodes Inverse Neighbor Discovery and its Source and Target Address
       List options (:rfc:`3122`).

    .. versionchanged:: 1.13.0

       Decodes the Experimental Mobility messages (:rfc:`4065`), Extended Echo
       (:rfc:`8335`), and the ICMP Extension Structure of :rfc:`4884` after the
       original datagram of Destination Unreachable and Time Exceeded
       (:issue:`3750`); Router Renumbering (:rfc:`2894`), Multicast Router
       Discovery (:rfc:`4286`), the ILNPv6 Locator Update (:rfc:`6743`) and the
       MPL Control Message (:rfc:`7731`) (:issue:`3752`).

       Decodes the Mobile IPv6 messages of :rfc:`6275` and :rfc:`3963`
       (:issue:`3751`).

       Decodes the SEND Certification Path messages of :rfc:`3971`
       (:issue:`3751`).

       Decodes the FMIPv6 messages of :rfc:`5568`, and the HI and HAck of
       :rfc:`5268` (:issue:`3751`).

       Decodes the Duplicate Address Request and Confirmation messages
       (:rfc:`6775`, :rfc:`8505`, :rfc:`9685`, :rfc:`9926`) (:issue:`3753`).

       Decodes the CGA, RSA Signature, Timestamp, Trust Anchor and
       Certificate options of :rfc:`3971`, and the Proxy Signature option of
       :rfc:`6496`
       (:issue:`3545`).

       Behind IPv4, records ``checksum_status`` as
       :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NO_PSEUDO_HEADER`
       and :meth:`make` computes no checksum, as :rfc:`4443#section-2.3`
       defines it over the IPv6 pseudo-header alone, unless
       :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``
       (:issue:`4160`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the message declares, over all of it behind the IPv6
    #: pseudo-header (:rfc:`4443#section-2.3`), and none behind IPv4.
    __checksum__ = Checksum(field='checksum', pseudo=True, read=_read_cover, make=_make_cover)

    #: Type code to method mapping. A :obj:`str` value names the methods
    #: ``_read_data_type_${name}`` and ``_make_data_type_${name}``, falling
    #: back to ``_read_data_type_none`` / ``_make_data_type_none`` when they
    #: do not exist; any other value is a ``(parser, constructor)`` pair of
    #: callables.
    __type__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_Type.Destination_Unreachable:             'destination_unreachable',
            Enum_Type.Packet_Too_Big:                      'packet_too_big',
            Enum_Type.Time_Exceeded:                       'time_exceeded',
            Enum_Type.Parameter_Problem:                   'parameter_problem',
            Enum_Type.Echo_Request:                        'echo',
            Enum_Type.Echo_Reply:                          'echo',
            Enum_Type.Multicast_Listener_Query:            'mld_query',
            Enum_Type.Multicast_Listener_Report:           'mldv1',
            Enum_Type.Multicast_Listener_Done:             'mldv1',
            Enum_Type.Router_Solicitation:                 'router_solicitation',
            Enum_Type.Router_Advertisement:                'router_advertisement',
            Enum_Type.Neighbor_Solicitation:               'neighbor_solicitation',
            Enum_Type.Neighbor_Advertisement:              'neighbor_advertisement',
            Enum_Type.Redirect_Message:                    'redirect',
            Enum_Type.Router_Renumbering:                  'router_renumbering',
            Enum_Type.ICMP_Node_Information_Query:         'node_information_query',
            Enum_Type.ICMP_Node_Information_Response:      'node_information_response',
            Enum_Type.Inverse_Neighbor_Discovery_Solicitation_Message: 'inverse_neighbor_discovery',
            Enum_Type.Inverse_Neighbor_Discovery_Advertisement_Message: 'inverse_neighbor_discovery',
            Enum_Type.Version_2_Multicast_Listener_Report: 'mldv2_report',
            Enum_Type.Home_Agent_Address_Discovery_Request_Message: 'haad_request',
            Enum_Type.Home_Agent_Address_Discovery_Reply_Message: 'haad_reply',
            Enum_Type.Mobile_Prefix_Solicitation:          'mp_solicitation',
            Enum_Type.Mobile_Prefix_Advertisement:         'mp_advertisement',
            Enum_Type.Certification_Path_Solicitation_Message: 'cp_solicitation',
            Enum_Type.Certification_Path_Advertisement_Message: 'cp_advertisement',
            Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby:
                                                           'experimental_mobility',
            Enum_Type.Multicast_Router_Advertisement:      'multicast_router_advertisement',
            Enum_Type.Multicast_Router_Solicitation:       'multicast_router_discovery',
            Enum_Type.Multicast_Router_Termination:        'multicast_router_discovery',
            Enum_Type.FMIPv6_Messages:                     'fmipv6',
            Enum_Type.ILNPv6_Locator_Update_Message:       'ilnpv6_locator_update',
            Enum_Type.Duplicate_Address_Request:           'duplicate_address',
            Enum_Type.Duplicate_Address_Confirmation:      'duplicate_address',
            Enum_Type.MPL_Control_Message:                 'mpl_control_message',
            Enum_Type.Extended_Echo_Request:               'extended_echo_request',
            Enum_Type.Extended_Echo_Reply:                 'extended_echo_reply',
        },
    )  # type: DefaultDict[Enum_Type | int, str | tuple[TypeParser, TypeConstructor]]

    #: Neighbor Discovery option type to method mapping. A :obj:`str` value
    #: names the methods ``_read_opt_${name}`` and ``_make_opt_${name}``,
    #: falling back to ``_read_opt_none`` / ``_make_opt_none`` when they do
    #: not exist; any other value is a ``(parser, constructor)`` pair of
    #: callables.
    __option__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_NDOption.Source_Link_layer_Address:     'link_layer_address',
            Enum_NDOption.Target_Link_layer_Address:     'link_layer_address',
            Enum_NDOption.Prefix_Information:            'prefix_information',
            Enum_NDOption.Redirected_Header:             'redirected_header',
            Enum_NDOption.MTU:                           'mtu',
            Enum_NDOption.Advertisement_Interval_Option: 'advertisement_interval',
            Enum_NDOption.Home_Agent_Information_Option: 'home_agent_information',
            Enum_NDOption.Source_Address_List:           'address_list',
            Enum_NDOption.Target_Address_List:           'address_list',
            Enum_NDOption.CGA_option:                    'cga',
            Enum_NDOption.RSA_Signature_option:          'signature',
            Enum_NDOption.Timestamp_option:              'timestamp',
            Enum_NDOption.Nonce_option:                  'nonce',
            Enum_NDOption.Trust_Anchor_option:           'trust_anchor',
            Enum_NDOption.Certificate_option:            'certificate',
            Enum_NDOption.Route_Information_Option:      'route_information',
            Enum_NDOption.Recursive_DNS_Server_Option:   'rdnss',
            Enum_NDOption.RA_Flags_Extension_Option:     'ra_flags_extension',
            Enum_NDOption.DNS_Search_List_Option:        'dnssl',
            Enum_NDOption.Proxy_Signature:               'signature',
            Enum_NDOption.Address_Registration_Option:   'address_registration',
            Enum_NDOption.NDOption_6LoWPAN_Context_Option: 'sixlowpan_context',
            Enum_NDOption.Authoritative_Border_Router_Option: 'authoritative_border_router',
            Enum_NDOption.NDOption_6LoWPAN_Capability_Indication_Option: 'sixlowpan_capability',
            Enum_NDOption.DHCP_Captive_Portal:           'captive_portal',
            Enum_NDOption.PREF64_option:                 'pref64',
            Enum_NDOption.Crypto_ID_Parameters_Option:   'crypto_id_parameters',
            Enum_NDOption.NDP_Signature_Option:          'ndp_signature',
        },
    )  # type: DefaultDict[Enum_NDOption | int, str | tuple[OptionParser, OptionConstructor]]

    #: Whether :meth:`make` left the checksum for the enclosing IP layer to
    #: compute, see :mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol`.
    _checksum_pending = False

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Control Message Protocol for IPv6"]':
        """Name of current protocol."""
        return 'Internet Control Message Protocol for IPv6'

    @property
    def alias(self) -> 'Literal["ICMPv6"]':
        """Acronym of corresponding protocol."""
        return 'ICMPv6'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ICMPv6"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ICMPv6',)

    def unpack(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_ICMPv6':
        """Unpack (parse) packet data.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        The warnings of the message's options are held until it is kept, so
        that a message refused raises its
        :exc:`~pcapkit.utilities.exceptions.ProtocolError` alone (:issue:`3895`),
        and one kept reports them, or hands them to an enclosing
        :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds.

        Under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, a Neighbor
        Discovery message the capture cuts short of ``length`` reads an RDNSS,
        Source Address List or Target Address List option the cut lands in by
        the whole addresses captured, the octets past them as the next option,
        as Scapy 2.8.0 reads the octets captured as the whole message. Where
        pcapkit refuses those octets, an option of Length 0 among them say,
        the message is read again with the list to its Length, as unset, the
        first read's warnings dropped (:issue:`3450`), but cut at the capture
        where that Length runs past the message its frame declares, which
        unset refuses, so that what the frame declares past the capture
        decides nothing (:issue:`3527`). So is the header that
        :meth:`from_data` makes, which it reads again from its octets where it
        holds raw items, so that the rebuild reads as the parse did.

        A message its frame holds whole, and the header :meth:`from_data` makes
        on its own, reads the eight octets past the whole addresses of an
        RDNSS, Source Address List or Target Address List option of an even
        Length as the next options, as Scapy reads them, the last running past
        the message read as cut there. Where pcapkit refuses one of the options
        so read ahead of the next such list, that list is read to its Length
        instead, those octets kept in it, as unset reads them but silently: the
        option list tells so with the reader
        :data:`~pcapkit.utilities.contextvars.scapy_nd_option_reader` holds
        (:issue:`3498`). Such a list of any Length that runs past the message
        reads as where the capture cuts the message there: where pcapkit
        refuses the octets past its whole addresses, or the message ends inside
        its fields, it is read to its Length, cut at the message's end
        (:issue:`3499`). Any other option whose fields or Length run past the
        message reads as where the capture cuts the message at its end, so
        refused where that reading is (:issue:`3517`).

        Under ``'scapy'``, a Neighbor Discovery, Inverse Neighbor Discovery,
        MLD or Mobile IPv6 message whose data ends inside its fixed part, short
        of the options
        :data:`~pcapkit.protocols.internet.icmpv6.const.ND_OPTIONS_OFFSET`
        places or of the octets
        :data:`~pcapkit.protocols.internet.icmpv6.const.MLD_FIXED_LENGTH` or
        :data:`~pcapkit.protocols.internet.icmpv6.const.MIPV6_FIXED_LENGTH`
        gives, is refused, as Scapy 2.8.0's ``_IPv6GuessPayload`` reads it as
        ``Raw``, so behind IPv6 it is kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw` (:issue:`3471`,
        :issue:`3488`, :issue:`3523`, :issue:`3751`). So is a Node Information
        Query or Reply whose data ends short of its Flags, 8 octets in, as
        ``_niquery_guesser`` reads it as ``Raw``, or the class it guesses fails
        to dissect it (:issue:`3753`). The header :meth:`from_data` makes from
        a cut data model reads as its parse read it.

        A Neighbor Discovery, Inverse Neighbor Discovery or MLD message its
        frame declares short of its fixed part is read as cut at that length,
        as a capture cut there is read (:issue:`2880`), and so refused short of
        the ICMPv6 header, kept as ``Raw`` behind it (:issue:`1170`). A
        receiver discards such a Neighbor Discovery message
        (:rfc:`4861#section-6.1.1`, :rfc:`4861#section-6.1.2`,
        :rfc:`4861#section-7.1.1`, :rfc:`4861#section-7.1.2`,
        :rfc:`4861#section-8.1`, :rfc:`3122#section-4.3.1`,
        :rfc:`3122#section-4.3.2`), and takes an MLDv1 message of fewer than 24
        octets for no valid one (:rfc:`2710#section-5`,
        :rfc:`2710#section-6`), so one made short of its fixed part is refused,
        as is an MLDv2 Report short of its Number of Records
        (:rfc:`9777#section-5.2`). Under ``'wireshark'``, as tshark 5.0.1 marks
        such a frame "Malformed Packet: ICMPv6", a parse and a rebuild warn of
        it (:issue:`3316`, :issue:`3516`, :issue:`3523`). So it is for a Mobile
        IPv6 message short of the octets
        :data:`~pcapkit.protocols.internet.icmpv6.const.MIPV6_FIXED_LENGTH`
        gives, for a Certification Path message short of those
        :data:`~pcapkit.protocols.internet.icmpv6.const.SEND_OPTIONS_OFFSET`
        gives, and for an FMIPv6 message short of those :meth:`_fixed_part`
        gives, which hold the fields their RFCs lay out (:issue:`3751`). All of
        this holds of a Duplicate Address Request or Confirmation short of the
        octets :meth:`_fixed_part` gives, which a receiver discards too
        (:rfc:`6775#section-8.2.1`, :issue:`3753`). Under ``'scapy'``, a Node
        Information Query or Reply its frame declares short of its Nonce's end
        is read as cut at that length too, as Scapy 2.8.0 reads a short Nonce
        (:issue:`3753`).

        Raises:
            ProtocolError: If, under :data:`~pcapkit.utilities.config.MIMIC`
                ``'scapy'``, the data ends inside the fixed part of a Neighbor
                Discovery, Inverse Neighbor Discovery, MLD or Mobile IPv6
                message (:issue:`3471`, :issue:`3488`, :issue:`3523`,
                :issue:`3751`), or short of a Node Information Query's or
                Reply's Flags (:issue:`3753`); if the length a frame declares a
                message with a fixed part ends inside the ICMPv6 header; or if
                a construction ends one inside its fixed part (:issue:`3516`,
                :issue:`3523`, :issue:`3751`, :issue:`3753`).

        Warns:
            ProtocolWarning: If, under ``'wireshark'``, the length a frame
                declares a message with a fixed part ends inside it
                (:issue:`3516`, :issue:`3523`, :issue:`3751`, :issue:`3753`).

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.12.1

        .. versionchanged:: 1.13.0

           Under ``'scapy'``, a Node Information Query or Reply short of its
           Flags is refused, and one its frame declares short of its Nonce's
           end is read as cut there (:issue:`3753`). A Neighbor Discovery
           message read as Scapy reads it hands its warnings on, so a rebuild
           reports them once (:issue:`3956`).

        """
        data = self._data
        kind = data[0] if data else None
        fixed = 0 if kind is None else ND_OPTIONS_OFFSET.get(
            kind, MLD_FIXED_LENGTH.get(kind, MIPV6_FIXED_LENGTH.get(kind, 0)))
        # NOTE: Scapy 2.8.0's ``_IPv6GuessPayload`` reads an ND, MLD or Mobile IPv6 message cut inside its fixed part
        # as ``Raw`` (#3471, #3488, #3523, #3751).
        if len(data) < fixed and cut_at(self) is None:
            report(f'{self.alias}: [TypeNo {kind}] message cut short: {len(data)} octet(s) hold no {fixed}-octet '
                   'fixed part', refused=None, verdict=engine_verdict(_MIMIC_RULES.fixed_part_short),
                   structural=True)
        # NOTE: Scapy 2.8.0 reads a Node Information message short of its Flags as ``Raw``: ``_niquery_guesser``
        # reads it so, or the class it guesses fails to dissect it (#3753).
        if (len(data) < 8 and kind in (Enum_Type.ICMP_Node_Information_Query, Enum_Type.ICMP_Node_Information_Response)
                and cut_at(self) is None):
            report(f'{self.alias}: [TypeNo {kind}] message cut short: {len(data)} octet(s) hold no Qtype and Flags',
                   refused=None, verdict=engine_verdict(_MIMIC_RULES.node_information_short), structural=True)
        # NOTE: A message its frame declares short of its fixed part is cut there, as a capture cut is (#3516, #3523,
        # #3751, #3753): short of the ICMPv6 header, ``Raw`` (#1170).
        fixed = fixed or self._fixed_part(kind, data)
        declared = bool(frame_depth.get()) and length is not None and length < fixed
        if declared and cast('int', length) < 4:
            raise ProtocolError(f'{self.alias}: [TypeNo {kind}] ICMP length {length} holds no ICMPv6 header')
        built = constructing.get() == 'fields'
        if len(data) < fixed and (built or declared):
            # NOTE: A parse reads it as cut, so only a construction breaks the rule.
            report(f'{self.alias}: [TypeNo {kind}] ICMP length {length if declared else len(data)} is short of the '
                   f'{fixed}-octet fixed part', refused=True if built else None,
                   verdict=engine_verdict(_MIMIC_RULES.fixed_part_declared))
        # NOTE: A refusal drops the warnings its options gave before it, which the option list hands on
        # (#3791), as a trial parse drops those of a layer it replaces (#1580, #3895).
        # NOTE: The hold has one exit, as PyPy 3.11 routes an ``__exit__`` raised on a later
        # ``return`` to the block's own handler (pypy/pypy#5815, #3979).
        with hold_warnings(hand_on=True, discard_on_error=True):
            whole = length is None or len(data) >= length
            if (config.MIMIC != 'scapy' or whole and not frame_depth.get() and constructing.get() != 'data'
                    or kind not in ND_MESSAGE_TYPES):
                parsed = super().unpack(length, **kwargs)
            else:
                parsed = self._unpack_like_scapy(length, whole, **kwargs)
        return parsed

    def read(self, length: 'Optional[int]' = None, *,
             __packet__: 'Optional[dict[str, Any]]' = None, **kwargs: 'Any') -> 'Data_ICMPv6':  # pylint: disable=unused-argument
        """Read Internet Control Message Protocol for IPv6 (ICMPv6).

        Structure of ICMPv6 header [:rfc:`4443`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                         Message Body                         +
           |                                                               |

        Args:
            length: Length of packet data.
            __packet__: Optional packet data, unused.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a construction, if a reserved bit is set, as
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved`
                checks.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a reserved or
                unassigned bit is set, as
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved`
                checks.

        .. versionchanged:: 1.13.0

           A reserved bit set is warned of, and refused on a construction
           (:issue:`3808`).

           ``code`` is read as a member of the type's Code registry, where
           :data:`~pcapkit.protocols.internet.icmpv6.const.CODE_REGISTRIES`
           names one (:issue:`3755`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__
        registry = CODE_REGISTRIES.get(schema.type)
        if registry is not None:
            schema.code = registry.get(schema.code)
        self._message_code = schema.code

        name = self._lookup_registry(self.__type__, schema.type)
        if isinstance(name, str):
            name = f'_read_data_type_{name}'
            meth = cast('TypeParser',
                       getattr(self, name, self._read_data_type_none))
        else:
            meth = name[0]
        icmpv6 = meth(schema.data, header=schema, length=length)
        self._check_reserved(icmpv6, bits=RESERVED_BITS, verdicts=RESERVED_MIMIC.reserved, where=RESERVED_WHERE,
                             spare=SPARE_BITS, option=Data_NDOption)

        body = schema.data
        if isinstance(body, Schema_MLDQuery):
            parts = (body, body.ext)  # type: tuple[Optional[Schema], ...]
        elif isinstance(body, Schema_MLDv2Report):
            parts = (body, *body.records)
        elif isinstance(body, (Schema_RouterSolicitation, Schema_RouterAdvertisement, Schema_NeighborSolicitation,
                               Schema_NeighborAdvertisement, Schema_Redirect, Schema_InverseNeighborDiscovery,
                               Schema_MobilePrefixSolicitation, Schema_MobilePrefixAdvertisement,
                               Schema_CertificationPathSolicitation, Schema_CertificationPathAdvertisement,
                               Schema_FMIPv6, Schema_DuplicateAddress)):
            parts = (body, *(body.options or ()))
        else:
            parts = (body,)
        # NOTE: Every schema in the body reads to the end of the data, so a cut
        # inside one is the message's, as a Report counting records past it.
        hoist_short_read(schema, 'data', parts)

        # NOTE: The quoted original packet stays raw in the message body,
        # so there is no next layer; the schema has no ``payload`` field.
        self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
        self._protos = ProtoChain(self.__class__, self.alias)  # pylint: disable=attribute-defined-outside-init
        return icmpv6

    def make(self, *,
             type: 'Enum_Type | int' = Enum_Type.Echo_Request,  # pylint: disable=redefined-builtin
             code: 'int' = 0,
             checksum: 'Optional[bytes]' = None,
             # Echo identifier and sequence number, the shortest body.
             body: 'bytes | Data_ICMPv6 | Schema_ICMPv6Type | dict[str, Any]' = b'\x00\x00\x00\x00',
             pseudo: 'Optional[IP_Pseudo]' = None,
             **kwargs: 'Any') -> 'Schema_ICMPv6':
        """Make (construct) packet data.

        Args:
            type: ICMPv6 type.
            code: ICMPv6 code; meaning is entirely ``type``-dependent. A
                member of the type's Code registry, where
                :data:`~pcapkit.protocols.internet.icmpv6.const.CODE_REGISTRIES`
                names one, or an :class:`int`.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on,
                computed over ``pseudo`` (:rfc:`4443#section-2.3`), or left to
                an IPv6 layer this message is the payload of; zero otherwise,
                and behind IPv4 unless :data:`~pcapkit.utilities.config.MIMIC`
                is ``'wireshark'``.
            body: Message body. :obj:`bytes` is parsed against ``type``'s own
                schema; a :obj:`dict` or a
                :class:`~pcapkit.protocols.internet.icmpv6.data.ICMPv6` data
                model is handed to that type's own constructor method (see
                :attr:`__type__`); any other
                :class:`~pcapkit.protocols.internet.icmpv6.schema.ICMPv6Type`
                is used as is.
            pseudo: Pseudo-header of the enclosing IPv6 layer; its length is
                replaced by this message's own.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name, a :obj:`bool`, or a member
                or code that does not fit in one octet, or ``code`` is a
                :obj:`bool` or not an :class:`int` of one octet; if ``body`` is
                :obj:`bytes` that do not parse as the message body of
                ``type``, or is of none of the accepted types; if ``checksum``
                is not two octets; if ``body`` gives a Multicast Router
                Advertisement an Advertisement Interval other than ``code``
                (:rfc:`4286#section-3.2`); if it gives a Router Renumbering
                message entries its ``code`` lays out none of
                (:rfc:`2894#section-3`); or if it gives a Node Information
                Query a Subject other than ``code`` declares, an IPv6 address
                for 0, a name for 1 and an IPv4 address for 2
                (:rfc:`4620#section-4`), or a NOOP Query any
                (:rfc:`4620#section-6.1`). A Neighbor Discovery, Inverse
                Neighbor Discovery, MLD, Mobile IPv6, Certification Path,
                FMIPv6 or Duplicate Address message it makes short of its fixed
                part is refused as it is read, see :meth:`unpack`.
            UnexpectedKeyword: If ``body`` is a :obj:`dict` holding a key that
                the type's builder does not take (:issue:`3600`).

        .. versionchanged:: 1.10.0

           A Neighbor Discovery or Inverse Neighbor Discovery message made
           short of its options is refused (:issue:`3516`), and so is an MLD
           message made short of its fixed part (:issue:`3523`).

        .. versionchanged:: 1.13.0

           A Mobile IPv6, Certification Path or FMIPv6 message made short of
           its fixed part is refused (:issue:`3751`).

           A Multicast Router Advertisement whose Advertisement Interval is not
           ``code`` is refused, and so are a Router Renumbering message given
           entries its ``code`` lays out none of (:issue:`3752`) and a
           ``code`` that does not fit in one octet (:issue:`3770`). So is a
           Node Information Query whose Subject ``code`` does not declare
           (:issue:`3753`).

           A :obj:`bytes` body is parsed with ``type`` and ``code`` at hand,
           which lay out a Duplicate Address message (:issue:`3753`).

           ``code`` resolves against the type's Code registry, where
           :data:`~pcapkit.protocols.internet.icmpv6.const.CODE_REGISTRIES`
           names one (:issue:`3755`).

           Behind IPv4, a checksum not given is left as zeros rather than
           computed over the IPv4 pseudo-header, unless
           :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``
           (:issue:`4160`).

        """
        type_val = self._make_index(type, Enum_Type, bits=8, name='type')
        registry = CODE_REGISTRIES.get(type_val)
        if registry is None:
            code_val = self._make_uint(code, bits=8, name='code')
        else:
            code_val = self._make_index(code, registry, bits=8, name='code')

        if isinstance(body, bytes):
            # NOTE: A body with a fixed part, which ``code`` sizes for a Duplicate Address one, ends with its octets,
            # so one short of it reads as cut there, for ``unpack`` to refuse (#3516, #3523, #3751, #3753).
            ended = (type_val in ND_OPTIONS_OFFSET or type_val in MLD_FIXED_LENGTH or type_val in MIPV6_FIXED_LENGTH
                     or self._fixed_part(type_val, b''))
            packet = {'type': type_val, 'code': code, **(carry_cut({}) if ended else {})}
            try:
                data_val = Schema_ICMPv6Type.registry[type_val].unpack(  # pylint: disable=unsubscriptable-object
                    body, len(body), packet)  # type: Schema_ICMPv6Type
            except Exception as exc:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] message body '
                                    f'{body.hex()} does not parse as this type') from exc
        elif isinstance(body, (dict, Data_ICMPv6)):
            self._message_code = code
            name = self._lookup_registry(self.__type__, type_val)
            if isinstance(name, str):
                name = f'_make_data_type_{name}'
                meth = cast('TypeConstructor',
                           getattr(self, name, self._make_data_type_none))
            else:
                meth = name[1]

            self._check_builder(meth, body, name=f'[TypeNo {type_val}]')
            if isinstance(body, dict):
                data_val = meth(type_val, **body)
            else:
                data_val = meth(type_val, body)
            # NOTE: Type 151 carries its Advertisement Interval as its Code (RFC 4286 section 3.2).
            interval = body.get('interval') if isinstance(body, dict) else getattr(body, 'interval', None)
            if type_val == Enum_Type.Multicast_Router_Advertisement and interval is not None and interval != code:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] invalid code: {code!r}, not the '
                                    f'advertisement interval {interval!r}')
            # NOTE: Type 138 lays out its body by its Code (RFC 2894 sections 3.2, 3.3 and 5).
            if type_val == Enum_Type.Router_Renumbering:
                for key, entries, codes in (('operations', 'Prefix Control Operations', (0,)),
                                            ('reports', 'Match Reports', (1,))):
                    if (body.get(key) if isinstance(body, dict) else getattr(body, key, None)) and code not in codes:
                        raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] invalid code: {code!r} for {entries}')
            # NOTE: A Query's Code declares its Subject, and a NOOP Query holds none (RFC 4620 sections 4 and 6.1).
            subject = body.get('subject') if isinstance(body, dict) else getattr(body, 'subject', None)
            if type_val == Enum_Type.ICMP_Node_Information_Query and subject is not None:
                given = ('an IPv6 address' if isinstance(subject, ipaddress.IPv6Address)
                         else 'an IPv4 address' if isinstance(subject, ipaddress.IPv4Address) else 'a name')
                noop = cast('Schema_NodeInformation', data_val).qtype == Enum_Qtype.NOOP
                declared = None if noop else {0: 'an IPv6 address', 1: 'a name', 2: 'an IPv4 address'}.get(code)
                if given != declared:
                    where = 'a NOOP Query holds none' if noop else f'Code {code!r} declares {declared or "none"}'
                    raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] invalid Subject: {given}, where {where}')
        elif isinstance(body, Schema_ICMPv6Type):
            data_val = body
        else:
            raise ProtocolError(f'{self.alias}: invalid message body type: {body.__class__}')

        schema = Schema_ICMPv6(
            type=type_val,
            code=code_val,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            data=data_val,
        )

        compute_declared(self, schema, checksum, Context(pseudo=pseudo))
        return schema

    @classmethod
    def register_type(cls, code: 'Enum_Type', meth: 'str | tuple[TypeParser, TypeConstructor]') -> 'None':
        """Register a message body parser.

        Args:
            code: ICMPv6 type code.
            meth: Name ``X`` of the ``_read_data_type_X`` and
                ``_make_data_type_X`` methods, or a ``(parser, constructor)``
                pair of callables, see :attr:`__type__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        """
        incumbent = cls.__type__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'type {code} already registered, overwriting', RegistryWarning)
        cls.__type__[code] = meth

    @classmethod
    def register_option(cls, code: 'Enum_NDOption', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register a Neighbor Discovery option parser.

        Args:
            code: ND option type.
            meth: Name ``X`` of the ``_read_opt_X`` and ``_make_opt_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.9.0

        """
        incumbent = cls.__option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'option {code} already registered, overwriting', RegistryWarning)
        cls.__option__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.IPv6_ICMP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_ICMPv6') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'type': data.type,
            'code': data.code,
            'checksum': data.checksum,
            'body': data,
        }

    @staticmethod
    def _fixed_part(kind: 'Optional[int]', data: 'bytes') -> 'int':
        """Octets of a SEND, FMIPv6 or Duplicate Address message ahead of its options.

        Args:
            kind: ICMPv6 type.
            data: The message, from its ICMPv6 header on.

        Returns:
            Those :data:`~pcapkit.protocols.internet.icmpv6.const.SEND_OPTIONS_OFFSET`
            gives for a Certification Path message; for an FMIPv6 one, those
            :data:`~pcapkit.protocols.internet.icmpv6.const.FMIPV6_OPTIONS_OFFSET`
            gives for the Subtype in ``data``, or the 5 through the Subtype
            for another or none (:rfc:`5568#section-6.1`);
            for a Duplicate Address one, those
            :data:`~pcapkit.protocols.internet.icmpv6.const.DUPLICATE_ADDRESS_OPTIONS_OFFSET`
            gives for the Code Suffix in ``data``, or for 0 where ``data``
            holds no Code; none for a Code Suffix it sizes no ROVR for, or
            another type.

        .. versionadded:: 1.13.0

        """
        if kind in SEND_OPTIONS_OFFSET:
            return SEND_OPTIONS_OFFSET[kind]
        if kind == Enum_Type.FMIPv6_Messages:
            return FMIPV6_OPTIONS_OFFSET.get(data[4], 5) if len(data) > 4 else 5
        if kind in (Enum_Type.Duplicate_Address_Request, Enum_Type.Duplicate_Address_Confirmation):
            return DUPLICATE_ADDRESS_OPTIONS_OFFSET.get(data[1] & 0x0F if len(data) > 1 else 0, 0)
        return 0

    def _read_data_type_none(self, schema: 'Schema_Unknown', *, header: 'Schema_ICMPv6',
                             length: 'int') -> 'Data_Unknown':
        """Read ICMPv6 message of unknown type.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        """
        return Data_Unknown(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            data=schema.data,
        )

    def _read_data_type_destination_unreachable(self, schema: 'Schema_DestinationUnreachable', *,
                                                header: 'Schema_ICMPv6',
                                                length: 'int') -> 'Data_DestinationUnreachable':
        """Read ICMPv6 Destination Unreachable message.

        Structure of ICMPv6 Destination Unreachable message [:rfc:`4884#section-4.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Length     |                  Unused                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    As much of invoking packet                 |
           +                as possible without the ICMPv6 packet          +
           |                exceeding the minimum IPv6 MTU                 |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The original datagram field and the extension structure after it are
        split as :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram`
        reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionchanged:: 1.13.0

           Reads the length attribute and the extension structure
           (:rfc:`4884#section-4.4`).

        """
        data, extension = self._read_original_datagram(schema.data, words=schema.length, unit=8,
                                                       message=header.type, cut=self._cut_short(schema))
        return Data_DestinationUnreachable(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            datagram_length=schema.length,
            unused=schema.unused,
            data=data,
            extension=extension,
        )

    def _read_data_type_packet_too_big(self, schema: 'Schema_PacketTooBig', *, header: 'Schema_ICMPv6',
                                       length: 'int') -> 'Data_PacketTooBig':
        """Read ICMPv6 Packet Too Big message.

        Structure of ICMPv6 Packet Too Big message [:rfc:`4443`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                             MTU                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    As much of invoking packet                |
           |                   as will fit without the ICMPv6             |
           |                   packet exceeding the minimum IPv6 MTU      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        """
        return Data_PacketTooBig(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            mtu=schema.mtu,
            data=schema.data,
        )

    def _read_data_type_time_exceeded(self, schema: 'Schema_TimeExceeded', *, header: 'Schema_ICMPv6',
                                      length: 'int') -> 'Data_TimeExceeded':
        """Read ICMPv6 Time Exceeded message.

        Structure of ICMPv6 Time Exceeded message [:rfc:`4884#section-4.5`] is
        identical to that of :meth:`_read_data_type_destination_unreachable`,
        but for the type code.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionchanged:: 1.13.0

           Reads the length attribute and the extension structure
           (:rfc:`4884#section-4.5`).

        """
        data, extension = self._read_original_datagram(schema.data, words=schema.length, unit=8,
                                                       message=header.type, cut=self._cut_short(schema))
        return Data_TimeExceeded(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            datagram_length=schema.length,
            unused=schema.unused,
            data=data,
            extension=extension,
        )

    def _read_data_type_parameter_problem(self, schema: 'Schema_ParameterProblem', *,
                                          header: 'Schema_ICMPv6',
                                          length: 'int') -> 'Data_ParameterProblem':
        """Read ICMPv6 Parameter Problem message.

        Structure of ICMPv6 Parameter Problem message [:rfc:`4443`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Pointer                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    As much of invoking packet                |
           |                   as will fit without the ICMPv6             |
           |                   packet exceeding the minimum IPv6 MTU      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        """
        return Data_ParameterProblem(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            pointer=schema.pointer,
            data=schema.data,
        )

    def _read_data_type_echo(self, schema: 'Schema_Echo', *, header: 'Schema_ICMPv6',
                             length: 'int') -> 'Data_Echo':
        """Read ICMPv6 Echo Request/Reply message.

        Structure of ICMPv6 Echo Request/Reply message [:rfc:`4443`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                             Data                              +
           |                                                               |

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        """
        return Data_Echo(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            data=schema.data,
        )

    def _read_data_type_mld_query(self, schema: 'Schema_MLDQuery', *, header: 'Schema_ICMPv6',
                                  length: 'int') -> 'Data_MLDv1 | Data_MLDv2Query':
        """Read MLD Multicast Listener Query message.

        Structure of MLDv2 Multicast Listener Query message [:rfc:`9777`], whose
        first 24 octets are the whole of an MLDv1 Query [:rfc:`2710`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Type = 130   |      Code     |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Maximum Response Code      |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           *                       Multicast Address                       *
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Flags |S| QRV |     QQIC      |     Number of Sources (N)     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           *                       Source Address [1..N]                   *
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        A Query of 28 or more octets is MLDv2's, and one of fewer MLDv1's
        (:rfc:`9777#section-8.1`), see
        :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_query_present`.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data: MLDv1's or MLDv2's.

        Raises:
            ProtocolError: If the data holds the Number of Sources and the
                first of the sources counted that it does not hold runs past
                the message's ``length`` (:rfc:`9777#section-5.1.10`): under
                :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
                ``dissect_icmpv6`` throws there (:issue:`3407`), and otherwise
                on a construction, unless it is ``'scapy'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the sources counted
                run past a message the data holds whole, as above, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``. A Query the capture cut, or one parsed on its own,
                whose end of the data is a cut (:issue:`2880`), reads as cut
                instead, see
                :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_source_length`,
                and so does its rebuild, which nothing refuses (:issue:`3433`).

        .. versionchanged:: 1.10.0

           A count past the message is warned of through
           :func:`~pcapkit.utilities.conformance.nonconforming` and refused on
           a construction, where it was read as a cut (:issue:`3418`). Under
           ``'scapy'``, a Query of fewer than 24 octets captured is refused, and
           one of 24 to 27 read as MLDv1's, where they were read as a cut
           (:issue:`3471`).

        """
        ext = schema.ext
        # NOTE: A payload rebuilt from a cut data model reads the header made from it, as its parse read it (#3433).
        rebuilt_cut = cut_at(self) is not None
        # NOTE: As dissect_icmpv6 throws at the first field the data does not hold: a source past the
        # message's end breaks the layout, and anywhere else the capture cut it (#3407, #3418).
        if ext is not None and not rebuilt_cut and len(ext.__buffer__.get('num_sources', b'')) == 2:
            held = len(ext.__buffer__.get('sources', b'')) // 16
            if ext.num_sources > held and MLDV2_QUERY_SOURCES_OFFSET + 16 * (held + 1) > length:
                message = (f'{self.alias}: [TypeNo {header.type}] invalid num_sources: '
                           f'{ext.num_sources} source(s) run past the {length} octet(s) of the message')
                # NOTE: A Query the capture cut, or one on its own, stays a short read (#2880, #3418).
                verdict = engine_verdict(_MIMIC_RULES.mld_num_sources)  # type: Optional[Verdict]
                if verdict == 'refuse' or cut_at(ext) is None:
                    report(message, verdict=verdict, structural=verdict == 'refuse')
        if ext is None:
            return Data_MLDv1(
                type=header.type,
                code=header.code,
                checksum=header.checksum,
                length=length,
                version=1,
                max_resp_delay=schema.max_resp_code,
                reserved=schema.reserved,
                multicast_address=schema.multicast_address,
                data=schema.data,
            )
        return Data_MLDv2Query(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            version=2,
            max_resp_code=schema.max_resp_code,
            max_resp_delay=self._read_float_code(schema.max_resp_code, bits=16),
            reserved=schema.reserved,
            multicast_address=schema.multicast_address,
            flags=ext.flags['flags'],
            s_flag=bool(ext.flags['s_flag']),
            qrv=ext.flags['qrv'],
            qqic=ext.qqic,
            qqi=self._read_float_code(ext.qqic, bits=8),
            num_sources=ext.num_sources,
            sources=tuple(ext.sources),
            data=ext.data,
        )

    def _read_data_type_mldv1(self, schema: 'Schema_MLDv1', *, header: 'Schema_ICMPv6',
                              length: 'int') -> 'Data_MLDv1':
        """Read MLDv1 Multicast Listener Report/Done message.

        Structure of MLDv1 message [:rfc:`2710`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Maximum Response Delay    |          Reserved             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                       Multicast Address                       +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        """
        return Data_MLDv1(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            version=1,
            max_resp_delay=schema.max_resp_delay,
            reserved=schema.reserved,
            multicast_address=schema.multicast_address,
            data=schema.data,
        )

    def _read_data_type_router_solicitation(self, schema: 'Schema_RouterSolicitation', *,
                                            header: 'Schema_ICMPv6',
                                            length: 'int') -> 'Data_RouterSolicitation':
        """Read Neighbor Discovery Router Solicitation message.

        Structure of Router Solicitation message [:rfc:`4861#section-4.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, see
                :meth:`_check_nd_code`.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                see :meth:`_check_nd_code`.

        .. versionchanged:: 1.10.0

           A Code other than 0 is warned of, and refused on a construction
           (:issue:`3472`).

        """
        self._check_nd_code(header)
        return Data_RouterSolicitation(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_router_advertisement(self, schema: 'Schema_RouterAdvertisement', *,
                                             header: 'Schema_ICMPv6',
                                             length: 'int') -> 'Data_RouterAdvertisement':
        """Read Neighbor Discovery Router Advertisement message.

        Structure of Router Advertisement message [:rfc:`4861#section-4.2`], its
        flags as IANA's Router Advertisement Flags assigns them
        [:rfc:`5175#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Cur Hop Limit |M|O|H|Prf|P|S|R|       Router Lifetime         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Reachable Time                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Retrans Timer                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, see
                :meth:`_check_nd_code`.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                see :meth:`_check_nd_code`.

        .. versionchanged:: 1.10.0

           A Code other than 0 is warned of, and refused on a construction
           (:issue:`3472`).

        """
        self._check_nd_code(header)
        flags = schema.flags
        return Data_RouterAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            cur_hop_limit=schema.cur_hop_limit,
            m_flag=bool(flags['m_flag']),
            o_flag=bool(flags['o_flag']),
            h_flag=bool(flags['h_flag']),
            prf=Enum_RouterPreference.get(flags['prf']),
            p_flag=bool(flags['p_flag']),
            s_flag=bool(flags['s_flag']),
            reserved=flags['reserved'],
            router_lifetime=schema.router_lifetime,
            reachable_time=schema.reachable_time,
            retrans_timer=schema.retrans_timer,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_neighbor_solicitation(self, schema: 'Schema_NeighborSolicitation', *,
                                              header: 'Schema_ICMPv6',
                                              length: 'int') -> 'Data_NeighborSolicitation':
        """Read Neighbor Discovery Neighbor Solicitation message.

        Structure of Neighbor Solicitation message [:rfc:`4861#section-4.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                       Target Address                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, see
                :meth:`_check_nd_code`.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                see :meth:`_check_nd_code`.

        .. versionchanged:: 1.10.0

           A Code other than 0 is warned of, and refused on a construction
           (:issue:`3472`).

        """
        self._check_nd_code(header)
        return Data_NeighborSolicitation(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            target_address=schema.target_address,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_neighbor_advertisement(self, schema: 'Schema_NeighborAdvertisement', *,
                                               header: 'Schema_ICMPv6',
                                               length: 'int') -> 'Data_NeighborAdvertisement':
        """Read Neighbor Discovery Neighbor Advertisement message.

        Structure of Neighbor Advertisement message [:rfc:`4861#section-4.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |R|S|O|                     Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                       Target Address                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, see
                :meth:`_check_nd_code`.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                see :meth:`_check_nd_code`.

        .. versionchanged:: 1.10.0

           A Code other than 0 is warned of, and refused on a construction
           (:issue:`3472`).

        """
        self._check_nd_code(header)
        flags = schema.flags
        return Data_NeighborAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            r_flag=bool(flags['r_flag']),
            s_flag=bool(flags['s_flag']),
            o_flag=bool(flags['o_flag']),
            reserved=flags['reserved'],
            target_address=schema.target_address,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_redirect(self, schema: 'Schema_Redirect', *, header: 'Schema_ICMPv6',
                                 length: 'int') -> 'Data_Redirect':
        """Read Neighbor Discovery Redirect message.

        Structure of Redirect message [:rfc:`4861#section-4.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                       Target Address                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                     Destination Address                       +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, see
                :meth:`_check_nd_code`.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                see :meth:`_check_nd_code`.

        .. versionchanged:: 1.10.0

           A Code other than 0 is warned of, and refused on a construction
           (:issue:`3472`).

        """
        self._check_nd_code(header)
        return Data_Redirect(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            target_address=schema.target_address,
            destination_address=schema.destination_address,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_router_renumbering(self, schema: 'Schema_RouterRenumbering', *, header: 'Schema_ICMPv6',
                                           length: 'int') -> 'Data_RouterRenumbering':
        """Read ICMPv6 Router Renumbering message.

        Structure of ICMPv6 Router Renumbering message [:rfc:`2894#section-3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |            Checksum           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        SequenceNumber                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | SegmentNumber |T|R|A|S|P| res |            MaxDelay           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                       RR Message Body                         /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The body of a Command (Code 0) is a sequence of Prefix Control
        Operations, each a 24-octet Match-Prefix Part then the 32-octet
        Use-Prefix Parts its OpLength counts (:rfc:`2894#section-3.2`); that of
        a Result (Code 1) is a sequence of 24-octet Match Reports
        (:rfc:`2894#section-3.3`). Under :data:`~pcapkit.utilities.config.MIMIC`
        ``'wireshark'``, a Command's body is one Match-Prefix Part then
        Use-Prefix Parts to its end, whatever its OpLength. Past a cut, or under
        another Code, no entry is decoded, so the octets after the header are
        all ``data``; that includes a Sequence Number Reset (Code 255), whose
        body :rfc:`2894#section-5` does not lay out.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If an entry runs past the message, or an OpLength
                is short of its Match-Prefix Part; on a construction, if a
                value breaks its rule, as warned of below.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a value breaks its
                rule: an OpCode other than 1 to 3, an OpLength not of the form
                4N+3, a MatchLen past 128, or a UseLen and KeepLen past 128
                together (:rfc:`2894#section-4.2`); an Ordinal repeated in a
                Command (:rfc:`2894#section-3.2.1.1`); or a UsePrefix of
                multicast or link-local form (:rfc:`2894#section-3.2.1.2`).
                If a MatchedLen is past 128, on a construction too, which
                builds it: an anomaly (:issue:`3234`), since
                :rfc:`2894#section-3.3` defines it as the Matched Prefix's
                length but sets it no bound, though a prefix's length is 0 to
                128 (:rfc:`2894#section-2.1`). Under ``'wireshark'`` only a
                MatchLen or a MatchedLen past 128 is warned of, as it flags
                them.

        .. versionadded:: 1.13.0

        """
        # NOTE: Fields marked reserved or res are "ignored on receipt" (RFC 2894 section 3), as is a Command's P
        # flag (section 3.1), so they are kept as read.
        data, offset, ordinals = schema.data, 0, set()  # type: bytes, int, set[int]
        operations, reports = [], []  # type: list[Data_PrefixControlOperation], list[Data_MatchReport]
        # NOTE: Bounds are warned of once the entries are all read, so a refused message stays quiet (#2588).
        rules, anomalies = [], []  # type: list[tuple[str, Optional[Verdict]]], list[str]
        alias, wireshark = f'{self.alias}: [TypeNo {header.type}]', config.MIMIC == 'wireshark'
        cut = self._cut_short(schema)
        while not cut and header.code == 1 and offset < len(data):
            if offset + 24 > len(data):
                raise ProtocolError(f'{alias} invalid Match Report: the one at octet {offset} runs past the '
                                    f'{len(data)} octet(s) after the header')
            flags, matched_len = int.from_bytes(data[offset:offset + 2], 'big'), data[offset + 3]
            # NOTE: RFC 2894 bounds no MatchedLen, the Matched Prefix's length (section 3.3), though a prefix's is 0
            # to 128 (section 2.1), so one past 128 is an anomaly, which a construction warns of and builds (#3234).
            if matched_len > 128:
                anomalies.append(f'{alias} invalid MatchedLen: {matched_len}, past 128')
            reports.append(Data_MatchReport(
                reserved=flags >> 2,
                b_flag=bool(flags & 0b10),
                f_flag=bool(flags & 0b01),
                ordinal=data[offset + 2],
                matched_len=matched_len,
                interface_index=int.from_bytes(data[offset + 4:offset + 8], 'big'),
                matched_prefix=ipaddress.IPv6Address(data[offset + 8:offset + 24]),
            ))
            offset += 24
        # NOTE: dissect_rrenum reads a Command as one Match-Prefix Part then Use-Prefix Parts to its end
        # (dissectors/packet-icmpv6.c).
        while not cut and not header.code and offset < len(data):
            end = len(data) if wireshark or offset + 24 > len(data) else offset + 8 * data[offset + 1]
            if offset + 24 > len(data) or end > len(data):
                raise ProtocolError(f'{alias} invalid Prefix Control Operation: the one at octet {offset} runs '
                                    f'past the {len(data)} octet(s) after the header')
            if end < offset + 24:
                raise ProtocolError(f'{alias} invalid OpLength: {data[offset + 1]}, short of the Match-Prefix Part')
            opcode, oplength, ordinal, match_len = data[offset:offset + 4]
            if not 1 <= opcode <= 3:
                rules.append((f'{alias} invalid OpCode: {opcode}, not 1 to 3',
                              engine_verdict(_MIMIC_RULES.prefix_control)))
            if (oplength - 3) % 4:
                rules.append((f'{alias} invalid OpLength: {oplength}, not of the form 4N+3',
                              engine_verdict(_MIMIC_RULES.prefix_control)))
            if ordinal in ordinals:
                rules.append((f'{alias} invalid Ordinal: {ordinal}, repeated',
                              engine_verdict(_MIMIC_RULES.prefix_control)))
            if match_len > 128:
                rules.append((f'{alias} invalid MatchLen: {match_len}, past 128', None))
            ordinals.add(ordinal)
            parts, start = [], offset + 24  # type: list[Data_UsePrefixPart], int
            while start + 32 <= end:
                use_len, keep_len, flag_mask, ra_flags = data[start:start + 4]
                flags = int.from_bytes(data[start + 12:start + 16], 'big')
                use_prefix = ipaddress.IPv6Address(data[start + 16:start + 32])
                if use_len + keep_len > 128:
                    rules.append((f'{alias} invalid UseLen and KeepLen: {use_len} and {keep_len}, past 128 '
                                  'together', engine_verdict(_MIMIC_RULES.prefix_control)))
                if use_prefix.is_multicast or use_prefix.is_link_local:
                    rules.append((f'{alias} invalid UsePrefix: {use_prefix}, of multicast or link-local form',
                                  engine_verdict(_MIMIC_RULES.prefix_control)))
                parts.append(Data_UsePrefixPart(
                    use_len=use_len,
                    keep_len=keep_len,
                    flag_mask=flag_mask,
                    ra_flags=ra_flags,
                    valid_lifetime=int.from_bytes(data[start + 4:start + 8], 'big'),
                    preferred_lifetime=int.from_bytes(data[start + 8:start + 12], 'big'),
                    v_flag=bool(flags >> 31),
                    p_flag=bool(flags >> 30 & 1),
                    reserved=flags & 0x3FFFFFFF,
                    use_prefix=use_prefix,
                ))
                start += 32
            if start < end:
                report(f'{alias} invalid Use-Prefix Part: the one at octet {start} runs past the {len(data)} octet(s) '
                       'after the header', refused=None, verdict=engine_verdict(_MIMIC_RULES.use_prefix_part),
                       structural=True)
            operations.append(Data_PrefixControlOperation(
                opcode=opcode,
                oplength=oplength,
                ordinal=ordinal,
                match_len=match_len,
                min_len=data[offset + 4],
                max_len=data[offset + 5],
                reserved=data[offset + 6:offset + 8],
                match_prefix=ipaddress.IPv6Address(data[offset + 8:offset + 24]),
                use_prefixes=tuple(parts),
                data=data[start:end],
            ))
            offset = end
        for message, verdict in rules:
            report(message, verdict=verdict)
        for message in anomalies:
            anomalous(message)
        return Data_RouterRenumbering(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            seq=schema.seq,
            segment=schema.segment,
            t_flag=bool(schema.flags['t_flag']),
            r_flag=bool(schema.flags['r_flag']),
            a_flag=bool(schema.flags['a_flag']),
            s_flag=bool(schema.flags['s_flag']),
            p_flag=bool(schema.flags['p_flag']),
            res=schema.flags['res'],
            max_delay=schema.max_delay,
            reserved=schema.reserved,
            operations=tuple(operations),
            reports=tuple(reports),
            data=data[offset:],
        )

    def _read_data_type_node_information_query(self, schema: 'Schema_NodeInformation', *,
                                               header: 'Schema_ICMPv6',
                                               length: 'int') -> 'Data_NodeInformationQuery':
        """Read ICMPv6 Node Information Query message.

        Structure of ICMPv6 Node Information Query message [:rfc:`4620#section-4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             Qtype             |             Flags             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                             Nonce                             +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           /                             Data                              /
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Code declares the Data, the Subject. The Data of a NOOP Query,
        whose Code is ignored (:rfc:`4620#section-6.1`), of another Code, and
        of a message the capture cut or of the header :meth:`from_data` makes
        from one's data model, but under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, is kept as
        captured, as are the octets past the Subject. Under ``'scapy'``, so is
        Data short of the address in the header :meth:`from_data` makes from a
        cut data model, which only another value reads.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If the Data ends inside the address the Code
                declares, or is empty there, but under
                :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, in a
                header but the one :meth:`from_data` makes from a cut data
                model; if
                :meth:`_read_node_name` refuses the name, but under
                ``'scapy'``; or, under ``'scapy'``, if the Qtype is not 0, 2, 3
                or 4.

        Warns:
            ProtocolWarning: As :meth:`_read_node_name` warns.

        .. versionadded:: 1.13.0

        """
        # NOTE: Scapy 2.8.0's ``_niquery_guesser`` reads a Query of another Qtype as ``Raw``.
        if schema.qtype not in (0, 2, 3, 4):
            report(f'{self.alias}: [TypeNo {header.type}] Qtype {schema.qtype} refused, as Scapy reads it',
                   refused=None, verdict=engine_verdict(_MIMIC_RULES.node_information_qtype))
        subject, data = None, schema.data  # type: Optional[IPv6Address | IPv4Address | Data_NodeName], bytes
        # NOTE: Scapy 2.8.0 reads a message the capture cuts from the octets captured, which
        # ``IPv6.extract_padding`` gives it alone; the short read holds zeros past them.
        record = cut_at(schema)
        held = len(data) if record is None else record[1] if record[0] == 'data' else 0
        decoded = (schema.qtype != Enum_Qtype.NOOP and header.code in (0, 1, 2)
                   and (config.MIMIC == 'scapy' or not self._cut_short(schema)))
        if decoded and header.code != 1:
            size = 4 if header.code == 2 else 16
            # NOTE: dissect_nodeinfo reads no Subject of a Query with no Data; and the header ``from_data`` makes from
            # a cut data model another value read keeps the Data as that parse kept it (#3753).
            if held < size and cut_at(self) is None:
                report(f'{self.alias}: [TypeNo {header.type}] invalid format: {held} octet(s) hold no {size}-octet '
                       'Subject Address', verdict=engine_verdict(_MIMIC_RULES.subject_short, held), structural=True)
            if held >= size:
                subject, data = ipaddress.ip_address(data[:size]), data[size:]
        elif decoded and held and config.MIMIC != 'scapy':
            subject, end = self._read_node_name(data[:held], 0, message=header.type)
            data = data[end:]
        elif decoded and held:
            # NOTE: Scapy 2.8.0 keeps the name as its octets, which only ``i2repr`` decodes, so a refusal here is
            # caught, quietly (#2588).
            try:
                with CaughtByCaller(ProtocolError):
                    subject, end = self._read_node_name(data[:held], 0, message=header.type)
            except ProtocolError:
                pass
            else:
                data = data[end:]
        return Data_NodeInformationQuery(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            qtype=schema.qtype,
            **self._read_ni_flags(schema.qtype, schema.flags, reply=False),
            nonce=schema.nonce,
            subject=subject,
            data=data,
        )

    def _read_data_type_node_information_response(self, schema: 'Schema_NodeInformation', *,
                                                  header: 'Schema_ICMPv6',
                                                  length: 'int') -> 'Data_NodeInformationResponse':
        """Read ICMPv6 Node Information Reply message.

        A Reply is laid out as a Query, see
        :meth:`_read_data_type_node_information_query` (:rfc:`4620#section-4`).
        The Qtype lays out the Data of a successful one, Code 0: a TTL and
        names (:rfc:`4620#section-6.2`), or addresses each after a TTL
        (:rfc:`4620#section-6.3`, :rfc:`4620#section-6.4`). Any other Data, and
        that of a message the capture cut or of the header :meth:`from_data`
        makes from one's data model, but under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, is kept as
        captured, as are the octets past the names or the whole addresses.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If a Node Name Reply's Data holds 1 to 3 octets, or
                :meth:`_read_node_name` refuses a name, but under
                :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``; under
                ``'wireshark'``, if the Data ends inside an address; under
                ``'scapy'``, if the Code is not 0, 1 or 2; or, on a
                construction, if the Data ends inside an address, unless
                ``'scapy'``, or a TTL is not zero, unless ``'wireshark'`` or
                ``'scapy'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Data ends inside
                an address, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'scapy'``, or a TTL is not zero (:rfc:`4620#section-6.2`,
                :rfc:`4620#section-6.3`, :rfc:`4620#section-6.4`), unless
                ``'wireshark'`` or ``'scapy'``; and as :meth:`_read_node_name`
                warns.

        .. versionadded:: 1.13.0

        """
        # NOTE: Scapy 2.8.0's ``_niquery_guesser`` reads a Reply of another Code as ``Raw``.
        if header.code not in (0, 1, 2):
            report(f'{self.alias}: [TypeNo {header.type}] Code {header.code} refused, as Scapy reads it',
                   refused=None, verdict=engine_verdict(_MIMIC_RULES.node_information_code))
        names, addresses = [], []  # type: list[Data_NodeName], list[Data_NodeAddress]
        ttl, data = None, schema.data  # type: Optional[int], bytes
        # NOTE: Scapy 2.8.0 reads a message the capture cuts from the octets captured, as for a Query.
        record = cut_at(schema)
        held = len(data) if record is None else record[1] if record[0] == 'data' else 0
        decoded = not header.code and (config.MIMIC == 'scapy' or not self._cut_short(schema))
        if decoded and schema.qtype == Enum_Qtype.Node_Name and held:
            # NOTE: Scapy 2.8.0 reads the octets ahead of a whole TTL as ``Raw``.
            if held < 4:
                report(f'{self.alias}: [TypeNo {header.type}] invalid format: {held} octet(s) hold no TTL',
                       verdict=engine_verdict(_MIMIC_RULES.ttl_short), structural=True)
            pos = 4 if held >= 4 else 0
            ttl = int.from_bytes(data[:4], 'big') if pos else None
            # NOTE: The TTL "MUST be zero" (RFC 4620 section 6.2); neither dissect_nodeinfo nor Scapy 2.8.0 checks it.
            if ttl:
                report(f'{self.alias}: [TypeNo {header.type}] invalid TTL: {ttl}, not 0',
                       verdict=engine_verdict(_MIMIC_RULES.node_information_ttl))
            while pos and pos < held:
                # NOTE: dissect_nodeinfo takes a zero octet where a name would start for padding.
                if config.MIMIC == 'wireshark' and not data[pos]:
                    break
                if config.MIMIC != 'scapy':
                    name, pos = self._read_node_name(data[:held], pos, message=header.type)
                else:
                    # NOTE: Scapy 2.8.0 keeps the names as their octets, which only ``i2repr`` decodes, so a refusal
                    # here is caught, quietly (#2588).
                    try:
                        with CaughtByCaller(ProtocolError):
                            name, pos = self._read_node_name(data[:held], pos, message=header.type)
                    except ProtocolError:
                        break
                names.append(name)
            data = data[pos:]
        elif decoded and schema.qtype in (Enum_Qtype.Node_Addresses, Enum_Qtype.IPv4_Addresses):
            size = 4 + (16 if schema.qtype == Enum_Qtype.Node_Addresses else 4)
            whole = held - held % size
            for pos in range(0, whole, size):
                addresses.append(Data_NodeAddress(ttl=int.from_bytes(data[pos:pos + 4], 'big'),
                                                  address=ipaddress.ip_address(data[pos + 4:pos + size])))
                if addresses[-1].ttl:
                    report(f'{self.alias}: [TypeNo {header.type}] invalid TTL: {addresses[-1].ttl}, not 0',
                           verdict=engine_verdict(_MIMIC_RULES.node_information_ttl))
            if whole < held:
                # NOTE: dissect_nodeinfo throws at an address the message ends inside; Scapy 2.8.0 reads its
                # octets as ``Raw``.
                report(f'{self.alias}: [TypeNo {header.type}] invalid format: {held - whole} octet(s) '
                       'past the whole addresses', verdict=engine_verdict(_MIMIC_RULES.node_addresses))
            data = data[whole:]
        return Data_NodeInformationResponse(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            qtype=schema.qtype,
            **self._read_ni_flags(schema.qtype, schema.flags, reply=True),
            nonce=schema.nonce,
            ttl=ttl,
            names=tuple(names),
            addresses=tuple(addresses),
            data=data,
        )

    def _read_data_type_inverse_neighbor_discovery(self, schema: 'Schema_InverseNeighborDiscovery', *,
                                                   header: 'Schema_ICMPv6',
                                                   length: 'int') -> 'Data_InverseNeighborDiscovery':
        """Read Inverse Neighbor Discovery Solicitation or Advertisement message.

        Structure of Inverse Neighbor Discovery message [:rfc:`3122#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The Code is zero, and the message carries the options
        :data:`~pcapkit.protocols.internet.icmpv6.const.IND_REQUIRED_OPTIONS`
        lists for its type (:rfc:`3122#section-4.3`); any other option is read
        as on any Neighbor Discovery message. A message the capture cut is not
        checked for its options, which may lie past the cut.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero or a
                required option is missing, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it silently.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero
                or a required option is missing, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``.

        .. versionadded:: 1.10.0

        """
        self._check_nd_code(header)
        options = self._read_nd_options(schema.options)
        # NOTE: The options a message the capture cut lacks may lie past the cut, and a payload rebuilt from a cut
        # data model keeps no record of it but the layer's (#3449).
        cut = cut_at(self) is not None or any(
            cut_at(part) is not None for part in (header, schema, *schema.options))
        for code in () if cut else IND_REQUIRED_OPTIONS.get(header.type, ()):
            if code not in options:
                report(f'{self.alias}: [TypeNo {header.type}] missing required option: '
                       f'{Enum_NDOption.get(code).name}', verdict=engine_verdict(_MIMIC_RULES.ind_options))
        return Data_InverseNeighborDiscovery(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            options=options,
        )

    def _read_data_type_mldv2_report(self, schema: 'Schema_MLDv2Report', *, header: 'Schema_ICMPv6',
                                     length: 'int') -> 'Data_MLDv2Report':
        """Read MLDv2 Version 2 Multicast Listener Report message.

        Structure of MLDv2 Report message [:rfc:`9777`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Type = 143   |    Reserved   |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             Flags             |Nr of Mcast Address Records (M)|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                  Multicast Address Record [1..M]              .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Each record has the shape of an IGMPv3 group record
        (:rfc:`3376#section-4.2.4`), with IPv6 addresses:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Record Type  |  Aux Data Len |     Number of Sources (N)     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           *                       Multicast Address                       *
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           *                       Source Address [1..N]                   *
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                         Auxiliary Data                        .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If the data holds a record's fields ahead of its
                sources, and the first of the sources counted that it does not
                hold runs past the message's ``length`` (:rfc:`9777#section-5.2.8`):
                under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``,
                as ``dissect_mldrv2`` throws there, and otherwise on a
                construction, unless it is ``'scapy'`` (:issue:`3433`).
            ProtocolError: If the first field of a record counted that the data
                does not hold whole, past the sources, is one of its 20 octets
                ahead of them (:rfc:`9777#section-5.2`) or its Auxiliary Data
                (:rfc:`9777#section-5.2.7`), and runs past the message's
                ``length``: under ``'wireshark'``, as ``dissect_mldrv2`` throws
                there, but not at a record counted from the message's end on,
                which it does not read; and otherwise on a construction, unless
                it is ``'scapy'`` (:issue:`3444`).
            ProtocolError: If, on a fresh construction, the octets built hold
                Additional Data, past the records Number of Records counts,
                which :rfc:`9777#section-5.2.12` has a sender include none of,
                unless :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``,
                or ``'wireshark'`` and they are a whole number of records,
                which ``dissect_mldrv2`` reads as further records
                (:issue:`3453`). A parse and a rebuild keep them, as a receiver
                ignores them.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a record's sources run
                past a message the data holds whole, as above, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``. A Report the capture cut, or one parsed on its own,
                whose end of the data is a cut (:issue:`2880`), reads as cut
                instead, see
                :func:`~pcapkit.protocols.internet.icmpv6.schema.mldv2_record_source_length`,
                and so does its rebuild, which nothing refuses.
            ProtocolWarning: If, under :data:`~pcapkit.utilities.config.MIMIC`
                ``'wireshark'``, the Additional Data of a Report the data holds
                whole is no whole number of records, as ``dissect_mldrv2``
                reads records to the end of the message: on a parse and a
                rebuild (:issue:`3434`), where a fresh construction is refused,
                as above (:issue:`3453`).
            ProtocolWarning: If, on a parse or a rebuild, a message the data
                holds whole ends inside a record counted, past its sources, as
                above, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'`` or ``'scapy'``: the warning names Number of
                Records where the message ends inside the record's 20 octets
                ahead of its sources, or before them, which are then the
                Report's ``data``, and Aux Data Len where it ends inside its
                Auxiliary Data, which holds the octets the message does. A
                Report the capture cut, or one parsed on its own, reads as cut
                instead, as for the sources (:issue:`3444`).

        .. versionchanged:: 1.10.0

           A record's count past the message is warned of through
           :func:`~pcapkit.utilities.conformance.nonconforming` and refused on
           a construction, and under ``'wireshark'`` refused, where it was read
           as a cut (:issue:`3433`). Additional Data is warned of under
           ``'wireshark'`` through :func:`~pcapkit.utilities.conformance.nonconforming`
           (:issue:`3434`). A count of records past the message and Auxiliary
           Data past it, read silently and as a cut, are warned of through
           :func:`~pcapkit.utilities.conformance.nonconforming` and refused on
           a construction and under ``'wireshark'`` (:issue:`3444`). A fresh
           construction with Additional Data is refused, but under ``'scapy'``,
           and under ``'wireshark'`` where it is a whole number of records
           (:issue:`3453`). Under ``'scapy'``, a Report of fewer than 8 octets
           captured is refused, and the records end where the capture leaves
           fewer than 20 octets for one, the rest its ``data``, where they
           were read as a cut (:issue:`3471`).

        """
        cut = cut_at(schema)
        # NOTE: 8 octets precede the records, the ICMPv6 header's included (RFC 9777 section 5.2); a cut
        # among them ends the data short of the zero fill its record reads (#3433).
        offset, held_to = 8, length if cut is None or cut[0] != 'records' else min(8 + cut[1], length)
        # NOTE: A payload rebuilt from a cut data model reads the header made from it, which keeps no record of
        # the cut but the layer's: its parse read it as cut, so the rebuild does too (#3433).
        for record in schema.records if cut_at(self) is None else ():
            buffer = record.__buffer__
            start = offset + sum(len(buffer.get(name, b'')) for name in (
                'record_type', 'aux_data_len', 'num_sources', 'multicast_address'))
            offset += sum(map(len, buffer.values()))
            # NOTE: As dissect_mldrv2 throws at the first field the data does not hold: a source past the
            # message's end breaks the layout, and anywhere else the capture cut it (#3407, #3433).
            if (len(buffer.get('num_sources', b'')) != 2 or len(buffer.get('multicast_address', b'')) != 16
                    or start > held_to):
                continue
            held = min(len(buffer.get('sources', b'')), held_to - start) // 16
            if record.num_sources > held and start + 16 * (held + 1) > length:
                message = (f'{self.alias}: [TypeNo {header.type}] invalid num_sources: '
                           f'{record.num_sources} source(s) run past the {length} octet(s) of the message')
                # NOTE: A Report the capture cut, or one on its own, stays a short read (#2880, #3433).
                verdict = engine_verdict(_MIMIC_RULES.mld_num_sources)  # type: Optional[Verdict]
                if verdict == 'refuse' or cut is None and cut_at(record) is None:
                    report(message, verdict=verdict, structural=verdict == 'refuse')
        # NOTE: Past its sources (#3433), a record's 20 fixed octets name Number of Records and its Auxiliary
        # Data Aux Data Len; dissect_mldrv2 throws at a field past the message, reading none from its end (#3444).
        if config.MIMIC != 'scapy' and cut_at(self) is None and length >= 8:
            body = self._data[8:length]
            field, start, end = _mldv2_record_overrun(body, schema.num_records)
            if field in ('num_records', 'aux_data_len'):
                count = (f'{schema.num_records} record(s)' if field == 'num_records' else
                         f'{body[start + 1]} word(s) of Auxiliary Data')
                message = (f'{self.alias}: [TypeNo {header.type}] invalid {field}: {count} run past the '
                           f'{length} octet(s) of the message')
                overrun = engine_verdict(_MIMIC_RULES.mld_record_overrun, start, end,
                                         length)  # type: Optional[Verdict]
                if overrun is not None or cut is None and not any(cut_at(record) is not None
                                                                  for record in schema.records):
                    report(message, verdict=overrun)
            # NOTE: A sender includes no octets past the last record counted, which a receiver ignores (RFC 9777
            # section 5.2.12), so a parse and a rebuild keep them; ``data`` may hold records counted (#3453).
            elif (not field and end < len(body) and constructing.get() == 'fields'
                  and config.MIMIC != 'wireshark'):
                raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] additional data: {len(body) - end} '
                                    f'octet(s) past the {schema.num_records} record(s)')
        # NOTE: As dissect_mldrv2 reads records to the message's end, Additional Data that holds no whole records
        # ends the frame "Malformed Packet"; a sender includes none, so a construction is refused it (#3434, #3453).
        if cut is None and cut_at(self) is None and schema.data:
            verdict = engine_verdict(_MIMIC_RULES.mld_additional_data, schema)
            if verdict is not None:
                octets = _wireshark_additional_data(schema.__buffer__['records'] + schema.data, schema.num_records)
                report(f'{self.alias}: [TypeNo {header.type}] additional data: {octets} octet(s) past the '
                       f'{schema.num_records} record(s) are no whole number of records', verdict=verdict)

        records = tuple(
            Data_MulticastAddressRecord(
                record_type=record.record_type,
                aux_data_len=record.aux_data_len,
                num_sources=record.num_sources,
                multicast_address=record.multicast_address,
                sources=tuple(record.sources),
                aux_data=record.aux_data,
            ) for record in schema.records
        )
        return Data_MLDv2Report(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            version=2,
            flags=schema.flags,
            num_records=schema.num_records,
            records=records,
            data=schema.data,
        )

    def _read_data_type_haad_request(self, schema: 'Schema_HomeAgentAddressDiscoveryRequest', *,
                                     header: 'Schema_ICMPv6',
                                     length: 'int') -> 'Data_HomeAgentAddressDiscoveryRequest':
        """Read Mobile IPv6 Home Agent Address Discovery Request message.

        Structure of Home Agent Address Discovery Request message
        [:rfc:`6275#section-6.5`, :rfc:`3963#section-7.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |R|          Reserved           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_HomeAgentAddressDiscoveryRequest(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            r_flag=bool(schema.flags['r_flag']),
            reserved=schema.flags['reserved'],
            data=schema.data,
        )

    def _read_data_type_haad_reply(self, schema: 'Schema_HomeAgentAddressDiscoveryReply', *,
                                   header: 'Schema_ICMPv6',
                                   length: 'int') -> 'Data_HomeAgentAddressDiscoveryReply':
        """Read Mobile IPv6 Home Agent Address Discovery Reply message.

        Structure of Home Agent Address Discovery Reply message
        [:rfc:`6275#section-6.6`, :rfc:`3963#section-7.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |R|          Reserved           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                      Home Agent Addresses                     .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The remaining length gives the number of addresses, so octets past
        the whole ones break the format; a message the capture cut is not
        checked for them.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if octets follow the whole
                addresses, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'scapy'``; on a parse too under ``'wireshark'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, octets follow the
                whole addresses, unless :data:`~pcapkit.utilities.config.MIMIC`
                is ``'scapy'``, which reads them silently.

        .. versionadded:: 1.13.0

        """
        # NOTE: Wireshark reads addresses to the message's end, throwing at one the message ends inside; Scapy 2.8.0
        # reads the octets past the whole ones as ``Raw``.
        if schema.data and not self._cut_short(schema):
            report(f'{self.alias}: [TypeNo {header.type}] invalid format: {len(schema.data)} octet(s) past '
                   'the whole Home Agent Addresses', verdict=engine_verdict(_MIMIC_RULES.haad_addresses))
        return Data_HomeAgentAddressDiscoveryReply(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            r_flag=bool(schema.flags['r_flag']),
            reserved=schema.flags['reserved'],
            addresses=tuple(schema.addresses),
            data=schema.data,
        )

    def _read_data_type_mp_solicitation(self, schema: 'Schema_MobilePrefixSolicitation', *,
                                        header: 'Schema_ICMPv6',
                                        length: 'int') -> 'Data_MobilePrefixSolicitation':
        """Read Mobile IPv6 Mobile Prefix Solicitation message.

        Structure of Mobile Prefix Solicitation message [:rfc:`6275#section-6.7`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |            Reserved           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The options are read as :meth:`_read_nd_options` reads them
        (:rfc:`6275#section-6.7`). Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` and
        ``'scapy'``, as ``dissect_icmpv6`` ends the message at the Reserved and
        Scapy's ``ICMPv6MPSol`` keeps what follows as ``Raw``, the octets past
        it are ``data``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_MobilePrefixSolicitation(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            reserved=schema.reserved,
            options=None if schema.options is None else self._read_nd_options(schema.options),
            data=schema.data if config.MIMIC in ('wireshark', 'scapy') else None,
        )

    def _read_data_type_mp_advertisement(self, schema: 'Schema_MobilePrefixAdvertisement', *,
                                         header: 'Schema_ICMPv6',
                                         length: 'int') -> 'Data_MobilePrefixAdvertisement':
        """Read Mobile IPv6 Mobile Prefix Advertisement message.

        Structure of Mobile Prefix Advertisement message [:rfc:`6275#section-6.8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |M|O|        Reserved           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_MobilePrefixAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            m_flag=bool(schema.flags['m_flag']),
            o_flag=bool(schema.flags['o_flag']),
            reserved=schema.flags['reserved'],
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_cp_solicitation(self, schema: 'Schema_CertificationPathSolicitation', *,
                                        header: 'Schema_ICMPv6',
                                        length: 'int') -> 'Data_CertificationPathSolicitation':
        """Read SEND Certification Path Solicitation message.

        Structure of Certification Path Solicitation message [:rfc:`3971#section-6.4.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |          Component            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        A router discards a Solicitation breaking this format
        (:rfc:`3971#section-6.4.5`), whose Code is 0 and Identifier not zero
        (:rfc:`3971#section-6.4.1`). An Identifier the data ends inside, cut
        by the capture or by the length its frame declares, is not checked.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code or the Identifier
                breaks the format, unless
                :data:`~pcapkit.utilities.config.MIMIC` reads it silently: the
                Code under ``'wireshark'`` and ``'dpkt'``, the Identifier under
                ``'wireshark'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code or the
                Identifier breaks the format, unless
                :data:`~pcapkit.utilities.config.MIMIC` reads it silently.

        .. versionadded:: 1.13.0

        """
        # NOTE: Wireshark reads the Code and the Identifier unchecked, dpkt the Code alone; Scapy 2.8.0 reads the
        # message as ``Raw``. An Identifier the data ends inside holds the zeros the cut left (#2880).
        if header.code:
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0',
                   verdict=engine_verdict(_MIMIC_RULES.cp_code))
        cut = cut_at(schema)
        if not schema.id and (cut is None or cut[0] != 'id'):
            report(f'{self.alias}: [TypeNo {header.type}] invalid identifier: 0',
                   verdict=engine_verdict(_MIMIC_RULES.cps_identifier))
        return Data_CertificationPathSolicitation(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            component=schema.component,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_cp_advertisement(self, schema: 'Schema_CertificationPathAdvertisement', *,
                                         header: 'Schema_ICMPv6',
                                         length: 'int') -> 'Data_CertificationPathAdvertisement':
        """Read SEND Certification Path Advertisement message.

        Structure of Certification Path Advertisement message [:rfc:`3971#section-6.4.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Identifier           |        All Components         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Component            |          Reserved             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        A host discards an Advertisement breaking this format
        (:rfc:`3971#section-6.4.6`), whose Code is 0
        (:rfc:`3971#section-6.4.2`). Whether its Identifier may be zero turns
        on the IPv6 destination, so it is not checked.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the Code is not zero, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'dpkt'``, which read it silently.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'`` or ``'dpkt'``.

        .. versionadded:: 1.13.0

        """
        # NOTE: Wireshark and dpkt read the Code unchecked; Scapy 2.8.0 reads the message as ``Raw``.
        if header.code:
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0',
                   verdict=engine_verdict(_MIMIC_RULES.cp_code))
        return Data_CertificationPathAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            all_components=schema.all_components,
            component=schema.component,
            reserved=schema.reserved,
            options=self._read_nd_options(schema.options),
        )

    def _read_data_type_experimental_mobility(self, schema: 'Schema_ExperimentalMobility', *,
                                              header: 'Schema_ICMPv6',
                                              length: 'int') -> 'Data_ExperimentalMobility':
        """Read ICMPv6 message utilized by experimental mobility protocols.

        Structure of ICMPv6 Experimental Mobility message [:rfc:`4065#section-8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Code       |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Subtype   |              Reserved                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Options...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The body is read as
        :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_mobility`
        reads it.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        # NOTE: The reserved octets are "ignored by the receiver" (RFC 4065 section 8), so they are kept as read.
        body, data = self._read_mobility(schema.data, code=schema.subtype, message=header.type,
                                         reserved=schema.reserved, cut=self._cut_short(schema))
        return Data_ExperimentalMobility(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            subtype=schema.subtype,
            reserved=schema.reserved,
            body=body,
            data=data,
        )

    def _read_data_type_multicast_router_advertisement(self, schema: 'Schema_MulticastRouterAdvertisement', *,
                                                       header: 'Schema_ICMPv6',
                                                       length: 'int') -> 'Data_MulticastRouterAdvertisement':
        """Read ICMPv6 Multicast Router Advertisement message.

        Structure of ICMPv6 Multicast Router Advertisement message [:rfc:`4286#section-3.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Type     |  Ad. Interval |            Checksum           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Query Interval        |      Robustness Variable      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Code octet is the Advertisement Interval, kept as ``code`` and
        named ``interval``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Warns:
            ProtocolWarning: If the Advertisement Interval is not 4 to 180
                seconds (:rfc:`4286#section-3.1.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it silently.

        .. versionadded:: 1.13.0

        """
        # NOTE: Octets past the fixed format "MUST be ignored" (RFC 4286 section 2), so they are kept as read.
        if not 4 <= header.code <= 180:
            report(f'{self.alias}: [TypeNo {header.type}] invalid advertisement interval: {header.code} '
                   'seconds, not 4 to 180', verdict=engine_verdict(_MIMIC_RULES.mra_interval))
        return Data_MulticastRouterAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            interval=header.code,
            query_interval=schema.query_interval,
            robustness=schema.robustness,
            data=schema.data,
        )

    def _read_data_type_multicast_router_discovery(self, schema: 'Schema_MulticastRouterDiscovery', *,
                                                   header: 'Schema_ICMPv6',
                                                   length: 'int') -> 'Data_MulticastRouterDiscovery':
        """Read ICMPv6 Multicast Router Solicitation or Termination message.

        Structure of ICMPv6 Multicast Router Solicitation and Termination
        messages [:rfc:`4286#section-4.1`, :rfc:`4286#section-5.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |   Reserved    |            Checksum           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Code octet is the Reserved field, kept as ``code``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored on reception" (RFC 4286 sections 4.1.2 and 5.1.2) and octets past
        # the fixed format "MUST be ignored" (section 2), so both are kept as read.
        return Data_MulticastRouterDiscovery(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            data=schema.data,
        )

    def _read_data_type_fmipv6(self, schema: 'Schema_FMIPv6', *, header: 'Schema_ICMPv6',
                               length: 'int') -> 'Data_FMIPv6':
        """Read FMIPv6 message.

        Structure of FMIPv6 message [:rfc:`5568#section-6.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Subtype    |   Reserved    |            Identifier         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        That is the layout of a Router Solicitation for Proxy Advertisement
        (:rfc:`5568#section-6.1.1`), a Proxy Router Advertisement
        (:rfc:`5568#section-6.1.2`) and an HAck (:rfc:`5268#section-6.2.2`);
        an HI holds its S and U flags ahead of a six-bit Reserved
        (:rfc:`5268#section-6.2.1`). No specification lays out an ICMPv6
        message for another Subtype, so its octets past the Subtype are
        ``data``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction of an HI or an HAck, which
                :rfc:`5568#section-1` bars a sender from, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``.

        Warns:
            ProtocolWarning: On a parse or a rebuild of an HI or an HAck,
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``.

        .. versionadded:: 1.13.0

        """
        # NOTE: A receiver MAY read an HI or HAck as RFC 5268 lays it out, which Wireshark does silently; dpkt and
        # Scapy 2.8.0 read no FMIPv6 message (#3751).
        if schema.subtype in (Enum_FMIPv6MessageType.HI_Deprecated, Enum_FMIPv6MessageType.HAck_Deprecated):
            report(f'{self.alias}: [TypeNo {header.type}] deprecated subtype: {int(schema.subtype)}',
                   verdict=engine_verdict(_MIMIC_RULES.fmipv6_subtype))
        flags = schema.flags
        return Data_FMIPv6(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            subtype=schema.subtype,
            s_flag=None if flags is None else bool(flags['s_flag']),
            u_flag=None if flags is None else bool(flags['u_flag']),
            reserved=schema.reserved if flags is None else flags['reserved'],
            id=schema.id,
            options=None if schema.options is None else self._read_nd_options(schema.options),
            data=schema.data,
        )

    def _read_data_type_ilnpv6_locator_update(self, schema: 'Schema_ILNPv6LocatorUpdate', *,
                                              header: 'Schema_ICMPv6',
                                              length: 'int') -> 'Data_ILNPv6LocatorUpdate':
        """Read ICMPv6 ILNPv6 Locator Update message.

        Structure of ICMPv6 ILNPv6 Locator Update message [:rfc:`6743#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Num of Locs  |   Operation   |           RESERVED            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                       Locator [1]                             /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Preference [1]         |           Lifetime [1]        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                               .                               |

        Past a cut no locator is decoded, so the octets after the second word
        are all ``data``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If the locators Num of Locs counts run past the
                message.

        Warns:
            ProtocolWarning: If Num of Locs is zero (:rfc:`6743#section-2`),
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``, which reads it silently.

        .. versionadded:: 1.13.0

        """
        # NOTE: Receivers "should ignore" the reserved octets (RFC 6743 section 2), so they are kept as read.
        data, locators = schema.data, []  # type: bytes, list[Data_ILNPLocator]
        if not self._cut_short(schema):
            if not schema.num_locs:
                report(f'{self.alias}: [TypeNo {header.type}] invalid num_locs: 0, no locator',
                       verdict=engine_verdict(_MIMIC_RULES.ilnp_locators))
            if schema.num_locs * 12 > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid num_locs: {schema.num_locs} '
                                    f'locator(s) run past the {len(data)} octet(s) after the second word')
            for offset in range(0, schema.num_locs * 12, 12):
                locators.append(Data_ILNPLocator(
                    locator=int.from_bytes(data[offset:offset + 8], 'big'),
                    preference=int.from_bytes(data[offset + 8:offset + 10], 'big'),
                    lifetime=int.from_bytes(data[offset + 10:offset + 12], 'big'),
                ))
            data = data[schema.num_locs * 12:]
        return Data_ILNPv6LocatorUpdate(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            num_locs=schema.num_locs,
            operation=schema.operation,
            reserved=schema.reserved,
            locators=tuple(locators),
            data=data,
        )

    def _read_data_type_duplicate_address(self, schema: 'Schema_DuplicateAddress', *, header: 'Schema_ICMPv6',
                                          length: 'int') -> 'Data_DuplicateAddressRequest | Data_DuplicateAddressConfirmation':  # pylint: disable=line-too-long
        """Read 6LoWPAN Duplicate Address Request or Confirmation message.

        Structure of Duplicate Address message [:rfc:`6775#section-4.4`,
        :rfc:`8505#section-4.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |CodePfx|CodeSfx|          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Status     |     TID       |     Registration Lifetime     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
          ...            Registration Ownership Verifier (ROVR)           ...
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                       Registered Address                      +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        An EDAR's Status octet holds its P-Field (:rfc:`9685#section-7.2`),
        and one of P-Field 3 a 15-octet Prefix, the r bit and the Prefix
        Length in place of the Registered Address (:rfc:`9926#section-7.3`).
        The options, which :rfc:`8929#section-3.1` adds to an EDAR and EDAC
        and the checks of :rfc:`6775#section-8.2.1` take a DAR and DAC to
        hold, are read as :meth:`_read_nd_options` reads them. Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
        ``dissect_icmpv6`` reads it, the Status is its whole octet, an EDAR's
        too, a Registered Address is read under P-Field 3, and the octets past
        it are ``data``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: On a construction, if the message breaks a rule
                below, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a Code Suffix 0
                DAR's Status is not 0 (:rfc:`6775#section-4.4`), or a Code
                Suffix 0 message's Registered Address is multicast
                (:rfc:`6775#section-8.2.1`); if an EDAR's P-Field is 1 for a
                Registered Address or Prefix that is not multicast, or another
                value for one that is (:rfc:`9685#section-7.3`), or its Prefix
                Length is outside 16 to 120 (:rfc:`9926#section-7.3`); unless
                ``MIMIC`` is ``'wireshark'``. A field the data ends inside is
                not checked, its zeros being the cut's (:issue:`2880`).

        .. versionadded:: 1.13.0

        """
        # NOTE: The Code Prefix, the reserved bits, the r bit and the prefix padding are ignored by the receiver
        # (RFC 8505 s4.2, RFC 9010 s8 by inference, RFC 9685 s7.2, RFC 9926 s7.3), so they are kept as read.
        cut = cut_at(schema)
        fields = list(schema.__fields__)
        held = fields[:fields.index(cut[0])] if cut else fields
        mimic = engine_verdict(_MIMIC_RULES.duplicate_address)  # type: Optional[Verdict]
        suffix = header.code & 0x0F
        status, flags, last = schema.status, schema.flags, schema.prefix_length
        prefix = None if schema.prefix is None else ipaddress.IPv6Address(schema.prefix + b'\x00')
        if not suffix and header.type == Enum_Type.Duplicate_Address_Request and 'status' in held and \
                cast('DuplicateAddressStatus', status)['status']:
            report(f'{self.alias}: [TypeNo {header.type}] invalid Status: '
                   f'{cast("DuplicateAddressStatus", status)["status"]}, not 0', verdict=mimic)
        if not suffix and 'address' in held and cast('IPv6Address', schema.address).is_multicast:
            report(f'{self.alias}: [TypeNo {header.type}] invalid Registered Address: '
                   f'{schema.address}, multicast', verdict=mimic)
        target = schema.address if prefix is None else prefix
        if flags is not None and ('address' if prefix is None else 'prefix') in held and \
                cast('IPv6Address', target).is_multicast != (flags['p'] == 1):
            report(f'{self.alias}: [TypeNo {header.type}] invalid P-Field: {flags["p"]}, for {target}',
                   verdict=mimic)
        if last is not None and 'prefix_length' in held and not 16 <= last['prefix_length'] <= 120:
            report(f'{self.alias}: [TypeNo {header.type}] invalid Prefix Length: '
                   f'{last["prefix_length"]}, not 16 to 120', verdict=mimic)
        first = flags if status is None else status  # type: Optional[DuplicateAddressStatus | EDARFlags]
        wireshark = config.MIMIC == 'wireshark'
        # NOTE: ``wireshark`` reads the Status octet whole, so one with its high bits set is past the registry.
        value = None if status is None else status['status'] | (status['reserved'] << 6 if wireshark else 0)
        common = {
            'type': header.type,
            'code': header.code,
            'checksum': header.checksum,
            'length': length,
            'status': None if value is None else Enum_AROStatus.get(value) if value < 0x40 else value,
            'reserved': None if first is None or wireshark else first['reserved'],
            'tid': schema.tid,
            'lifetime': schema.lifetime,
            'rovr': schema.rovr,
            'address': schema.address,
            'options': None if schema.options is None else self._read_nd_options(schema.options),
            'data': schema.data if schema.tid is None or wireshark else None,
        }  # type: dict[str, Any]
        if header.type == Enum_Type.Duplicate_Address_Confirmation:
            return Data_DuplicateAddressConfirmation(
                code_suffix=Enum_DuplicateAddressConfirmationCodeSuffix.get(suffix), **common)
        return Data_DuplicateAddressRequest(
            code_suffix=Enum_DuplicateAddressRequestCodeSuffix.get(suffix),
            p_field=None if flags is None else Enum_PField.get(flags['p']),
            prefix=prefix,
            prefix_reserved=None if last is None else last['r'],
            prefix_length=None if last is None else last['prefix_length'],
            **common,
        )

    def _read_data_type_mpl_control_message(self, schema: 'Schema_MPLControlMessage', *, header: 'Schema_ICMPv6',
                                            length: 'int') -> 'Data_MPLControlMessage':
        """Read ICMPv6 MPL Control Message.

        Structure of ICMPv6 MPL Control Message [:rfc:`7731#section-6.2`], and
        of each MPL Seed Info in it [:rfc:`7731#section-6.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                      MPL Seed Info[0..n]                      .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   min-seqno   |  bm-len   | S |   seed-id (0/2/8/16 octets)   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .            buffered-mpl-messages (variable length)            .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Past a cut no entry is decoded, so the octets after the header are all
        ``data``.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If an entry runs past the message.

        Warns:
            ProtocolWarning: If, under :data:`~pcapkit.utilities.config.MIMIC`
                ``'wireshark'``, the Code is not 0, which Wireshark flags; no
                entry is then decoded, as Wireshark decodes none.

        .. versionadded:: 1.13.0

        """
        data, seeds, offset = schema.data, [], 0  # type: bytes, list[Data_MPLSeedInfo], int
        cut = self._cut_short(schema)
        if header.code and not cut:
            # NOTE: RFC 7731 section 6.2 gives Code 0; dissect_mpl_control flags any other and reads no entry
            # (epan/dissectors/packet-icmpv6.c), which the mimic owes as a warning (#3359).
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0, which Wireshark flags',
                   refused=None, verdict=engine_verdict(_MIMIC_RULES.mpl_code))
            cut = config.MIMIC == 'wireshark'
        while not cut and offset < len(data):
            flags = data[offset + 1] if offset + 1 < len(data) else 0
            kind = Enum_SeedID.get(flags & 0b11)
            start = offset + 2 + MPL_SEED_ID_LENGTH[kind]
            end = start + (flags >> 2)
            if end > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid MPL Seed Info: the one at octet '
                                    f'{offset} runs past the {len(data)} octet(s) after the header')
            seeds.append(Data_MPLSeedInfo(
                min_seqno=data[offset],
                seed_type=kind,
                seed_id=int.from_bytes(data[offset + 2:start], 'big') if MPL_SEED_ID_LENGTH[kind] else None,
                buffered=data[start:end],
            ))
            offset = end
        return Data_MPLControlMessage(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            seeds=tuple(seeds),
            data=data[offset:],
        )

    def _read_data_type_extended_echo_request(self, schema: 'Schema_ExtendedEchoRequest', *,
                                              header: 'Schema_ICMPv6',
                                              length: 'int') -> 'Data_ExtendedEchoRequest':
        """Read ICMPv6 Extended Echo Request message.

        Structure of ICMPv6 Extended Echo Request message [:rfc:`8335#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |Sequence Number|   Reserved  |L|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                   ICMP Extension Structure
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The extension structure is read as
        :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_probe`
        reads it.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        # NOTE: The reserved bits are "ignored upon receipt" (RFC 8335 section 2), so they are kept as read.
        local = bool(schema.flags['l'])
        extension, data = self._read_probe(schema.data, local=local, message=header.type,
                                           cut=self._cut_short(schema))
        return Data_ExtendedEchoRequest(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            reserved=schema.flags['reserved'],
            local=local,
            extension=extension,
            data=data,
        )

    def _read_data_type_extended_echo_reply(self, schema: 'Schema_ExtendedEchoReply', *,
                                            header: 'Schema_ICMPv6',
                                            length: 'int') -> 'Data_ExtendedEchoReply':
        """Read ICMPv6 Extended Echo Reply message.

        Structure of ICMPv6 Extended Echo Reply message [:rfc:`8335#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |Sequence Number|State|Res|A|4|6|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The octets after the second word are kept as captured, as
        :rfc:`8335#section-3` lays out none.

        Args:
            schema: parsed message body schema
            header: parsed ICMPv6 header schema
            length: total length of the current ICMPv6 message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        # NOTE: The reserved bits are "ignored upon receipt" (RFC 8335 section 3), so they are kept as read.
        return Data_ExtendedEchoReply(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            state=schema.flags['state'],
            reserved=schema.flags['reserved'],
            active=bool(schema.flags['a']),
            ipv4=bool(schema.flags['ipv4']),
            ipv6=bool(schema.flags['ipv6']),
            data=schema.data,
        )

    def _read_opt_none(self, schema: 'Schema_UnknownOption', *,
                       options: 'NDOptions') -> 'Data_UnknownOption':  # pylint: disable=unused-argument
        """Read ND option of a type not decoded.

        Structure of ND option [:rfc:`4861#section-4.6`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |              ...              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                              ...                              ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_UnknownOption(
            type=schema.type,
            length=schema.length * 8,
            data=schema.data,
        )

    def _read_opt_link_layer_address(self, schema: 'Schema_LinkLayerAddressOption', *,
                                     options: 'NDOptions') -> 'Data_LinkLayerAddressOption':  # pylint: disable=unused-argument
        """Read ND Source or Target Link-layer Address option.

        Structure of Link-layer Address option [:rfc:`4861#section-4.6.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |    Link-Layer Address ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_LinkLayerAddressOption(
            type=schema.type,
            length=schema.length * 8,
            link_layer_address=schema.link_layer_address,
        )

    def _read_opt_prefix_information(self, schema: 'Schema_PrefixInformationOption', *,
                                     options: 'NDOptions') -> 'Data_PrefixInformationOption':  # pylint: disable=unused-argument
        """Read ND Prefix Information option.

        Structure of Prefix Information option [:rfc:`4861#section-4.6.2`], its
        flags as IANA's Prefix Information Option Flags assigns them
        [:rfc:`8425`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     | Prefix Length |L|A|R|P| Rsvd1 |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Valid Lifetime                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Preferred Lifetime                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved2                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                            Prefix                             +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        flags = schema.flags
        return Data_PrefixInformationOption(
            type=schema.type,
            length=schema.length * 8,
            prefix_length=schema.prefix_length,
            l_flag=bool(flags['l_flag']),
            a_flag=bool(flags['a_flag']),
            r_flag=bool(flags['r_flag']),
            p_flag=bool(flags['p_flag']),
            reserved1=flags['reserved1'],
            valid_lifetime=schema.valid_lifetime,
            preferred_lifetime=schema.preferred_lifetime,
            reserved2=schema.reserved2,
            prefix=schema.prefix,
        )

    def _read_opt_redirected_header(self, schema: 'Schema_RedirectedHeaderOption', *,
                                    options: 'NDOptions') -> 'Data_RedirectedHeaderOption':  # pylint: disable=unused-argument
        """Read ND Redirected Header option.

        Structure of Redirected Header option [:rfc:`4861#section-4.6.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |            Reserved           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           ~                       IP header + data                        ~
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_RedirectedHeaderOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            data=schema.data,
        )

    def _read_opt_mtu(self, schema: 'Schema_MTUOption', *,
                      options: 'NDOptions') -> 'Data_MTUOption':  # pylint: disable=unused-argument
        """Read ND MTU option.

        Structure of MTU option [:rfc:`4861#section-4.6.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                              MTU                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_MTUOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            mtu=schema.mtu,
        )

    def _read_opt_advertisement_interval(self, schema: 'Schema_AdvertisementIntervalOption', *,
                                         options: 'NDOptions') -> 'Data_AdvertisementIntervalOption':  # pylint: disable=unused-argument
        """Read ND Advertisement Interval option.

        Structure of Advertisement Interval option [:rfc:`6275#section-7.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                     Advertisement Interval                    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_AdvertisementIntervalOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            interval=schema.interval,
        )

    def _read_opt_home_agent_information(self, schema: 'Schema_HomeAgentInformationOption', *,
                                         options: 'NDOptions') -> 'Data_HomeAgentInformationOption':  # pylint: disable=unused-argument
        """Read ND Home Agent Information option.

        Structure of Home Agent Information option [:rfc:`6275#section-7.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Home Agent Preference     |      Home Agent Lifetime      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_HomeAgentInformationOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            preference=schema.preference,
            lifetime=schema.lifetime,
        )

    def _read_opt_address_list(self, schema: 'Schema_AddressListOption', *,
                               options: 'NDOptions') -> 'Data_AddressListOption':  # pylint: disable=unused-argument
        """Read ND Source or Target Address List option.

        Structure of Source and Target Address List options [:rfc:`3122#section-3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                         IPv6 Address                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                                                               ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        A Length below 3 holds no address, under the minimum
        :rfc:`3122#section-3.1` sets, and an even Length the octets of half
        an address, which the option list reports, as
        :func:`~pcapkit.protocols.internet.icmpv6.schema.address_list_length`
        has it.

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: On a construction, if the Length is below 3, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it silently.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Length is below
                3, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'`` or ``'scapy'``.

        .. versionadded:: 1.10.0

        """
        if schema.length < 3:
            report(f'{self.alias}: [OptNo {schema.type}] invalid Address List option length: '
                   f'{schema.length}, below 3', verdict=engine_verdict(_MIMIC_RULES.address_list_length))
        # NOTE: Addresses the capture cut off read as zeros, as the octets of any other field do; the
        # whole ones scapy reads of a list the message ends inside are no cut (#3416).
        cut = cut_at(schema) is not None
        missing = (schema.length - 1) // 2 - len(schema.addresses) if cut else 0
        return Data_AddressListOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            addresses=(*schema.addresses, *(ipaddress.IPv6Address(0),) * missing),
        )

    def _read_opt_cga(self, schema: 'Schema_CGAOption', *,
                      options: 'NDOptions') -> 'Data_CGAOption':  # pylint: disable=unused-argument
        """Read ND CGA option.

        Structure of CGA option [:rfc:`3971#section-5.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |   Pad Length  |   Reserved    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                                                               .
           .                        CGA Parameters                         .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                                                               .
           .                           Padding                             .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The CGA Parameters (:rfc:`3972#section-4`) hold a Modifier, a Subnet
        Prefix, a Collision Count, a DER encoded Public Key and Extension Fields
        (:rfc:`4581#section-3`), up to the Padding, the last Pad Length octets
        of the option, as ``dissect_icmpv6_nd_opt`` reads them
        (:file:`dissectors/packet-icmpv6.c`). The Extension Fields are read by
        :func:`~pcapkit.corekit.cga.reader.read_extension_fields`, as the
        Mobility Header reads them, the Multi-Prefix extension
        (:rfc:`5535#section-5`) into its prefixes.

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One whose Pad Length runs past the option,
            whose CGA Parameters do not hold those fields whole, or whose
            Extension Fields the Mobility Header's reader refuses, keeps them
            as captured, and one whose Collision Count is not 0, 1 or 2, or
            whose Public Key is not one DER SEQUENCE or not shaped as a
            ``SubjectPublicKeyInfo`` (:issue:`4156`), is read so, each through
            :func:`~pcapkit.utilities.conformance.nonconforming`. Under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, that Pad
            Length, and fixed fields or a Public Key running past the option,
            are refused, as tshark 5.0.1 ends such a message "Malformed
            Packet", and a Collision Count, a Public Key's BER length DER bars,
            or Extension Fields that reader refuses, are read silently, as
            tshark reads them; that shape is checked all the same, as tshark
            flags it.

        .. versionadded:: 1.13.0

        """
        field, pad = schema.parameters, schema.pad_length
        past = pad > len(field)
        if past:
            report(f'{self.alias}: [OptNo {schema.type}] invalid pad length: {pad} octet(s), past the '
                   f'{len(field)} after it', verdict=engine_verdict(_MIMIC_RULES.cga_pad))
        octets, padding = (field, b'') if past else (field[:len(field) - pad], field[len(field) - pad:])
        # NOTE: Octets a capture cut off read as zeros, so CGA Parameters it cuts are kept as captured (#2880).
        record = cut_at(schema)
        held = record is None or record[0] == 'parameters' and record[1] >= len(octets)
        size, barred = der_size(octets[25:]) if len(octets) > 26 else (None, None)
        start = offset = 25 + (size or len(octets))
        while offset + 4 <= len(octets):
            end = offset + 4 + int.from_bytes(octets[offset + 2:offset + 4], 'big')
            if end > len(octets):
                break
            offset = end
        whole = not past and held and offset == len(octets)
        extensions = None  # type: Optional[OrderedMultiDict[Enum_CGAExtension, Data_CGAExtension]]
        if whole:
            # NOTE: tshark reads the Extension Fields as Type, Length and Data, no Multi-Prefix decoded and no
            # length checked, so under it what their reader reports is dropped (#4111).
            mimic = engine_verdict(_MIMIC_RULES.cga_extensions)  # type: Optional[Verdict]
            with hold_warnings(hand_on=True) as holder:
                holder.discard = mimic == 'accept'
                try:
                    extensions = read_extension_fields(octets[start:], self.alias)
                except ProtocolError as error:
                    report(str(error), verdict=mimic)
        if extensions is None:
            if not whole and not past and held:
                report(f'{self.alias}: [OptNo {schema.type}] invalid CGA parameters: {len(octets)} octet(s) '
                       'hold no whole fields', verdict=engine_verdict(_MIMIC_RULES.cga_parameters, field))
            parameters = octets  # type: Data_CGAParameters | bytes
        else:
            if octets[24] > 2:
                report(f'{self.alias}: [OptNo {schema.type}] invalid collision count: {octets[24]}, not 0, 1 '
                       'or 2', verdict=engine_verdict(_MIMIC_RULES.cga_collision_count))
            if octets[25] != 0x30 or barred is not None:
                report(f'{self.alias}: [OptNo {schema.type}] invalid public key: not one DER SEQUENCE',
                       verdict=engine_verdict(_MIMIC_RULES.cga_public_key, octets[25]))
            # NOTE: tshark reads on past a length DER bars, then flags the key's shape, which so is as unset under
            # wireshark (#3316), save the shapes it reads silently, as it is under scapy, whose ICMPv6NDOptUnknown
            # reads none of the option (#3234).
            wireshark = config.MIMIC == 'wireshark'
            if octets[25] == 0x30 and (barred is None or wireshark) \
                    and not spki_shaped(octets[25:25 + cast('int', size)], wireshark=wireshark):
                nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid public key: not a SubjectPublicKeyInfo')
            parameters = Data_CGAParameters(modifier=octets[:16], subnet_prefix=octets[16:24],
                                            collision_count=octets[24], public_key=octets[25:25 + cast('int', size)],
                                            extensions=tuple(data for _, data in extensions.items(multi=True)))
        return Data_CGAOption(
            type=schema.type,
            length=schema.length * 8,
            pad_length=schema.pad_length,
            reserved=schema.reserved,
            parameters=parameters,
            padding=padding,
        )

    def _read_opt_signature(self, schema: 'Schema_SignatureOption', *,
                            options: 'NDOptions') -> 'Data_SignatureOption':  # pylint: disable=unused-argument
        """Read ND RSA Signature or Proxy Signature option.

        Structure of RSA Signature option [:rfc:`3971#section-5.2`], which a
        Proxy Signature option shares [:rfc:`6496#section-5.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                          Key Hash                             |
           |                                                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                       Digital Signature                       .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                           Padding                             .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Digital Signature and the Padding are read as one field, as
        ``dissect_icmpv6_nd_opt`` reads them (:file:`dissectors/packet-icmpv6.c`):
        the signing key's size, which the option does not carry, tells them
        apart.

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_SignatureOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            key_hash=schema.key_hash,
            signature=schema.signature,
        )

    def _read_opt_timestamp(self, schema: 'Schema_TimestampOption', *,
                            options: 'NDOptions') -> 'Data_TimestampOption':  # pylint: disable=unused-argument
        """Read ND Timestamp option.

        Structure of Timestamp option [:rfc:`3971#section-5.3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |          Reserved             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                          Timestamp                            +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_TimestampOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            seconds=schema.timestamp['seconds'],
            fraction=schema.timestamp['fraction'],
        )

    def _read_opt_nonce(self, schema: 'Schema_NonceOption', *,
                        options: 'NDOptions') -> 'Data_NonceOption':  # pylint: disable=unused-argument
        """Read ND Nonce option.

        Structure of Nonce option [:rfc:`3971#section-5.3.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Nonce ...                    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
           |                                                               |
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_NonceOption(
            type=schema.type,
            length=schema.length * 8,
            nonce=schema.nonce,
        )

    def _read_opt_trust_anchor(self, schema: 'Schema_TrustAnchorOption', *,
                               options: 'NDOptions') -> 'Data_TrustAnchorOption':  # pylint: disable=unused-argument
        """Read ND Trust Anchor option.

        Structure of Trust Anchor option [:rfc:`3971#section-6.4.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Name Type    |  Pad  Length  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Name ...                                                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          ... Padding                                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Padding is the last Pad Length octets of the option, as
        ``dissect_icmpv6_nd_opt`` reads it (:file:`dissectors/packet-icmpv6.c`).

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One whose Pad Length runs past the option keeps
            the octets after it whole as its Name, and one whose Name is not of
            its Name Type, of Name Type 1 not one DER encoded SEQUENCE, as an
            X.501 Name is (:rfc:`5280#section-4.1.2.4`), of Name Type 2 not one
            domain name of at most 255 octets (:rfc:`1035#section-3.1`), or of
            an SKI's Name Type not its hash's octets (:rfc:`6495`), or whose
            Name Type is reserved or unassigned, is read as captured, each
            through :func:`~pcapkit.utilities.conformance.nonconforming`. Under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, that Pad
            Length and a DER encoding running past the option are refused, as
            tshark 5.0.1 ends such a message "Malformed Packet"; a Name Type 2
            Name holding a nonzero octet past its first zero, as tshark reads
            the Name as an ASCII string, is as unset where it is not one such
            domain name, and is otherwise warned of through
            :func:`~pcapkit.utilities.conformance.anomalous`, as tshark flags
            it "Trailing stray characters"; and any other such Name, or Name
            Type, is read silently, as tshark reads it.

        .. versionadded:: 1.13.0

        """
        field, pad = schema.name, schema.pad_length
        if pad > len(field):
            report(f'{self.alias}: [OptNo {schema.type}] invalid pad length: {pad} octet(s), past the '
                   f'{len(field)} after it', verdict=engine_verdict(_MIMIC_RULES.trust_anchor_pad))
            name, padding = field, b''
        else:
            name, padding = field[:len(field) - pad], field[len(field) - pad:]
            # NOTE: Octets a capture cut off read as zeros, so a Name it cuts is not checked (#2880).
            record = cut_at(schema)
            kind = schema.name_type  # type: Optional[int]
            if record is not None and not (record[0] == 'name' and record[1] >= len(name)):
                kind = None
            if kind == 1:
                size, barred = der_size(field)
                if size is None:
                    report(f'{self.alias}: [OptNo {schema.type}] invalid name: no DER encoding fits its '
                           f'{len(field)} octet(s)', verdict=engine_verdict(_MIMIC_RULES.trust_anchor_der))
                elif size != len(name) or field[0] != 0x30 or barred is not None:
                    report(f'{self.alias}: [OptNo {schema.type}] invalid name: {len(name)} octet(s), not '
                           'one DER SEQUENCE', verdict=engine_verdict(_MIMIC_RULES.trust_anchor_sequence))
            elif kind == 2:
                try:
                    end = read_name(name, 0, compression=False, alias=self.alias)[3]  # type: Optional[int]
                except ProtocolError:
                    end = None
                verdict = engine_verdict(_MIMIC_RULES.trust_anchor_domain_name, name)  # type: Optional[Verdict]
                if end != len(name):
                    report(f'{self.alias}: [OptNo {schema.type}] invalid name: {len(name)} octet(s), not one domain '
                           'name', verdict=verdict)
                elif len(name) > NAME_LIMIT:
                    report(f'{self.alias}: [OptNo {schema.type}] invalid name: {len(name)} octets, over {NAME_LIMIT}',
                           verdict=verdict)
                else:
                    report(f'{self.alias}: [OptNo {schema.type}] name: a nonzero octet past its first zero, which '
                           'Wireshark flags', refused=None, verdict=verdict)
            elif kind in TRUST_ANCHOR_SKI_HASHES:
                size = hashlib.new(TRUST_ANCHOR_SKI_HASHES[kind]).digest_size
                if len(name) != size:
                    report(f'{self.alias}: [OptNo {schema.type}] invalid name: {len(name)} octet(s), not '
                           f'the {size} of its SKI', verdict=engine_verdict(_MIMIC_RULES.trust_anchor_ski))
            elif kind is not None and kind not in TRUST_ANCHOR_EXPERIMENTAL:
                why = 'reserved' if kind in (0, 255) else 'unassigned'
                report(f'{self.alias}: [OptNo {schema.type}] invalid name type: {kind}, {why}',
                       verdict=engine_verdict(_MIMIC_RULES.trust_anchor_name_type))
        return Data_TrustAnchorOption(
            type=schema.type,
            length=schema.length * 8,
            name_type=schema.name_type,
            pad_length=pad,
            name=name,
            padding=padding,
        )

    def _read_opt_certificate(self, schema: 'Schema_CertificateOption', *,
                              options: 'NDOptions') -> 'Data_CertificateOption':  # pylint: disable=unused-argument
        """Read ND Certificate option.

        Structure of Certificate option [:rfc:`3971#section-6.4.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Cert Type    |    Reserved   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Certificate ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 ...       Padding                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The Padding begins where the ASN.1 encoding of a Cert Type 1, X.509v3,
        certificate ends, as the length it opens with gives it, or the
        end-of-contents octets of an indefinite one; of another
        Cert Type, the Certificate runs to the end of the option, as
        ``dissect_icmpv6_nd_opt`` reads it (:file:`dissectors/packet-icmpv6.c`).

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One of Cert Type 1 whose encoding runs past the
            option is kept whole as its Certificate, through
            :func:`~pcapkit.utilities.conformance.nonconforming`, refused under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as tshark
            5.0.1 ends such a message "Malformed Packet". One whose element is
            no SEQUENCE, as an X.509v3 certificate is (:rfc:`5280#section-4.1`),
            is read by its length through it too, as tshark reads it, flagging
            a BER error. One of a length DER bars (ITU-T X.690 section 10.1),
            indefinite or of more octets than it takes, is read so too, but
            kept whole where indefinite; under ``'wireshark'`` it is read
            silently, up to the end-of-contents of an indefinite one, as tshark
            reads it.

        .. versionadded:: 1.13.0

        """
        certificate, padding = schema.certificate, b''
        if schema.cert_type == 1:
            size, barred = der_size(certificate)
            wireshark = config.MIMIC == 'wireshark'
            # NOTE: A tag or length the capture cut off reads as zero, which warns of nothing (#2880).
            record = cut_at(schema)
            held = len(certificate) if record is None else record[1] if record[0] == 'certificate' else 0
            if size is None:
                report(f'{self.alias}: [OptNo {schema.type}] invalid certificate: no DER encoding '
                       f'fits its {len(certificate)} octet(s)',
                       verdict=engine_verdict(_MIMIC_RULES.certificate_der))
            elif certificate[0] != 0x30 and held > 0:
                nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid certificate: tag '
                              f'0x{certificate[0]:02x}, not a SEQUENCE (0x30)')
            elif barred is not None and held > (1 if barred == 'indefinite' else 2):
                report(f'{self.alias}: [OptNo {schema.type}] invalid certificate: {barred} length, '
                       'which DER bars', verdict=engine_verdict(_MIMIC_RULES.certificate_length))
            if size is not None and (wireshark or barred != 'indefinite'):
                certificate, padding = certificate[:size], certificate[size:]
        return Data_CertificateOption(
            type=schema.type,
            length=schema.length * 8,
            cert_type=schema.cert_type,
            reserved=schema.reserved,
            certificate=certificate,
            padding=padding,
        )

    def _read_opt_route_information(self, schema: 'Schema_RouteInformationOption', *,
                                    options: 'NDOptions') -> 'Data_RouteInformationOption':  # pylint: disable=unused-argument
        """Read ND Route Information option.

        Structure of Route Information option [:rfc:`4191#section-2.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     | Prefix Length |Resvd|Prf|Resvd|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Route Lifetime                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                   Prefix (Variable Length)                    |
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the Length is above 3, leaving more of the prefix
                than an IPv6 address holds.

        """
        if len(schema.prefix) > 16:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid Route Information '
                                f'option length: {schema.length}')
        flags = schema.flags
        return Data_RouteInformationOption(
            type=schema.type,
            length=schema.length * 8,
            prefix_length=schema.prefix_length,
            reserved1=flags['reserved1'],
            prf=Enum_RouterPreference.get(flags['prf']),
            reserved2=flags['reserved2'],
            lifetime=schema.lifetime,
            prefix=ipaddress.IPv6Address(schema.prefix.ljust(16, b'\x00')),
        )

    def _read_opt_rdnss(self, schema: 'Schema_RDNSSOption', *,
                        options: 'NDOptions') -> 'Data_RDNSSOption':  # pylint: disable=unused-argument
        """Read ND Recursive DNS Server option.

        Structure of RDNSS option [:rfc:`8106#section-5.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Length    |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Lifetime                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           :            Addresses of IPv6 Recursive DNS Servers            :
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        A Length of 1 holds no address, below the minimum the receiver checks
        (:rfc:`8106#section-5.3.1`); an even Length is the option list's to
        report (:issue:`3258`).

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: On a construction, if the Length is 1, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it silently (:issue:`3417`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Length is 1,
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'`` or ``'scapy'``.

        """
        if schema.length == 1:
            report(f'{self.alias}: [OptNo {schema.type}] invalid RDNSS option length: '
                   f'{schema.length}, below 3', verdict=engine_verdict(_MIMIC_RULES.rdnss_length))
        # NOTE: Addresses the capture cut off read as zeros, as the octets of any other field do; the
        # whole ones scapy reads of a list the message ends inside are no cut (#3417).
        cut = cut_at(schema) is not None
        missing = (schema.length - 1) // 2 - len(schema.addresses) if cut else 0
        return Data_RDNSSOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            lifetime=schema.lifetime,
            addresses=(*schema.addresses, *(ipaddress.IPv6Address(0),) * missing),
        )

    def _read_opt_ra_flags_extension(self, schema: 'Schema_RAFlagsExtensionOption', *,
                                     options: 'NDOptions') -> 'Data_RAFlagsExtensionOption':  # pylint: disable=unused-argument
        """Read ND RA Flags Extension option.

        Structure of RA Flags Extension option [:rfc:`5175#section-4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |         Bit fields available ..
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ... for assignment                                              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        return Data_RAFlagsExtensionOption(
            type=schema.type,
            length=schema.length * 8,
            bits=schema.bits,
        )

    def _read_opt_dnssl(self, schema: 'Schema_DNSSLOption', *,
                        options: 'NDOptions') -> 'Data_DNSSLOption':
        """Read ND DNS Search List option.

        Structure of DNSSL option [:rfc:`8106#section-5.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Length    |           Reserved            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Lifetime                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           :                Domain Names of DNS Search List                :
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The names are read uncompressed, as :rfc:`1035#section-3.1` lays them
        out, up to the first zero octet that starts none: the zero padding
        :rfc:`8106#section-5.2` ends the field with. A name holding a
        compression pointer, which that section forbids, ends the list
        instead, and the padding runs from its first octet, the pointer not
        followed (:issue:`3268`). A name over the 255 octets of
        :rfc:`1035#section-2.3.4` is read on (:issue:`3327`). Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, each name is
        read as :meth:`_read_dnssl_name` reads it: one ending at a pointer as a
        :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`, the
        pointer followed, and the list goes on (:issue:`3281`); one whose own
        labels hold a bitstring label, or run past the option, as a
        :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`, the list
        ending at one running past (:issue:`3326`); one over 255 octets as
        a :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` with no
        name, as Wireshark names it too long (:issue:`3327`); and one whose own
        labels hold another extended label as a
        :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` with no name,
        through that label's first octet, as Wireshark names it
        ``<Unknown extended label>`` (:issue:`3330`). Where the message its
        frame declares ends inside the padding, the option is read as cut
        there, as ``dissect_icmpv6_nd_opt`` reads it, and where it ends ahead
        of the padding the option is refused (:issue:`3524`). Under
        ``'scapy'``, a name whose own labels hold a label type other than a
        plain label or a pointer, or run past the field (:issue:`3331`), one of
        plain labels holding an octet over ``0x7F`` or ending at a pointer
        (:issue:`3382`), and one after a run of zero octets, those zeros first,
        as Scapy reads on past them (:issue:`3383`), are read as
        :meth:`_read_dnssl_m2i` reads them, each a
        :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`, the list
        ending at one running past.

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the Length is below 2, the minimum the receiver
                checks (:rfc:`8106#section-5.3.1`); or a name runs past the
                field, or holds a label type other than a plain label or a
                pointer, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``, under which :meth:`_read_dnssl_name` refuses
                a name instead, and the option where the message its frame
                declares ends ahead of the padding (:issue:`3524`), or
                ``'scapy'``; or, on a construction, if a
                name holds a pointer or is over 255 octets, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a name holds a
                pointer or is over 255 octets, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it on silently.

        .. versionchanged:: 1.10.0

           A name holding a compression pointer ends the list and is warned of
           on a parse, and refused on a construction (:issue:`3268`); under
           ``'wireshark'`` it is followed instead (:issue:`3281`), and a name
           whose own labels hold a bitstring label or run past the option is
           read (:issue:`3326`), as is one whose own labels hold another
           extended label (:issue:`3330`); under ``'scapy'``, one whose own
           labels hold a label type other than a plain label or a pointer, or
           run past the option, is read (:issue:`3331`), one of plain labels
           holding an octet over ``0x7F`` or ending at a pointer is read by
           characters (:issue:`3382`), and the list reads on past a run of
           zero octets (:issue:`3383`). A name over 255 octets is warned of
           on a parse, and refused on a construction (:issue:`3327`). Under
           ``'wireshark'``, a message its frame declares ending inside the
           padding is read as cut there (:issue:`3524`).

        """
        if schema.length < 2:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid DNSSL option length: '
                                f'{schema.length}')
        field = schema.names
        names = []  # type: list[str | Data_CompressedName | Data_RawName]
        pos = 0
        while pos < len(field) and (field[pos] or config.MIMIC == 'scapy' and any(field[pos:])):
            if config.MIMIC == 'wireshark':
                name, pos = self._read_dnssl_name(schema, pos, options=options)
                names.append(name)
                continue
            if not field[pos]:
                # NOTE: Under scapy, m2i skips each zero that starts no name, so reads on to the
                # name after a run of them.
                name, pos = self._read_dnssl_m2i(field, pos)
                names.append(name)
                continue
            if config.MIMIC != 'scapy':
                labels, _, pointer, end = read_name(field, pos, follow=False, alias=self.alias)
            else:
                try:
                    with CaughtByCaller(ProtocolError):
                        labels, _, pointer, end = read_name(field, pos, follow=False, alias=self.alias)
                except ProtocolError:
                    by_m2i = True
                else:
                    # NOTE: Octets under 0x80 decode one character each, so m2i reads a name of only
                    # them alike; it reads any other by characters, a pointer's octets included.
                    by_m2i = not field[pos:end].isascii()
                if by_m2i:
                    name, pos = self._read_dnssl_m2i(field, pos)
                    names.append(name)
                    continue
            if pointer is not None:
                nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid DNSSL domain name: '
                              'compression pointer')
                break
            if end - pos > NAME_LIMIT:
                # NOTE: Scapy's DomainNameListField reads and builds it silently.
                report(f'{self.alias}: [OptNo {schema.type}] invalid DNSSL domain name: '
                       f'{end - pos} octets, over {NAME_LIMIT}',
                       verdict=engine_verdict(_MIMIC_RULES.dnssl_name_length))
            names.append(name_to_text(labels))
            pos = end
        # NOTE: dissect_icmpv6_nd_opt reads the octet past the names, which opens the padding; where the
        # message its frame declares ends before it, the read throws (#3524).
        if pos >= schema.__dict__.get('__message_end__', pos + 1):
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid DNSSL option: the message ends '
                                'ahead of its padding')
        return Data_DNSSLOption(
            type=schema.type,
            length=schema.length * 8,
            reserved=schema.reserved,
            lifetime=schema.lifetime,
            domain_names=tuple(names),
            padding=field[pos:],
        )

    def _read_opt_address_registration(self, schema: 'Schema_AddressRegistrationOption', *,
                                       options: 'NDOptions') -> 'Data_AddressRegistrationOption':  # pylint: disable=unused-argument
        """Read ND Address Registration option.

        Structure of Address Registration option [:rfc:`8505#section-4.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Length    |    Status     |    Opaque     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |r|C| P | I |R|T|     TID       |     Registration Lifetime     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           ...            Registration Ownership Verifier (ROVR)         ...
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data, its Status read as an NA carries it
            (:rfc:`9010#section-8`) but in an NS of P-Field 3, which holds the
            F flag and a Prefix Length there (:rfc:`9926#section-7.2`). That
            Prefix Length outside 16 to 120 warns, and so does a Status other
            than 0 in any other NS (:rfc:`8505#section-4.1`), each silently
            under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``,
            which reads the F flag and a Prefix Length in any NS of a T flag
            set, as tshark 5.0.1 does. An I field other than 0, which
            :rfc:`8505#section-4.1` reserves, warns, and reads silently under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as tshark
            5.0.1 reads it. A Length other than 2 to 5, whose ROVR is not of
            64, 128, 192 or 256 bits, warns under ``wireshark`` too, as tshark
            flags it. One whose T flag is unset is an ARO
            (:rfc:`8505#section-5.1`), whose Length other than 2
            (:rfc:`6775#section-4.1`) warns in its place, under ``wireshark``
            too, as tshark flags the octets past its EUI-64. Under
            ``wireshark``, an ARO of Length 1 is refused where fewer than 8
            octets follow it before the message's end, as tshark reads its
            EUI-64 past the option and throws there. Under ``wireshark``, an
            ARO's Status is its whole octet, as tshark reads it. A capture's
            cut ahead of the T flag leaves it unknown, so the option's Length
            is held to an EARO's, and no cut is refused. Each is read through
            :func:`~pcapkit.utilities.conformance.nonconforming`.

        .. versionadded:: 1.13.0

        """
        flags, first, length = schema.flags, schema.status, schema.length
        wireshark, t_flag = config.MIMIC == 'wireshark', bool(flags['t_flag'])
        record = cut_at(schema)
        # NOTE: tshark 5.0.1 reads one of a T flag unset as RFC 6775's ARO, its Status the whole octet.
        whole = wireshark and not t_flag
        value = first['status'] | (first['reserved'] << 6 if whole else 0)
        header = cast('Optional[Schema_ICMPv6]', self.__header__)
        # NOTE: Scapy's read-ahead reads options before the header is set only to learn if one is refused (#3498);
        # the NS rules below refuse none on a parse, so a message with no header reads as no NS.
        ns = header is not None and header.type == Enum_Type.Neighbor_Solicitation
        # NOTE: An NS of P-Field 3 holds the F flag and a Prefix Length there (RFC 9926 section 7.2); tshark
        # 5.0.1 reads them in any NS of a T flag set.
        prefix = ns and (t_flag if wireshark else flags['p_field'] == 3)
        prefix_length = (first['reserved'] & 1) << 6 | first['status']
        if prefix and not 16 <= prefix_length <= 120:
            report(f'{self.alias}: [OptNo {schema.type}] invalid prefix length: {prefix_length}, not 16 to '
                   '120', verdict=engine_verdict(_MIMIC_RULES.aro_prefix_length))
        elif ns and not prefix and value:
            report(f'{self.alias}: [OptNo {schema.type}] invalid status: {value}, not 0 in an NS',
                   verdict=engine_verdict(_MIMIC_RULES.aro_status))
        # NOTE: A cut ahead of the TID leaves the T flag unknown, so its Length is held to an EARO's (#2880).
        aro = not t_flag and (record is None or record[0] in ('tid', 'lifetime', 'rovr'))
        if flags['i_field']:
            report(f'{self.alias}: [OptNo {schema.type}] invalid I field: {flags["i_field"]}, not 0',
                   verdict=engine_verdict(_MIMIC_RULES.aro_i_field))
        if aro and length != 2:
            report(f'{self.alias}: [OptNo {schema.type}] invalid length: {length}, not 2',
                   verdict=engine_verdict(_MIMIC_RULES.aro_length, self, schema))
        elif not aro and not 2 <= length <= 5:
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid length: {length}, not 2 to 5')
        return Data_AddressRegistrationOption(
            type=schema.type,
            length=length * 8,
            status=None if prefix else Enum_AROStatus.get(value) if value < 0x40 else value,
            reserved1=None if whole or prefix else first['reserved'],
            f_flag=bool(first['reserved'] >> 1) if prefix else None,
            prefix_length=prefix_length if prefix else None,
            opaque=schema.opaque,
            reserved2=flags['reserved2'],
            c_flag=bool(flags['c_flag']),
            p_field=Enum_PField.get(flags['p_field']),
            i_field=flags['i_field'],
            r_flag=bool(flags['r_flag']),
            t_flag=t_flag,
            tid=schema.tid,
            lifetime=schema.lifetime,
            rovr=schema.rovr,
        )

    def _read_opt_sixlowpan_context(self, schema: 'Schema_SixLoWPANContextOption', *,
                                    options: 'NDOptions') -> 'Data_SixLoWPANContextOption':  # pylint: disable=unused-argument
        """Read ND 6LoWPAN Context option.

        Structure of 6LoWPAN Context option [:rfc:`6775#section-4.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Length    |Context Length | Res |C|  CID  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            Reserved           |         Valid Lifetime        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           .                                                               .
           .                       Context Prefix                          .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One of a Length of 1, or whose Context Length
            is over 128 or past the bits its Context Prefix carries, which
            takes a Length of 3 past 64 (:rfc:`6775#section-4.2`), is read as
            captured, each through
            :func:`~pcapkit.utilities.conformance.nonconforming`: it warns, and
            reads silently under :data:`~pcapkit.utilities.config.MIMIC`
            ``'wireshark'``, as tshark 5.0.1 reads it. One of a Length past 3
            holds a Context Prefix of 16 octets, and the octets past those 16
            as any option longer than its fields does (:issue:`3258`). The
            zeros a capture's cut leaves warn of nothing (:issue:`2880`).

        .. versionadded:: 1.13.0

        """
        context, carried = schema.context_length, 64 * (schema.length - 1)
        if context > 128:
            report(f'{self.alias}: [OptNo {schema.type}] invalid Context Length: {context}, over 128',
                   verdict=engine_verdict(_MIMIC_RULES.context_length))
        elif context > carried:
            report(f'{self.alias}: [OptNo {schema.type}] invalid Context Length: {context}, past the '
                   f'{carried} bits of its Context Prefix', verdict=engine_verdict(_MIMIC_RULES.context_length))
        if schema.length < 2:
            report(f'{self.alias}: [OptNo {schema.type}] invalid length: {schema.length}, not 2 or 3',
                   verdict=engine_verdict(_MIMIC_RULES.context_option_length))
        flags = schema.flags
        return Data_SixLoWPANContextOption(
            type=schema.type,
            length=schema.length * 8,
            context_length=context,
            reserved1=flags['reserved1'],
            c_flag=bool(flags['c_flag']),
            cid=flags['cid'],
            reserved2=schema.reserved2,
            lifetime=schema.lifetime,
            prefix=ipaddress.IPv6Address(schema.prefix.ljust(16, b'\x00')),
        )

    def _read_opt_authoritative_border_router(self, schema: 'Schema_AuthoritativeBorderRouterOption', *,
                                              options: 'NDOptions') -> 'Data_AuthoritativeBorderRouterOption':  # pylint: disable=unused-argument
        """Read ND Authoritative Border Router option.

        Structure of Authoritative Border Router option [:rfc:`6775#section-4.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |  Length = 3   |          Version Low          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Version High         |        Valid Lifetime         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                          6LBR Address                         +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data, its Version Number Version High's 16 bits then
            Version Low's.

        .. versionadded:: 1.13.0

        """
        return Data_AuthoritativeBorderRouterOption(
            type=schema.type,
            length=schema.length * 8,
            version=schema.version_high << 16 | schema.version_low,
            lifetime=schema.lifetime,
            address=schema.address,
        )

    def _read_opt_sixlowpan_capability(self, schema: 'Schema_SixLoWPANCapabilityIndicationOption', *,
                                       options: 'NDOptions') -> 'Data_SixLoWPANCapabilityIndicationOption':  # pylint: disable=unused-argument
        """Read ND 6LoWPAN Capability Indication option.

        Structure of 6LoWPAN Capability Indication option
        [:rfc:`7400#section-3.3`, :rfc:`8505#section-4.3`], its flags
        numbered from the first after the Length (:rfc:`7400#section-3.4`):

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |   Length = 1  | Experimental  |X|A|D|L|B|P|E|G|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |F|                         Unassigned                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One holding an unassigned bit, which a sender
            zeroes, those a Length past 1 adds among them
            (:rfc:`7400#section-3.4`), is read as captured, through
            :func:`~pcapkit.utilities.conformance.nonconforming`: it warns,
            and at Length 1 reads silently under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as tshark
            5.0.1 shows it "Reserved: Set". One of a Length past 1, which the
            RFC has a receiver accept, reads silently, and under
            ``'wireshark'`` warns through
            :func:`~pcapkit.utilities.conformance.anomalous` and builds
            (:issue:`3354`), as tshark flags the octets past the Capability
            Bits "Unknown Data". Of a cut option, only the octets the capture
            holds are checked (:issue:`2880`).

        .. versionadded:: 1.13.0

        """
        bits, record = schema.bits, cut_at(schema)
        # NOTE: Bits is the last field, and one cut at the Length reads as an UnknownOption, so a cut ends in it.
        held = bits if record is None else bits[:record[1]]
        head = int.from_bytes(bits[:6].ljust(6, b'\x00'), 'big')
        unassigned = int.from_bytes(held, 'big') & ((1 << max(8 * len(held) - 17, 0)) - 1)
        if unassigned:
            report(f'{self.alias}: [OptNo {schema.type}] invalid bits: unassigned bits {unassigned:#x}, '
                   'not 0', verdict=engine_verdict(_MIMIC_RULES.capability_bits, schema.length))
        elif schema.length > 1 and record is None:
            # NOTE: RFC 7400 section 3.4 has a receiver accept a Length past 1, whose octets past the Capability Bits
            # dissect_icmpv6_nd_opt flags "Unknown Data" (dissectors/packet-icmpv6.c), so the mimic warns (#3354).
            report(f'{self.alias}: [OptNo {schema.type}] {len(bits) - 6} octets past the Capability Bits, '
                   'which Wireshark flags', refused=None, verdict=engine_verdict(_MIMIC_RULES.capability_length))
        flags = [bool(head >> 47 - number & 1) for number in range(8, 17)]
        return Data_SixLoWPANCapabilityIndicationOption(
            type=schema.type,
            length=schema.length * 8,
            bits=bits,
            experimental=int.from_bytes(bits[:1], 'big'),
            x_flag=flags[0],
            a_flag=flags[1],
            d_flag=flags[2],
            l_flag=flags[3],
            b_flag=flags[4],
            p_flag=flags[5],
            e_flag=flags[6],
            g_flag=flags[7],
            f_flag=flags[8],
        )

    def _read_opt_captive_portal(self, schema: 'Schema_CaptivePortalOption', *,
                                 options: 'NDOptions') -> 'Data_CaptivePortalOption':  # pylint: disable=unused-argument
        """Read ND Captive-Portal option.

        Structure of Captive-Portal option [:rfc:`8910#section-2.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Length    |              URI              .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The URI is the octets ahead of the first NUL, the NUL padding the rest,
        since :rfc:`8910#section-2.3` does not have the URI NUL-terminated.

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        uri, nul, padding = schema.uri.partition(b'\x00')
        return Data_CaptivePortalOption(
            type=schema.type,
            length=schema.length * 8,
            uri=uri,
            padding=nul + padding,
        )

    def _read_opt_pref64(self, schema: 'Schema_PREF64Option', *,
                         options: 'NDOptions') -> 'Data_PREF64Option':  # pylint: disable=unused-argument
        """Read ND PREF64 option.

        Structure of PREF64 option [:rfc:`8781#section-4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |     Scaled Lifetime     | PLC |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |              Highest 96 bits of the Prefix                    |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data.

        """
        lifetime = schema.lifetime
        return Data_PREF64Option(
            type=schema.type,
            length=schema.length * 8,
            scaled_lifetime=lifetime['scaled_lifetime'],
            lifetime=lifetime['scaled_lifetime'] * 8,
            plc=lifetime['plc'],
            prefix_length=PREF64_PREFIX_LENGTH.get(lifetime['plc']),
            prefix=ipaddress.IPv6Address(schema.prefix + bytes(4)),
        )

    def _read_opt_crypto_id_parameters(self, schema: 'Schema_CryptoIDParametersOption', *,
                                       options: 'NDOptions') -> 'Data_CryptoIDParametersOption':  # pylint: disable=unused-argument
        """Read ND Crypto-ID Parameters option.

        Structure of Crypto-ID Parameters option [:rfc:`8928#section-4.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |Reserved1|  Public Key Length  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Crypto-Type  |   Modifier    |  EARO Length  |               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               +
           |                                                               |
           .                  Public Key (variable length)                 .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                           Padding                             .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One whose Public Key Length runs past the
            option keeps the octets after its fields as the Public Key, and one
            whose Length leaves 8 octets or more of Padding is read so, each
            through :func:`~pcapkit.utilities.conformance.nonconforming`.

        .. versionadded:: 1.13.0

        """
        lengths, field = schema.key_length, schema.key
        size = lengths['length']
        # NOTE: A Public Key Length the cut left as zero is the short read's to judge, not a length check's (#2727).
        held = not field_cut(schema, 'key_length')
        if held and size > len(field):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid public key length: {size} octet(s), past '
                          f'the {len(field)} after it')
        elif held and len(field) - size >= 8:
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid length: {schema.length}, not '
                          f'{(14 + size) // 8}')
        return Data_CryptoIDParametersOption(
            type=schema.type,
            length=schema.length * 8,
            reserved1=lengths['reserved'],
            key_length=size,
            crypto_type=schema.crypto_type,
            modifier=schema.modifier,
            earo_length=schema.earo_length,
            public_key=field[:size],
            padding=field[size:],
        )

    def _read_opt_ndp_signature(self, schema: 'Schema_NDPSignatureOption', *,
                                options: 'NDOptions') -> 'Data_NDPSignatureOption':  # pylint: disable=unused-argument
        """Read ND NDP Signature option.

        Structure of NDP Signature option [:rfc:`8928#section-4.4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |Reserved1|  Signature Length   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved2                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .               Digital Signature (variable length)             .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                           Padding                             .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            options: options parsed so far

        Returns:
            Parsed option data. One whose Signature Length runs past the option
            keeps the octets after its fields as the Digital Signature, and one
            whose Length leaves 8 octets or more of Padding is read so, each
            through :func:`~pcapkit.utilities.conformance.nonconforming`.

        .. versionadded:: 1.13.0

        """
        lengths, field = schema.signature_length, schema.signature
        size = lengths['length']
        # NOTE: A Signature Length the cut left as zero is the short read's to judge, not a length check's (#2727).
        held = not field_cut(schema, 'signature_length')
        if held and size > len(field):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid signature length: {size} octet(s), past '
                          f'the {len(field)} after it')
        elif held and len(field) - size >= 8:
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid length: {schema.length}, not '
                          f'{(15 + size) // 8}')
        return Data_NDPSignatureOption(
            type=schema.type,
            length=schema.length * 8,
            reserved1=lengths['reserved'],
            signature_length=size,
            reserved2=schema.reserved,
            signature=field[:size],
            padding=field[size:],
        )

    def _make_data_type_none(self, type: 'Enum_Type', message: 'Optional[Data_Unknown]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                             data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_Unknown':
        """Make ICMPv6 message of unknown type.

        Args:
            type: ICMPv6 type.
            message: message data.
            data: raw message body as :obj:`bytes`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            data = message.data
        return Schema_Unknown(data=data)

    @_computes('datagram_length')
    def _make_data_type_destination_unreachable(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                message: 'Optional[Data_DestinationUnreachable]' = None, /, *,
                                                datagram_length: 'Optional[int]' = None,
                                                unused: 'bytes' = b'\x00\x00\x00',
                                                data: 'bytes' = b'',
                                                extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                                **kwargs: 'Any') -> 'Schema_DestinationUnreachable':
        """Make ICMPv6 Destination Unreachable message.

        Args:
            type: ICMPv6 type.
            message: message data.
            datagram_length: length attribute, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_original_datagram`.
            unused: the three unused octets after it.
            data: original datagram field: as much of the invoking packet as
                fits the minimum IPv6 MTU.
            extension: ICMP Extension Structure after the original datagram
                field, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not three octets, a value does not
                fit its field, or the extension structure cannot be made.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Takes the length attribute and the extension structure
           (:rfc:`4884#section-4.4`); ``unused`` is the last three octets of
           the second word alone.

           A ``datagram_length`` absent from ``message`` is computed, as for a
           fresh message (:issue:`4084`).

        """
        if message is not None:
            datagram_length = message.get('datagram_length')
            unused = self._fill_short_read(message.unused, size=3, model=message, field='data', offset=1)
            data, extension = message.data, message.extension
        octets, words = self._make_original_datagram(data, extension, datagram_length, unit=8, message=type,
                                                     model=message)
        return Schema_DestinationUnreachable(length=words,
                                             unused=self._make_octets(unused, size=3, name='unused octets'),
                                             data=octets)

    def _make_data_type_packet_too_big(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                       message: 'Optional[Data_PacketTooBig]' = None, /, *,
                                       mtu: 'int' = 0, data: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'Schema_PacketTooBig':
        """Make ICMPv6 Packet Too Big message.

        Args:
            type: ICMPv6 type.
            message: message data.
            mtu: MTU of the link that could not forward the invoking packet.
            data: as much of the invoking packet as fits the minimum IPv6
                MTU.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            mtu = message.mtu
            data = message.data
        return Schema_PacketTooBig(mtu=mtu, data=data)

    @_computes('datagram_length')
    def _make_data_type_time_exceeded(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                      message: 'Optional[Data_TimeExceeded]' = None, /, *,
                                      datagram_length: 'Optional[int]' = None, unused: 'bytes' = b'\x00\x00\x00',
                                      data: 'bytes' = b'',
                                      extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                      **kwargs: 'Any') -> 'Schema_TimeExceeded':
        """Make ICMPv6 Time Exceeded message.

        Args:
            type: ICMPv6 type.
            message: message data.
            datagram_length: length attribute, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_original_datagram`.
            unused: the three unused octets after it.
            data: original datagram field: as much of the invoking packet as
                fits the minimum IPv6 MTU.
            extension: ICMP Extension Structure after the original datagram
                field, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not three octets, a value does not
                fit its field, or the extension structure cannot be made.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Takes the length attribute and the extension structure
           (:rfc:`4884#section-4.5`); ``unused`` is the last three octets of
           the second word alone.

           A ``datagram_length`` absent from ``message`` is computed, as for a
           fresh message (:issue:`4084`).

        """
        if message is not None:
            datagram_length = message.get('datagram_length')
            unused = self._fill_short_read(message.unused, size=3, model=message, field='data', offset=1)
            data, extension = message.data, message.extension
        octets, words = self._make_original_datagram(data, extension, datagram_length, unit=8, message=type,
                                                     model=message)
        return Schema_TimeExceeded(length=words, unused=self._make_octets(unused, size=3, name='unused octets'),
                                   data=octets)

    def _make_data_type_parameter_problem(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                          message: 'Optional[Data_ParameterProblem]' = None, /, *,
                                          pointer: 'int' = 0, data: 'bytes' = b'',
                                          **kwargs: 'Any') -> 'Schema_ParameterProblem':
        """Make ICMPv6 Parameter Problem message.

        Args:
            type: ICMPv6 type.
            message: message data.
            pointer: pointer to the octet offset within the invoking packet
                where the error was detected.
            data: as much of the invoking packet as fits the minimum IPv6
                MTU.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            pointer = message.pointer
            data = message.data
        return Schema_ParameterProblem(pointer=pointer, data=data)

    def _make_data_type_echo(self, type: 'Enum_Type', message: 'Optional[Data_Echo]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                             id: 'int' = 0, seq: 'int' = 0, data: 'bytes' = b'',  # pylint: disable=redefined-builtin
                             **kwargs: 'Any') -> 'Schema_Echo':
        """Make ICMPv6 Echo Request/Reply message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            seq: sequence number.
            data: data, echoed back verbatim by a reply to the same
                identifier and sequence number.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            id = message.id
            seq = message.seq
            data = message.data
        return Schema_Echo(id=id, seq=seq, data=data)

    def _make_data_type_mld_query(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                  message: 'Optional[Data_MLDv1 | Data_MLDv2Query]' = None, /, *,
                                  version: 'Optional[int]' = None,
                                  max_resp_code: 'Optional[int]' = None,
                                  max_resp_delay: 'int' = 0,
                                  reserved: 'bytes' = b'\x00\x00',
                                  multicast_address: 'IPv6Address | str | bytes | int' = '::',
                                  flags: 'Optional[int]' = None,
                                  s_flag: 'Optional[bool]' = None,
                                  qrv: 'Optional[int]' = None,
                                  qqic: 'Optional[int]' = None,
                                  qqi: 'Optional[int]' = None,
                                  num_sources: 'Optional[int]' = None,
                                  sources: 'Optional[Iterable[IPv6Address | str | bytes | int]]' = None,
                                  data: 'bytes' = b'',
                                  **kwargs: 'Any') -> 'Schema_MLDQuery':
        """Make MLD Multicast Listener Query message.

        Args:
            type: ICMPv6 type.
            message: message data, whose ``version`` picks the version built.
            version: MLD version, ``1`` (:rfc:`2710`) or ``2`` (:rfc:`9777`),
                which type 130 is shared by; no field picks it.
            max_resp_code: MLDv2's Maximum Response Code, as on the wire;
                encoded from ``max_resp_delay`` when not given.
            max_resp_delay: Maximum Response Delay, in milliseconds; MLDv1's
                field, or what MLDv2's ``max_resp_code`` encodes.
            reserved: the two reserved octets.
            multicast_address: multicast address queried, ``::`` for a General
                Query.
            flags: MLDv2's four flag bits, zero when not given.
            s_flag: MLDv2's Suppress Router-Side Processing flag, clear when
                not given.
            qrv: MLDv2's Querier's Robustness Variable, zero when not given.
            qqic: MLDv2's Querier's Query Interval Code, as on the wire;
                encoded from ``qqi`` when not given.
            qqi: MLDv2's Querier's Query Interval, in seconds.
            num_sources: MLDv2's number of sources, the length of ``sources``
                when not given; a count above it is written as given, ``data``
                holding the sources past those of ``sources``, and refused as
                below where they run past it.
            sources: MLDv2's source addresses.
            data: octets past the fields of the version built; fewer than
                four for MLDv1, since a Query of 28 or more octets is MLDv2's.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``version`` is neither ``1`` nor ``2``; if an
                MLDv1 Query is given a field only MLDv2 takes, or four or more
                octets of ``data``; if a field does not fit its width, or
                ``num_sources`` is below the length of ``sources``; if
                ``reserved`` is not two octets; or if, without ``message``,
                the sources ``num_sources`` counts run past those built and
                ``data`` (:rfc:`9777#section-5.1.10`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``
                (:issue:`3418`).

        .. versionchanged:: 1.10.0

           A count past the sources and ``data`` built is refused, where it
           was written as given but under ``'wireshark'`` (:issue:`3418`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            version = message.get('version')
            reserved = message.reserved
            multicast_address = message.multicast_address
            data = message.data
            if version == 2:
                query = cast('Data_MLDv2Query', message)
                max_resp_code = query.max_resp_code
                flags = query.flags
                s_flag = query.s_flag
                qrv = query.qrv
                qqic = query.qqic
                num_sources = query.num_sources
                sources = query.sources
            else:
                max_resp_delay = message.max_resp_delay
        if isinstance(version, bool) or version not in (1, 2):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid MLD version: {version!r}')
        reserved = self._make_octets(reserved, size=2, name='reserved')

        if version == 1:
            # NOTE: The keyword check of the member a version names (#2574), and a length
            # that reads back as MLDv1 (RFC 9777 section 8.1).
            extra = [name for name, value in (
                ('max_resp_code', max_resp_code), ('flags', flags), ('s_flag', s_flag), ('qrv', qrv),
                ('qqic', qqic), ('qqi', qqi), ('num_sources', num_sources), ('sources', sources),
            ) if value is not None]
            if extra:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] an MLDv1 Query takes no '
                                    f'{", ".join(extra)}')
            if len(data) >= 4:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] an MLDv1 Query with {len(data)} octets '
                                    'of data reads as MLDv2')
            return Schema_MLDQuery(
                max_resp_code=self._make_uint(max_resp_delay, bits=16, name='max_resp_delay'),
                reserved=reserved,
                multicast_address=multicast_address,
                ext=None,
                data=data,
            )

        if max_resp_code is None:
            max_resp_code = self._make_float_code(max_resp_delay, bits=16, name='max_resp_delay')
        if qqic is None:
            qqic = self._make_float_code(0 if qqi is None else qqi, bits=8, name='qqi')
        source_list = [] if sources is None else list(sources)
        if num_sources is None:
            num_sources = len(source_list)
        elif self._make_uint(num_sources, bits=16, name='num_sources') < len(source_list):
            raise ProtocolError(f'{self.alias}: invalid num_sources: {num_sources!r} '
                                f'for {len(source_list)} source(s)')
        # NOTE: A count past the message breaks its layout, which Scapy builds and a rebuild of a parsed
        # Query keeps (#3407, #3418).
        elif message is None and num_sources * 16 > 16 * len(source_list) + len(data):
            report(f'{self.alias}: [TypeNo {type}] invalid num_sources: {num_sources!r} source(s) run past the '
                   f'{16 * len(source_list) + len(data)} octet(s) built',
                   verdict=engine_verdict(_MIMIC_RULES.mld_num_sources), structural=True)
        return Schema_MLDQuery(
            max_resp_code=self._make_uint(max_resp_code, bits=16, name='max_resp_code'),
            reserved=reserved,
            multicast_address=multicast_address,
            ext=Schema_MLDv2QueryExtension(
                flags={
                    'flags': self._make_uint(0 if flags is None else flags, bits=4, name='flags'),
                    's_flag': self._make_uint(False if s_flag is None else s_flag, bits=1, name='s_flag'),
                    'qrv': self._make_uint(0 if qrv is None else qrv, bits=3, name='qrv'),
                },
                qqic=self._make_uint(qqic, bits=8, name='qqic'),
                num_sources=num_sources,
                sources=source_list,
                data=data,
            ),
            data=b'',
        )

    def _make_data_type_mldv1(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                              message: 'Optional[Data_MLDv1]' = None, /, *,
                              max_resp_delay: 'int' = 0,
                              reserved: 'bytes' = b'\x00\x00',
                              multicast_address: 'IPv6Address | str | bytes | int' = '::',
                              data: 'bytes' = b'',
                              **kwargs: 'Any') -> 'Schema_MLDv1':
        """Make MLDv1 Multicast Listener Report/Done message.

        Args:
            type: ICMPv6 type.
            message: message data.
            max_resp_delay: Maximum Response Delay, in milliseconds; zero on
                a conformant sender.
            reserved: the two reserved octets.
            multicast_address: multicast address reported or left.
            data: octets past the 24 :rfc:`2710#section-3` defines.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``max_resp_delay`` does not fit 16 bits, or
                ``reserved`` is not two octets.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            max_resp_delay = message.max_resp_delay
            reserved = message.reserved
            multicast_address = message.multicast_address
            data = message.data
        return Schema_MLDv1(
            max_resp_delay=self._make_uint(max_resp_delay, bits=16, name='max_resp_delay'),
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            multicast_address=multicast_address,
            data=data,
        )

    def _make_data_type_router_solicitation(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                            message: 'Optional[Data_RouterSolicitation]' = None, /, *,
                                            reserved: 'bytes' = b'\x00\x00\x00\x00',
                                            options: 'Optional[NDOptionsLike]' = None,
                                            **kwargs: 'Any') -> 'Schema_RouterSolicitation':
        """Make Neighbor Discovery Router Solicitation message.

        Args:
            type: ICMPv6 type.
            message: message data.
            reserved: the four reserved octets.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            reserved = message.reserved
            options = message.options
        return Schema_RouterSolicitation(
            reserved=self._make_octets(reserved, size=4, name='reserved'),
            options=self._make_nd_options(options),
        )

    def _make_data_type_router_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                             message: 'Optional[Data_RouterAdvertisement]' = None, /, *,
                                             cur_hop_limit: 'int' = 0,
                                             m_flag: 'bool' = False,
                                             o_flag: 'bool' = False,
                                             h_flag: 'bool' = False,
                                             prf: 'Enum_RouterPreference | int' = Enum_RouterPreference.Medium,
                                             p_flag: 'bool' = False,
                                             s_flag: 'bool' = False,
                                             reserved: 'int' = 0,
                                             router_lifetime: 'int' = 0,
                                             reachable_time: 'int' = 0,
                                             retrans_timer: 'int' = 0,
                                             options: 'Optional[NDOptionsLike]' = None,
                                             **kwargs: 'Any') -> 'Schema_RouterAdvertisement':
        """Make Neighbor Discovery Router Advertisement message.

        Args:
            type: ICMPv6 type.
            message: message data.
            cur_hop_limit: current hop limit, zero for unspecified.
            m_flag: Managed Address Configuration flag.
            o_flag: Other Configuration flag.
            h_flag: Mobile IPv6 Home Agent flag.
            prf: Default Router Preference.
            p_flag: Neighbor Discovery Proxy flag.
            s_flag: SNAC Router flag.
            reserved: the octet's last bit.
            router_lifetime: router lifetime, in seconds.
            reachable_time: reachable time, in milliseconds.
            retrans_timer: retransmission timer, in milliseconds.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``prf`` is a name,
                or an option is refused, see :meth:`_make_nd_options`.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            cur_hop_limit = message.cur_hop_limit
            m_flag = message.m_flag
            o_flag = message.o_flag
            h_flag = message.h_flag
            prf = message.prf
            p_flag = message.p_flag
            s_flag = message.s_flag
            reserved = message.reserved
            router_lifetime = message.router_lifetime
            reachable_time = message.reachable_time
            retrans_timer = message.retrans_timer
            options = message.options
        return Schema_RouterAdvertisement(
            cur_hop_limit=self._make_uint(cur_hop_limit, bits=8, name='cur_hop_limit'),
            flags={
                'm_flag': self._make_uint(m_flag, bits=1, name='m_flag'),
                'o_flag': self._make_uint(o_flag, bits=1, name='o_flag'),
                'h_flag': self._make_uint(h_flag, bits=1, name='h_flag'),
                'prf': self._make_index(prf, Enum_RouterPreference, bits=2, name='prf'),
                'p_flag': self._make_uint(p_flag, bits=1, name='p_flag'),
                's_flag': self._make_uint(s_flag, bits=1, name='s_flag'),
                'reserved': self._make_uint(reserved, bits=1, name='reserved'),
            },
            router_lifetime=self._make_uint(router_lifetime, bits=16, name='router_lifetime'),
            reachable_time=self._make_uint(reachable_time, bits=32, name='reachable_time'),
            retrans_timer=self._make_uint(retrans_timer, bits=32, name='retrans_timer'),
            options=self._make_nd_options(options),
        )

    def _make_data_type_neighbor_solicitation(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_NeighborSolicitation]' = None, /, *,
                                              reserved: 'bytes' = b'\x00\x00\x00\x00',
                                              target_address: 'IPv6Address | str | bytes | int' = '::',
                                              options: 'Optional[NDOptionsLike]' = None,
                                              **kwargs: 'Any') -> 'Schema_NeighborSolicitation':
        """Make Neighbor Discovery Neighbor Solicitation message.

        Args:
            type: ICMPv6 type.
            message: message data.
            reserved: the four reserved octets.
            target_address: target address.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            reserved = message.reserved
            target_address = message.target_address
            options = message.options
        return Schema_NeighborSolicitation(
            reserved=self._make_octets(reserved, size=4, name='reserved'),
            target_address=target_address,
            options=self._make_nd_options(options),
        )

    def _make_data_type_neighbor_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                               message: 'Optional[Data_NeighborAdvertisement]' = None, /, *,
                                               r_flag: 'bool' = False,
                                               s_flag: 'bool' = False,
                                               o_flag: 'bool' = False,
                                               reserved: 'int' = 0,
                                               target_address: 'IPv6Address | str | bytes | int' = '::',
                                               options: 'Optional[NDOptionsLike]' = None,
                                               **kwargs: 'Any') -> 'Schema_NeighborAdvertisement':
        """Make Neighbor Discovery Neighbor Advertisement message.

        Args:
            type: ICMPv6 type.
            message: message data.
            r_flag: Router flag.
            s_flag: Solicited flag.
            o_flag: Override flag.
            reserved: the 29 bits after the flags.
            target_address: target address.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a flag or ``reserved`` does not fit its width, or
                an option is refused, see :meth:`_make_nd_options`.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            r_flag = message.r_flag
            s_flag = message.s_flag
            o_flag = message.o_flag
            reserved = message.reserved
            target_address = message.target_address
            options = message.options
        return Schema_NeighborAdvertisement(
            flags={
                'r_flag': self._make_uint(r_flag, bits=1, name='r_flag'),
                's_flag': self._make_uint(s_flag, bits=1, name='s_flag'),
                'o_flag': self._make_uint(o_flag, bits=1, name='o_flag'),
                'reserved': self._make_uint(reserved, bits=29, name='reserved'),
            },
            target_address=target_address,
            options=self._make_nd_options(options),
        )

    def _make_data_type_redirect(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                 message: 'Optional[Data_Redirect]' = None, /, *,
                                 reserved: 'bytes' = b'\x00\x00\x00\x00',
                                 target_address: 'IPv6Address | str | bytes | int' = '::',
                                 destination_address: 'IPv6Address | str | bytes | int' = '::',
                                 options: 'Optional[NDOptionsLike]' = None,
                                 **kwargs: 'Any') -> 'Schema_Redirect':
        """Make Neighbor Discovery Redirect message.

        Args:
            type: ICMPv6 type.
            message: message data.
            reserved: the four reserved octets.
            target_address: target address, the better first hop.
            destination_address: destination address, the one redirected.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            reserved = message.reserved
            target_address = message.target_address
            destination_address = message.destination_address
            options = message.options
        return Schema_Redirect(
            reserved=self._make_octets(reserved, size=4, name='reserved'),
            target_address=target_address,
            destination_address=destination_address,
            options=self._make_nd_options(options),
        )

    def _make_data_type_router_renumbering(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                           message: 'Optional[Data_RouterRenumbering]' = None, /, *,
                                           seq: 'int' = 0, segment: 'int' = 0, t_flag: 'bool' = False,
                                           r_flag: 'bool' = False, a_flag: 'bool' = False, s_flag: 'bool' = False,
                                           p_flag: 'bool' = False, res: 'int' = 0, max_delay: 'int' = 0,
                                           reserved: 'bytes' = b'\x00\x00\x00\x00',
                                           operations: 'Optional[Iterable[dict[str, Any] | Data_PrefixControlOperation]]' = None,  # pylint: disable=line-too-long
                                           reports: 'Optional[Iterable[dict[str, Any] | Data_MatchReport]]' = None,
                                           data: 'bytes' = b'',
                                           **kwargs: 'Any') -> 'Schema_RouterRenumbering':
        """Make ICMPv6 Router Renumbering message.

        Args:
            type: ICMPv6 type.
            message: message data.
            seq: SequenceNumber.
            segment: SegmentNumber.
            t_flag: T flag, a Test command.
            r_flag: R flag, a Result requested.
            a_flag: A flag, for all interfaces.
            s_flag: S flag, site-specific.
            p_flag: P flag, processed previously.
            res: the three reserved bits after the flags.
            max_delay: MaxDelay, in milliseconds.
            reserved: the four reserved octets.
            operations: Prefix Control Operations of a Command, each a
                :class:`~pcapkit.protocols.internet.icmpv6.data.PrefixControlOperation`
                or a :obj:`dict` of the keyword arguments
                :meth:`_make_prefix_control_operation` takes.
            reports: Match Reports of a Result, each a
                :class:`~pcapkit.protocols.internet.icmpv6.data.MatchReport` or
                a :obj:`dict` of the keyword arguments :meth:`_make_match_report`
                takes.
            data: octets in place of the entries, such as a Sequence Number
                Reset's body.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If more than one of ``operations``, ``reports`` and
                ``data`` is given, a value does not fit its field, or an entry
                is refused, see :meth:`_make_prefix_control_operation` and
                :meth:`_make_match_report`.
            UnexpectedKeyword: If an entry given as a :obj:`dict` holds a key
                that its maker does not take.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            seq, segment, max_delay, operations = message.seq, message.segment, message.max_delay, message.operations
            t_flag, r_flag, a_flag, s_flag = message.t_flag, message.r_flag, message.a_flag, message.s_flag
            p_flag, res, reports, data = message.p_flag, message.res, message.reports, message.data
            reserved = self._fill_short_read(message.reserved, size=4, model=message, field='data', offset=8)
        given = [name for name, value in (('Prefix Control Operations', operations), ('Match Reports', reports),
                                          ('the octets in their place', data)) if value]
        if len(given) > 1:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] both {given[0]} and {given[1]} given')
        octets = []  # type: list[bytes]
        for index, operation in enumerate(() if operations is None else operations):
            if isinstance(operation, dict):
                self._check_builder(self._make_prefix_control_operation, operation, name=f'[PCO {index}]',
                                    positional=0)
                octets.append(self._make_prefix_control_operation(**operation))
            else:
                octets.append(self._make_prefix_control_operation(operation))
        for index, report in enumerate(() if reports is None else reports):
            if isinstance(report, dict):
                self._check_builder(self._make_match_report, report, name=f'[Report {index}]', positional=0)
                octets.append(self._make_match_report(**report))
            else:
                octets.append(self._make_match_report(report))
        return Schema_RouterRenumbering(
            seq=self._make_uint(seq, bits=32, name='sequence number'),
            segment=self._make_uint(segment, bits=8, name='segment number'),
            flags={
                't_flag': self._make_uint(t_flag, bits=1, name='T flag'),
                'r_flag': self._make_uint(r_flag, bits=1, name='R flag'),
                'a_flag': self._make_uint(a_flag, bits=1, name='A flag'),
                's_flag': self._make_uint(s_flag, bits=1, name='S flag'),
                'p_flag': self._make_uint(p_flag, bits=1, name='P flag'),
                'res': self._make_uint(res, bits=3, name='res bits'),
            },
            max_delay=self._make_uint(max_delay, bits=16, name='MaxDelay'),
            reserved=self._make_octets(reserved, size=4, name='reserved octets'),
            data=b''.join(octets) + bytes(data),
        )

    def _make_data_type_node_information_query(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                               message: 'Optional[Data_NodeInformationQuery]' = None, /, *,
                                               qtype: 'Enum_Qtype | int' = Enum_Qtype.NOOP,
                                               g_flag: 'Optional[bool]' = None, s_flag: 'Optional[bool]' = None,
                                               l_flag: 'Optional[bool]' = None, c_flag: 'Optional[bool]' = None,
                                               a_flag: 'Optional[bool]' = None, unused: 'int' = 0,
                                               nonce: 'bytes' = bytes(8),
                                               subject: 'Optional[IPv6Address | IPv4Address | Data_NodeName | Mapping[str, Any] | str]' = None,  # pylint: disable=line-too-long
                                               data: 'bytes' = b'',
                                               **kwargs: 'Any') -> 'Schema_NodeInformation':
        """Make ICMPv6 Node Information Query message.

        Args:
            type: ICMPv6 type.
            message: message data.
            qtype: Qtype.
            g_flag: G flag, see :meth:`_make_ni_flags`.
            s_flag: S flag, as ``g_flag``.
            l_flag: L flag, as ``g_flag``.
            c_flag: C flag, as ``g_flag``.
            a_flag: A flag, as ``g_flag``.
            unused: flags the Qtype defines none for, in place.
            nonce: nonce, 8 octets.
            subject: Subject: an address object, which the Code given to
                :meth:`make` declares as 0 for IPv6 and 2 for IPv4, or a name,
                which Code 1 declares, as :meth:`_make_node_name` takes it.
            data: octets past the Subject.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, as
                :meth:`_make_ni_flags` and :meth:`_make_node_name` refuse it;
                and through :meth:`make`, if the Code does not declare the
                Subject, or the Query is a NOOP and has one.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            qtype, unused, nonce, subject, data = (message.qtype, message.unused, message.nonce, message.subject,
                                                   message.data)
            g_flag, s_flag, l_flag, c_flag, a_flag = (message.g_flag, message.s_flag, message.l_flag,
                                                      message.c_flag, message.a_flag)
        qtype = self._make_index(qtype, Enum_Qtype, bits=16, name='qtype')
        if isinstance(subject, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            octets = subject.packed
        else:
            octets = b'' if subject is None else self._make_node_name(subject)
        return Schema_NodeInformation(
            qtype=qtype,
            flags=self._make_ni_flags(qtype, unused, reply=False, g_flag=g_flag, s_flag=s_flag, l_flag=l_flag,
                                      c_flag=c_flag, a_flag=a_flag),
            nonce=self._make_octets(nonce, size=8, name='nonce'),
            data=octets + bytes(data),
        )

    def _make_data_type_node_information_response(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                  message: 'Optional[Data_NodeInformationResponse]' = None, /, *,
                                                  qtype: 'Enum_Qtype | int' = Enum_Qtype.NOOP,
                                                  g_flag: 'Optional[bool]' = None, s_flag: 'Optional[bool]' = None,
                                                  l_flag: 'Optional[bool]' = None, c_flag: 'Optional[bool]' = None,
                                                  a_flag: 'Optional[bool]' = None, t_flag: 'Optional[bool]' = None,
                                                  unused: 'int' = 0, nonce: 'bytes' = bytes(8),
                                                  ttl: 'Optional[int]' = None,
                                                  names: 'Iterable[Data_NodeName | Mapping[str, Any] | str]' = (),
                                                  addresses: 'Iterable[Data_NodeAddress | Mapping[str, Any] | IPv6Address | IPv4Address | str]' = (),  # pylint: disable=line-too-long
                                                  data: 'bytes' = b'',
                                                  **kwargs: 'Any') -> 'Schema_NodeInformation':
        """Make ICMPv6 Node Information Reply message.

        The Code given to :meth:`make` is 0 for the Data to be read back as
        made, see :meth:`_read_data_type_node_information_response`.

        Args:
            type: ICMPv6 type.
            message: message data.
            qtype: Qtype.
            g_flag: G flag, see :meth:`_make_ni_flags`.
            s_flag: S flag, as ``g_flag``.
            l_flag: L flag, as ``g_flag``.
            c_flag: C flag, as ``g_flag``.
            a_flag: A flag, as ``g_flag``.
            t_flag: T flag, as ``g_flag``.
            unused: flags the Qtype defines none for, in place.
            nonce: nonce, 8 octets.
            ttl: TTL of a Node Name Reply; zero where ``names`` are given and
                it is not, and none where neither is.
            names: names of a Node Name Reply, as :meth:`_make_node_name`
                takes each.
            addresses: addresses of a Node Addresses or IPv4 Addresses Reply,
                each as its data model, a mapping of its ``ttl`` and
                ``address``, or an address, whose TTL is zero.
            data: octets past the names or addresses.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, as
                :meth:`_make_ni_flags` and :meth:`_make_node_name` refuse it,
                or the Qtype lays out no TTL and names, or no addresses, where
                they are given.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            qtype, unused, nonce, ttl = message.qtype, message.unused, message.nonce, message.ttl
            names, addresses, data = message.names, message.addresses, message.data
            g_flag, s_flag, l_flag, c_flag, a_flag, t_flag = (message.g_flag, message.s_flag, message.l_flag,
                                                              message.c_flag, message.a_flag, message.t_flag)
        qtype = self._make_index(qtype, Enum_Qtype, bits=16, name='qtype')
        name_list, address_list = list(names), list(addresses)
        if (name_list or ttl is not None) and qtype != Enum_Qtype.Node_Name:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid Reply Data: Qtype {qtype} lays out no names')
        version = {Enum_Qtype.Node_Addresses: 6, Enum_Qtype.IPv4_Addresses: 4}.get(qtype)
        if address_list and version is None:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid Reply Data: Qtype {qtype} lays out no '
                                'addresses')
        octets = b''
        if name_list or ttl is not None:
            octets = self._make_uint(0 if ttl is None else ttl, bits=32, name='ttl').to_bytes(4, 'big')
            octets += b''.join(self._make_node_name(name) for name in name_list)
        for item in address_list:
            entry = item if isinstance(item, collections.abc.Mapping) else {'address': item}  # type: Mapping[str, Any]
            octets += self._make_uint(entry.get('ttl', 0), bits=32, name='ttl').to_bytes(4, 'big')
            octets += parse_ip_address(entry.get('address', ''), f'{self.alias}: [TypeNo {type}] address',
                                       version=version).packed
        return Schema_NodeInformation(
            qtype=qtype,
            flags=self._make_ni_flags(qtype, unused, reply=True, g_flag=g_flag, s_flag=s_flag, l_flag=l_flag,
                                      c_flag=c_flag, a_flag=a_flag, t_flag=t_flag),
            nonce=self._make_octets(nonce, size=8, name='nonce'),
            data=octets + bytes(data),
        )

    def _make_data_type_inverse_neighbor_discovery(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                   message: 'Optional[Data_InverseNeighborDiscovery]' = None, /, *,
                                                   reserved: 'bytes' = b'\x00\x00\x00\x00',
                                                   options: 'Optional[NDOptionsLike]' = None,
                                                   **kwargs: 'Any') -> 'Schema_InverseNeighborDiscovery':
        """Make Inverse Neighbor Discovery Solicitation or Advertisement message.

        Args:
            type: ICMPv6 type.
            message: message data.
            reserved: the four reserved octets.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            reserved = message.reserved
            options = message.options
        return Schema_InverseNeighborDiscovery(
            reserved=self._make_octets(reserved, size=4, name='reserved'),
            options=self._make_nd_options(options),
        )

    def _make_data_type_mldv2_report(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                     message: 'Optional[Data_MLDv2Report]' = None, /, *,
                                     flags: 'int' = 0,
                                     num_records: 'Optional[int]' = None,
                                     records: 'Optional[Iterable[dict[str, Any] | Data_MulticastAddressRecord]]' = None,  # pylint: disable=line-too-long
                                     data: 'bytes' = b'',
                                     **kwargs: 'Any') -> 'Schema_MLDv2Report':
        """Make MLDv2 Version 2 Multicast Listener Report message.

        Args:
            type: ICMPv6 type.
            message: message data.
            flags: the 16 flag bits.
            num_records: number of multicast address records, the length of
                ``records`` when not given; a count above it is written as
                given, as on a Report the capture cut short, the octets after
                them holding the records past those of ``records``, and refused
                where they run past the message, see below.
            records: multicast address records, each a
                :class:`~pcapkit.protocols.internet.icmpv6.data.MulticastAddressRecord`
                or a :obj:`dict` of the keyword arguments
                :meth:`_make_address_record` takes.
            data: the octets past ``records``: those of the records
                ``num_records`` counts past them, and Additional Data past
                those (:rfc:`9777#section-5.2.12`), refused, see below.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``flags`` does not fit 16 bits, ``num_records`` is
                not an :obj:`int` from the length of ``records`` to 65535, or a
                record is refused, see :meth:`_make_address_record`; or if,
                without ``message``, the sources a record's ``num_sources``
                counts run past those built and the octets after them
                (:rfc:`9777#section-5.2.8`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``
                (:issue:`3433`); or if, without ``message``, the octets built
                do not hold the 20 octets ahead of the sources of a record
                ``num_records`` counts (:rfc:`9777#section-5.2`), unless it is
                ``'scapy'``, or ``'wireshark'`` and they end where that record
                starts, or its Auxiliary Data (:rfc:`9777#section-5.2.7`),
                unless it is ``'scapy'`` (:issue:`3444`); or if, without
                ``message``, the octets built hold Additional Data, past the
                records ``num_records`` counts, which a sender includes none
                of (:rfc:`9777#section-5.2.12`), unless it is ``'scapy'``, or
                ``'wireshark'`` and they are a whole number of records, which
                ``dissect_mldrv2`` reads as further records (:issue:`3453`).
            UnexpectedKeyword: If a record given as a :obj:`dict` holds a key
                that :meth:`_make_address_record` does not take (:issue:`3600`).

        .. versionchanged:: 1.10.0

           A record's count past the octets built is refused, where it was
           written as given (:issue:`3433`), and so is a count of records past
           them (:issue:`3444`), and Additional Data (:issue:`3453`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if message is not None:
            flags = message.flags
            num_records = message.num_records
            records = message.records
            data = message.data
        record_list = []  # type: list[Schema_MulticastAddressRecord]
        for index, entry in enumerate(() if records is None else records):
            if isinstance(entry, dict):
                self._check_builder(self._make_address_record, entry, name=f'[Record {index}]', positional=0)
                record_list.append(self._make_address_record(**entry))
            else:
                record_list.append(self._make_address_record(entry))
        if num_records is None:
            num_records = len(record_list)
        elif self._make_uint(num_records, bits=16, name='num_records') < len(record_list):
            raise ProtocolError(f'{self.alias}: invalid num_records: {num_records!r} '
                                f'for {len(record_list)} record(s)')
        # NOTE: A count past the message breaks its layout, which Scapy builds and a rebuild of a parsed
        # Report keeps (#3433).
        if message is None and config.MIMIC != 'scapy':
            sizes = [len(record) for record in record_list]
            rest = sum(sizes) + len(data)
            for record, size in zip(record_list, sizes):
                # the octets from the record's first source to the message's end
                built = rest - size + len(record.__buffer__['sources']) + len(record.__buffer__['aux_data'])
                if record.num_sources * 16 > built:
                    raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid num_sources: '
                                        f'{record.num_sources!r} source(s) run past the {built} octet(s) built')
                rest -= size
            # NOTE: The records counted are walked as a parse reads the octets built; Wireshark builds a count
            # from their end on, as dissect_mldrv2 reads no record there (#3444).
            octets = b''.join(map(bytes, record_list)) + data
            field, start, end = _mldv2_record_overrun(octets, num_records)
            if field == 'num_records':
                report(f'{self.alias}: [TypeNo {type}] invalid num_records: {num_records!r} record(s) run past the '
                       f'{len(octets)} octet(s) built',
                       verdict=engine_verdict(_MIMIC_RULES.mld_records_built, start, len(octets)), structural=True)
            if field == 'aux_data_len':
                words = octets[start + 1]
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid aux_data_len: {words!r} word(s) of '
                                    f'Auxiliary Data run past the {len(octets) - end + 4 * words} octet(s) built')
            # NOTE: Octets past the records counted, which a sender includes none of (RFC 9777 section 5.2.12);
            # Wireshark reads whole records from them, and ends the frame "Malformed Packet" at any other (#3453).
            if not field and end < len(octets):
                extra = (f'{self.alias}: [TypeNo {type}] additional data: {len(octets) - end} octet(s) past the '
                         f'{num_records} record(s)')
                if config.MIMIC != 'wireshark':
                    raise ProtocolError(extra)
                if _wireshark_additional_data(octets, num_records) >= 0:
                    raise ProtocolError(f'{extra} are no whole number of records')
        return Schema_MLDv2Report(
            flags=self._make_uint(flags, bits=16, name='flags'),
            num_records=num_records,
            records=record_list,
            data=data,
        )

    def _make_data_type_haad_request(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                     message: 'Optional[Data_HomeAgentAddressDiscoveryRequest]' = None, /, *,
                                     id: 'int' = 0, r_flag: 'bool' = False, reserved: 'int' = 0,  # pylint: disable=redefined-builtin
                                     data: 'bytes' = b'',
                                     **kwargs: 'Any') -> 'Schema_HomeAgentAddressDiscoveryRequest':
        """Make Mobile IPv6 Home Agent Address Discovery Request message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            r_flag: Mobile Router Support flag.
            reserved: the 15 bits after the flag.
            data: octets past the eight :rfc:`6275#section-6.5` defines.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, r_flag, reserved, data = message.id, message.r_flag, message.reserved, message.data
        return Schema_HomeAgentAddressDiscoveryRequest(
            id=self._make_uint(id, bits=16, name='identifier'),
            flags={
                'r_flag': self._make_uint(r_flag, bits=1, name='r_flag'),
                'reserved': self._make_uint(reserved, bits=15, name='reserved'),
            },
            data=bytes(data),
        )

    def _make_data_type_haad_reply(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                   message: 'Optional[Data_HomeAgentAddressDiscoveryReply]' = None, /, *,
                                   id: 'int' = 0, r_flag: 'bool' = False, reserved: 'int' = 0,  # pylint: disable=redefined-builtin
                                   addresses: 'Iterable[IPv6Address | str | bytes | int]' = (),
                                   data: 'bytes' = b'',
                                   **kwargs: 'Any') -> 'Schema_HomeAgentAddressDiscoveryReply':
        """Make Mobile IPv6 Home Agent Address Discovery Reply message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            r_flag: Mobile Router Support flag.
            reserved: the 15 bits after the flag.
            addresses: Home Agent Addresses.
            data: octets past the addresses, which
                :meth:`_read_data_type_haad_reply` refuses.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, r_flag, reserved = message.id, message.r_flag, message.reserved
            addresses, data = message.addresses, message.data
        return Schema_HomeAgentAddressDiscoveryReply(
            id=self._make_uint(id, bits=16, name='identifier'),
            flags={
                'r_flag': self._make_uint(r_flag, bits=1, name='r_flag'),
                'reserved': self._make_uint(reserved, bits=15, name='reserved'),
            },
            addresses=list(addresses),
            data=bytes(data),
        )

    def _make_data_type_mp_solicitation(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                        message: 'Optional[Data_MobilePrefixSolicitation]' = None, /, *,
                                        id: 'int' = 0, reserved: 'bytes' = b'\x00\x00',  # pylint: disable=redefined-builtin
                                        options: 'Optional[NDOptionsLike]' = None,
                                        data: 'Optional[bytes]' = None,
                                        **kwargs: 'Any') -> 'Schema_MobilePrefixSolicitation':
        """Make Mobile IPv6 Mobile Prefix Solicitation message.

        Under :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` and
        ``'scapy'``, as :meth:`_read_data_type_mp_solicitation` reads it,
        ``data`` follows the Reserved in place of the options.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            reserved: the two reserved octets.
            options: options, see :meth:`_make_nd_options`.
            data: under ``wireshark`` and ``scapy``, the octets past the
                Reserved.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, or an option is
                refused, see :meth:`_make_nd_options`; or if an option is
                given under ``wireshark`` or ``scapy``, or ``data`` under
                another value.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, reserved, options, data = message.id, message.reserved, message.options, message.data
        engines = config.MIMIC in ('wireshark', 'scapy')
        made = self._make_nd_options(options)
        if engines and made:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: under {config.MIMIC} no options '
                                'follow the Reserved, the octets past it being data')
        if not engines and data:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: data follows the Reserved only '
                                'under wireshark and scapy, which read no options')
        return Schema_MobilePrefixSolicitation(
            id=self._make_uint(id, bits=16, name='identifier'),
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            options=None if engines else made,
            data=bytes(data or b'') if engines else b'',
        )

    def _make_data_type_mp_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                         message: 'Optional[Data_MobilePrefixAdvertisement]' = None, /, *,
                                         id: 'int' = 0, m_flag: 'bool' = False, o_flag: 'bool' = False,  # pylint: disable=redefined-builtin
                                         reserved: 'int' = 0, options: 'Optional[NDOptionsLike]' = None,
                                         **kwargs: 'Any') -> 'Schema_MobilePrefixAdvertisement':
        """Make Mobile IPv6 Mobile Prefix Advertisement message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            m_flag: Managed Address Configuration flag.
            o_flag: Other Stateful Configuration flag.
            reserved: the 14 bits after the flags.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, m_flag, o_flag = message.id, message.m_flag, message.o_flag
            reserved, options = message.reserved, message.options
        return Schema_MobilePrefixAdvertisement(
            id=self._make_uint(id, bits=16, name='identifier'),
            flags={
                'm_flag': self._make_uint(m_flag, bits=1, name='m_flag'),
                'o_flag': self._make_uint(o_flag, bits=1, name='o_flag'),
                'reserved': self._make_uint(reserved, bits=14, name='reserved'),
            },
            options=self._make_nd_options(options),
        )

    def _make_data_type_cp_solicitation(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                        message: 'Optional[Data_CertificationPathSolicitation]' = None, /, *,
                                        id: 'int' = 0, component: 'int' = 0,  # pylint: disable=redefined-builtin
                                        options: 'Optional[NDOptionsLike]' = None,
                                        **kwargs: 'Any') -> 'Schema_CertificationPathSolicitation':
        """Make SEND Certification Path Solicitation message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier, which :meth:`_read_data_type_cp_solicitation`
                refuses as zero.
            component: component, 65535 for all certificates.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, component, options = message.id, message.component, message.options
        return Schema_CertificationPathSolicitation(
            id=self._make_uint(id, bits=16, name='identifier'),
            component=self._make_uint(component, bits=16, name='component'),
            options=self._make_nd_options(options),
        )

    def _make_data_type_cp_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                         message: 'Optional[Data_CertificationPathAdvertisement]' = None, /, *,
                                         id: 'int' = 0, all_components: 'int' = 0, component: 'int' = 0,  # pylint: disable=redefined-builtin
                                         reserved: 'bytes' = b'\x00\x00', options: 'Optional[NDOptionsLike]' = None,
                                         **kwargs: 'Any') -> 'Schema_CertificationPathAdvertisement':
        """Make SEND Certification Path Advertisement message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            all_components: the certificates in the path.
            component: the certificate sent, zero for the last.
            reserved: the two reserved octets.
            options: options, see :meth:`_make_nd_options`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, or an option is
                refused, see :meth:`_make_nd_options`.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, all_components, component = message.id, message.all_components, message.component
            reserved, options = message.reserved, message.options
        return Schema_CertificationPathAdvertisement(
            id=self._make_uint(id, bits=16, name='identifier'),
            all_components=self._make_uint(all_components, bits=16, name='all components'),
            component=self._make_uint(component, bits=16, name='component'),
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            options=self._make_nd_options(options),
        )

    def _make_data_type_experimental_mobility(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_ExperimentalMobility]' = None, /, *,
                                              subtype: 'Enum_MobilitySubtype | int' = Enum_MobilitySubtype.CARD,
                                              reserved: 'bytes' = b'\x00\x00\x00',
                                              body: 'Optional[Data_MobilityMessage | Mapping[str, Any]]' = None,
                                              data: 'bytes' = b'',
                                              **kwargs: 'Any') -> 'Schema_ExperimentalMobility':
        """Make ICMPv6 message utilized by experimental mobility protocols.

        Args:
            type: ICMPv6 type.
            message: message data.
            subtype: subtype.
            reserved: the three reserved octets.
            body: body, as ``subtype`` lays it out, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_mobility`.
            data: octets after the body, or in its place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not three octets, a value does not
                fit its field, or the body cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            subtype, body, data = message.subtype, message.body, message.data
            reserved = self._fill_short_read(message.reserved, size=3, model=message, field='data', offset=1)
        code = self._make_index(subtype, Enum_MobilitySubtype, bits=8, name='subtype')
        octets = b''
        if body is not None:
            reserved, octets = self._make_mobility(code, body, message=type, reserved=reserved)
        return Schema_ExperimentalMobility(subtype=code,
                                           reserved=self._make_octets(reserved, size=3, name='reserved octets'),
                                           data=octets + bytes(data))

    def _make_data_type_multicast_router_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                       message: 'Optional[Data_MulticastRouterAdvertisement]' = None,
                                                       /, *, query_interval: 'int' = 0, robustness: 'int' = 0,
                                                       data: 'bytes' = b'',
                                                       **kwargs: 'Any') -> 'Schema_MulticastRouterAdvertisement':
        """Make ICMPv6 Multicast Router Advertisement message.

        Its Advertisement Interval is the Code, which :meth:`make` takes as
        ``code``.

        Args:
            type: ICMPv6 type.
            message: message data.
            query_interval: MLD Query Interval, in seconds.
            robustness: MLD Robustness Variable.
            data: octets after the second word.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            query_interval, robustness, data = message.query_interval, message.robustness, message.data
        return Schema_MulticastRouterAdvertisement(
            query_interval=self._make_uint(query_interval, bits=16, name='query interval'),
            robustness=self._make_uint(robustness, bits=16, name='robustness variable'),
            data=data,
        )

    def _make_data_type_multicast_router_discovery(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                   message: 'Optional[Data_MulticastRouterDiscovery]' = None, /, *,
                                                   data: 'bytes' = b'',
                                                   **kwargs: 'Any') -> 'Schema_MulticastRouterDiscovery':
        """Make ICMPv6 Multicast Router Solicitation or Termination message.

        Its Reserved field is the Code, which :meth:`make` takes as ``code``.

        Args:
            type: ICMPv6 type.
            message: message data.
            data: octets after the header.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            data = message.data
        return Schema_MulticastRouterDiscovery(data=data)

    def _make_data_type_fmipv6(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                               message: 'Optional[Data_FMIPv6]' = None, /, *,
                               subtype: 'Enum_FMIPv6MessageType | int' = Enum_FMIPv6MessageType.RtSolPr,
                               s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None,
                               reserved: 'Optional[int]' = None, id: 'Optional[int]' = None,  # pylint: disable=redefined-builtin
                               options: 'Optional[NDOptionsLike]' = None, data: 'bytes' = b'',
                               **kwargs: 'Any') -> 'Schema_FMIPv6':
        """Make FMIPv6 message.

        Args:
            type: ICMPv6 type.
            message: message data.
            subtype: Subtype.
            s_flag: assigned address configuration flag of an HI, unset by default.
            u_flag: buffer flag of an HI, unset by default.
            reserved: Reserved, the octet after ``subtype``, or the six bits
                after an HI's flags, zero by default.
            id: identifier, zero by default.
            options: options, see :meth:`_make_nd_options`.
            data: the octets past a Subtype whose layout
                :meth:`_read_data_type_fmipv6` keeps them for.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, an option is
                refused, see :meth:`_make_nd_options`, or a field is given that
                ``subtype``'s layout lacks.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            subtype, s_flag, u_flag = message.subtype, message.s_flag, message.u_flag
            reserved, id, options, data = message.reserved, message.id, message.options, message.data
        code = self._make_index(subtype, Enum_FMIPv6MessageType, bits=8, name='subtype')
        if not fmipv6_message_present({'subtype': code}):
            if any(value is not None for value in (s_flag, u_flag, reserved, id, options)):
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] subtype {code} lays out no Reserved, '
                                    'Identifier or options')
            return Schema_FMIPv6(subtype=code, flags=None, reserved=None, id=None, options=None, data=bytes(data))
        if data:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] subtype {code} lays out no octets past its options')
        hi = code == Enum_FMIPv6MessageType.HI_Deprecated
        if not hi and (s_flag is not None or u_flag is not None):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] subtype {code} lays out no S or U flag')
        reserved = self._make_uint(0 if reserved is None else reserved, bits=6 if hi else 8, name='reserved')
        return Schema_FMIPv6(
            subtype=code,
            flags={
                's_flag': self._make_uint(bool(s_flag), bits=1, name='s_flag'),
                'u_flag': self._make_uint(bool(u_flag), bits=1, name='u_flag'),
                'reserved': reserved,
            } if hi else None,
            reserved=None if hi else reserved,
            id=self._make_uint(0 if id is None else id, bits=16, name='identifier'),
            options=self._make_nd_options(options),
            data=b'',
        )

    def _make_data_type_ilnpv6_locator_update(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_ILNPv6LocatorUpdate]' = None, /, *,
                                              num_locs: 'Optional[int]' = None, operation: 'int' = 1,
                                              reserved: 'bytes' = b'\x00\x00',
                                              locators: 'Optional[Iterable[dict[str, Any] | Data_ILNPLocator]]' = None,
                                              data: 'bytes' = b'',
                                              **kwargs: 'Any') -> 'Schema_ILNPv6LocatorUpdate':
        """Make ICMPv6 ILNPv6 Locator Update message.

        Args:
            type: ICMPv6 type.
            message: message data.
            num_locs: number of locators, the length of ``locators`` when not
                given; a count above it is written as given, the octets of
                ``data`` holding the locators past those of ``locators``.
            operation: 1 for a Locator Update Advertisement, 2 for its
                Acknowledgement (:rfc:`6743#section-2`).
            reserved: the two reserved octets.
            locators: locators, each an
                :class:`~pcapkit.protocols.internet.icmpv6.data.ILNPLocator` or
                a :obj:`dict` of the keyword arguments
                :meth:`_make_ilnp_locator` takes.
            data: octets after ``locators``.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``num_locs`` is below the length of ``locators``,
                ``reserved`` is not two octets, a value does not fit its field,
                or a locator is refused, see :meth:`_make_ilnp_locator`.
            UnexpectedKeyword: If a locator given as a :obj:`dict` holds a key
                that :meth:`_make_ilnp_locator` does not take.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            num_locs, operation, locators, data = message.num_locs, message.operation, message.locators, message.data
            reserved = self._fill_short_read(message.reserved, size=2, model=message, field='data', offset=2)
        octets = []  # type: list[bytes]
        for index, entry in enumerate(() if locators is None else locators):
            if isinstance(entry, dict):
                self._check_builder(self._make_ilnp_locator, entry, name=f'[Locator {index}]', positional=0)
                octets.append(self._make_ilnp_locator(**entry))
            else:
                octets.append(self._make_ilnp_locator(entry))
        if num_locs is None:
            num_locs = len(octets)
        if self._make_uint(num_locs, bits=8, name='num_locs') < len(octets):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid num_locs: {num_locs!r} '
                                f'for {len(octets)} locator(s)')
        return Schema_ILNPv6LocatorUpdate(
            num_locs=num_locs,
            operation=self._make_uint(operation, bits=8, name='operation'),
            reserved=self._make_octets(reserved, size=2, name='reserved octets'),
            data=b''.join(octets) + bytes(data),
        )

    def _make_data_type_duplicate_address(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                          message: 'Optional[Data_DuplicateAddressRequest | Data_DuplicateAddressConfirmation]' = None, /, *,  # pylint: disable=line-too-long
                                          status: 'Optional[Enum_AROStatus | int]' = None,
                                          p_field: 'Optional[Enum_PField | int]' = None,
                                          reserved: 'Optional[int]' = None,
                                          tid: 'Optional[int]' = None,
                                          lifetime: 'Optional[int]' = None,
                                          rovr: 'Optional[bytes]' = None,
                                          address: 'Optional[IPv6Address | str | bytes | int]' = None,
                                          prefix: 'Optional[IPv6Address | str | bytes | int]' = None,
                                          prefix_reserved: 'Optional[int]' = None,
                                          prefix_length: 'Optional[int]' = None,
                                          options: 'Optional[NDOptionsLike]' = None,
                                          data: 'Optional[bytes]' = None,
                                          **kwargs: 'Any') -> 'Schema_DuplicateAddress':
        """Make 6LoWPAN Duplicate Address Request or Confirmation message.

        The fields given choose the layout, and the Code must give the same,
        see :func:`~pcapkit.protocols.internet.icmpv6.schema.duplicate_address_edar`:
        ``data`` alone is the body of a Code Suffix sizing no ROVR, ``p_field``
        or a prefix field makes an EDAR, of P-Field 3 where ``p_field`` is not
        given, and ``status`` a message with a Status. What they leave open
        the Code lays out, a field not given zero: the ROVR is as long as the
        Code Suffix sizes it, a message given no ``status``, ``p_field`` or
        prefix field is an EDAR of P-Field 0 where the Code lays one out, and
        one given no field is empty where the Code Suffix sizes no ROVR. Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, as
        ``dissect_icmpv6`` reads them, ``status`` takes its whole octet and
        ``data`` given with other fields follows the Registered Address.

        Args:
            type: ICMPv6 type.
            message: message data.
            status: Status, of six bits, or eight under ``wireshark``.
            p_field: P-Field of an EDAR.
            reserved: reserved bits of the first octet, the two ahead of
                ``status`` or the six after ``p_field``.
            tid: TID.
            lifetime: Registration Lifetime.
            rovr: ROVR.
            address: Registered Address.
            prefix: Prefix of P-Field 3, its sixteenth octet zero.
            prefix_reserved: the r bit ahead of ``prefix_length``.
            prefix_length: Prefix Length.
            options: options, see :meth:`_make_nd_options`.
            data: body of a Code Suffix sizing no ROVR, or under ``wireshark``
                the octets past the Registered Address.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If the fields given lay out no message of ``type``,
                or with ``data`` any other is given but under ``wireshark``,
                which takes no ``reserved`` or ``options``; if a value does not
                fit its field; or if an option is refused, see
                :meth:`_make_nd_options`.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            status, reserved, tid, lifetime = message.status, message.reserved, message.tid, message.lifetime
            rovr, address, options, data = message.rovr, message.address, message.options, message.data
            p_field, prefix = message.get('p_field'), message.get('prefix')
            prefix_reserved, prefix_length = message.get('prefix_reserved'), message.get('prefix_length')
        fields = (status, p_field, reserved, tid, lifetime, rovr, address, prefix, prefix_reserved, prefix_length,
                  options)
        wireshark, laid = config.MIMIC == 'wireshark', any(field is not None for field in fields)
        # NOTE: The Code lays out what the fields given leave open, as a parse reads it (#3753).
        code = int(self._message_code or 0)
        coded = duplicate_address_edar({'type': type, 'code': code})
        size = DUPLICATE_ADDRESS_ROVR_LENGTH.get(code & 0x0F, 8)
        if data is None and not laid and coded is None:
            data = b''
        if data is not None and not (wireshark and laid):
            if laid:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: data is the whole body')
            return Schema_DuplicateAddress(status=None, flags=None, tid=None, lifetime=None, rovr=None, address=None,
                                           prefix=None, prefix_length=None, options=None, data=bytes(data))
        if wireshark and (reserved is not None or options is not None):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: under wireshark the Status takes '
                                'its whole octet, and no options follow the Registered Address')
        last = prefix is not None or prefix_reserved is not None or prefix_length is not None
        p_val = 3 if p_field is None and last else p_field
        if p_val is None and status is None and coded:
            p_val = 0
        if p_val is not None and (type == Enum_Type.Duplicate_Address_Confirmation or status is not None):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: only an EDAR has a P-Field or '
                                'Prefix, and it has no Status')
        if p_val is not None and p_val != 3 and last or p_val == 3 and address is not None:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid fields: P-Field {p_val} lays out '
                                f'{"a Prefix" if p_val == 3 else "a Registered Address"}')
        first = None  # type: Optional[DuplicateAddressStatus]
        flags = None  # type: Optional[EDARFlags]
        if p_val is None and wireshark:
            whole = int(self._make_index(status or 0, Enum_AROStatus, bits=8, name='status'))
            first = {'reserved': whole >> 6, 'status': whole & 0x3F}
        elif p_val is None:
            first = {'reserved': self._make_uint(reserved or 0, bits=2, name='reserved'),
                     'status': self._make_index(status or 0, Enum_AROStatus, bits=6, name='status')}
        else:
            flags = {'p': self._make_index(p_val, Enum_PField, bits=2, name='p_field'),
                     'reserved': self._make_uint(reserved or 0, bits=6, name='reserved')}
        octets = parse_ip_address(prefix or '::', f'{self.alias}: [TypeNo {type}] prefix', 6).packed
        if octets[15]:
            raise ProtocolError(f'{self.alias}: invalid prefix: {prefix!r} does not fit 15 octets')
        return Schema_DuplicateAddress(
            status=first,
            flags=flags,
            tid=self._make_uint(tid or 0, bits=8, name='tid'),
            lifetime=self._make_uint(lifetime or 0, bits=16, name='lifetime'),
            rovr=bytes(size) if rovr is None else self._make_octets(
                rovr, size=len(rovr) if isinstance(rovr, (bytes, bytearray)) else size, name='rovr'),
            address=None if p_val == 3 else cast('IPv6Address', parse_ip_address(
                '::' if address is None else address, f'{self.alias}: [TypeNo {type}] address', 6)),
            prefix=octets[:15] if p_val == 3 else None,
            prefix_length=None if p_val != 3 else {
                'r': self._make_uint(prefix_reserved or 0, bits=1, name='prefix_reserved'),
                'prefix_length': self._make_uint(prefix_length or 0, bits=7, name='prefix_length'),
            },
            options=None if wireshark else self._make_nd_options(options),
            data=bytes(data or b''),
        )

    def _make_data_type_mpl_control_message(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                            message: 'Optional[Data_MPLControlMessage]' = None, /, *,
                                            seeds: 'Optional[Iterable[dict[str, Any] | Data_MPLSeedInfo]]' = None,
                                            data: 'bytes' = b'',
                                            **kwargs: 'Any') -> 'Schema_MPLControlMessage':
        """Make ICMPv6 MPL Control Message.

        Args:
            type: ICMPv6 type.
            message: message data.
            seeds: MPL Seed Info entries, each an
                :class:`~pcapkit.protocols.internet.icmpv6.data.MPLSeedInfo` or
                a :obj:`dict` of the keyword arguments :meth:`_make_mpl_seed`
                takes.
            data: octets of the entries, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If both ``seeds`` and ``data`` are given, or an
                entry is refused, see :meth:`_make_mpl_seed`.
            UnexpectedKeyword: If an entry given as a :obj:`dict` holds a key
                that :meth:`_make_mpl_seed` does not take.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            seeds, data = message.seeds, message.data
        octets = []  # type: list[bytes]
        for index, entry in enumerate(() if seeds is None else seeds):
            if isinstance(entry, dict):
                self._check_builder(self._make_mpl_seed, entry, name=f'[Seed {index}]', positional=0)
                octets.append(self._make_mpl_seed(**entry))
            else:
                octets.append(self._make_mpl_seed(entry))
        if octets and data:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] both MPL Seed Info entries and the octets in '
                                'their place given')
        return Schema_MPLControlMessage(data=b''.join(octets) + bytes(data))

    def _make_data_type_extended_echo_request(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_ExtendedEchoRequest]' = None, /, *,
                                              id: 'int' = 0, seq: 'int' = 0, reserved: 'int' = 0,  # pylint: disable=redefined-builtin
                                              local: 'bool' = False,
                                              extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                              data: 'bytes' = b'',
                                              **kwargs: 'Any') -> 'Schema_ExtendedEchoRequest':
        """Make ICMPv6 Extended Echo Request message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier.
            seq: sequence number.
            reserved: the seven reserved bits.
            local: L bit: the probed interface resides on the proxy node.
            extension: ICMP Extension Structure identifying the probed
                interface, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            data: octets of the extension structure, in its place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If both ``extension`` and ``data`` are given, a value
                does not fit its field, or the extension structure cannot be
                made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, reserved, local = message.id, message.seq, message.reserved, message.local
            extension, data = message.extension, message.data
        if extension is not None and data:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] both an extension structure and the octets in '
                                'its place given')
        return Schema_ExtendedEchoRequest(
            id=self._make_uint(id, bits=16, name='identifier'),
            seq=self._make_uint(seq, bits=8, name='sequence number'),
            flags={
                'reserved': self._make_uint(reserved, bits=7, name='reserved bits'),
                'l': self._make_uint(local, bits=1, name='L bit'),
            },
            data=bytes(data) if extension is None else self._make_extension(extension, message=type),
        )

    def _make_data_type_extended_echo_reply(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                            message: 'Optional[Data_ExtendedEchoReply]' = None, /, *,
                                            id: 'int' = 0, seq: 'int' = 0, state: 'int' = 0,  # pylint: disable=redefined-builtin
                                            reserved: 'int' = 0, active: 'bool' = False, ipv4: 'bool' = False,
                                            ipv6: 'bool' = False, data: 'bytes' = b'',
                                            **kwargs: 'Any') -> 'Schema_ExtendedEchoReply':
        """Make ICMPv6 Extended Echo Reply message.

        Args:
            type: ICMPv6 type.
            message: message data.
            id: identifier, copied from the request.
            seq: sequence number, copied from the request.
            state: state of the Neighbor Cache entry for the probed interface.
            reserved: the two reserved bits.
            active: A bit: the probed interface is active.
            ipv4: 4 bit: IPv4 runs on the probed interface.
            ipv6: 6 bit: IPv6 runs on the probed interface.
            data: octets after the second word.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, state, reserved = message.id, message.seq, message.state, message.reserved
            active, ipv4, ipv6, data = message.active, message.ipv4, message.ipv6, message.data
        return Schema_ExtendedEchoReply(
            id=self._make_uint(id, bits=16, name='identifier'),
            seq=self._make_uint(seq, bits=8, name='sequence number'),
            flags={
                'state': self._make_uint(state, bits=3, name='state'),
                'reserved': self._make_uint(reserved, bits=2, name='reserved bits'),
                'a': self._make_uint(active, bits=1, name='A bit'),
                'ipv4': self._make_uint(ipv4, bits=1, name='4 bit'),
                'ipv6': self._make_uint(ipv6, bits=1, name='6 bit'),
            },
            data=data,
        )

    def _make_opt_none(self, type: 'Enum_NDOption', option: 'Optional[Data_UnknownOption]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                       data: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                       **kwargs: 'Any') -> 'Schema_UnknownOption':
        """Make ND option of a type not decoded.

        It also writes back an option of any type the capture cut before its
        Length, which :meth:`_read_nd_options` reads as this one's with the
        Length of zero the cut left: the rebuild is cut back to its type.

        Args:
            type: option type.
            option: option data.
            data: option data, after the type and length.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``data`` is not :obj:`bytes`, or the option it
                makes is no whole number of 8-octet units up to 255.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` is made from its ``data``, or, holding
           none, as the capture cut it before its Length, rather than raising
           :exc:`AttributeError` (:issue:`4078`).

        """
        if option is not None:
            # NOTE: Only an option the capture cut before its Length reads 0 and, as a whole one is 8 octets or more,
            # holds no data; one without its length is made from its data, or as cut there where it holds none (#4078).
            if not getattr(option, 'length', len(option.data)):
                return Schema_UnknownOption(type=type, length=0, data=b'')
            data = option.data
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid data: {data!r}')
        return Schema_UnknownOption(
            type=type,
            length=self._make_nd_length(2 + len(data), type=type),
            data=bytes(data),
        )

    def _make_opt_link_layer_address(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                     option: 'Optional[Data_LinkLayerAddressOption]' = None, /, *,
                                     link_layer_address: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                                     **kwargs: 'Any') -> 'Schema_LinkLayerAddressOption':
        """Make ND Source or Target Link-layer Address option.

        Args:
            type: option type.
            option: option data.
            link_layer_address: link-layer address, padded as the link's own
                specification gives; six octets on Ethernet
                (:rfc:`2464#section-6`).
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema. Under
            :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, eight octets,
            its Length that of ``option``, or 1 without it, as Scapy 2.8.0
            builds ``ICMPv6NDOptSrcLLAddr`` and ``ICMPv6NDOptDstLLAddr``
            (:issue:`3415`).

        Raises:
            ProtocolError: If ``link_layer_address`` is not :obj:`bytes`, or the
                option it makes is no whole number of 8-octet units up to 255;
                or, under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``,
                if ``link_layer_address`` is not six octets, which Scapy would
                zero-pad or cut to six, or if ``option``, rebuilt from a cut
                capture, has no ``length``.

        .. versionchanged:: 1.10.0

           Under ``'scapy'``, the address is six octets whatever the Length
           (:issue:`3415`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Under ``'scapy'``, an ``option`` without ``length`` is eight octets,
           as a fresh one is, rather than raising :exc:`AttributeError`, and
           one rebuilt from a cut capture is refused, as its six-octet address
           cannot give the Length the capture held (:issue:`4078`).

        """
        if option is not None:
            link_layer_address = option.link_layer_address
        if not isinstance(link_layer_address, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid link_layer_address: {link_layer_address!r}')
        octets = 2 + len(link_layer_address)
        if config.MIMIC == 'scapy':
            # NOTE: Scapy 2.8.0's ``len`` is a field of its own; a cut option's rebuild keeps the Length read (#3415),
            # and one without it is eight octets, as a fresh one is, or refused from a cut capture (#4078).
            if len(link_layer_address) != 6:
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid link_layer_address: '
                                    f'{len(link_layer_address)} octet(s), where Scapy reads six')
            if option is not None and cut_at(self) is not None and getattr(option, 'length', None) is None:
                raise ProtocolError(f'{self.alias}: [OptNo {type}] Link-layer Address option needs its length, as '
                                    'Scapy reads six octets of address whatever the Length a cut capture held')
            octets = getattr(option, 'length', 8)
        return Schema_LinkLayerAddressOption(
            type=type,
            length=self._make_nd_length(octets, type=type),
            link_layer_address=bytes(link_layer_address),
        )

    def _make_opt_prefix_information(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                     option: 'Optional[Data_PrefixInformationOption]' = None, /, *,
                                     prefix_length: 'int' = 0,
                                     l_flag: 'bool' = False,
                                     a_flag: 'bool' = False,
                                     r_flag: 'bool' = False,
                                     p_flag: 'bool' = False,
                                     reserved1: 'int' = 0,
                                     valid_lifetime: 'int' = 0,
                                     preferred_lifetime: 'int' = 0,
                                     reserved2: 'bytes' = b'\x00\x00\x00\x00',
                                     prefix: 'IPv6Address | str | bytes | int' = '::',
                                     **kwargs: 'Any') -> 'Schema_PrefixInformationOption':
        """Make ND Prefix Information option.

        Args:
            type: option type.
            option: option data.
            prefix_length: prefix length, in bits.
            l_flag: On-link flag.
            a_flag: Autonomous Address Configuration flag.
            r_flag: Router Address flag.
            p_flag: DHCPv6-PD Preferred flag.
            reserved1: the flags octet's low-order 4 bits.
            valid_lifetime: valid lifetime, in seconds.
            preferred_lifetime: preferred lifetime, in seconds.
            reserved2: the four Reserved2 octets.
            prefix: prefix.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, or ``reserved2`` is
                not four octets.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            prefix_length = option.prefix_length
            l_flag = option.l_flag
            a_flag = option.a_flag
            r_flag = option.r_flag
            p_flag = option.p_flag
            reserved1 = option.reserved1
            valid_lifetime = option.valid_lifetime
            preferred_lifetime = option.preferred_lifetime
            reserved2 = option.reserved2
            prefix = option.prefix
        return Schema_PrefixInformationOption(
            type=type,
            length=4,
            prefix_length=self._make_uint(prefix_length, bits=8, name='prefix_length'),
            flags={
                'l_flag': self._make_uint(l_flag, bits=1, name='l_flag'),
                'a_flag': self._make_uint(a_flag, bits=1, name='a_flag'),
                'r_flag': self._make_uint(r_flag, bits=1, name='r_flag'),
                'p_flag': self._make_uint(p_flag, bits=1, name='p_flag'),
                'reserved1': self._make_uint(reserved1, bits=4, name='reserved1'),
            },
            valid_lifetime=self._make_uint(valid_lifetime, bits=32, name='valid_lifetime'),
            preferred_lifetime=self._make_uint(preferred_lifetime, bits=32, name='preferred_lifetime'),
            reserved2=self._make_octets(reserved2, size=4, name='reserved2'),
            prefix=prefix,
        )

    def _make_opt_redirected_header(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                    option: 'Optional[Data_RedirectedHeaderOption]' = None, /, *,
                                    reserved: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                                    data: 'bytes' = b'',
                                    **kwargs: 'Any') -> 'Schema_RedirectedHeaderOption':
        """Make ND Redirected Header option.

        Args:
            type: option type.
            option: option data.
            reserved: the six reserved octets.
            data: as much of the redirected packet, from its IP header, as fits.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not six octets, ``data`` is not
                :obj:`bytes`, or the option it makes is no whole number of
                8-octet units up to 255.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            data = option.data
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid data: {data!r}')
        return Schema_RedirectedHeaderOption(
            type=type,
            length=self._make_nd_length(8 + len(data), type=type),
            reserved=self._make_octets(reserved, size=6, name='reserved'),
            data=bytes(data),
        )

    def _make_opt_mtu(self, type: 'Enum_NDOption', option: 'Optional[Data_MTUOption]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                      reserved: 'bytes' = b'\x00\x00',
                      mtu: 'int' = 1280,
                      **kwargs: 'Any') -> 'Schema_MTUOption':
        """Make ND MTU option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            mtu: recommended MTU of the link; the IPv6 minimum link MTU
                (:rfc:`8200#section-5`) when not given.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, or ``mtu`` does not
                fit 32 bits.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            mtu = option.mtu
        return Schema_MTUOption(
            type=type,
            length=1,
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            mtu=self._make_uint(mtu, bits=32, name='mtu'),
        )

    def _make_opt_advertisement_interval(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                         option: 'Optional[Data_AdvertisementIntervalOption]' = None, /, *,
                                         reserved: 'bytes' = b'\x00\x00',
                                         interval: 'int' = 0,
                                         **kwargs: 'Any') -> 'Schema_AdvertisementIntervalOption':
        """Make ND Advertisement Interval option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            interval: largest time between unsolicited Router Advertisements, in
                milliseconds.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, or ``interval``
                does not fit 32 bits.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            interval = option.interval
        return Schema_AdvertisementIntervalOption(
            type=type,
            length=1,
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            interval=self._make_uint(interval, bits=32, name='interval'),
        )

    def _make_opt_home_agent_information(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                         option: 'Optional[Data_HomeAgentInformationOption]' = None, /, *,
                                         reserved: 'bytes' = b'\x00\x00',
                                         preference: 'int' = 0,
                                         lifetime: 'int' = 0,
                                         **kwargs: 'Any') -> 'Schema_HomeAgentInformationOption':
        """Make ND Home Agent Information option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            preference: home agent preference.
            lifetime: home agent lifetime, in seconds.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, or ``preference``
                or ``lifetime`` does not fit 16 bits.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            preference = option.preference
            lifetime = option.lifetime
        return Schema_HomeAgentInformationOption(
            type=type,
            length=1,
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            preference=self._make_uint(preference, bits=16, name='preference'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
        )

    def _make_opt_address_list(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                               option: 'Optional[Data_AddressListOption]' = None, /, *,
                               reserved: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                               addresses: 'Iterable[IPv6Address | str | bytes | int]' = ('::',),
                               **kwargs: 'Any') -> 'Schema_AddressListOption':
        """Make ND Source or Target Address List option.

        Args:
            type: option type.
            option: option data.
            reserved: the six reserved octets.
            addresses: IPv6 addresses of the interface, at least one
                (:rfc:`3122#section-3.1`).
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not six octets, or there are so
                many addresses the option is longer than 255 units of 8 octets;
                or, on a construction, if there is none, as
                :meth:`_read_opt_address_list` refuses the Length 1 it builds.

        .. versionadded:: 1.10.0

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            addresses = option.addresses
        address_list = list(addresses)
        return Schema_AddressListOption(
            type=type,
            length=self._make_nd_length(8 + 16 * len(address_list), type=type),
            reserved=self._make_octets(reserved, size=6, name='reserved'),
            addresses=address_list,
        )

    def _make_opt_cga(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                      option: 'Optional[Data_CGAOption]' = None, /, *,
                      pad_length: 'Optional[int]' = None,
                      reserved: 'bytes' = bytes(1),
                      parameters: 'Optional[Data_CGAParameters | Mapping[str, Any] | bytes]' = None,
                      padding: 'Optional[bytes]' = None,
                      **kwargs: 'Any') -> 'Schema_CGAOption':
        """Make ND CGA option.

        Args:
            type: option type.
            option: option data.
            pad_length: the Pad Length; the length of ``padding`` if
                :data:`None`.
            reserved: the reserved octet.
            parameters: the CGA Parameters, as a data model or a mapping of its
                fields, which default to zeros,
                :data:`~pcapkit.corekit.schema.der.EMPTY_SPKI` as the Public
                Key and no Extension Fields, each as
                :meth:`_make_cga_extension` makes it, or as :obj:`bytes`,
                written as given.
            padding: the Padding; zeros up to the next 8-octet boundary if
                :data:`None`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``parameters`` is none of those, or a field of
                it does not fit its size, an Extension Field is one
                :meth:`_make_cga_extension` refuses, ``pad_length`` does not
                fit one octet, ``reserved`` is not one octet, ``padding`` is
                not :obj:`bytes`, or the option they make is no whole number of
                8-octet units up to 255.
            UnexpectedKeyword: If ``parameters`` holds a key that is none of
                ``modifier``, ``subnet_prefix``, ``collision_count``,
                ``public_key`` and ``extensions``, or an Extension Field one
                that :meth:`_make_cga_extension` does not take (:issue:`3572`).

        .. versionadded:: 1.13.0

        """
        if option is not None:
            pad_length = option.pad_length
            reserved = option.reserved
            parameters = option.parameters
            padding = option.padding
        if isinstance(parameters, (bytes, bytearray)):
            octets = bytes(parameters)
        elif parameters is None or isinstance(parameters, collections.abc.Mapping):
            fields = parameters or {}  # type: Mapping[str, Any]
            self._check_keywords(fields, ('modifier', 'subnet_prefix', 'collision_count', 'public_key', 'extensions'),
                                 name=f'[OptNo {type}] [parameters]')
            key = fields.get('public_key', EMPTY_SPKI)
            if not isinstance(key, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid public key: {key!r}')
            octets = (self._make_octets(fields.get('modifier', bytes(16)), size=16, name='modifier')
                      + self._make_octets(fields.get('subnet_prefix', bytes(8)), size=8, name='subnet_prefix')
                      + bytes([self._make_uint(fields.get('collision_count', 0), bits=8, name='collision_count')])
                      + bytes(key))
            for extension in fields.get('extensions', ()):
                octets += self._make_cga_extension(type, extension)
        else:
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid CGA parameters: {parameters!r}')
        if padding is None:
            padding = bytes(-(4 + len(octets)) % 8)
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid padding: {padding!r}')
        return Schema_CGAOption(
            type=type,
            length=self._make_nd_length(4 + len(octets) + len(padding), type=type),
            pad_length=self._make_uint(len(padding) if pad_length is None else pad_length, bits=8, name='pad_length'),
            reserved=self._make_octets(reserved, size=1, name='reserved'),
            parameters=octets + bytes(padding),
        )

    def _make_opt_signature(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                            option: 'Optional[Data_SignatureOption]' = None, /, *,
                            reserved: 'bytes' = bytes(2),
                            key_hash: 'bytes' = bytes(16),
                            signature: 'bytes' = bytes(4),
                            **kwargs: 'Any') -> 'Schema_SignatureOption':
        """Make ND RSA Signature or Proxy Signature option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            key_hash: the 16-octet Key Hash.
            signature: the Digital Signature, then the Padding.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, ``key_hash`` not
                16, ``signature`` not :obj:`bytes`, or the option it makes is
                no whole number of 8-octet units up to 255.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            reserved = option.reserved
            key_hash = option.key_hash
            signature = option.signature
        if not isinstance(signature, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid signature: {signature!r}')
        return Schema_SignatureOption(
            type=type,
            length=self._make_nd_length(20 + len(signature), type=type),
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            key_hash=self._make_octets(key_hash, size=16, name='key_hash'),
            signature=bytes(signature),
        )

    def _make_opt_timestamp(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                            option: 'Optional[Data_TimestampOption]' = None, /, *,
                            reserved: 'bytes' = bytes(6),
                            seconds: 'int' = 0,
                            fraction: 'int' = 0,
                            **kwargs: 'Any') -> 'Schema_TimestampOption':
        """Make ND Timestamp option.

        Args:
            type: option type.
            option: option data.
            reserved: the six reserved octets.
            seconds: seconds since midnight UTC on January 1, 1970.
            fraction: fraction of a second, in units of 1/64K.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not six octets, ``seconds`` does
                not fit 48 bits, or ``fraction`` 16.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            reserved = option.reserved
            seconds = option.seconds
            fraction = option.fraction
        return Schema_TimestampOption(
            type=type,
            length=2,
            reserved=self._make_octets(reserved, size=6, name='reserved'),
            timestamp={
                'seconds': self._make_uint(seconds, bits=48, name='seconds'),
                'fraction': self._make_uint(fraction, bits=16, name='fraction'),
            },
        )

    def _make_opt_nonce(self, type: 'Enum_NDOption', option: 'Optional[Data_NonceOption]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                        nonce: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                        **kwargs: 'Any') -> 'Schema_NonceOption':
        """Make ND Nonce option.

        Args:
            type: option type.
            option: option data.
            nonce: nonce, at least six octets (:rfc:`3971#section-5.3.2`).
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``nonce`` is not :obj:`bytes`, or the option it
                makes is no whole number of 8-octet units up to 255.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            nonce = option.nonce
        if not isinstance(nonce, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid nonce: {nonce!r}')
        return Schema_NonceOption(
            type=type,
            length=self._make_nd_length(2 + len(nonce), type=type),
            nonce=bytes(nonce),
        )

    def _make_opt_trust_anchor(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                               option: 'Optional[Data_TrustAnchorOption]' = None, /, *,
                               name_type: 'int' = 1,
                               pad_length: 'Optional[int]' = None,
                               name: 'bytes' = bytes.fromhex('3000'),
                               padding: 'Optional[bytes]' = None,
                               **kwargs: 'Any') -> 'Schema_TrustAnchorOption':
        """Make ND Trust Anchor option.

        Args:
            type: option type.
            option: option data.
            name_type: the Name Type, 1 for a DER encoded X.501 Name and 2 for
                an FQDN.
            pad_length: the Pad Length; the length of ``padding`` if
                :data:`None`.
            name: the Name.
            padding: the Padding; zeros up to the next 8-octet boundary if
                :data:`None`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``name_type`` or ``pad_length`` does not fit one
                octet, ``name`` or ``padding`` is not :obj:`bytes`, or the
                option they make is no whole number of 8-octet units up to 255.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            name_type = option.name_type
            pad_length = option.pad_length
            name = option.name
            padding = option.padding
        if not isinstance(name, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid name: {name!r}')
        if padding is None:
            padding = bytes(-(4 + len(name)) % 8)
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid padding: {padding!r}')
        return Schema_TrustAnchorOption(
            type=type,
            length=self._make_nd_length(4 + len(name) + len(padding), type=type),
            name_type=self._make_uint(name_type, bits=8, name='name_type'),
            pad_length=self._make_uint(len(padding) if pad_length is None else pad_length, bits=8, name='pad_length'),
            name=bytes(name) + bytes(padding),
        )

    def _make_opt_certificate(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                              option: 'Optional[Data_CertificateOption]' = None, /, *,
                              cert_type: 'int' = 1,
                              reserved: 'bytes' = bytes(1),
                              certificate: 'bytes' = bytes.fromhex('3000'),
                              padding: 'Optional[bytes]' = None,
                              **kwargs: 'Any') -> 'Schema_CertificateOption':
        """Make ND Certificate option.

        Args:
            type: option type.
            option: option data.
            cert_type: the Cert Type, 1 for an X.509v3 certificate.
            reserved: the reserved octet.
            certificate: the Certificate.
            padding: the Padding; zeros up to the next 8-octet boundary if
                :data:`None`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``cert_type`` does not fit one octet,
                ``reserved`` is not one octet, ``certificate`` or ``padding``
                is not :obj:`bytes`, or the option they make is no whole number
                of 8-octet units up to 255.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            cert_type = option.cert_type
            reserved = option.reserved
            certificate = option.certificate
            padding = option.padding
        if not isinstance(certificate, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid certificate: {certificate!r}')
        if padding is None:
            padding = bytes(-(4 + len(certificate)) % 8)
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid padding: {padding!r}')
        return Schema_CertificateOption(
            type=type,
            length=self._make_nd_length(4 + len(certificate) + len(padding), type=type),
            cert_type=self._make_uint(cert_type, bits=8, name='cert_type'),
            reserved=self._make_octets(reserved, size=1, name='reserved'),
            certificate=bytes(certificate) + bytes(padding),
        )

    def _make_opt_route_information(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                    option: 'Optional[Data_RouteInformationOption]' = None, /, *,
                                    length: 'Optional[int]' = None,
                                    prefix_length: 'int' = 0,
                                    reserved1: 'int' = 0,
                                    prf: 'Enum_RouterPreference | int' = Enum_RouterPreference.Medium,
                                    reserved2: 'int' = 0,
                                    lifetime: 'int' = 0,
                                    prefix: 'IPv6Address | str | bytes | int' = '::',
                                    **kwargs: 'Any') -> 'Schema_RouteInformationOption':
        """Make ND Route Information option.

        Args:
            type: option type.
            option: option data.
            length: option length, in octets: 8, 16 or 24, carrying 0, 8 or 16
                octets of ``prefix``; the shortest ``prefix_length`` allows
                (:rfc:`4191#section-2.3`) when not given.
            prefix_length: prefix length, in bits.
            reserved1: the high-order 3 bits of the octet holding ``prf``.
            prf: Route Preference.
            reserved2: the low-order 3 bits of the octet holding ``prf``.
            lifetime: route lifetime, in seconds.
            prefix: prefix.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``prf`` is a name,
                ``length`` is not 8, 16 or 24, or ``prefix`` has bits set past
                the octets ``length`` carries; or if ``option``, rebuilt from a
                cut capture without ``length``, fits more than one.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes the shortest ``prefix_length``
           allows rather than raising :exc:`AttributeError`, or, rebuilt from a
           cut capture, the one its ``prefix_length`` and ``prefix`` fit, and is
           refused where they fit more (:issue:`4078`).

        """
        if option is not None:
            length = getattr(option, 'length', None)
            prefix_length = option.prefix_length
            reserved1 = option.reserved1
            prf = option.prf
            reserved2 = option.reserved2
            lifetime = option.lifetime
            prefix = option.prefix
        prefix_length = self._make_uint(prefix_length, bits=8, name='prefix_length')
        octets = parse_ip_address(prefix, f'{self.alias}: [OptNo {type}] prefix', 6).packed
        if length is None and option is not None and cut_at(self) is not None:
            # NOTE: A cut capture's Length is the one its fields fit (RFC 4191 Section 2.3); where they fit more,
            # only the octets held gave it (#4078).
            fits = [size for size in (8, 16, 24) if (size == 24 or prefix_length <= 64)
                    and (size > 8 or not prefix_length) and not any(octets[size - 8:])]
            if len(fits) > 1:
                raise ProtocolError(f'{self.alias}: [OptNo {type}] Route Information option needs its length, as '
                                    f'its prefix_length {prefix_length} and prefix fit {len(fits)} Lengths')
            length = fits[0]
        if length is None:
            length = 8 if not prefix_length else 16 if prefix_length <= 64 else 24
        if isinstance(length, bool) or length not in (8, 16, 24):
            raise ProtocolError(f'{self.alias}: invalid Route Information option length: {length!r}')
        if any(octets[length - 8:]):
            raise ProtocolError(f'{self.alias}: invalid prefix: {prefix!r} does not fit '
                                f'{length - 8} octets')
        return Schema_RouteInformationOption(
            type=type,
            length=length // 8,
            prefix_length=prefix_length,
            flags={
                'reserved1': self._make_uint(reserved1, bits=3, name='reserved1'),
                'prf': self._make_index(prf, Enum_RouterPreference, bits=2, name='prf'),
                'reserved2': self._make_uint(reserved2, bits=3, name='reserved2'),
            },
            lifetime=self._make_uint(lifetime, bits=32, name='lifetime'),
            prefix=octets[:length - 8],
        )

    def _make_opt_rdnss(self, type: 'Enum_NDOption', option: 'Optional[Data_RDNSSOption]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                        reserved: 'bytes' = b'\x00\x00',
                        lifetime: 'int' = 0,
                        addresses: 'Iterable[IPv6Address | str | bytes | int]' = ('::',),
                        **kwargs: 'Any') -> 'Schema_RDNSSOption':
        """Make ND Recursive DNS Server option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            lifetime: lifetime, in seconds.
            addresses: addresses of the recursive DNS servers, at least one
                (:rfc:`8106#section-5.1`).
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, ``lifetime`` does
                not fit 32 bits, or there are so many addresses the option is
                longer than 255 units of 8 octets; or if, without ``option``,
                there is none, unless :data:`~pcapkit.utilities.config.MIMIC`
                is ``'wireshark'`` or ``'scapy'``, which build the Length 1
                :meth:`_read_opt_rdnss` reads (:issue:`3417`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            lifetime = option.lifetime
            addresses = option.addresses
        address_list = list(addresses)
        # NOTE: A rebuild writes back the Length 1 a parse warned of (#3417).
        if option is None and not address_list and config.MIMIC not in ('wireshark', 'scapy'):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid addresses: an RDNSS option '
                                'carries at least one')
        return Schema_RDNSSOption(
            type=type,
            length=self._make_nd_length(8 + 16 * len(address_list), type=type),
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            lifetime=self._make_uint(lifetime, bits=32, name='lifetime'),
            addresses=address_list,
        )

    def _make_opt_ra_flags_extension(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                     option: 'Optional[Data_RAFlagsExtensionOption]' = None, /, *,
                                     bits: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                                     **kwargs: 'Any') -> 'Schema_RAFlagsExtensionOption':
        """Make ND RA Flags Extension option.

        Args:
            type: option type.
            option: option data.
            bits: bits 8 onwards of IANA's Router Advertisement Flags; six
                octets for the option :rfc:`5175#section-4` defines.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``bits`` is not :obj:`bytes`, or the option it
                makes is no whole number of 8-octet units up to 255.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            bits = option.bits
        if not isinstance(bits, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid bits: {bits!r}')
        return Schema_RAFlagsExtensionOption(
            type=type,
            length=self._make_nd_length(2 + len(bits), type=type),
            bits=bytes(bits),
        )

    def _make_opt_dnssl(self, type: 'Enum_NDOption', option: 'Optional[Data_DNSSLOption]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                        reserved: 'bytes' = b'\x00\x00',
                        lifetime: 'int' = 0,
                        domain_names: 'Iterable[str | Data_CompressedName | Data_RawName | dict[str, Any]]' = (),
                        padding: 'Optional[bytes]' = None,
                        **kwargs: 'Any') -> 'Schema_DNSSLOption':
        """Make ND DNS Search List option.

        Args:
            type: option type.
            option: option data.
            reserved: the two reserved octets.
            lifetime: lifetime, in seconds.
            domain_names: domain names, in presentation form
                (:rfc:`1035#section-5.1`), each written uncompressed; or a
                :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`,
                or a :obj:`dict` of its ``labels`` and ``pointer``, written as
                those labels, then the pointer; or a
                :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`, or a
                :obj:`dict` of its ``data``, written as those octets.
            padding: octets past the last name; the zeros that end the option
                on an 8-octet boundary (:rfc:`8106#section-5.2`) when not given,
                and none after a name running past the option.
                Octets from a name holding a compression pointer on, as
                :meth:`_read_opt_dnssl` reads them, are written as given,
                except under :data:`~pcapkit.utilities.config.MIMIC`
                ``'scapy'``, which reads such a name, or one after zeros.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, ``lifetime`` does
                not fit 32 bits, a name is refused or is the root, whose zero
                octet would read as the padding, or, under
                :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, as the
                next name's first octet, a
                :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`'s
                ``data`` is neither one name holding an extended label
                (:rfc:`6891#section-5`) or over 255 octets
                (:rfc:`1035#section-2.3.4`) nor, last and with no ``padding``
                after it, labels running past their end, or, under
                ``'scapy'``, neither one name nor, last and with no
                ``padding`` after it, labels running past their end, as
                :meth:`_read_dnssl_m2i` reads them, a run of zeros ahead of
                either allowed, or a name that
                :func:`~pcapkit.corekit.schema.domain_name.read_name` reads
                where it is written as plain labels holding no octet over
                ``0x7F``, ``padding`` starts with a nonzero octet that opens
                no name holding a pointer, or, under ``'scapy'``, holds any
                nonzero octet, so would read as a name or be refused, or the
                option is no whole number of 8-octet units from 2
                (:rfc:`8106#section-5.2`) up to 255.
            UnexpectedKeyword: If a name given as a :obj:`dict` holds a key that
                is no field of its data model (:issue:`3600`).

        .. versionchanged:: 1.10.0

           ``padding`` may open with a name holding a pointer (:issue:`3268`),
           except under ``'scapy'`` (:issue:`3382`), which also refuses a name
           after zeros there (:issue:`3383`), and ``domain_names`` may hold a
           :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`
           (:issue:`3281`) or a
           :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`
           (:issue:`3326`), one over 255 octets (:issue:`3327`), ending at
           another extended label's first octet (:issue:`3330`) or read as
           Scapy reads it (:issue:`3331`, :issue:`3382`), a run of zeros
           ahead of it included (:issue:`3383`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            reserved = option.reserved
            lifetime = option.lifetime
            domain_names = option.domain_names
            padding = option.padding
        given = list(domain_names)
        names = b''
        m2i_names = []  # type: list[tuple[int, bytes]]
        for index, name in enumerate(given):
            if isinstance(name, collections.abc.Mapping) and 'data' in name:
                with self._read_fields(name, self._make_opt_dnssl, name=f'[OptNo {type}] name',
                                       model=Data_RawName) as fields:
                    data = fields['data']
                # NOTE: Under scapy, m2i reads on past a run of zeros to the name after it.
                if not isinstance(data, (bytes, bytearray)) \
                        or not (data if config.MIMIC == 'scapy' else data[:1]).strip(b'\x00'):
                    raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} reads as '
                                        'padding')
                if config.MIMIC == 'scapy':
                    end = self._read_dnssl_m2i(bytes(data), 0)[1]
                    if end < len(data):
                        raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} is not one '
                                            'name as Scapy reads it')
                    if end > len(data):
                        if index < len(given) - 1 or padding:
                            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} runs '
                                                'past the option, so must end it')
                        padding = b''
                    # NOTE: read_name is held to the whole field once padded, as a parse sees it; a
                    # parse reads a name after a zero run as m2i does, whatever it holds.
                    if data[0]:
                        m2i_names.append((len(names), bytes(data)))
                    names += bytes(data)
                    continue
                found, cur = self._read_dnssl_labels(bytes(data), 0)
                # A pointer ends the name past its two octets, and a zero or another extended label past one.
                size = 2 if cur < len(data) and data[cur] & 0xC0 == 0xC0 else 1
                if cur + size > len(data):
                    # NOTE: The name reads on past the option, so it ends the list, and padding would
                    # read as its labels.
                    if index < len(given) - 1 or padding:
                        raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} runs '
                                            'past the option, so must end it')
                    padding = b''
                elif cur + size < len(data) or data[cur] & 0xC0 != 0x40 \
                        and all(isinstance(item, bytes) for item in found) \
                        and (data[cur] or len(data) <= NAME_LIMIT):
                    raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} is not one '
                                        f'name holding an extended label or over {NAME_LIMIT} octets')
                names += bytes(data)
                continue
            if isinstance(name, collections.abc.Mapping):
                with self._read_fields(name, self._make_opt_dnssl, name=f'[OptNo {type}] name',
                                       model=Data_CompressedName) as fields:
                    labels, pointer = tuple(fields.get('labels', ())), fields.get('pointer')
            else:
                labels, pointer = text_to_labels(name, alias=self.alias), None
            if not labels and pointer is None:
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: the root reads as padding')
            names += make_name(labels, pointer=pointer, alias=self.alias)
        if padding is None:
            padding = bytes(-(8 + len(names)) % 8)
        elif not isinstance(padding, (bytes, bytearray)) or padding[:1] not in (b'', b'\x00') \
                and (read_name(padding, 0, follow=False, alias=self.alias)[2] is None or config.MIMIC == 'scapy') \
                or config.MIMIC == 'scapy' and any(padding):
            # NOTE: Under scapy, m2i reads a name holding a pointer on, as any other, and one
            # after zeros.
            raise ProtocolError(f'{self.alias}: invalid padding: {padding!r}')
        field = names + bytes(padding)
        for start, data in m2i_names:
            try:
                with CaughtByCaller(ProtocolError):
                    labels, _, _, end = read_name(field, start, follow=False, alias=self.alias)
            except ProtocolError:
                continue
            if field[start:end].isascii():
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid domain_names: {data!r} reads as '
                                    f'{name_to_text(labels)!r}')
        length = self._make_nd_length(8 + len(names) + len(padding), type=type)
        if length < 2:
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid DNSSL option length: {length}')
        return Schema_DNSSLOption(
            type=type,
            length=length,
            reserved=self._make_octets(reserved, size=2, name='reserved'),
            lifetime=self._make_uint(lifetime, bits=32, name='lifetime'),
            names=names + bytes(padding),
        )

    def _make_opt_address_registration(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                       option: 'Optional[Data_AddressRegistrationOption]' = None, /, *,
                                       status: 'Optional[Enum_AROStatus | int]' = 0,
                                       reserved1: 'Optional[int]' = None,
                                       f_flag: 'Optional[bool]' = None,
                                       prefix_length: 'Optional[int]' = None,
                                       opaque: 'int' = 0,
                                       reserved2: 'int' = 0,
                                       c_flag: 'bool' = False,
                                       p_field: 'Enum_PField | int' = 0,
                                       i_field: 'int' = 0,
                                       r_flag: 'bool' = False,
                                       t_flag: 'bool' = False,
                                       tid: 'int' = 0,
                                       lifetime: 'int' = 0,
                                       rovr: 'bytes' = bytes(8),
                                       **kwargs: 'Any') -> 'Schema_AddressRegistrationOption':
        """Make ND Address Registration option.

        Args:
            type: option type.
            option: option data.
            status: Status, as a member of the registry or its value.
            reserved1: Reserved, the two high-order bits of the octet holding
                ``status``, :data:`None` for none. Under
                :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'`` one of
                ``t_flag`` unset takes none, ``status`` taking the whole octet.
            f_flag: F flag, of the octet ``prefix_length`` holds.
            prefix_length: Prefix Length, in bits, written in place of
                ``status`` and ``reserved1`` if not :data:`None`, as an NS of
                P-Field 3 carries it (:rfc:`9926#section-7.2`).
            opaque: Opaque.
            reserved2: Reserved, the high-order bit of the flags.
            c_flag: C flag.
            p_field: P-Field, as a member of the registry or its value.
            i_field: I field.
            r_flag: R flag.
            t_flag: T flag.
            tid: TID.
            lifetime: Registration Lifetime, in units of 60 seconds.
            rovr: ROVR, of whole units of 8 octets.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``rovr`` is not
                of whole units of 8 octets, or under ``wireshark`` one of
                ``t_flag`` unset is given a ``reserved1``.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            status = option.status
            reserved1 = option.reserved1
            f_flag = option.f_flag
            prefix_length = option.prefix_length
            opaque = option.opaque
            reserved2 = option.reserved2
            c_flag = option.c_flag
            p_field = option.p_field
            i_field = option.i_field
            r_flag = option.r_flag
            t_flag = option.t_flag
            tid = option.tid
            lifetime = option.lifetime
            rovr = option.rovr
        if prefix_length is not None:
            bits = self._make_uint(prefix_length, bits=7, name='prefix_length')
            first = {'reserved': int(bool(f_flag)) << 1 | bits >> 6, 'status': bits & 0x3F}
        elif config.MIMIC == 'wireshark' and not t_flag:
            if reserved1 is not None:
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid fields: under wireshark the Status of a '
                                    'T flag unset takes its whole octet')
            whole = int(self._make_index(status or 0, Enum_AROStatus, bits=8, name='status'))
            first = {'reserved': whole >> 6, 'status': whole & 0x3F}  # type: DuplicateAddressStatus
        else:
            first = {'reserved': self._make_uint(reserved1 or 0, bits=2, name='reserved1'),
                     'status': self._make_index(status or 0, Enum_AROStatus, bits=6, name='status')}
        rovr = bytes(rovr)
        if len(rovr) % 8 or len(rovr) > 2032:
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid rovr: {len(rovr)} octet(s), not whole '
                                'units of 8 up to 2032')
        return Schema_AddressRegistrationOption(
            type=type,
            length=1 + len(rovr) // 8,
            status=first,
            opaque=self._make_uint(opaque, bits=8, name='opaque'),
            flags={
                'reserved2': self._make_uint(reserved2, bits=1, name='reserved2'),
                'c_flag': int(bool(c_flag)),
                'p_field': self._make_index(p_field, Enum_PField, bits=2, name='p_field'),
                'i_field': self._make_uint(i_field, bits=2, name='i_field'),
                'r_flag': int(bool(r_flag)),
                't_flag': int(bool(t_flag)),
            },
            tid=self._make_uint(tid, bits=8, name='tid'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            rovr=rovr,
        )

    def _make_opt_sixlowpan_context(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                    option: 'Optional[Data_SixLoWPANContextOption]' = None, /, *,
                                    length: 'Optional[int]' = None,
                                    context_length: 'int' = 0,
                                    reserved1: 'int' = 0,
                                    c_flag: 'bool' = False,
                                    cid: 'int' = 0,
                                    reserved2: 'bytes' = bytes(2),
                                    lifetime: 'int' = 0,
                                    prefix: 'IPv6Address | str | bytes | int' = '::',
                                    **kwargs: 'Any') -> 'Schema_SixLoWPANContextOption':
        """Make ND 6LoWPAN Context option.

        Args:
            type: option type.
            option: option data.
            length: option length, in octets: 8, 16 or 24, carrying 0, 8 or 16
                octets of ``prefix``; 16 for a ``context_length`` up to 64 and
                24 past it (:rfc:`6775#section-4.2`) when not given.
            context_length: Context Length, in bits.
            reserved1: Res, the high-order 3 bits of the octet holding ``cid``.
            c_flag: context compression flag.
            cid: Context Identifier.
            reserved2: Reserved, the 2 octets after ``cid``.
            lifetime: Valid Lifetime, in units of 60 seconds.
            prefix: Context Prefix.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``length`` is not
                8, 16 or 24, or ``prefix`` has bits set past the octets
                ``length`` carries.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            length = option.length
            context_length = option.context_length
            reserved1 = option.reserved1
            c_flag = option.c_flag
            cid = option.cid
            reserved2 = option.reserved2
            lifetime = option.lifetime
            prefix = option.prefix
        context_length = self._make_uint(context_length, bits=8, name='context_length')
        if length is None:
            length = 16 if context_length <= 64 else 24
        if length not in (8, 16, 24):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid length: {length}, not 8, 16 or 24')
        packed = ipaddress.IPv6Address(prefix).packed
        if any(packed[length - 8:]):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid prefix: {ipaddress.IPv6Address(prefix)}, '
                                f'past the {length - 8} octet(s) its length carries')
        return Schema_SixLoWPANContextOption(
            type=type,
            length=length // 8,
            context_length=context_length,
            flags={
                'reserved1': self._make_uint(reserved1, bits=3, name='reserved1'),
                'c_flag': int(bool(c_flag)),
                'cid': self._make_uint(cid, bits=4, name='cid'),
            },
            reserved2=self._make_octets(reserved2, size=2, name='reserved2'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            prefix=packed[:length - 8],
        )

    def _make_opt_authoritative_border_router(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                              option: 'Optional[Data_AuthoritativeBorderRouterOption]' = None, /, *,
                                              version: 'int' = 0,
                                              lifetime: 'int' = 0,
                                              address: 'IPv6Address | str | bytes | int' = '::',
                                              **kwargs: 'Any') -> 'Schema_AuthoritativeBorderRouterOption':
        """Make ND Authoritative Border Router option.

        Args:
            type: option type.
            option: option data.
            version: Version Number, written as Version Low's 16 bits then
                Version High's.
            lifetime: Valid Lifetime, in units of 60 seconds.
            address: 6LBR Address.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``version`` does not fit 32 bits, or ``lifetime``
                16.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            version = option.version
            lifetime = option.lifetime
            address = option.address
        packed = self._make_uint(version, bits=32, name='version').to_bytes(4, 'big')
        return Schema_AuthoritativeBorderRouterOption(
            type=type,
            length=3,
            version_low=int.from_bytes(packed[2:], 'big'),
            version_high=int.from_bytes(packed[:2], 'big'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            address=address,
        )

    def _make_opt_sixlowpan_capability(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                       option: 'Optional[Data_SixLoWPANCapabilityIndicationOption]' = None, /, *,
                                       bits: 'Optional[bytes]' = None,
                                       experimental: 'int' = 0,
                                       x_flag: 'bool' = False,
                                       a_flag: 'bool' = False,
                                       d_flag: 'bool' = False,
                                       l_flag: 'bool' = False,
                                       b_flag: 'bool' = False,
                                       p_flag: 'bool' = False,
                                       e_flag: 'bool' = False,
                                       g_flag: 'bool' = False,
                                       f_flag: 'bool' = False,
                                       **kwargs: 'Any') -> 'Schema_SixLoWPANCapabilityIndicationOption':
        """Make ND 6LoWPAN Capability Indication option.

        Args:
            type: option type.
            option: option data.
            bits: Capability Bits as sent, 6 octets and any multiple of 8 past
                them (:rfc:`7400#section-3.4`), in place of the flags below.
            experimental: flags 0 to 7, reserved for experimental use.
            x_flag: X flag.
            a_flag: A flag.
            d_flag: D flag.
            l_flag: L flag.
            b_flag: B flag.
            p_flag: P flag.
            e_flag: E flag.
            g_flag: G flag.
            f_flag: F flag.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``experimental`` does not fit 8 bits, or ``bits``
                is not 6 octets and a multiple of 8 more.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            bits = option.bits
        if bits is None:
            value = 0
            for number, flag in enumerate((x_flag, a_flag, d_flag, l_flag, b_flag, p_flag, e_flag, g_flag, f_flag),
                                          start=8):
                value |= int(bool(flag)) << 47 - number
            bits = bytes([self._make_uint(experimental, bits=8, name='experimental')]) + value.to_bytes(5, 'big')
        elif len(bits) < 6 or (len(bits) - 6) % 8:
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid bits: {len(bits)} octet(s), not 6 and a '
                                'multiple of 8 more')
        return Schema_SixLoWPANCapabilityIndicationOption(
            type=type,
            length=(len(bits) + 2) // 8,
            bits=bytes(bits),
        )

    def _make_opt_captive_portal(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                 option: 'Optional[Data_CaptivePortalOption]' = None, /, *,
                                 uri: 'bytes' = b'',
                                 padding: 'Optional[bytes]' = None,
                                 **kwargs: 'Any') -> 'Schema_CaptivePortalOption':
        """Make ND Captive-Portal option.

        Args:
            type: option type.
            option: option data.
            uri: URI of the captive portal API endpoint.
            padding: octets past the URI; the NULs that end the option on an
                8-octet boundary (:rfc:`8910#section-2.3`) when not given.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``uri`` is not :obj:`bytes` or holds a NUL,
                ``padding`` starts with an octet other than NUL, or the option is
                no whole number of 8-octet units up to 255.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            uri = option.uri
            padding = option.padding
        if not isinstance(uri, (bytes, bytearray)) or b'\x00' in uri:
            raise ProtocolError(f'{self.alias}: invalid uri: {uri!r}')
        if padding is None:
            padding = bytes(-(2 + len(uri)) % 8)
        elif not isinstance(padding, (bytes, bytearray)) or padding[:1] not in (b'', b'\x00'):
            raise ProtocolError(f'{self.alias}: invalid padding: {padding!r}')
        return Schema_CaptivePortalOption(
            type=type,
            length=self._make_nd_length(2 + len(uri) + len(padding), type=type),
            uri=bytes(uri) + bytes(padding),
        )

    def _make_opt_pref64(self, type: 'Enum_NDOption', option: 'Optional[Data_PREF64Option]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                         scaled_lifetime: 'Optional[int]' = None,
                         lifetime: 'int' = 0,
                         plc: 'Optional[int]' = None,
                         prefix_length: 'int' = 96,
                         prefix: 'IPv6Address | str | bytes | int' = '64:ff9b::',
                         **kwargs: 'Any') -> 'Schema_PREF64Option':
        """Make ND PREF64 option.

        Args:
            type: option type.
            option: option data.
            scaled_lifetime: Scaled Lifetime, in units of 8 seconds, as on the
                wire; encoded from ``lifetime`` when not given.
            lifetime: lifetime, in seconds, a multiple of 8.
            plc: Prefix Length Code, as on the wire; encoded from
                ``prefix_length`` when not given.
            prefix_length: prefix length, in bits: 96, 64, 56, 48, 40 or 32.
            prefix: NAT64 prefix; the Well-Known Prefix (:rfc:`6052#section-2.1`)
                when not given.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``scaled_lifetime`` does not fit 13 bits, or
                ``plc`` 3; if ``lifetime`` is no multiple of 8, or
                ``prefix_length`` has no code; or if ``prefix`` has bits set past
                its 96 carried.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if option is not None:
            scaled_lifetime = option.scaled_lifetime
            plc = option.plc
            prefix = option.prefix
        if scaled_lifetime is None:
            if self._make_uint(lifetime, bits=16, name='lifetime') % 8:
                raise ProtocolError(f'{self.alias}: invalid lifetime: {lifetime!r} is no multiple of 8')
            scaled_lifetime = lifetime // 8
        if plc is None:
            codes = {length: code for code, length in PREF64_PREFIX_LENGTH.items()}
            if isinstance(prefix_length, bool) or prefix_length not in codes:
                raise ProtocolError(f'{self.alias}: invalid prefix_length: {prefix_length!r}')
            plc = codes[prefix_length]
        octets = parse_ip_address(prefix, f'{self.alias}: [OptNo {type}] prefix', 6).packed
        if any(octets[12:]):
            raise ProtocolError(f'{self.alias}: invalid prefix: {prefix!r} has bits past its 96 carried')
        return Schema_PREF64Option(
            type=type,
            length=2,
            lifetime={
                'scaled_lifetime': self._make_uint(scaled_lifetime, bits=13, name='scaled_lifetime'),
                'plc': self._make_uint(plc, bits=3, name='plc'),
            },
            prefix=octets[:12],
        )

    def _make_opt_crypto_id_parameters(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                       option: 'Optional[Data_CryptoIDParametersOption]' = None, /, *,
                                       reserved1: 'int' = 0,
                                       key_length: 'Optional[int]' = None,
                                       crypto_type: 'int' = 0,
                                       modifier: 'int' = 0,
                                       earo_length: 'int' = 0,
                                       public_key: 'bytes' = b'',
                                       padding: 'Optional[bytes]' = None,
                                       **kwargs: 'Any') -> 'Schema_CryptoIDParametersOption':
        """Make ND Crypto-ID Parameters option.

        Args:
            type: option type.
            option: option data.
            reserved1: Reserved1.
            key_length: Public Key Length, in octets; that of ``public_key`` if
                :data:`None`.
            crypto_type: Crypto-Type.
            modifier: Modifier.
            earo_length: EARO Length.
            public_key: Public Key.
            padding: Padding; zeros up to the next 8-octet boundary if
                :data:`None`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``public_key`` or
                ``padding`` is not :obj:`bytes`, or the option they make is no
                whole number of 8-octet units up to 255.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            reserved1 = option.reserved1
            key_length = option.key_length
            crypto_type = option.crypto_type
            modifier = option.modifier
            earo_length = option.earo_length
            public_key = option.public_key
            padding = option.padding
        if padding is None and isinstance(public_key, (bytes, bytearray)):
            padding = bytes(-(7 + len(public_key)) % 8)
        for name, value in (('public_key', public_key), ('padding', padding)):
            if not isinstance(value, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid {name}: {value!r}')
        return Schema_CryptoIDParametersOption(
            type=type,
            length=self._make_nd_length(7 + len(public_key) + len(padding), type=type),
            key_length={
                'reserved': self._make_uint(reserved1, bits=5, name='reserved1'),
                'length': self._make_uint(len(public_key) if key_length is None else key_length, bits=11,
                                          name='key_length'),
            },
            crypto_type=self._make_uint(crypto_type, bits=8, name='crypto_type'),
            modifier=self._make_uint(modifier, bits=8, name='modifier'),
            earo_length=self._make_uint(earo_length, bits=8, name='earo_length'),
            key=bytes(public_key) + bytes(padding),
        )

    def _make_opt_ndp_signature(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin,unused-argument
                                option: 'Optional[Data_NDPSignatureOption]' = None, /, *,
                                reserved1: 'int' = 0,
                                signature_length: 'Optional[int]' = None,
                                reserved2: 'bytes' = bytes(4),
                                signature: 'bytes' = b'',
                                padding: 'Optional[bytes]' = None,
                                **kwargs: 'Any') -> 'Schema_NDPSignatureOption':
        """Make ND NDP Signature option.

        Args:
            type: option type.
            option: option data.
            reserved1: Reserved1.
            signature_length: Signature Length, in octets; that of
                ``signature`` if :data:`None`.
            reserved2: the four octets of Reserved2.
            signature: Digital Signature.
            padding: Padding; zeros up to the next 8-octet boundary if
                :data:`None`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, ``reserved2`` is
                not four octets, ``signature`` or ``padding`` is not
                :obj:`bytes`, or the option they make is no whole number of
                8-octet units up to 255.

        .. versionadded:: 1.13.0

        """
        if option is not None:
            reserved1 = option.reserved1
            signature_length = option.signature_length
            reserved2 = option.reserved2
            signature = option.signature
            padding = option.padding
        if padding is None and isinstance(signature, (bytes, bytearray)):
            padding = bytes(-len(signature) % 8)
        for name, value in (('signature', signature), ('padding', padding)):
            if not isinstance(value, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid {name}: {value!r}')
        return Schema_NDPSignatureOption(
            type=type,
            length=self._make_nd_length(8 + len(signature) + len(padding), type=type),
            signature_length={
                'reserved': self._make_uint(reserved1, bits=5, name='reserved1'),
                'length': self._make_uint(len(signature) if signature_length is None else signature_length,
                                          bits=11, name='signature_length'),
            },
            reserved=self._make_octets(reserved2, size=4, name='reserved2'),
            signature=bytes(signature) + bytes(padding),
        )

    def _make_address_record(self, record: 'Optional[Data_MulticastAddressRecord]' = None, *,  # pylint: disable=unused-argument
                             record_type: 'Enum_RecordType | int' = Enum_RecordType.MODE_IS_INCLUDE,
                             aux_data_len: 'Optional[int]' = None,
                             num_sources: 'Optional[int]' = None,
                             multicast_address: 'IPv6Address | str | bytes | int' = '::',
                             sources: 'Optional[Iterable[IPv6Address | str | bytes | int]]' = None,
                             aux_data: 'Optional[bytes]' = None,
                             **kwargs: 'Any') -> 'Schema_MulticastAddressRecord':
        """Make an MLDv2 multicast address record (:rfc:`9777#section-5.2`).

        Args:
            record: record data, taking precedence over the keyword arguments
                below.
            record_type: record type (:rfc:`9777#section-5.2.13`).
            aux_data_len: auxiliary data length, in 32-bit words, or in octets
                under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, as
                Scapy 2.8.0's ``FieldLenField`` builds it (:issue:`3435`);
                derived from ``aux_data`` when not given.
            num_sources: number of source addresses, the length of ``sources``
                when not given; a count above it is written as given, the octets
                after them holding the sources past those of ``sources``, and
                refused where they run past the message, see
                :meth:`_make_data_type_mldv2_report`.
            multicast_address: multicast address the record pertains to.
            sources: source addresses.
            aux_data: auxiliary data; :rfc:`9777#section-5.2.11` has an MLDv2
                sender leave it empty. When not given, zeros for the words
                ``aux_data_len`` counts, but none under ``'scapy'``, which
                builds the ``aux_data`` given whatever ``aux_data_len`` counts.
                A construction fills it out with zeros to those words, where a
                rebuild writes the octets read, but under ``'scapy'`` and for a
                record whose sources are fewer than counted, and refuses octets
                past them, but under ``'scapy'`` (:issue:`3444`).
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed record schema.

        Raises:
            ProtocolError: If ``record_type`` is a name, a :obj:`bool`, or a
                member or code outside 0 to 255; if ``aux_data_len`` or
                ``num_sources`` does not fit its width, or ``num_sources`` is
                below the length of ``sources``; or if ``aux_data_len`` is not
                given and ``aux_data`` is no whole number of 32-bit words, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'``; or if, on
                a construction, ``aux_data`` holds octets past the words
                ``aux_data_len`` counts (:rfc:`9777#section-5.2.7`), unless it is
                ``'scapy'`` (:issue:`3444`).

        .. versionchanged:: 1.10.0

           Under ``'scapy'``, ``aux_data_len`` counts octets (:issue:`3435`).
           Its data model holds the zeros a construction fills ``aux_data`` out
           with, and a construction refuses octets past them, where it wrote
           those the Aux Data Len counts (:issue:`3444`).

        .. versionchanged:: 1.13.0

           An ``aux_data_len`` absent from ``record`` is computed, as for a fresh record
           (:issue:`4084`).

        """
        if record is not None:
            record_type = record.record_type
            aux_data_len = record.get('aux_data_len')
            num_sources = record.num_sources
            multicast_address = record.multicast_address
            sources = record.sources
            aux_data = record.aux_data

        source_list = [] if sources is None else list(sources)
        if num_sources is None:
            num_sources = len(source_list)
        elif self._make_uint(num_sources, bits=16, name='num_sources') < len(source_list):
            raise ProtocolError(f'{self.alias}: invalid num_sources: {num_sources!r} '
                                f'for {len(source_list)} source(s)')
        if aux_data_len is None:
            aux_data = b'' if aux_data is None else aux_data
            if len(aux_data) % 4 and config.MIMIC != 'scapy':
                raise ProtocolError(f'{self.alias}: invalid aux_data: {len(aux_data)} octets '
                                    'are no whole number of 32-bit words')
            # NOTE: Scapy 2.8.0 counts the Aux Data Len in octets (#3435).
            aux_data_len = len(aux_data) if config.MIMIC == 'scapy' else len(aux_data) // 4
        # NOTE: Checked in the order the record's fields are built in.
        record_type = self._make_index(record_type, Enum_RecordType, bits=8, name='record type')
        aux_data_len = self._make_uint(aux_data_len, bits=8, name='aux_data_len')
        if aux_data is None:
            # NOTE: A record whose sources are fewer than counted packs the Auxiliary Data given and no
            # zeros past it, but under Scapy (#3433), so the zeros not given are given here.
            aux_data = bytes(4 * aux_data_len) if num_sources > len(source_list) and config.MIMIC != 'scapy' else b''
        fresh = config.MIMIC != 'scapy' and constructing.get() != 'data'
        # NOTE: Octets past the words the Aux Data Len counts would build bytes its data model does not read.
        if fresh and len(aux_data) > 4 * aux_data_len:
            raise ProtocolError(f'{self.alias}: invalid aux_data: {len(aux_data)} octets for {aux_data_len!r} word(s)')
        # NOTE: Auxiliary Data a message ended inside rebuilds as read, so a construction alone fills it out
        # with zeros to its Aux Data Len, and its data model holds them, as IGMPv3's does (#3444).
        if fresh and num_sources <= len(source_list):
            aux_data = aux_data.ljust(4 * aux_data_len, b'\x00')
        return Schema_MulticastAddressRecord(
            record_type=record_type,
            aux_data_len=aux_data_len,
            num_sources=num_sources,
            multicast_address=multicast_address,
            sources=source_list,
            aux_data=aux_data,
        )

    def _make_ilnp_locator(self, entry: 'Optional[Data_ILNPLocator]' = None, *,  # pylint: disable=unused-argument
                           locator: 'int' = 0, preference: 'int' = 0, lifetime: 'int' = 0,
                           **kwargs: 'Any') -> 'bytes':
        """Make a locator of an ILNPv6 Locator Update (:rfc:`6743#section-2`).

        Args:
            entry: locator data, taking precedence over the keyword arguments
                below.
            locator: the 64-bit Locator.
            preference: its preference, as an L64 record's
                (:rfc:`6742#section-2.3.1.1`).
            lifetime: seconds it may be taken as valid.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed locator.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if entry is not None:
            locator, preference, lifetime = entry.locator, entry.preference, entry.lifetime
        return (self._make_pack(self._make_uint(locator, bits=64, name='locator'), size=8)
                + self._make_pack(self._make_uint(preference, bits=16, name='preference'), size=2)
                + self._make_pack(self._make_uint(lifetime, bits=16, name='lifetime'), size=2))

    def _make_mpl_seed(self, seed: 'Optional[Data_MPLSeedInfo]' = None, *,  # pylint: disable=unused-argument
                       min_seqno: 'int' = 0, seed_type: 'Optional[Enum_SeedID | int]' = None,
                       seed_id: 'Optional[int]' = None, buffered: 'bytes' = b'',
                       **kwargs: 'Any') -> 'bytes':
        """Make an MPL Seed Info (:rfc:`7731#section-6.3`).

        Args:
            seed: entry data, taking precedence over the keyword arguments
                below.
            min_seqno: lower-bound sequence number of the MPL Seed.
            seed_type: seed-id type (``S`` field); inferred from ``seed_id``
                if not given, the shortest that holds it.
            seed_id: MPL Seed ID, ignored when the seed-id type is
                :attr:`~pcapkit.const.ipv6.seed_id.SeedID.IPV6_SOURCE_ADDRESS`,
                as the seed is then the IPv6 source address.
            buffered: the buffered-mpl-messages bit vector.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed entry.

        Raises:
            ProtocolError: If ``seed_type`` is a name, a :obj:`bool`, or a
                member or code that does not fit in two bits; if ``seed_id`` is
                missing or does not fit the seed-id type; if ``buffered`` holds
                more than 63 octets; or if ``min_seqno`` does not fit its
                field.

        .. versionadded:: 1.13.0

        """
        if seed is not None:
            min_seqno, seed_type, seed_id, buffered = seed.min_seqno, seed.seed_type, seed.seed_id, seed.buffered
        if seed_type is not None:
            kind = self._make_index(seed_type, Enum_SeedID, bits=2, name='seed-id type')  # type: Enum_SeedID | int
        elif seed_id is None:
            kind = Enum_SeedID.IPV6_SOURCE_ADDRESS
        elif self._make_uint(seed_id, bits=128, name='seed-id') < 1 << 16:
            kind = Enum_SeedID.SEEDID_16_BIT_UNSIGNED_INTEGER
        elif seed_id < 1 << 64:
            kind = Enum_SeedID.SEEDID_64_BIT_UNSIGNED_INTEGER
        else:
            kind = Enum_SeedID.SEEDID_128_BIT_UNSIGNED_INTEGER
        size = MPL_SEED_ID_LENGTH[kind]
        if size and seed_id is None:
            raise ProtocolError(f'{self.alias}: missing MPL seed-id for seed-id type {kind}')
        if len(buffered) > 63:
            raise ProtocolError(f'{self.alias}: invalid buffered-mpl-messages: {len(buffered)} octets, past the '
                                '63 bm-len holds')
        return (self._make_pack(self._make_uint(min_seqno, bits=8, name='min-seqno'))
                + self._make_pack(len(buffered) << 2 | kind)
                + (self._make_pack(self._make_uint(seed_id, bits=8 * size, name='seed-id'), size=size) if size else b'')
                + bytes(buffered))

    def _make_prefix_control_operation(self, operation: 'Optional[Data_PrefixControlOperation]' = None, *,  # pylint: disable=unused-argument
                                       opcode: 'int' = 1, oplength: 'Optional[int]' = None, ordinal: 'int' = 0,
                                       match_len: 'int' = 0, min_len: 'int' = 0, max_len: 'int' = 0,
                                       reserved: 'bytes' = b'\x00\x00',
                                       match_prefix: 'IPv6Address | str | bytes | int' = '::',
                                       use_prefixes: 'Optional[Iterable[dict[str, Any] | Data_UsePrefixPart]]' = None,
                                       data: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'bytes':
        """Make a Prefix Control Operation of a Router Renumbering message (:rfc:`2894#section-3.2.1`).

        Args:
            operation: operation data, taking precedence over the keyword
                arguments below.
            opcode: OpCode, 1 for ADD, 2 for CHANGE and 3 for SET-GLOBAL.
            oplength: OpLength, in units of 8 octets; counted from
                ``use_prefixes`` and ``data`` when not given.
            ordinal: Ordinal.
            match_len: MatchLen.
            min_len: MinLen.
            max_len: MaxLen.
            reserved: the two reserved octets.
            match_prefix: MatchPrefix.
            use_prefixes: Use-Prefix Parts, each a
                :class:`~pcapkit.protocols.internet.icmpv6.data.UsePrefixPart`
                or a :obj:`dict` of the keyword arguments
                :meth:`_make_use_prefix_part` takes.
            data: octets OpLength counts past the Use-Prefix Parts.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed operation.

        Raises:
            ProtocolError: If ``oplength`` does not count the operation's
                octets, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``, which does not delimit by it; if ``reserved``
                is not two octets or a value does not fit its field; or if a
                Use-Prefix Part is refused, see :meth:`_make_use_prefix_part`.
            FieldValueError: If ``match_prefix`` is not an IPv6 address.
            UnexpectedKeyword: If a Use-Prefix Part given as a :obj:`dict`
                holds a key that :meth:`_make_use_prefix_part` does not take.

        .. versionadded:: 1.13.0

        """
        if operation is not None:
            opcode, oplength, ordinal = operation.opcode, operation.get('oplength'), operation.ordinal
            match_len, min_len, max_len = operation.match_len, operation.min_len, operation.max_len
            reserved, match_prefix = operation.reserved, operation.match_prefix
            use_prefixes, data = operation.use_prefixes, operation.data
        octets = []  # type: list[bytes]
        for index, part in enumerate(() if use_prefixes is None else use_prefixes):
            if isinstance(part, dict):
                self._check_builder(self._make_use_prefix_part, part, name=f'[Use-Prefix {index}]', positional=0)
                octets.append(self._make_use_prefix_part(**part))
            else:
                octets.append(self._make_use_prefix_part(part))
        size = 24 + 32 * len(octets) + len(data)
        oplength = self._make_uint(size // 8 if oplength is None else oplength, bits=8, name='OpLength')
        # NOTE: OpLength delimits the operation (RFC 2894 section 3.2.1.1), but dissect_rrenum reads Use-Prefix Parts
        # to the message's end whatever it is (dissectors/packet-icmpv6.c).
        if oplength * 8 != size and config.MIMIC != 'wireshark':
            raise ProtocolError(f'{self.alias}: invalid OpLength: {oplength!r} for {size} octet(s)')
        return (bytes([self._make_uint(opcode, bits=8, name='OpCode'), oplength,
                       self._make_uint(ordinal, bits=8, name='Ordinal'),
                       self._make_uint(match_len, bits=8, name='MatchLen'),
                       self._make_uint(min_len, bits=8, name='MinLen'),
                       self._make_uint(max_len, bits=8, name='MaxLen')])
                + self._make_octets(reserved, size=2, name='reserved octets')
                + parse_ip_address(match_prefix, f'{self.alias}: MatchPrefix', 6).packed
                + b''.join(octets) + bytes(data))

    def _make_use_prefix_part(self, part: 'Optional[Data_UsePrefixPart]' = None, *,  # pylint: disable=unused-argument
                              use_len: 'int' = 0, keep_len: 'int' = 0, flag_mask: 'int' = 0, ra_flags: 'int' = 0,
                              valid_lifetime: 'int' = 0, preferred_lifetime: 'int' = 0, v_flag: 'bool' = False,
                              p_flag: 'bool' = False, reserved: 'int' = 0,
                              use_prefix: 'IPv6Address | str | bytes | int' = '::',
                              **kwargs: 'Any') -> 'bytes':
        """Make a Use-Prefix Part of a Prefix Control Operation (:rfc:`2894#section-3.2.1.2`).

        Args:
            part: part data, taking precedence over the keyword arguments
                below.
            use_len: UseLen.
            keep_len: KeepLen.
            flag_mask: FlagMask.
            ra_flags: RAFlags.
            valid_lifetime: Valid Lifetime, in seconds.
            preferred_lifetime: Preferred Lifetime, in seconds.
            v_flag: V flag, the valid lifetime decremented in real time.
            p_flag: P flag, the preferred lifetime decremented in real time.
            reserved: the 30 reserved bits after the flags.
            use_prefix: UsePrefix.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed part.

        Raises:
            ProtocolError: If a value does not fit its field.
            FieldValueError: If ``use_prefix`` is not an IPv6 address.

        .. versionadded:: 1.13.0

        """
        if part is not None:
            use_len, keep_len, flag_mask, ra_flags = part.use_len, part.keep_len, part.flag_mask, part.ra_flags
            valid_lifetime, preferred_lifetime = part.valid_lifetime, part.preferred_lifetime
            v_flag, p_flag, reserved, use_prefix = part.v_flag, part.p_flag, part.reserved, part.use_prefix
        flags = (self._make_uint(v_flag, bits=1, name='V flag') << 31
                 | self._make_uint(p_flag, bits=1, name='P flag') << 30
                 | self._make_uint(reserved, bits=30, name='reserved bits'))
        return (bytes([self._make_uint(use_len, bits=8, name='UseLen'),
                       self._make_uint(keep_len, bits=8, name='KeepLen'),
                       self._make_uint(flag_mask, bits=8, name='FlagMask'),
                       self._make_uint(ra_flags, bits=8, name='RAFlags')])
                + self._make_pack(self._make_uint(valid_lifetime, bits=32, name='Valid Lifetime'), size=4)
                + self._make_pack(self._make_uint(preferred_lifetime, bits=32, name='Preferred Lifetime'), size=4)
                + self._make_pack(flags, size=4)
                + parse_ip_address(use_prefix, f'{self.alias}: UsePrefix', 6).packed)

    def _make_match_report(self, report: 'Optional[Data_MatchReport]' = None, *,  # pylint: disable=unused-argument
                           reserved: 'int' = 0, b_flag: 'bool' = False, f_flag: 'bool' = False, ordinal: 'int' = 0,
                           matched_len: 'int' = 0, interface_index: 'int' = 0,
                           matched_prefix: 'IPv6Address | str | bytes | int' = '::',
                           **kwargs: 'Any') -> 'bytes':
        """Make a Match Report of a Router Renumbering Result message (:rfc:`2894#section-3.3`).

        Args:
            report: report data, taking precedence over the keyword arguments
                below.
            reserved: the 14 reserved bits ahead of the flags.
            b_flag: B flag, a field of the operation out of bounds.
            f_flag: F flag, a Use-Prefix Part of the operation not honored.
            ordinal: Ordinal, copied from the operation.
            matched_len: MatchedLen.
            interface_index: InterfaceIndex.
            matched_prefix: MatchedPrefix.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed report.

        Raises:
            ProtocolError: If a value does not fit its field.
            FieldValueError: If ``matched_prefix`` is not an IPv6 address.

        .. versionadded:: 1.13.0

        """
        if report is not None:
            reserved, b_flag, f_flag, ordinal = report.reserved, report.b_flag, report.f_flag, report.ordinal
            matched_len, interface_index, matched_prefix = (report.matched_len, report.interface_index,
                                                            report.matched_prefix)
        flags = (self._make_uint(reserved, bits=14, name='reserved bits') << 2
                 | self._make_uint(b_flag, bits=1, name='B flag') << 1
                 | self._make_uint(f_flag, bits=1, name='F flag'))
        return (self._make_pack(flags, size=2)
                + bytes([self._make_uint(ordinal, bits=8, name='Ordinal'),
                         self._make_uint(matched_len, bits=8, name='MatchedLen')])
                + self._make_pack(self._make_uint(interface_index, bits=32, name='InterfaceIndex'), size=4)
                + parse_ip_address(matched_prefix, f'{self.alias}: MatchedPrefix', 6).packed)

    def _read_nd_options(self, options_schema: 'list[Schema_NDOption]') -> 'NDOptions':
        """Read Neighbor Discovery options.

        Structure of ND option [:rfc:`4861#section-4.6`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |              ...              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                              ...                              ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Each option is read by the method :attr:`__option__` names for its
        type, :meth:`_read_opt_none` where it names none, where the capture
        cut the option before its Length, or where the option list read it as
        unknown, as under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``
        an RSA Signature or Proxy Signature option short of its fields
        (:issue:`3545`). A payload rebuilt from its data
        holds a cut option as :meth:`_make_opt_none` wrote it back, with a
        Length of zero and no record of the cut, and reads it the same way
        (:issue:`3496`). An option the end of the message cuts past the whole
        addresses of an RDNSS or Address List option of an even Length, under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``, is read as such a
        cut (:issue:`3498`); so is an RDNSS or Address List option whose
        Length runs past the message, and an option its end cuts past that
        list's whole addresses (:issue:`3499`).

        Args:
            options_schema: parsed option schemas

        Returns:
            Parsed options, by type, in the order read.

        Raises:
            ProtocolError: If the capture or the end of the message cut an
                option short and its parser refuses the zeros it lacks, or its
                maker does not write the octets captured back.

        .. versionchanged:: 1.10.0

           An option whose Length disagrees with its fields, which the option
           list warns of, is read from its fields rather than refused, and its
           data keeps the octets that Length declares for the rebuild to write,
           through :func:`~pcapkit.corekit.schema.declared_length.keep_declared`
           (:issue:`3258`).

        """
        options = OrderedMultiDict()  # type: NDOptions
        for schema in options_schema:
            code = schema.type
            name = self._lookup_registry(self.__option__, code)
            # NOTE: An option the list read as unknown, as ``scapy`` does an RSA or Proxy Signature one short of its
            # fields (#3545), reads undecoded.
            if isinstance(name, str) and isinstance(schema, Schema_UnknownOption):
                name = 'none'
            if isinstance(name, str):
                meth = cast('OptionParser', getattr(self, f'_read_opt_{name}', self._read_opt_none))
                maker = cast('OptionConstructor', getattr(self, f'_make_opt_{name}', self._make_opt_none))
            else:
                meth, maker = name

            # NOTE: A cut-short option reads its missing octets as zeros; it stands if its parser
            # takes them and its maker writes the captured ones back, as MH's does (#2694).
            record = cut_at(schema)
            declared = declared_octets(schema, nd_option_octets)
            # NOTE: A rebuild reads the header it made, where ``_make_opt_none`` wrote a cut option back
            # with a Length of 0 and no record of the cut (#3496).
            if (record is not None and record[0] == 'length'
                    or isinstance(schema, Schema_UnknownOption) and not schema.length):
                data = Data_UnknownOption(type=code, length=0, data=b'')  # type: Data_NDOption
            elif record is not None and declared is None:
                try:
                    with CaughtByCaller(BaseError):
                        data = meth(schema, options=options)
                        made = maker(code, data).pack()[:len(schema)]
                except BaseError as error:
                    raise ProtocolError(f'{self.alias}: [OptNo {code}] option cut short: {error}') from error
                if made != bytes(schema):
                    raise ProtocolError(f'{self.alias}: [OptNo {code}] option cut short does not '
                                        'rebuild as captured')
            else:
                data = meth(schema, options=options)
            options.add(code, keep_declared(data, declared))
        return options

    def _make_nd_options(self, options: 'Optional[NDOptionsLike]') -> 'list[Schema_NDOption | bytes]':
        """Make Neighbor Discovery options.

        Args:
            options: options, as parsed data, keyed by type; or a list of
                ``(type, kwargs)`` pairs, option schemas, or raw octets of
                whole options. A type is an
                :class:`~pcapkit.const.icmpv6.nd_option.NDOption` member or an
                :obj:`int`. Parsed data of an option the capture cut before
                its Length is written by :meth:`_make_opt_none`, whatever its
                type, and so, under :data:`~pcapkit.utilities.config.MIMIC`
                ``'scapy'``, is that of an RSA Signature or Proxy Signature
                option short of its fields, read as unknown (:issue:`3545`).

        Returns:
            Option schema list.

        Raises:
            ProtocolError: If an option's type is a name, a :obj:`bool` or a
                code that does not fit one octet, or its maker refuses it; or,
                on a construction, if an option's ``__declared__`` octets read
                as other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            UnexpectedKeyword: If a keyword given for an option is none its
                builder declares (:issue:`3572`).
            TypeError: If ``options`` is not :obj:`None`, a :obj:`list` or a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

           Parsed data of an undecoded option without ``length`` is made by
           :meth:`_make_opt_none` from its ``data``, whatever its type, rather
           than raising :exc:`AttributeError` (:issue:`4078`).

           Refuses ``options`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        if options is None:
            return []

        self._check_collection(options, name='options', also='None')
        if isinstance(options, list):
            options_list = []  # type: list[Schema_NDOption | bytes]
            for item in options:
                if isinstance(item, (bytes, Schema)):
                    options_list.append(item)
                    continue
                kind, args = cast('tuple[Enum_NDOption | int, dict[str, Any]]', item)
                code = self._make_index(kind, Enum_NDOption, bits=8, name='option type')
                maker = self._nd_option_maker(code)
                self._check_builder(maker, args, name=f'[OptNo {code}]')
                options_list.append(maker(code, **args))
            return options_list

        options_list = []
        for key, option in options.items(multi=True):
            code = self._make_index(key, Enum_NDOption, bits=8, name='option type')
            # NOTE: Only an option the capture cut before its Length reads 0, and undecoded, whatever its type; one
            # without its length holds none of its type's fields, so it is made from its data too (#4078).
            cut = isinstance(option, Data_UnknownOption) and not getattr(option, 'length', 0)
            # NOTE: Under ``scapy``, so is an RSA or Proxy Signature one short of its fields, read as unknown (#3545).
            cut = cut or (isinstance(option, Data_UnknownOption) and config.MIMIC == 'scapy' and option.length < 20
                          and code in (Enum_NDOption.RSA_Signature_option, Enum_NDOption.Proxy_Signature))
            maker = cast('OptionConstructor', self._make_opt_none) if cut else self._nd_option_maker(code)
            self._check_builder(maker, option, name=f'[OptNo {code}]', whole=True)
            option = self._fill_item(maker, option)

            # NOTE: One whose Length disagreed with its fields is the octets that Length declared (#3258),
            # which a construction reads again (#3519).
            declared = check_declared(option, f'{self.alias}: [OptNo {code}]', self._reread_nd_option,
                                      lambda read, code=code: self._nd_option_maker(code)(code, read).pack())
            if declared is not None:
                options_list.append(declared)
                continue
            options_list.append(maker(code, option))
        return options_list

    def _reread_nd_option(self, octets: 'bytes') -> 'Optional[Data_NDOption]':
        """Read the octets of one option as a Router Solicitation holding them alone reads them.

        Args:
            octets: Octets of the option.

        Returns:
            The first option they read as, or :data:`None` where they
            read as none.

        .. versionadded:: 1.10.0

        """
        # NOTE: Written out: a Router Solicitation, its options after four reserved octets (RFC 4861 Section 4.1).
        message = type(self)(bytes([Enum_Type.Router_Solicitation]) + bytes(7) + octets)
        options = cast('Data_RouterSolicitation', message.info).options
        return next((option for _, option in options.items(multi=True)), None)

    def _nd_option_maker(self, code: 'Enum_NDOption') -> 'OptionConstructor':
        """The maker :attr:`__option__` names for an option type.

        Args:
            code: option type

        Returns:
            The ``_make_opt_*`` method, :meth:`_make_opt_none` where none is
            named, or the constructor of a registered pair.

        """
        name = self._lookup_registry(self.__option__, code)
        if isinstance(name, str):
            return cast('OptionConstructor', getattr(self, f'_make_opt_{name}', self._make_opt_none))
        return name[1]

    def _make_nd_length(self, octets: 'int', *, type: 'Enum_NDOption') -> 'int':  # pylint: disable=redefined-builtin
        """The Length of an option of ``octets`` octets.

        Args:
            octets: the option's size, type and length included
            type: option type, for the error message

        Returns:
            ``octets`` in units of 8 octets (:rfc:`4861#section-4.6`).

        Raises:
            ProtocolError: If ``octets`` is no whole number of 8-octet units,
                or more than 255 of them.

        """
        if octets % 8 or octets > 255 * 8:
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid option size: {octets} octets '
                                'is no whole number of 8-octet units up to 255')
        return octets // 8

    def _check_nd_code(self, header: 'Schema_ICMPv6') -> 'None':
        """Check that a Neighbor Discovery message's Code is zero.

        A receiver discards a Router Solicitation, Router Advertisement,
        Neighbor Solicitation, Neighbor Advertisement or Redirect
        (:rfc:`4861#section-6.1.1`, :rfc:`4861#section-6.1.2`,
        :rfc:`4861#section-7.1.1`, :rfc:`4861#section-7.1.2`,
        :rfc:`4861#section-8.1`), or an Inverse Neighbor Discovery message
        (:rfc:`3122#section-4.3.1`, :rfc:`3122#section-4.3.2`), whose Code is
        not 0.

        Args:
            header: parsed ICMPv6 header schema

        Raises:
            ProtocolError: On a construction, if the Code is not zero, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``, which read it silently.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Code is not zero,
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'`` or ``'scapy'``.

        .. versionadded:: 1.10.0

        """
        if header.code:
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0',
                   verdict=engine_verdict(_MIMIC_RULES.nd_code))

    def _read_dnssl_name(self, schema: 'Schema_DNSSLOption', pos: 'int', *,
                         options: 'NDOptions') -> 'tuple[str | Data_CompressedName | Data_RawName, int]':
        """Read a DNS Search List name as Wireshark reads it.

        :meth:`_read_opt_dnssl` calls this under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``. Wireshark's
        ``get_dns_name`` reads the name from its first octet on, into the rest
        of the ICMPv6 message, the options after this one included, and counts
        each pointer from that octet, an offset no RFC defines.
        ``expand_dns_name`` takes the pointers as looping at one whose target
        lies 4 octets past its own first octet, or at the 256th. It names the
        name too long once its text fills ``MAX_DNAME_LEN`` octets: a name of
        plain labels past the 255 octets of :rfc:`1035#section-2.3.4`. It
        ends a name whose own labels hold another extended label past that
        label's first octet, as ``<Unknown extended label>``
        (:issue:`3330`). ``get_dns_name`` refuses a name longer than a pointer
        alone whose text holds no plain label, as its ``name_len`` counts no
        bitstring label, and a name of one octet but the root label
        (:file:`epan/dissectors/packet-dns.c`).

        Args:
            schema: parsed option schema
            pos: offset of the name in the option's names
            options: options parsed so far, which key the option list's
                octets, serialized once per read of the list

        Returns:
            The name, and the offset just past it in the option's names, past
            their end where it runs past the option. The name is in
            presentation form (:rfc:`1035#section-5.1`) where its own labels
            are plain labels ending at the root label in the option, and it is
            not too long; a
            :class:`~pcapkit.protocols.internet.icmpv6.data.CompressedName`
            where they end at a pointer there; and a
            :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` otherwise
            (:issue:`3327`).
            Either one's ``name`` writes a bitstring label as
            :meth:`_read_dnssl_labels` does. It is the root where the name is
            a pointer alone and the text it leads to is empty or opens with a
            zero octet, which ``get_dns_name`` names ``<Root>``; :obj:`None`
            where the pointers loop, the name is too long or its own labels
            hold another extended label.

        Raises:
            ProtocolError: If the name runs past the ICMPv6 message, which
                Wireshark refuses as malformed, holds a label type
                :meth:`_read_dnssl_labels` refuses, opens with another extended
                label or holds one at a pointer's target, or holds no plain
                label and is no pointer alone.

        .. versionadded:: 1.10.0

        """
        listed = cast('list[Schema_NDOption]', getattr(self.__header__.data, 'options', []))
        cache = getattr(self, '_dnssl_octets', None)
        if cache is None or cache[0] is not options or cache[1] is not listed:
            # NOTE: The list is serialized once per read, each name indexing into it, so that
            # names holding pointers in many options cost linear time (#3304).
            octets, starts = bytearray(), {}  # type: bytearray, dict[int, int]
            for entry in listed:
                starts[id(entry)] = len(octets)
                octets += bytes(entry)
            cache = self._dnssl_octets = (options, listed, bytes(octets), starts)  # pylint: disable=attribute-defined-outside-init
        # The names follow the option's 8 octets of fields: they and the options after it run from ``base`` on,
        # those of a cut option from the octets the data holds of it (#3524).
        if id(schema) in cache[3]:
            data, base = cache[2], cache[3][id(schema)] + 8
        else:
            data, base = schema.names, 0

        start = cur = base + pos
        found = []  # type: list[bytes | str]
        end, first = None, None  # type: Optional[int], Optional[int]
        own, pointers, looped = 0, 0, False
        while True:
            more, cur = self._read_dnssl_labels(data, cur)
            found.extend(more)
            if cur >= len(data):
                raise ProtocolError(f'{self.alias}: invalid format: domain name runs past the end of the buffer')
            if not data[cur]:
                break
            if data[cur] & 0xC0 == 0x40:
                # Another extended label: expand_dns_name names the name <Unknown extended label>
                # and ends it past the label's first octet, where the next name starts (#3330).
                # get_dns_name refuses that octet alone, shorter than MIN_DNAME_LEN. At a target,
                # the next name would start past the target's first octet, an offset no list of
                # names rebuilds.
                if end is not None or cur == start:
                    raise ProtocolError(f'{self.alias}: invalid format: unsupported label type 0b01')
                return Data_RawName(name=None, data=schema.names[pos:cur + 1 - base]), cur + 1 - base
            if cur + 1 >= len(data):
                raise ProtocolError(f'{self.alias}: invalid format: compression pointer runs past the end of '
                                    'the buffer')
            pointer, pointers = ((data[cur] & 0x3F) << 8) | data[cur + 1], pointers + 1
            if end is None:
                end, first, own = cur + 2, pointer, len(found)
            if start + pointer == cur + 4 or pointers > _WIRESHARK_MAX_DNAME_LEN:
                looped = True
                break
            cur = start + pointer
        if end is None:
            end, own = cur + 1, len(found)
        labels = found[:own]
        plain = end - base <= len(schema.names) and all(isinstance(item, bytes) for item in labels)
        # NOTE: expand_dns_name counts a plain label with the dot before it, or the NUL it
        # reserves for the first, and a bitstring label bare.
        too_long = sum(len(item) + 1 if isinstance(item, bytes) else len(item)
                       for item in found) >= _WIRESHARK_MAX_DNAME_LEN
        if plain and first is None and not too_long:
            return name_to_text(cast('list[bytes]', labels)), end - base

        if looped or too_long:
            name = None  # type: Optional[str]
        elif end - start <= 2 and (not found or found[0][:1] == b'\x00'):
            name = '.'
        elif end - start > 2 and not any(isinstance(item, bytes) for item in found):
            raise ProtocolError(f'{self.alias}: invalid format: domain name holds no plain label')
        else:
            name = '.'.join(item if isinstance(item, str) else name_to_text((item,))[:-1] for item in found) + '.'
        if plain and first is not None:
            return Data_CompressedName(name=name, labels=tuple(cast('list[bytes]', labels)), pointer=first), end - base
        return Data_RawName(name=name, data=schema.names[pos:end - base]), end - base

    def _read_dnssl_labels(self, data: 'bytes', cur: 'int') -> 'tuple[list[bytes | str], int]':
        """Read the labels at ``cur`` in ``data``, up to the octet ending them, as Wireshark reads them.

        ``expand_dns_name`` reads a ``0x41`` bitstring label
        (:rfc:`2673#section-3.1`) as a count octet, then ``(count - 1) / 8 + 1``
        octets, one for a count of zero by C's division, and knows no length
        for another extended label (:rfc:`6891#section-5`)
        (:file:`epan/dissectors/packet-dns.c`).

        Args:
            data: octets the labels are read from
            cur: offset of the first label

        Returns:
            The labels, a plain label as its octets and a bitstring label as
            Wireshark writes it: ``\\[x``, its octets in hex, ``/``, its count
            and ``]`` (:rfc:`2673#section-3.2`). Then the offset of the zero
            octet, pointer or other extended label after them, or, where they
            run past the end of ``data``, an offset at or past that end, the
            last label cut there.

        Raises:
            ProtocolError: If a label type is ``0b10``, which Wireshark
                refuses as malformed.

        .. versionadded:: 1.10.0

        """
        found = []  # type: list[bytes | str]
        while cur < len(data):
            octet = data[cur]
            if not octet or octet & 0x40 and octet != 0x41:
                break
            if octet == 0x41:
                bits = data[cur + 1] if cur + 1 < len(data) else 0
                size = 1 + ((bits + 7) // 8 or 1)
                found.append(f'\\[x{data[cur + 2:cur + 1 + size].hex()}/{bits}]')
            elif octet & 0xC0:
                raise ProtocolError(f'{self.alias}: invalid format: unsupported label type {octet >> 6:#04b}')
            else:
                size = octet
                found.append(data[cur + 1:cur + 1 + size])
            cur += 1 + size
        return found, cur

    def _read_dnssl_m2i(self, field: 'bytes', pos: 'int') -> 'tuple[Data_RawName, int]':
        """Read a DNS Search List name as Scapy reads it.

        :meth:`_read_opt_dnssl` calls this under
        :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` for a name whose
        own labels :func:`~pcapkit.corekit.schema.domain_name.read_name`
        refuses (:issue:`3331`), for one it reads as plain labels holding
        an octet over ``0x7F`` or ending at a pointer (:issue:`3382`), and for
        one after a run of zero octets, which ``DomainNameListField.m2i``
        skips one at a time, each starting no name (:issue:`3383`). ``m2i``
        decodes the option's names as UTF-8, an octet that is not as a
        backslash escape of four characters, and reads each label as the code
        point of its first character, then that many characters, cut at the
        names' end, up to a zero character (:file:`scapy/layers/inet6.py`,
        :file:`scapy/compat.py`).

        Args:
            field: the option's names
            pos: offset of the name in ``field``, the first octet or the one
                after a zero octet; or of the first of a run of zero octets
                ahead of it, with a nonzero octet after them

        Returns:
            The name, as a
            :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of its
            octets from ``pos``, any zero run ahead of it included, whose
            ``name`` is the labels Scapy reads, each as UTF-8, in presentation
            form (:rfc:`1035#section-5.1`). Then the offset just past the zero
            octet ending it, or, where its labels run past the end of
            ``field``, an offset past that end.

        .. versionadded:: 1.10.0

        """
        text = field[pos:].decode('utf-8', 'backslashreplace')
        labels, cur = [], len(text) - len(text.lstrip('\x00'))  # type: list[str], int
        while cur < len(text) and text[cur] != '\x00':
            size = ord(text[cur])
            labels.append(text[cur + 1:cur + 1 + size])
            cur += 1 + size
        if cur < len(text):
            # A zero character decodes from a zero octet alone, so the zero ending the name is
            # the one after those its labels hold.
            end = pos
            for _ in range(text.count('\x00', 0, cur) + 1):
                end = field.index(0, end) + 1
        else:
            end = len(field) + 1
        name = name_to_text([item.encode('utf-8') for item in labels])
        return Data_RawName(name=name, data=field[pos:end]), end

    def _aro_eui64_short(self, schema: 'Schema_AddressRegistrationOption') -> 'bool':
        """Whether the message ends fewer than 8 octets past an ARO of Length 1.

        tshark 5.0.1 reads such an ARO's EUI-64 from the 8 octets after it,
        marking the frame "Malformed Packet" where the message ends short of
        them, and "Packet size limited during capture" where the capture cuts
        it there, which is a cut rather than a refusal. A message the capture
        cuts, or whose data ends inside this option or one after it, is such a
        cut (:issue:`2880`). The option is found in the message's own options
        by identity; one not found there is taken as followed by 8 octets.

        Args:
            schema: parsed option schema

        Returns:
            Whether fewer than 8 octets follow the option before the end of a
            message the capture holds whole.

        .. versionadded:: 1.13.0

        """
        body = getattr(self.__header__, 'data', None)
        listed = cast('list[Schema_NDOption]', getattr(body, 'options', None) or [])
        index = next((at for at, entry in enumerate(listed) if entry is schema), None)
        if index is None or cut_at(body) is not None or any(
                cut_at(entry) is not None for entry in listed[index:]):
            return False
        return sum(len(bytes(entry)) for entry in listed[index + 1:]) < 8

    def _read_ni_flags(self, qtype: 'Enum_Qtype', flags: 'int', *, reply: 'bool') -> 'dict[str, Any]':
        """Read the Flags field of a Node Information message.

        Only the flags the Qtype defines are decoded, as
        :data:`~pcapkit.protocols.internet.icmpv6.const.NI_FLAGS` gives them.

        Args:
            qtype: Qtype of the message.
            flags: the Flags field.
            reply: whether the message is a Reply.

        Returns:
            Each flag by its data model's name, :obj:`None` where the Qtype
            defines none, and ``unused``, the bits of those it defines none
            for, in place.

        .. versionadded:: 1.13.0

        """
        defined = {name: bit for name, bit in NI_FLAGS.get(qtype, {}).items() if reply or name != 't_flag'}
        # NOTE: The others are "ignored on reception" (RFC 4620 section 4), so they are kept as read.
        result = {name: bool(flags & defined[name]) if name in defined else None
                  for name in ('g_flag', 's_flag', 'l_flag', 'c_flag', 'a_flag', 't_flag')
                  if reply or name != 't_flag'}  # type: dict[str, Any]
        result['unused'] = flags & ~sum(defined.values())
        return result

    def _make_ni_flags(self, qtype: 'Enum_Qtype | int', unused: 'int', *, reply: 'bool',
                       **flags: 'Optional[bool]') -> 'int':
        """Make the Flags field of a Node Information message, as :meth:`_read_ni_flags` reads it.

        Args:
            qtype: Qtype of the message.
            unused: the bits of the flags the Qtype defines none for, in place.
            reply: whether the message is a Reply.
            **flags: each flag by its data model's name; one the Qtype defines
                is unset where :obj:`None`, and one it defines none for is
                :obj:`None`.

        Returns:
            The Flags field.

        Raises:
            ProtocolError: If a flag the Qtype defines none for is not
                :obj:`None`, or ``unused`` does not fit in 16 bits or holds a
                flag the Qtype defines.

        .. versionadded:: 1.13.0

        """
        defined = {name: bit for name, bit in NI_FLAGS.get(qtype, {}).items() if reply or name != 't_flag'}
        value = self._make_uint(unused, bits=16, name='unused')
        if value & sum(defined.values()):
            raise ProtocolError(f'{self.alias}: invalid unused: {value:#06x} holds a flag Qtype {qtype} defines')
        for name, flag in flags.items():
            if flag is not None and name not in defined:
                raise ProtocolError(f'{self.alias}: invalid {name}: Qtype {qtype} defines no such flag')
            if flag is not None:
                value |= defined[name] * self._make_uint(flag, bits=1, name=name)
        return value

    def _read_node_name(self, data: 'bytes', pos: 'int', *, message: 'int') -> 'tuple[Data_NodeName, int]':
        """Read a name of a Node Information message (:rfc:`4620#section-4`).

        A Reply's compression pointers count from the Data field's first octet
        (:rfc:`4620#section-6.2`). Under
        :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``,
        ``get_dns_name`` counts them from the name's own first octet, and
        takes the pointers as looping at one back to a target it followed, or
        past the 255th; a Reply's single-component name it reads as fully
        qualified, its second zero-length label as padding
        (:file:`epan/dissectors/packet-icmpv6.c`,
        :file:`epan/dissectors/packet-dns.c`).

        Args:
            data: the Data field
            pos: offset of the name in ``data``
            message: ICMPv6 type of the message

        Returns:
            The name, and the offset just past it in ``data``.

        Raises:
            ProtocolError: If the name runs past ``data``, holds a label type
                other than a plain label or a pointer, or its pointers loop,
                but under ``'wireshark'``; or, on a construction, if a Query's
                name holds a pointer, or the name is over 255 octets, unless
                ``'wireshark'`` or ``'scapy'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a Query's name holds
                a pointer (:rfc:`4620#section-4`), or the name is over the 255
                octets of :rfc:`1035#section-2.3.4`, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'`` or
                ``'scapy'``.

        .. versionadded:: 1.13.0

        """
        wireshark, query = config.MIMIC == 'wireshark', message == Enum_Type.ICMP_Node_Information_Query
        seen, looped = set(), False  # type: set[int], bool

        def follow(offset: 'int', target: 'int') -> 'bool':  # pylint: disable=unused-argument
            nonlocal looped
            looped = target in seen or len(seen) >= _WIRESHARK_MAX_DNAME_LEN
            seen.add(target)
            return not looped

        if wireshark:
            labels, literal, pointer, end = read_name(data[pos:], 0, follow=follow, alias=self.alias)
            end += pos
        else:
            labels, literal, pointer, end = read_name(data, pos, alias=self.alias)
        qualified = not (len(labels) == 1 and pointer is None and data[end:end + 1] == b'\x00'
                         and (query or not wireshark))
        if query and pointer is not None:
            report(f'{self.alias}: [TypeNo {message}] invalid Subject Name: compression pointer',
                   verdict=engine_verdict(_MIMIC_RULES.subject_pointer))
        if name_length(labels) > NAME_LIMIT:
            report(f'{self.alias}: [TypeNo {message}] invalid name: {name_length(labels)} octets, over '
                   f'{NAME_LIMIT}', verdict=engine_verdict(_MIMIC_RULES.node_name_limit))
        text = None if wireshark and (looped or name_length(labels) > NAME_LIMIT) else name_to_text(labels)
        return Data_NodeName(name=text if qualified or text is None else text[:-1], labels=labels, literal=literal,
                             pointer=pointer, qualified=qualified), end + (not qualified)

    def _make_node_name(self, name: 'Data_NodeName | Mapping[str, Any] | str') -> 'bytes':
        """Make a name of a Node Information message, as :meth:`_read_node_name` reads it.

        Args:
            name: the name, as its data model or a mapping of its ``labels``,
                ``literal``, ``pointer`` and ``qualified``; or in presentation
                form (:rfc:`1035#section-5.1`), single-component where it is
                one label and no trailing dot.

        Returns:
            The name's octets.

        Raises:
            ProtocolError: If ``name`` is of none of those types, is
                single-component but not one label and the root label, or
                :func:`~pcapkit.corekit.schema.domain_name.make_name` refuses
                it.

        .. versionadded:: 1.13.0

        """
        literal, pointer = None, None  # type: Optional[int], Optional[int]
        if isinstance(name, str):
            labels = text_to_labels(name, alias=self.alias)
            qualified = name.endswith('.') or len(labels) != 1
        elif isinstance(name, collections.abc.Mapping):
            labels, literal, pointer = tuple(name.get('labels', ())), name.get('literal'), name.get('pointer')
            qualified = name.get('qualified', True)
        else:
            raise ProtocolError(f'{self.alias}: invalid name type: {name.__class__}')
        if not qualified and (len(labels) != 1 or pointer is not None):
            raise ProtocolError(f'{self.alias}: invalid name: single-component but {len(labels)} label(s) '
                                f'and pointer {pointer!r}')
        return make_name(labels, literal=literal, pointer=pointer, alias=self.alias) + b'\x00' * (not qualified)

    def _unpack_like_scapy(self, length: 'Optional[int]', whole: 'bool', **kwargs: 'Any') -> 'Data_ICMPv6':
        """Parse an ND message as Scapy does, for :meth:`unpack`.

        A trial parse reads the options as Scapy does where the octets are whole. A trial
        kept hands its warnings on, as :meth:`unpack` does, so a rebuild reports them once
        (:issue:`2711`). A trial refused drops them, and the message is parsed again from its
        first octet, reading only the octets captured where they fall short of ``length``.

        Args:
            length: Length of packet data.
            whole: Whether the octets captured hold ``length`` of them.
            **kwargs: As :meth:`unpack` takes them.

        Returns:
            Parsed packet data.

        """
        header = self.__header__
        with hold_warnings(hand_on=True) as trial:
            with scoped_set(scapy_nd_option_reader,
                            (lambda option: self._read_nd_options([option])) if whole else None):
                try:
                    with CaughtByCaller(ProtocolError):
                        return super().unpack(
                            length, **dict(kwargs, __packet__=dict(kwargs.get('__packet__') or {})))
                except ProtocolError:
                    trial.discard = True
        self.__header__ = header
        self._file.seek(0)
        if whole:
            return super().unpack(length, **kwargs)
        with scoped_set(scapy_reads_captured, False):
            return super().unpack(length, **kwargs)

    def _read_mobility_rtsolpr(self, data: 'bytes', *,
                               message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv6 Router Solicitation for Proxy Advertisement message (:rfc:`4068#section-6.1.1`).

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body and the octets kept, see :meth:`_read_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._read_fmipv6_body(data, subtype=Enum_FMIPv6MessageType.RtSolPr, message=message)

    def _read_mobility_prrtadv(self, data: 'bytes', *,
                               message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv6 Proxy Router Advertisement message (:rfc:`4068#section-6.1.2`).

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body and the octets kept, see :meth:`_read_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._read_fmipv6_body(data, subtype=Enum_FMIPv6MessageType.PrRtAdv, message=message)

    def _read_mobility_hi(self, data: 'bytes', *,
                          message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv6 Handover Initiate message (:rfc:`4068#section-6.2.1`).

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body and the octets kept, see :meth:`_read_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._read_fmipv6_body(data, subtype=Enum_FMIPv6MessageType.HI_Deprecated, message=message)

    def _read_mobility_hack(self, data: 'bytes', *,
                            message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv6 Handover Acknowledge message (:rfc:`4068#section-6.2.2`).

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body and the octets kept, see :meth:`_read_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._read_fmipv6_body(data, subtype=Enum_FMIPv6MessageType.HAck_Deprecated, message=message)

    def _make_mobility_rtsolpr(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                               message: 'Optional[Data_FMIPv6Message]' = None, /, *,
                               s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None,
                               reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                               options: 'Optional[NDOptionsLike]' = None, **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv6 Router Solicitation for Proxy Advertisement message (:rfc:`4068#section-6.1.1`).

        Args:
            code: subtype of the message
            message: body data
            s_flag: S flag, which an HI alone lays out
            u_flag: U flag, which an HI alone lays out
            reserved: Reserved, the octet after the subtype
            id: identifier
            options: options, see :meth:`_make_nd_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on, see
            :meth:`_make_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._make_fmipv6_body(code, message, s_flag=s_flag, u_flag=u_flag, reserved=reserved, id=id,
                                      options=options)

    def _make_mobility_prrtadv(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                               message: 'Optional[Data_FMIPv6Message]' = None, /, *,
                               s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None,
                               reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                               options: 'Optional[NDOptionsLike]' = None, **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv6 Proxy Router Advertisement message (:rfc:`4068#section-6.1.2`).

        Args:
            code: subtype of the message
            message: body data
            s_flag: S flag, which an HI alone lays out
            u_flag: U flag, which an HI alone lays out
            reserved: Reserved, the octet after the subtype
            id: identifier
            options: options, see :meth:`_make_nd_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on, see
            :meth:`_make_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._make_fmipv6_body(code, message, s_flag=s_flag, u_flag=u_flag, reserved=reserved, id=id,
                                      options=options)

    def _make_mobility_hi(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                          message: 'Optional[Data_FMIPv6Message]' = None, /, *,
                          s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None,
                          reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                          options: 'Optional[NDOptionsLike]' = None, **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv6 Handover Initiate message (:rfc:`4068#section-6.2.1`).

        Args:
            code: subtype of the message
            message: body data
            s_flag: assigned address configuration flag, unset by default
            u_flag: buffer flag, unset by default
            reserved: Reserved, the six bits after the flags
            id: identifier
            options: options, see :meth:`_make_nd_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on, see
            :meth:`_make_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._make_fmipv6_body(code, message, s_flag=s_flag, u_flag=u_flag, reserved=reserved, id=id,
                                      options=options)

    def _make_mobility_hack(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                            message: 'Optional[Data_FMIPv6Message]' = None, /, *,
                            s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None,
                            reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                            options: 'Optional[NDOptionsLike]' = None, **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv6 Handover Acknowledge message (:rfc:`4068#section-6.2.2`).

        Args:
            code: subtype of the message
            message: body data
            s_flag: S flag, which an HI alone lays out
            u_flag: U flag, which an HI alone lays out
            reserved: Reserved, the octet after the subtype
            id: identifier
            options: options, see :meth:`_make_nd_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on, see
            :meth:`_make_fmipv6_body`.

        .. versionadded:: 1.13.0

        """
        return self._make_fmipv6_body(code, message, s_flag=s_flag, u_flag=u_flag, reserved=reserved, id=id,
                                      options=options)

    def _read_fmipv6_body(self, data: 'bytes', *, subtype: 'Enum_FMIPv6MessageType | int',
                          message: 'int') -> 'tuple[Optional[Data_FMIPv6Message], bytes]':
        """Read the body of an FMIPv6 message of type 150 as :meth:`_read_data_type_fmipv6` reads one of type 154.

        Structure of the message [:rfc:`4068#section-6`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Subtype     |   Reserved    |          Identifier           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        An HI holds its S and U flags ahead of a six-bit Reserved
        (:rfc:`4068#section-6.2.1`). :rfc:`5268#section-6` keeps the layouts
        for type 154, numbering the subtypes alike. On its own the end of the
        data is a cut (:issue:`2880`), so a body it ends inside is recorded as
        the message's cut and kept as its octets, as behind a frame cut; on a
        construction, the option it ends inside overruns the message.

        Args:
            data: octets after the subtype
            subtype: subtype of the message, as type 154 numbers it
            message: type of the message

        Returns:
            The body, its options read as a Neighbor Discovery message's, and no
            octets after it; or, where the data ends inside it on its own, no
            body and the octets after the reserved octets.

        Raises:
            ProtocolError: If an option runs past ``data`` on a construction, or
                inside a frame, where the option list refuses it.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored by the receiver" (RFC 4068 section 6.1.1), so it is kept as read.
        schema = cast('Schema_FMIPv6', Schema_FMIPv6.unpack(  # type: ignore[call-arg,misc]
            bytes([subtype]) + data, len(data) + 1, {}))
        parts = (schema, *(schema.options or ()))
        # NOTE: On its own, the rebuild reads the message as cut from its record, so the parse keeps a cut body as the
        # rebuild does, as _read_mobility keeps a cut message's (#2880, #3880); on a construction it overruns (#3958).
        if constructing.get() is None:
            hoist_short_read(self.__header__, 'data', parts)
            if cut_at(self.__header__) is not None:
                return None, data[3:]
        elif any(cut_at(part) is not None for part in parts):
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: ND option running past the '
                                f'{len(data) - 3} octet(s) of options')
        flags = schema.flags
        return Data_FMIPv6Message(
            s_flag=None if flags is None else bool(flags['s_flag']),
            u_flag=None if flags is None else bool(flags['u_flag']),
            reserved=cast('int', schema.reserved if flags is None else flags['reserved']),
            id=cast('int', schema.id),
            options=self._read_nd_options(cast('list[Schema_NDOption]', schema.options)),
        ), b''

    def _make_fmipv6_body(self, code: 'Enum_MobilitySubtype', message: 'Optional[Data_FMIPv6Message]', *,
                          s_flag: 'Optional[bool]' = None, u_flag: 'Optional[bool]' = None, reserved: 'int' = 0,
                          id: 'int' = 0, options: 'Optional[NDOptionsLike]' = None) -> 'bytes':  # pylint: disable=redefined-builtin
        """Make the body of an FMIPv6 message of type 150 as :meth:`_make_data_type_fmipv6` makes one of type 154.

        Args:
            code: subtype of the message
            message: body data
            s_flag: assigned address configuration flag of an HI
            u_flag: buffer flag of an HI
            reserved: Reserved
            id: identifier
            options: options, see :meth:`_make_nd_options`

        Returns:
            Octets of the body, from the reserved octets of the message on.

        Raises:
            ProtocolError: If a value does not fit its field, an option is
                refused, or a flag is given that ``code``'s layout lacks.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            s_flag, u_flag, reserved = message.s_flag, message.u_flag, message.reserved
            id, options = message.id, message.options
        schema = self._make_data_type_fmipv6(
            cast('Enum_Type', Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby),
            subtype=int(code), s_flag=s_flag, u_flag=u_flag, reserved=reserved, id=id, options=options,
        )
        return schema.pack()[1:]

    def _read_card_nd_option(self, octets: 'bytes', *, message: 'int') -> 'Optional[Data_SignatureOption]':
        """Read SEND's RSA Signature option, Neighbor Discovery option 12, where a CARD message carries it.

        An access router signs a CARD Reply with it (:rfc:`4066#section-6.3`), and
        :meth:`_read_opt_signature` reads it, as in a Neighbor Discovery message.
        One whose Length ends inside its fields is read as a CARD option not
        decoded, as :meth:`_read_card_options` reads such a CARD option.

        Args:
            octets: octets of the option
            message: type of the message

        Returns:
            The option; :data:`None`, to read it as a CARD option, for one of
            another type or short of its fields.

        Warns:
            ProtocolWarning: If the option's Length ends inside its fields, on a
                parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if octets[0] != Enum_NDOption.RSA_Signature_option:
            return None
        # NOTE: Type, Length, Reserved and the Key Hash take 20 octets (RFC 3971 section 5.2).
        if len(octets) < 20:
            nonconforming(f'{self.alias}: [OptNo {octets[0]}] invalid option length: {len(octets)} octet(s), short '
                          'of the fields of its type')
            return None
        schema = cast('Schema_SignatureOption', Schema_SignatureOption.unpack(  # type: ignore[call-arg,misc]
            octets, len(octets), {}))
        return self._read_opt_signature(schema, options=OrderedMultiDict())

    def _make_card_nd_option(self, item: 'Any') -> 'Optional[bytes]':
        """Make SEND's RSA Signature option, Neighbor Discovery option 12, among the options of a CARD message.

        Args:
            item: an item of the options, see :meth:`_make_card_options`: the
                option's data model, or a mapping of ``type`` ``12`` and the
                keywords of :meth:`_make_opt_signature`

        Returns:
            Octets of the option; :data:`None`, to make ``item`` as a CARD
            option, for any other item.

        Raises:
            ProtocolError: If :meth:`_make_opt_signature` refuses the option.
            UnexpectedKeyword: If a mapping holds a key
                :meth:`_make_opt_signature` does not take.

        .. versionadded:: 1.13.0

        """
        if isinstance(item, Data_SignatureOption):
            return self._make_opt_signature(item.type, item).pack()
        if isinstance(item, Data) or not isinstance(item, collections.abc.Mapping):
            return None
        kind = item.get('type')
        if isinstance(kind, bool) or not isinstance(kind, int) or kind != Enum_NDOption.RSA_Signature_option:
            return None
        fields = dict(item)
        code = self._make_index(fields.pop('type'), Enum_NDOption, bits=8, name='option type')
        self._check_builder(self._make_opt_signature, fields, name=f'[CARD {code}]')
        return self._make_opt_signature(code, **fields).pack()

    def _make_cga_extension(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin
                            extension: 'Data_CGAExtension | Mapping[str, Any]') -> 'bytes':
        """Make an Extension Field of the CGA Parameters of a CGA option.

        Args:
            type: option type.
            extension: the Extension Field, as a data model or a mapping of its
                fields: its Type, a member of
                :class:`~pcapkit.const.mh.cga_extension.CGAExtension` or an
                :class:`int`, 0 if absent; its ``length``, taken but not read;
                and its Extension Data as ``data``, written as given, or, for a
                Multi-Prefix extension given no ``data``, its ``flag``,
                ``reserved`` bits and ``prefixes`` (:rfc:`5535#section-5`). The
                octets a parse recorded as ``__declared__`` are written in place
                of the fields.

        Returns:
            The octets of the Extension Field.

        Raises:
            ProtocolError: If ``extension`` is no mapping, its Type is a name
                or a :obj:`bool`, or does not fit 16 bits, its ``data`` is not
                :obj:`bytes` or does not fit an Extension Data Length, a
                ``reserved`` or prefix does not fit its field, or, on a
                construction, its ``__declared__`` octets read as other fields.
            UnexpectedKeyword: If ``extension`` holds any other key, as
                ``prefixes`` beside ``data`` (:issue:`3572`).

        .. versionadded:: 1.13.0

        """
        if not isinstance(extension, collections.abc.Mapping):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid extension: {extension!r}')
        code = self._make_index(extension.get('type', 0), Enum_CGAExtension, bits=16, name='extension type')
        # NOTE: A Multi-Prefix extension given no data is built from its fields, so each form takes its own (#3572).
        if code == Enum_CGAExtension.Multi_Prefix and 'data' not in extension:
            fields = ('flag', 'reserved', 'prefixes')  # type: tuple[str, ...]
        else:
            fields = ('data',)
        self._check_keywords(extension, ('type', 'length', *fields, '__declared__'),
                             name=f'[OptNo {type}] [CGA Ext {code}]')

        def reread(octets: 'bytes') -> 'Optional[Data_CGAExtension]':
            return next((data for _, data in read_extension_fields(octets, self.alias).items(multi=True)), None)

        declared = check_declared(extension, f'{self.alias}: [OptNo {type}] [CGA Ext {code}]', reread,
                                  lambda read: self._make_cga_extension_fields(type, code, read))
        return self._make_cga_extension_fields(type, code, extension) if declared is None else declared

    def _make_cga_extension_fields(self, type: 'Enum_NDOption',  # pylint: disable=redefined-builtin
                                   code: 'Enum_CGAExtension',
                                   extension: 'Data_CGAExtension | Mapping[str, Any]') -> 'bytes':
        """Make an Extension Field of the CGA Parameters of a CGA option from its fields.

        Args:
            type: option type.
            code: the Extension Type.
            extension: the Extension Field, as :meth:`_make_cga_extension`
                takes it.

        Returns:
            The octets of the Extension Field.

        Raises:
            ProtocolError: As :meth:`_make_cga_extension` raises it.

        .. versionadded:: 1.13.0

        """
        if code == Enum_CGAExtension.Multi_Prefix and 'data' not in extension:
            prefixes = list(extension.get('prefixes', ()))
            for prefix in prefixes:
                self._make_uint(prefix, bits=64, name='extension prefix')
            return Schema_MultiPrefixExtension(
                type=code,
                # NOTE: A 4-octet flags word, then 8 octets per prefix (RFC 5535 Section 5).
                length=4 + len(prefixes) * 8,
                flags={
                    'P': int(bool(extension.get('flag', False))),
                    'reserved': self._make_uint(extension.get('reserved', 0), bits=31, name='extension reserved'),
                },
                prefixes=prefixes,
            ).pack()
        data = extension.get('data', b'')
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {type}] invalid extension: {extension!r}')
        size = self._make_uint(len(data), bits=16, name='extension data length')
        return int(code).to_bytes(2, 'big') + size.to_bytes(2, 'big') + bytes(data)
