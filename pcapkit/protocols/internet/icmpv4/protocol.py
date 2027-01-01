# -*- coding: utf-8 -*-
"""ICMPv4 - Internet Control Message Protocol
================================================

.. module:: pcapkit.protocols.internet.icmpv4.protocol

:mod:`pcapkit.protocols.internet.icmpv4.protocol` contains
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` only,
which implements the extractor for Internet Control
Message Protocol (ICMP) [*]_, whose structure is
described as below:

======= ========= ======================= ===================================
Octets      Bits        Name                    Description
======= ========= ======================= ===================================
  0           0   ``icmpv4.type``           Type
  1           8   ``icmpv4.code``           Code
  2          16   ``icmpv4.checksum``       Checksum
  4          32   ``icmpv4.data``           Message Body
======= ========= ======================= ===================================

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol

.. versionadded:: 1.6.0

"""
import collections
import collections.abc
import ipaddress
from typing import TYPE_CHECKING, cast

from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmp.type import Type as Enum_Type
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (MESSAGE, Checksum, Context, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.const.domain_name import NAME_LIMIT
from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.domain_name import (make_name, name_length, name_to_text, read_name,
                                                text_to_labels)
from pcapkit.corekit.schema.short_read import cut_at, hoist_short_read
from pcapkit.protocols.internet.icmp.const import (FMIPV4_CODES, FMIPV4_REQUIRED_OPTIONS,
                                                   FMIPV4_RESERVED_BITS)
from pcapkit.protocols.internet.icmp.data import Extension as Data_Extension
from pcapkit.protocols.internet.icmp.data import HIMessage as Data_HIMessage
from pcapkit.protocols.internet.icmp.data import MobilityMessage as Data_MobilityMessage
from pcapkit.protocols.internet.icmp.data import PrRtAdvMessage as Data_PrRtAdvMessage
from pcapkit.protocols.internet.icmp.data import RtSolPrMessage as Data_RtSolPrMessage
from pcapkit.protocols.internet.icmp.protocol import ICMP
from pcapkit.protocols.internet.icmpv4.const import CODE_REGISTRIES, RESERVED_BITS, RESERVED_WHERE
from pcapkit.protocols.internet.icmpv4.data import SKIP as Data_SKIP
from pcapkit.protocols.internet.icmpv4.data import AddressMask as Data_AddressMask
from pcapkit.protocols.internet.icmpv4.data import \
    DatagramConversionError as Data_DatagramConversionError
from pcapkit.protocols.internet.icmpv4.data import \
    DestinationUnreachable as Data_DestinationUnreachable
from pcapkit.protocols.internet.icmpv4.data import DiscoveryExtension as Data_DiscoveryExtension
from pcapkit.protocols.internet.icmpv4.data import DomainName as Data_DomainName
from pcapkit.protocols.internet.icmpv4.data import DomainNameReply as Data_DomainNameReply
from pcapkit.protocols.internet.icmpv4.data import DomainNameRequest as Data_DomainNameRequest
from pcapkit.protocols.internet.icmpv4.data import Echo as Data_Echo
from pcapkit.protocols.internet.icmpv4.data import ExperimentalMobility as Data_ExperimentalMobility
from pcapkit.protocols.internet.icmpv4.data import ExtendedEchoReply as Data_ExtendedEchoReply
from pcapkit.protocols.internet.icmpv4.data import ExtendedEchoRequest as Data_ExtendedEchoRequest
from pcapkit.protocols.internet.icmpv4.data import IAmHere as Data_IAmHere
from pcapkit.protocols.internet.icmpv4.data import ICMPv4 as Data_ICMPv4
from pcapkit.protocols.internet.icmpv4.data import Information as Data_Information
from pcapkit.protocols.internet.icmpv4.data import \
    MobileRegistrationReply as Data_MobileRegistrationReply
from pcapkit.protocols.internet.icmpv4.data import \
    MobileRegistrationRequest as Data_MobileRegistrationRequest
from pcapkit.protocols.internet.icmpv4.data import ParameterProblem as Data_ParameterProblem
from pcapkit.protocols.internet.icmpv4.data import Photuris as Data_Photuris
from pcapkit.protocols.internet.icmpv4.data import Redirect as Data_Redirect
from pcapkit.protocols.internet.icmpv4.data import RouterAddress as Data_RouterAddress
from pcapkit.protocols.internet.icmpv4.data import RouterAdvertisement as Data_RouterAdvertisement
from pcapkit.protocols.internet.icmpv4.data import RouterSolicitation as Data_RouterSolicitation
from pcapkit.protocols.internet.icmpv4.data import SourceQuench as Data_SourceQuench
from pcapkit.protocols.internet.icmpv4.data import TimeExceeded as Data_TimeExceeded
from pcapkit.protocols.internet.icmpv4.data import Timestamp as Data_Timestamp
from pcapkit.protocols.internet.icmpv4.data import Traceroute as Data_Traceroute
from pcapkit.protocols.internet.icmpv4.data import Unknown as Data_Unknown
from pcapkit.protocols.internet.icmpv4.data import WhereAreYou as Data_WhereAreYou
from pcapkit.protocols.internet.icmpv4.mimic import MIMIC_RULES
from pcapkit.protocols.internet.icmpv4.schema import SKIP as Schema_SKIP
from pcapkit.protocols.internet.icmpv4.schema import AddressMask as Schema_AddressMask
from pcapkit.protocols.internet.icmpv4.schema import \
    DatagramConversionError as Schema_DatagramConversionError
from pcapkit.protocols.internet.icmpv4.schema import \
    DestinationUnreachable as Schema_DestinationUnreachable
from pcapkit.protocols.internet.icmpv4.schema import DomainNameReply as Schema_DomainNameReply
from pcapkit.protocols.internet.icmpv4.schema import DomainNameRequest as Schema_DomainNameRequest
from pcapkit.protocols.internet.icmpv4.schema import Echo as Schema_Echo
from pcapkit.protocols.internet.icmpv4.schema import \
    ExperimentalMobility as Schema_ExperimentalMobility
from pcapkit.protocols.internet.icmpv4.schema import ExtendedEchoReply as Schema_ExtendedEchoReply
from pcapkit.protocols.internet.icmpv4.schema import \
    ExtendedEchoRequest as Schema_ExtendedEchoRequest
from pcapkit.protocols.internet.icmpv4.schema import IAmHere as Schema_IAmHere
from pcapkit.protocols.internet.icmpv4.schema import ICMPv4 as Schema_ICMPv4
from pcapkit.protocols.internet.icmpv4.schema import ICMPv4Type as Schema_ICMPv4Type
from pcapkit.protocols.internet.icmpv4.schema import Information as Schema_Information
from pcapkit.protocols.internet.icmpv4.schema import \
    MobileRegistrationReply as Schema_MobileRegistrationReply
from pcapkit.protocols.internet.icmpv4.schema import \
    MobileRegistrationRequest as Schema_MobileRegistrationRequest
from pcapkit.protocols.internet.icmpv4.schema import ParameterProblem as Schema_ParameterProblem
from pcapkit.protocols.internet.icmpv4.schema import Photuris as Schema_Photuris
from pcapkit.protocols.internet.icmpv4.schema import Redirect as Schema_Redirect
from pcapkit.protocols.internet.icmpv4.schema import \
    RouterAdvertisement as Schema_RouterAdvertisement
from pcapkit.protocols.internet.icmpv4.schema import RouterSolicitation as Schema_RouterSolicitation
from pcapkit.protocols.internet.icmpv4.schema import SourceQuench as Schema_SourceQuench
from pcapkit.protocols.internet.icmpv4.schema import TimeExceeded as Schema_TimeExceeded
from pcapkit.protocols.internet.icmpv4.schema import Timestamp as Schema_Timestamp
from pcapkit.protocols.internet.icmpv4.schema import Traceroute as Schema_Traceroute
from pcapkit.protocols.internet.icmpv4.schema import Unknown as Schema_Unknown
from pcapkit.protocols.internet.icmpv4.schema import WhereAreYou as Schema_WhereAreYou
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _computes
from pcapkit.utilities.conformance import Verdict, engine_verdict, nonconforming, report
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Callable, DefaultDict, Iterable, Literal, Mapping, NoReturn, Optional

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    TypeParser = Callable[[Schema_ICMPv4Type, NamedArg(Schema_ICMPv4, 'header'), NamedArg(int, 'length')],
                          Data_ICMPv4]
    TypeConstructor = Callable[[Enum_Type, DefaultArg(Optional[Data_ICMPv4]), KwArg(Any)], Schema_ICMPv4Type]

__all__ = ['ICMPv4']


def _read_cover(layer: 'ICMPv4', octets: 'bytes', schema: 'Schema_ICMPv4',
                context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` where
        the header records a cut, which leaves part of what the checksum covers
        uncaptured, as for GRE and IGMP (:issue:`2711`); otherwise the message,
        as :meth:`ICMPv4._checksum_octets` gives it, to the length the enclosing
        layer gives (:rfc:`792`).

    """
    if cut_at(schema) is not None:
        return ChecksumStatus.TRUNCATED
    return Cover(layer._checksum_octets(octets), {'length': context.length})  # pylint: disable=protected-access


def _make_cover(layer: 'ICMPv4', octets: 'bytes', schema: 'Schema_ICMPv4', context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the message built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The message, as :meth:`ICMPv4._checksum_octets` gives it (:rfc:`792`).

    """
    return Cover(layer._checksum_octets(octets))  # pylint: disable=protected-access


class ICMPv4(ICMP[Data_ICMPv4, Schema_ICMPv4],
             schema=Schema_ICMPv4, data=Data_ICMPv4):
    """This class implements Internet Control Message Protocol.

    This class parses the following ICMP message
    types, which are registered in the
    :attr:`self.__type__ <pcapkit.protocols.internet.icmpv4.protocol.ICMPv4.__type__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Type
         - Data Parser
         - Data Constructor
       * - Echo Reply / Echo Request
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_echo`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_echo`
       * - Destination Unreachable
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_destination_unreachable`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_destination_unreachable`
       * - Source Quench
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_source_quench`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_source_quench`
       * - Redirect
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_redirect`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_redirect`
       * - Router Advertisement
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_advertisement`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_router_advertisement`
       * - Router Solicitation
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_router_solicitation`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_router_solicitation`
       * - Time Exceeded
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_time_exceeded`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_time_exceeded`
       * - Parameter Problem
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_parameter_problem`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_parameter_problem`
       * - Timestamp / Timestamp Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_timestamp`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_timestamp`
       * - Information Request / Information Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_information`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_information`
       * - Address Mask Request / Address Mask Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_address_mask`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_address_mask`
       * - Traceroute
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_traceroute`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_traceroute`
       * - Datagram Conversion Error
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_datagram_conversion_error`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_datagram_conversion_error`
       * - IPv6 Where-Are-You
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_where_are_you`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_where_are_you`
       * - IPv6 I-Am-Here
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_i_am_here`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_i_am_here`
       * - Mobile Registration Request
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_mobile_registration_request`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_mobile_registration_request`
       * - Mobile Registration Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_mobile_registration_reply`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_mobile_registration_reply`
       * - Domain Name Request
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_domain_name_request`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_domain_name_request`
       * - Domain Name Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_domain_name_reply`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_domain_name_reply`
       * - SKIP
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_skip`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_skip`
       * - Photuris
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_photuris`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_photuris`
       * - Experimental Mobility
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_experimental_mobility`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_experimental_mobility`
       * - Extended Echo Request
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_extended_echo_request`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_extended_echo_request`
       * - Extended Echo Reply
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._read_data_type_extended_echo_reply`
         - :meth:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4._make_data_type_extended_echo_reply`

    Any other type is kept as its raw message body, see
    :meth:`_read_data_type_none` and :meth:`_make_data_type_none`.

    .. versionchanged:: 1.6.0

       The checksum is computed when :meth:`make` is given none, and verified
       on read under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`,
       unless the enclosing IP layer is a fragment (:issue:`2470`). A message
       whose header records a cut reads
       :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
       (:issue:`2711`).

    .. versionchanged:: 1.13.0

       Every message type with a format is decoded, and the ICMP Extension
       Structure of :rfc:`4884` after the original datagram (:issue:`2983`).
       An FMIPv4 message's checksum takes its Reserved bits as 0
       (:rfc:`4988#section-5.3`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the message declares, over itself alone (:rfc:`792`), and reported
    #: truncated where the capture cut the message.
    __checksum__ = Checksum(field='checksum', algorithm=MESSAGE, read=_read_cover, make=_make_cover)

    #: Type code to method mapping. A :obj:`str` value names the methods
    #: ``_read_data_type_${name}`` and ``_make_data_type_${name}``, falling
    #: back to ``_read_data_type_none`` / ``_make_data_type_none`` when they
    #: do not exist; any other value is a ``(parser, constructor)`` pair of
    #: callables.
    __type__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_Type.Echo_Reply:                   'echo',
            Enum_Type.Destination_Unreachable:      'destination_unreachable',
            Enum_Type.Source_Quench:                'source_quench',
            Enum_Type.Redirect:                     'redirect',
            Enum_Type.Echo:                         'echo',
            Enum_Type.Router_Advertisement:         'router_advertisement',
            Enum_Type.Router_Solicitation:          'router_solicitation',
            Enum_Type.Time_Exceeded:                'time_exceeded',
            Enum_Type.Parameter_Problem:            'parameter_problem',
            Enum_Type.Timestamp:                    'timestamp',
            Enum_Type.Timestamp_Reply:              'timestamp',
            Enum_Type.Information_Request:          'information',
            Enum_Type.Information_Reply:            'information',
            Enum_Type.Address_Mask_Request:         'address_mask',
            Enum_Type.Address_Mask_Reply:           'address_mask',
            Enum_Type.Traceroute:                   'traceroute',
            Enum_Type.Datagram_Conversion_Error:    'datagram_conversion_error',
            Enum_Type.IPv6_Where_Are_You:           'where_are_you',
            Enum_Type.IPv6_I_Am_Here:               'i_am_here',
            Enum_Type.Mobile_Registration_Request:  'mobile_registration_request',
            Enum_Type.Mobile_Registration_Reply:    'mobile_registration_reply',
            Enum_Type.Domain_Name_Request:          'domain_name_request',
            Enum_Type.Domain_Name_Reply:            'domain_name_reply',
            Enum_Type.SKIP:                         'skip',
            Enum_Type.Photuris:                     'photuris',
            Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby:
                                                    'experimental_mobility',
            Enum_Type.Extended_Echo_Request:        'extended_echo_request',
            Enum_Type.Extended_Echo_Reply:          'extended_echo_reply',
        },
    )  # type: DefaultDict[Enum_Type | int, str | tuple[TypeParser, TypeConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Control Message Protocol"]':
        """Name of current protocol."""
        return 'Internet Control Message Protocol'

    @property
    def alias(self) -> 'Literal["ICMPv4"]':
        """Acronym of corresponding protocol, as :rfc:`4884#section-1` names it.

        .. versionchanged:: 1.12.0

           Was ``'ICMP'``, the family's name (:issue:`3719`).

        """
        return 'ICMPv4'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ICMP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        :rfc:`792` names the protocol ``ICMP``, without a version.

        String ``==`` compares against ``(cls, *id())``, so ``== 'ICMPv4'`` is
        :data:`False`, while ``'ICMPv4' in`` matches by class.

        Returns:
            Index ID of the protocol.

        """
        return ('ICMP',)

    def read(self, length: 'Optional[int]' = None, *,
             __packet__: 'Optional[dict[str, Any]]' = None, **kwargs: 'Any') -> 'Data_ICMPv4':  # pylint: disable=unused-argument
        """Read Internet Control Message Protocol (ICMP).

        Structure of ICMP header [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                         Message Body                         .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            __packet__: Optional packet data, unused.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a construction, if an unused or reserved field
                is nonzero, as
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved`
                checks.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, an unused or reserved
                field is nonzero, as
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._check_reserved`
                checks.

        .. versionchanged:: 1.13.0

           A nonzero unused or reserved field is warned of, and refused on a
           construction (:issue:`3886`).

           ``code`` is read as a member of the type's Code registry, where
           :data:`~pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES`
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
        icmp = meth(schema.data, header=schema, length=length)
        self._check_reserved(icmp, bits=RESERVED_BITS, verdicts=MIMIC_RULES.reserved, where=RESERVED_WHERE)

        # NOTE: Every schema in the body reads to the end of the data, so a cut
        # inside one is the message's (#2848).
        hoist_short_read(schema, 'data', (schema.data,))

        # NOTE: The checksum covers the whole message, with no pseudo-header (RFC 792);
        # an IP fragment carries only part of one.
        verify_declared(self, icmp, Context(length=length))

        # NOTE: The quoted original datagram stays raw in the message body,
        # so there is no next layer; the schema has no ``payload`` field.
        self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
        self._protos = ProtoChain(self.__class__, self.alias)  # pylint: disable=attribute-defined-outside-init
        return icmp

    def make(self, *,
             type: 'Enum_Type | int' = Enum_Type.Echo,  # pylint: disable=redefined-builtin
             code: 'int' = 0,
             checksum: 'Optional[bytes]' = None,
             # Echo identifier and sequence number, the shortest body.
             body: 'bytes | Data_ICMPv4 | Schema_ICMPv4Type | dict[str, Any]' = b'\x00\x00\x00\x00',
             **kwargs: 'Any') -> 'Schema_ICMPv4':
        """Make (construct) packet data.

        Args:
            type: ICMP type.
            code: ICMP code; meaning is entirely ``type``-dependent. A member
                of the type's Code registry, where
                :data:`~pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES`
                names one, or an :class:`int`.
            checksum: Checksum; if :data:`None`, computed over the message
                (:rfc:`792`), as :meth:`_checksum_octets` gives it, when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off.
            body: Message body. :obj:`bytes` is parsed against ``type``'s own
                schema; a :obj:`dict` or a :class:`~pcapkit.protocols.internet.icmpv4.data.ICMPv4`
                data model is handed to that type's own constructor method
                (see :attr:`__type__`); any other
                :class:`~pcapkit.protocols.internet.icmpv4.schema.ICMPv4Type` is
                used as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name, a :obj:`bool`, or a member
                or code that does not fit in one octet, or ``code`` is a
                :obj:`bool` or not an :class:`int` of one octet; if ``body`` is
                :obj:`bytes` that do not parse as the message body of
                ``type``, or is of none of the accepted types; or if
                ``checksum`` is not two octets.
            UnexpectedKeyword: If ``body`` is a :obj:`dict` holding a key that
                the type's builder does not take (:issue:`3600`).

        .. versionchanged:: 1.13.0

           A ``code`` that does not fit in one octet is refused (:issue:`3770`).

           ``code`` resolves against the type's Code registry, where
           :data:`~pcapkit.protocols.internet.icmpv4.const.CODE_REGISTRIES`
           names one (:issue:`3755`).

        """
        type_val = self._make_index(type, Enum_Type, bits=8, name='type')
        registry = CODE_REGISTRIES.get(type_val)
        if registry is None:
            code_val = self._make_uint(code, bits=8, name='code')
        else:
            code_val = self._make_index(code, registry, bits=8, name='code')

        if isinstance(body, bytes):
            try:
                data_val = Schema_ICMPv4Type.registry[type_val].unpack(  # pylint: disable=unsubscriptable-object
                    body, len(body), {})  # type: Schema_ICMPv4Type
            except Exception as exc:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] message body '
                                    f'{body.hex()} does not parse as this type') from exc
        elif isinstance(body, (dict, Data_ICMPv4)):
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
        elif isinstance(body, Schema_ICMPv4Type):
            data_val = body
        else:
            raise ProtocolError(f'{self.alias}: invalid message body type: {body.__class__}')

        schema = Schema_ICMPv4(
            type=type_val,
            code=code_val,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            data=data_val,
        )

        compute_declared(self, schema, checksum)
        return schema

    @classmethod
    def register_type(cls, code: 'Enum_Type', meth: 'str | tuple[TypeParser, TypeConstructor]') -> 'None':
        """Register a message body parser.

        Args:
            code: ICMP type code.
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
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.ICMP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_ICMPv4') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``body``.

        .. versionchanged:: 1.13.0

           Derived from :attr:`__rebuild_aliases__` but for ``body``, so a field absent
           from ``data`` is left out, for :meth:`make`'s default (:issue:`4407`).

        """
        # NOTE: ``make`` takes the message data whole, which no entry of the table can name (#4407).
        return {**super()._make_data(data), 'body': data}

    def _read_data_type_none(self, schema: 'Schema_Unknown', *, header: 'Schema_ICMPv4',
                             length: 'int') -> 'Data_Unknown':
        """Read ICMP message of unknown type.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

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

    def _read_data_type_echo(self, schema: 'Schema_Echo', *, header: 'Schema_ICMPv4',
                             length: 'int') -> 'Data_Echo':
        """Read ICMP Echo Request/Reply message.

        Structure of ICMP Echo Request/Reply message [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                             Data                              .
           .                                                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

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

    def _read_data_type_destination_unreachable(self, schema: 'Schema_DestinationUnreachable', *,
                                                header: 'Schema_ICMPv4',
                                                length: 'int') -> 'Data_DestinationUnreachable':
        """Read ICMP Destination Unreachable message.

        Structure of ICMP Destination Unreachable message [:rfc:`4884#section-4.1`],
        its Next-Hop MTU under code 4 [:rfc:`1191#section-4`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     unused    |    Length     |   Next-Hop MTU / unused       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Internet Header + leading octets of original datagram    |
           |                                                               |
           |                           //                                  |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The original datagram field and the extension structure after it are
        split as :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram`
        reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionchanged:: 1.13.0

           Reads the length attribute and the extension structure
           (:rfc:`4884#section-4.1`), and the Next-Hop MTU (:rfc:`1191#section-4`).

        """
        data, extension = self._read_original_datagram(schema.data, words=schema.length, unit=4,
                                                       message=header.type, cut=self._cut_short(schema))
        mtu = header.code == 4
        return Data_DestinationUnreachable(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            unused=schema.unused,
            datagram_length=schema.length,
            next_hop_mtu=int.from_bytes(schema.unused_2.ljust(2, b'\x00'), 'big') if mtu else None,
            unused_2=None if mtu else schema.unused_2,
            data=data,
            extension=extension,
        )

    def _read_data_type_source_quench(self, schema: 'Schema_SourceQuench', *, header: 'Schema_ICMPv4',
                                      length: 'int') -> 'Data_SourceQuench':
        """Read ICMP Source Quench message.

        Structure of ICMP Source Quench message [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                             unused                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Internet Header + 64 bits of Original Data Datagram      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_SourceQuench(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            unused=schema.unused,
            data=schema.data,
        )

    def _read_data_type_redirect(self, schema: 'Schema_Redirect', *, header: 'Schema_ICMPv4',
                                 length: 'int') -> 'Data_Redirect':
        """Read ICMP Redirect message.

        Structure of ICMP Redirect message [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                 Gateway Internet Address                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Internet Header + 64 bits of Original Data Datagram      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_Redirect(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            gateway=schema.gateway,
            data=schema.data,
        )

    def _read_data_type_router_advertisement(self, schema: 'Schema_RouterAdvertisement', *,
                                             header: 'Schema_ICMPv4',
                                             length: 'int') -> 'Data_RouterAdvertisement':
        """Read ICMP Router Advertisement message.

        Structure of ICMP Router Advertisement message [:rfc:`1256#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Num Addrs   |Addr Entry Size|           Lifetime            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Router Address[1]                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      Preference Level[1]                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                               .                               |
           |                               .                               |
           |                               .                               |

        The entries are not decoded past a cut, or at an entry size short of
        two words, and no field the cut hides is checked.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If the entries run past the message.

        Warns:
            ProtocolWarning: If the code is neither 0 nor 16
                (:rfc:`1256#section-5.2`, :rfc:`5944#section-2.1`), there is no
                address, or the entry size is short of two words
                (:rfc:`1256#section-5.2`), on a parse or a rebuild; refused on a
                construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        # NOTE: Wireshark reads the entries at an entry size of 2 alone and flags none of these;
        # dpkt and Scapy 2.8.0 read the code silently and no other field of the message.
        if header.code not in (0, 16):
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0 or 16',
                   verdict=engine_verdict(MIMIC_RULES.router_advertisement_code))
        if not schema.num_addrs and not self._cut_short(schema, 'num_addrs'):
            report(f'{self.alias}: [TypeNo {header.type}] invalid number of addresses: 0',
                   verdict=engine_verdict(MIMIC_RULES.router_advertisement_addresses))
        if schema.entry_size < 2 and not self._cut_short(schema, 'entry_size'):
            report(f'{self.alias}: [TypeNo {header.type}] invalid address entry size: '
                   f'{schema.entry_size}, short of 2 words',
                   verdict=engine_verdict(MIMIC_RULES.router_advertisement_entry_size))

        entries = ()  # type: tuple[Data_RouterAddress, ...]
        data = schema.data
        if schema.entry_size >= 2 and not self._cut_short(schema):
            size = schema.entry_size * 4
            if schema.num_addrs * size > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid format: {schema.num_addrs} '
                                    f'entries of {schema.entry_size} words, past the {len(data)} octet(s) left')
            entries = tuple(Data_RouterAddress(
                address=ipaddress.IPv4Address(data[pos:pos + 4]),
                preference=self._read_sint(int.from_bytes(data[pos + 4:pos + 8], 'big'), 32),
                data=data[pos + 8:pos + size],
            ) for pos in range(0, schema.num_addrs * size, size))
            data = data[schema.num_addrs * size:]

        return Data_RouterAdvertisement(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            num_addrs=schema.num_addrs,
            entry_size=schema.entry_size,
            lifetime=schema.lifetime,
            entries=entries,
            data=data,
        )

    def _read_data_type_router_solicitation(self, schema: 'Schema_RouterSolicitation', *,
                                            header: 'Schema_ICMPv4',
                                            length: 'int') -> 'Data_RouterSolicitation':
        """Read ICMP Router Solicitation message.

        Structure of ICMP Router Solicitation message [:rfc:`1256#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        Warns:
            ProtocolWarning: If the code is not 0 (:rfc:`1256#section-4.2`), on
                a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        # NOTE: Wireshark flags a nonzero code; dpkt and Scapy 2.8.0 read it silently.
        if header.code:
            report(f'{self.alias}: [TypeNo {header.type}] invalid code: {header.code}, not 0',
                   verdict=engine_verdict(MIMIC_RULES.router_solicitation_code))
        return Data_RouterSolicitation(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            data=schema.data,
        )

    def _read_data_type_time_exceeded(self, schema: 'Schema_TimeExceeded', *, header: 'Schema_ICMPv4',
                                      length: 'int') -> 'Data_TimeExceeded':
        """Read ICMP Time Exceeded message.

        Structure of ICMP Time Exceeded message [:rfc:`4884#section-4.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     unused    |    Length     |          unused               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Internet Header + leading octets of original datagram    |
           |                                                               |
           |                           //                                  |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The original datagram field and the extension structure after it are
        split as :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram`
        reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionchanged:: 1.13.0

           Reads the length attribute and the extension structure
           (:rfc:`4884#section-4.2`).

        """
        data, extension = self._read_original_datagram(schema.data, words=schema.length, unit=4,
                                                       message=header.type, cut=self._cut_short(schema))
        return Data_TimeExceeded(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            unused=schema.unused,
            datagram_length=schema.length,
            unused_2=schema.unused_2,
            data=data,
            extension=extension,
        )

    def _read_data_type_parameter_problem(self, schema: 'Schema_ParameterProblem', *,
                                          header: 'Schema_ICMPv4',
                                          length: 'int') -> 'Data_ParameterProblem':
        """Read ICMP Parameter Problem message.

        Structure of ICMP Parameter Problem message [:rfc:`4884#section-4.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    Pointer    |    Length     |            unused             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Internet Header + leading octets of original datagram    |
           |                                                               |
           |                           //                                  |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The original datagram field and the extension structure after it are
        split as :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram`
        reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionchanged:: 1.13.0

           Reads the length attribute and the extension structure
           (:rfc:`4884#section-4.3`).

        """
        data, extension = self._read_original_datagram(schema.data, words=schema.length, unit=4,
                                                       message=header.type, cut=self._cut_short(schema))
        return Data_ParameterProblem(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            pointer=schema.pointer,
            datagram_length=schema.length,
            unused=schema.unused,
            data=data,
            extension=extension,
        )

    def _read_data_type_timestamp(self, schema: 'Schema_Timestamp', *, header: 'Schema_ICMPv4',
                                  length: 'int') -> 'Data_Timestamp':
        """Read ICMP Timestamp or Timestamp Reply message.

        Structure of ICMP Timestamp and Timestamp Reply messages [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |      Code     |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Originate Timestamp                                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Receive Timestamp                                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Transmit Timestamp                                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_Timestamp(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            originate=schema.originate,
            receive=schema.receive,
            transmit=schema.transmit,
            data=schema.data,
        )

    def _read_data_type_information(self, schema: 'Schema_Information', *, header: 'Schema_ICMPv4',
                                    length: 'int') -> 'Data_Information':
        """Read ICMP Information Request or Information Reply message.

        Structure of ICMP Information Request and Information Reply messages
        [:rfc:`792`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |      Code     |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_Information(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            data=schema.data,
        )

    def _read_data_type_address_mask(self, schema: 'Schema_AddressMask', *, header: 'Schema_ICMPv4',
                                     length: 'int') -> 'Data_AddressMask':
        """Read ICMP Address Mask Request or Address Mask Reply message.

        Structure of ICMP Address Mask Request and Address Mask Reply messages
        [:rfc:`950#appendix-I`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |      Code     |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |       Sequence Number         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Address Mask                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_AddressMask(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            mask=schema.mask,
            data=schema.data,
        )

    def _read_data_type_traceroute(self, schema: 'Schema_Traceroute', *, header: 'Schema_ICMPv4',
                                   length: 'int') -> 'Data_Traceroute':
        """Read ICMP Traceroute message.

        Structure of ICMP Traceroute message [:rfc:`1393#section-2.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           ID Number           |            unused             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Outbound Hop Count       |       Return Hop Count        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Output Link Speed                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Output Link MTU                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_Traceroute(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            unused=schema.unused,
            outbound_hop=schema.outbound_hop,
            return_hop=schema.return_hop,
            output_link_speed=schema.output_link_speed,
            output_link_mtu=schema.output_link_mtu,
            data=schema.data,
        )

    def _read_data_type_datagram_conversion_error(self, schema: 'Schema_DatagramConversionError', *,
                                                  header: 'Schema_ICMPv4',
                                                  length: 'int') -> 'Data_DatagramConversionError':
        """Read ICMP Datagram Conversion Error message.

        Structure of ICMP Datagram Conversion Error message [:rfc:`1475#section-6.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     type      |     code      |           checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        pointer to problem area                                |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        copy of datagram that could not be converted ....      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_DatagramConversionError(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            pointer=schema.pointer,
            data=schema.data,
        )

    def _read_data_type_where_are_you(self, schema: 'Schema_WhereAreYou', *, header: 'Schema_ICMPv4',
                                      length: 'int') -> 'Data_WhereAreYou':
        """Read ICMP IPv6 Where-Are-You message.

        Structure of ICMP IPv6 Where-Are-You message
        [draft-simpson-ipv6-discov-formats-02 section 1.1]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Extensions ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The extensions are read as :meth:`_read_discovery_extensions` reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        extensions, data = self._read_discovery_extensions(schema.data, message=header.type,
                                                           cut=self._cut_short(schema))
        return Data_WhereAreYou(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            extensions=extensions,
            data=data,
        )

    def _read_data_type_i_am_here(self, schema: 'Schema_IAmHere', *, header: 'Schema_ICMPv4',
                                  length: 'int') -> 'Data_IAmHere':
        """Read ICMP IPv6 I-Am-Here message.

        Structure of ICMP IPv6 I-Am-Here message
        [draft-simpson-ipv6-discov-formats-02 section 1.2]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |        Sequence Number        |          LifeTime             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Extensions ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The extensions are read as :meth:`_read_discovery_extensions` reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        extensions, data = self._read_discovery_extensions(schema.data, message=header.type,
                                                           cut=self._cut_short(schema))
        return Data_IAmHere(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            seq=schema.seq,
            lifetime=schema.lifetime,
            extensions=extensions,
            data=data,
        )

    def _read_data_type_mobile_registration_request(self, schema: 'Schema_MobileRegistrationRequest', *,
                                                    header: 'Schema_ICMPv4',
                                                    length: 'int') -> 'Data_MobileRegistrationRequest':
        """Read ICMP Mobile Registration Request message.

        Structure of ICMP Mobile Registration Request message
        [draft-simpson-ipv6-discov-formats-01 section 1.3], the last revision
        that formats it:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             unused            |          LifeTime             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                         Identification                        +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           ~                           Home Agent                          ~
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           ~                        Care-Of-Address                        ~
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Extensions ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The extensions are read as :meth:`_read_discovery_extensions` reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        extensions, data = self._read_discovery_extensions(schema.data, message=header.type,
                                                           cut=self._cut_short(schema))
        return Data_MobileRegistrationRequest(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            unused=schema.unused,
            lifetime=schema.lifetime,
            identification=schema.identification,
            home_agent=schema.home_agent,
            care_of_address=schema.care_of_address,
            extensions=extensions,
            data=data,
        )

    def _read_data_type_mobile_registration_reply(self, schema: 'Schema_MobileRegistrationReply', *,
                                                  header: 'Schema_ICMPv4',
                                                  length: 'int') -> 'Data_MobileRegistrationReply':
        """Read ICMP Mobile Registration Reply message.

        Structure of ICMP Mobile Registration Reply message
        [draft-simpson-ipv6-discov-formats-01 section 1.4], the last revision
        that formats it:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             unused            |          LifeTime             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                         Identification                        +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Extensions ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        The extensions are read as :meth:`_read_discovery_extensions` reads them.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        extensions, data = self._read_discovery_extensions(schema.data, message=header.type,
                                                           cut=self._cut_short(schema))
        return Data_MobileRegistrationReply(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            unused=schema.unused,
            lifetime=schema.lifetime,
            identification=schema.identification,
            extensions=extensions,
            data=data,
        )

    def _read_data_type_domain_name_request(self, schema: 'Schema_DomainNameRequest', *,
                                            header: 'Schema_ICMPv4',
                                            length: 'int') -> 'Data_DomainNameRequest':
        """Read ICMP Domain Name Request message.

        Structure of ICMP Domain Name Request message [:rfc:`1788#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_DomainNameRequest(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            data=schema.data,
        )

    def _read_data_type_domain_name_reply(self, schema: 'Schema_DomainNameReply', *,
                                          header: 'Schema_ICMPv4',
                                          length: 'int') -> 'Data_DomainNameReply':
        """Read ICMP Domain Name Reply message.

        Structure of ICMP Domain Name Reply message [:rfc:`1788#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |        Sequence Number        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          Time-To-Live                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Names ...
           +-+-+-+-+-+-+-+-

        The names are read as :meth:`_read_domain_names` reads them, but past a
        cut, which leaves them as captured.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        names = ()  # type: tuple[Data_DomainName, ...]
        data = schema.data
        if data and not self._cut_short(schema):
            names, data = self._read_domain_names(self._data[:length], start=length - len(data),
                                                  message=header.type), b''
        return Data_DomainNameReply(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            id=schema.id,
            seq=schema.seq,
            ttl=self._read_sint(schema.ttl, 32),
            names=names,
            data=data,
        )

    def _read_data_type_skip(self, schema: 'Schema_SKIP', *, header: 'Schema_ICMPv4',
                             length: 'int') -> 'Data_SKIP':
        """Read ICMP SKIP message.

        Structure of ICMP SKIP message [draft-ietf-ipsec-skip-adp-00 section 1]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | TYPE=SKIP_ICMP|  CODE         |    CHECKSUM                   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | VER   | RESRVD| Protocol      |    Port Number                |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    nKij       | Kij Algorithms (0-255), 1 byte each           ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    nCrypt     | Crypt Algorithms (0-255), 1 byte each         ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    nmac       | MAC Algorithms (0-255), 1 byte each           ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |    ncomp      | Compression Algorithms (0-255), 1 byte each   ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Each list is its count and as many algorithm octets, the next list
        straight after it. The lists are not decoded past a cut, or at a
        version other than 1, which names another layout.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If a list runs past the message.

        .. versionadded:: 1.13.0

        """
        lists = [None] * 4  # type: list[Optional[tuple[int, ...]]]
        data = schema.data
        if schema.version['version'] == 1 and not self._cut_short(schema):
            offset = 0
            for index, what in enumerate(('Kij', 'Crypt', 'MAC', 'Compression')):
                if offset >= len(data) or offset + 1 + data[offset] > len(data):
                    raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid format: {what} algorithm '
                                        f'list past the {len(data) - offset} octet(s) left')
                lists[index] = tuple(data[offset + 1:offset + 1 + data[offset]])
                offset += 1 + data[offset]
            data = data[offset:]
        return Data_SKIP(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            version=schema.version['version'],
            reserved=schema.version['reserved'],
            protocol=schema.protocol,
            port=schema.port,
            kij=lists[0],
            crypt=lists[1],
            mac=lists[2],
            compression=lists[3],
            data=data,
        )

    def _read_data_type_photuris(self, schema: 'Schema_Photuris', *, header: 'Schema_ICMPv4',
                                 length: 'int') -> 'Data_Photuris':
        """Read ICMP Photuris message.

        Structure of ICMP Photuris message [:rfc:`2521#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Reserved            |          Pointer              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           ~     Original Internet Headers + 64 bits of Payload            ~
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_Photuris(
            type=header.type,
            code=header.code,
            checksum=header.checksum,
            length=length,
            reserved=schema.reserved,
            pointer=schema.pointer,
            data=schema.data,
        )

    def _read_data_type_experimental_mobility(self, schema: 'Schema_ExperimentalMobility', *,
                                              header: 'Schema_ICMPv4',
                                              length: 'int') -> 'Data_ExperimentalMobility':
        """Read ICMP message utilized by experimental mobility protocols.

        Structure of ICMP Experimental Mobility message [:rfc:`4065#section-8`]:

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
        reads it. An FMIPv4 body is checked for the options
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV4_REQUIRED_OPTIONS`
        lists for it, but one the capture cut, which is not decoded.

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        Warns:
            ProtocolWarning: If the code is not one an FMIPv4 subtype defines
                (:rfc:`4988#section-5`), an HI message of code 1 sets its S flag
                (:rfc:`4988#section-5.5`), or a message lacks an option it must
                carry, on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        body, data = self._read_mobility(schema.data, code=schema.subtype, message=header.type,
                                         reserved=schema.reserved, cut=self._cut_short(schema))
        # NOTE: Wireshark, dpkt and Scapy 2.8.0 read the code of a type 41 message silently, and none its body.
        codes = FMIPV4_CODES.get(schema.subtype)
        if codes is not None and header.code not in codes[0]:
            report(f'{self.alias}: [TypeNo {header.type}] [Subtype {schema.subtype}] invalid code: '
                   f'{header.code}, not {codes[1]}',
                   verdict=engine_verdict(MIMIC_RULES.fmipv4_code))
        if isinstance(body, Data_HIMessage) and header.code == 1 and body.s:
            nonconforming(f'{self.alias}: [TypeNo {header.type}] [Subtype {schema.subtype}] invalid flags: '
                          'S set on code 1')
        if isinstance(body, (Data_RtSolPrMessage, Data_PrRtAdvMessage, Data_HIMessage)):
            for scope, kind, values, name in FMIPV4_REQUIRED_OPTIONS.get(schema.subtype, ()):
                if (scope is None or header.code in scope) and not any(
                        option.type == kind and getattr(option, 'code', None) in values for option in body.options):
                    nonconforming(f'{self.alias}: [TypeNo {header.type}] [Subtype {schema.subtype}] missing '
                                  f'required option: {name}')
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

    def _read_data_type_extended_echo_request(self, schema: 'Schema_ExtendedEchoRequest', *,
                                              header: 'Schema_ICMPv4',
                                              length: 'int') -> 'Data_ExtendedEchoRequest':
        """Read ICMP Extended Echo Request message.

        Structure of ICMP Extended Echo Request message [:rfc:`8335#section-2`]:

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
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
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
                                            header: 'Schema_ICMPv4',
                                            length: 'int') -> 'Data_ExtendedEchoReply':
        """Read ICMP Extended Echo Reply message.

        Structure of ICMP Extended Echo Reply message [:rfc:`8335#section-3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Identifier          |Sequence Number|State|Res|A|4|6|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message body schema
            header: parsed ICMP header schema
            length: total length of the current ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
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

    def _make_data_type_none(self, type: 'Enum_Type', message: 'Optional[Data_Unknown]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                             data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_Unknown':
        """Make ICMP message of unknown type.

        Args:
            type: ICMP type.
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

    def _make_data_type_echo(self, type: 'Enum_Type', message: 'Optional[Data_Echo]' = None, /, *,  # pylint: disable=redefined-builtin,unused-argument
                             id: 'int' = 0, seq: 'int' = 0, data: 'bytes' = b'',  # pylint: disable=redefined-builtin
                             **kwargs: 'Any') -> 'Schema_Echo':
        """Make ICMP Echo Request/Reply message.

        Args:
            type: ICMP type.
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

    @_computes('datagram_length')
    def _make_data_type_destination_unreachable(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                message: 'Optional[Data_DestinationUnreachable]' = None, /, *,
                                                unused: 'bytes' = b'\x00',
                                                datagram_length: 'Optional[int]' = None,
                                                next_hop_mtu: 'Optional[int]' = None,
                                                unused_2: 'Optional[bytes]' = None,
                                                data: 'bytes' = b'',
                                                extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                                **kwargs: 'Any') -> 'Schema_DestinationUnreachable':
        """Make ICMP Destination Unreachable message.

        Args:
            type: ICMP type.
            message: message data.
            unused: the unused first octet of the second word.
            datagram_length: length attribute, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_original_datagram`.
            next_hop_mtu: Next-Hop MTU, under code 4 (:rfc:`1191#section-4`).
            unused_2: the unused last two octets of the second word, zeros by
                default; for another code than 4.
            data: original datagram field: the internet header plus leading
                octets of the original datagram.
            extension: ICMP Extension Structure after the original datagram
                field, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not one octet or ``unused_2`` two,
                both ``next_hop_mtu`` and ``unused_2`` are given, a value does
                not fit its field, or the extension structure cannot be made.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Takes the length attribute, the Next-Hop MTU and the extension
           structure (:rfc:`4884#section-4.1`); ``unused`` is the first octet
           of the second word alone.

           A ``datagram_length`` absent from ``message`` is computed, as for a
           fresh message (:issue:`4084`).

        """
        if message is not None:
            unused = self._fill_short_read(message.unused, size=1, model=message, field='data')
            datagram_length, next_hop_mtu = message.get('datagram_length'), message.next_hop_mtu
            unused_2 = message.unused_2 if message.unused_2 is None else self._fill_short_read(
                message.unused_2, size=2, model=message, field='data', offset=2)
            data, extension = message.data, message.extension
        if next_hop_mtu is not None and unused_2 is not None:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] both a next-hop MTU and unused octets given for '
                                'the last two octets of the second word')
        if next_hop_mtu is None:
            last = self._make_octets(b'\x00\x00' if unused_2 is None else unused_2, size=2, name='unused octets')
        else:
            last = self._make_pack(self._make_uint(next_hop_mtu, bits=16, name='next-hop MTU'), size=2)
        octets, words = self._make_original_datagram(data, extension, datagram_length, unit=4, message=type,
                                                     model=message)
        return Schema_DestinationUnreachable(unused=self._make_octets(unused, size=1, name='unused octet'),
                                             length=words, unused_2=last, data=octets)

    def _make_data_type_source_quench(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                      message: 'Optional[Data_SourceQuench]' = None, /, *,
                                      unused: 'bytes' = b'\x00\x00\x00\x00', data: 'bytes' = b'',
                                      **kwargs: 'Any') -> 'Schema_SourceQuench':
        """Make ICMP Source Quench message.

        Args:
            type: ICMP type.
            message: message data.
            unused: the four unused octets.
            data: internet header plus the first eight octets of the
                original datagram's payload.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not four octets.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            unused = self._fill_short_read(message.unused, size=4, model=message, field='data')
            data = message.data
        return Schema_SourceQuench(unused=self._make_octets(unused, size=4, name='unused octets'), data=data)

    def _make_data_type_redirect(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                 message: 'Optional[Data_Redirect]' = None, /, *,
                                 # NOTE: bandit's B104 takes any ``'0.0.0.0'`` for a bind to all interfaces;
                                 # this one is the unspecified gateway a Redirect carries by default (#4005).
                                 gateway: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec B104
                                 data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_Redirect':
        """Make ICMP Redirect message.

        Args:
            type: ICMP type.
            message: message data.
            gateway: gateway internet address.
            data: internet header plus the first eight octets of the
                original datagram's payload.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            gateway, data = message.gateway, message.data
        return Schema_Redirect(gateway=gateway, data=data)

    def _make_data_type_router_advertisement(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                             message: 'Optional[Data_RouterAdvertisement]' = None, /, *,
                                             num_addrs: 'Optional[int]' = None, entry_size: 'Optional[int]' = None,
                                             lifetime: 'int' = 0,
                                             entries: 'Iterable[Data_RouterAddress | Mapping[str, Any]]' = (),
                                             data: 'bytes' = b'',
                                             **kwargs: 'Any') -> 'Schema_RouterAdvertisement':
        """Make ICMP Router Advertisement message.

        Args:
            type: ICMP type.
            message: message data.
            num_addrs: number of router addresses; that of ``entries`` by default.
            entry_size: 32-bit words of each entry; that of ``entries`` by
                default, or 2 without one.
            lifetime: lifetime, in seconds.
            entries: router address entries, see :meth:`_make_router_addresses`.
            data: octets after the entries.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``num_addrs`` or ``entry_size`` does not count
                ``entries``, or a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            num_addrs, entry_size, lifetime = message.num_addrs, message.entry_size, message.lifetime
            entries, data = message.entries, message.data
        items = tuple(entries)
        octets, size = self._make_router_addresses(items, message=type)
        if items and num_addrs is not None and num_addrs != len(items):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid number of addresses: {num_addrs!r}, '
                                f'for {len(items)} entries')
        if size is not None and entry_size is not None and entry_size != size:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid address entry size: {entry_size!r}, '
                                f'for entries of {size} words')
        return Schema_RouterAdvertisement(
            num_addrs=self._make_uint(len(items) if num_addrs is None else num_addrs, bits=8,
                                      name='number of addresses'),
            entry_size=self._make_uint((2 if size is None else size) if entry_size is None else entry_size, bits=8,
                                       name='address entry size'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            data=octets + bytes(data),
        )

    def _make_data_type_router_solicitation(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                            message: 'Optional[Data_RouterSolicitation]' = None, /, *,
                                            reserved: 'bytes' = b'\x00\x00\x00\x00', data: 'bytes' = b'',
                                            **kwargs: 'Any') -> 'Schema_RouterSolicitation':
        """Make ICMP Router Solicitation message.

        Args:
            type: ICMP type.
            message: message data.
            reserved: the four reserved octets.
            data: octets after the reserved word.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved = self._fill_short_read(message.reserved, size=4, model=message, field='data')
            data = message.data
        return Schema_RouterSolicitation(reserved=self._make_octets(reserved, size=4, name='reserved octets'),
                                         data=data)

    @_computes('datagram_length')
    def _make_data_type_time_exceeded(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                      message: 'Optional[Data_TimeExceeded]' = None, /, *,
                                      unused: 'bytes' = b'\x00', datagram_length: 'Optional[int]' = None,
                                      unused_2: 'bytes' = b'\x00\x00', data: 'bytes' = b'',
                                      extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                      **kwargs: 'Any') -> 'Schema_TimeExceeded':
        """Make ICMP Time Exceeded message.

        Args:
            type: ICMP type.
            message: message data.
            unused: the unused first octet of the second word.
            datagram_length: length attribute, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_original_datagram`.
            unused_2: the unused last two octets of the second word.
            data: original datagram field: the internet header plus leading
                octets of the original datagram.
            extension: ICMP Extension Structure after the original datagram
                field, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not one octet or ``unused_2`` two,
                a value does not fit its field, or the extension structure
                cannot be made.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Takes the length attribute and the extension structure
           (:rfc:`4884#section-4.2`); ``unused`` is the first octet of the
           second word alone.

           A ``datagram_length`` absent from ``message`` is computed, as for a
           fresh message (:issue:`4084`).

        """
        if message is not None:
            unused = self._fill_short_read(message.unused, size=1, model=message, field='data')
            datagram_length = message.get('datagram_length')
            unused_2 = self._fill_short_read(message.unused_2, size=2, model=message, field='data', offset=2)
            data, extension = message.data, message.extension
        octets, words = self._make_original_datagram(data, extension, datagram_length, unit=4, message=type,
                                                     model=message)
        return Schema_TimeExceeded(unused=self._make_octets(unused, size=1, name='unused octet'), length=words,
                                   unused_2=self._make_octets(unused_2, size=2, name='unused octets'), data=octets)

    @_computes('datagram_length')
    def _make_data_type_parameter_problem(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                          message: 'Optional[Data_ParameterProblem]' = None, /, *,
                                          pointer: 'int' = 0, datagram_length: 'Optional[int]' = None,
                                          unused: 'bytes' = b'\x00\x00', data: 'bytes' = b'',
                                          extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                          **kwargs: 'Any') -> 'Schema_ParameterProblem':
        """Make ICMP Parameter Problem message.

        Args:
            type: ICMP type.
            message: message data.
            pointer: pointer to the octet of the original datagram that
                caused the error.
            datagram_length: length attribute, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_original_datagram`.
            unused: the unused last two octets of the second word.
            data: original datagram field: the internet header plus leading
                octets of the original datagram.
            extension: ICMP Extension Structure after the original datagram
                field, see :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._make_extension`.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not two octets, a value does not
                fit its field, or the extension structure cannot be made.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           Takes the length attribute and the extension structure
           (:rfc:`4884#section-4.3`); ``unused`` is the last two octets of the
           second word.

           A ``datagram_length`` absent from ``message`` is computed, as for a
           fresh message (:issue:`4084`).

        """
        if message is not None:
            pointer, datagram_length = message.pointer, message.get('datagram_length')
            unused = self._fill_short_read(message.unused, size=2, model=message, field='data', offset=2)
            data, extension = message.data, message.extension
        octets, words = self._make_original_datagram(data, extension, datagram_length, unit=4, message=type,
                                                     model=message)
        return Schema_ParameterProblem(pointer=pointer, length=words,
                                       unused=self._make_octets(unused, size=2, name='unused octets'),
                                       data=octets)

    def _make_data_type_timestamp(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                  message: 'Optional[Data_Timestamp]' = None, /, *,
                                  id: 'int' = 0, seq: 'int' = 0, originate: 'int' = 0,  # pylint: disable=redefined-builtin
                                  receive: 'int' = 0, transmit: 'int' = 0, data: 'bytes' = b'',
                                  **kwargs: 'Any') -> 'Schema_Timestamp':
        """Make ICMP Timestamp or Timestamp Reply message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier.
            seq: sequence number.
            originate: originate timestamp.
            receive: receive timestamp.
            transmit: transmit timestamp.
            data: octets after the timestamps.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, data = message.id, message.seq, message.data
            originate, receive, transmit = message.originate, message.receive, message.transmit
        return Schema_Timestamp(
            id=self._make_uint(id, bits=16, name='identifier'),
            seq=self._make_uint(seq, bits=16, name='sequence number'),
            originate=self._make_uint(originate, bits=32, name='originate timestamp'),
            receive=self._make_uint(receive, bits=32, name='receive timestamp'),
            transmit=self._make_uint(transmit, bits=32, name='transmit timestamp'),
            data=data,
        )

    def _make_data_type_information(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                    message: 'Optional[Data_Information]' = None, /, *,
                                    id: 'int' = 0, seq: 'int' = 0, data: 'bytes' = b'',  # pylint: disable=redefined-builtin
                                    **kwargs: 'Any') -> 'Schema_Information':
        """Make ICMP Information Request or Information Reply message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier.
            seq: sequence number.
            data: octets after the sequence number.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, data = message.id, message.seq, message.data
        return Schema_Information(id=self._make_uint(id, bits=16, name='identifier'),
                                  seq=self._make_uint(seq, bits=16, name='sequence number'), data=data)

    def _make_data_type_address_mask(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                     message: 'Optional[Data_AddressMask]' = None, /, *,
                                     id: 'int' = 0, seq: 'int' = 0,  # pylint: disable=redefined-builtin
                                     # NOTE: bandit's B104 takes any ``'0.0.0.0'`` for a bind to all interfaces;
                                     # this one is the all-zero mask an Address Mask carries by default (#4005).
                                     mask: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec B104
                                     data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_AddressMask':
        """Make ICMP Address Mask Request or Address Mask Reply message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier.
            seq: sequence number.
            mask: address mask.
            data: octets after the address mask.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, mask, data = message.id, message.seq, message.mask, message.data
        return Schema_AddressMask(id=self._make_uint(id, bits=16, name='identifier'),
                                  seq=self._make_uint(seq, bits=16, name='sequence number'), mask=mask, data=data)

    def _make_data_type_traceroute(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                   message: 'Optional[Data_Traceroute]' = None, /, *,
                                   id: 'int' = 0, unused: 'bytes' = b'\x00\x00',  # pylint: disable=redefined-builtin
                                   outbound_hop: 'int' = 0, return_hop: 'int' = 0, output_link_speed: 'int' = 0,
                                   output_link_mtu: 'int' = 0, data: 'bytes' = b'',
                                   **kwargs: 'Any') -> 'Schema_Traceroute':
        """Make ICMP Traceroute message.

        Args:
            type: ICMP type.
            message: message data.
            id: ID number.
            unused: the two unused octets.
            outbound_hop: outbound hop count.
            return_hop: return hop count.
            output_link_speed: output link speed.
            output_link_mtu: output link MTU.
            data: octets after the output link MTU.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not two octets, or a value does not
                fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, outbound_hop, return_hop = message.id, message.outbound_hop, message.return_hop
            unused = self._fill_short_read(message.unused, size=2, model=message, field='data', offset=2)
            output_link_speed, output_link_mtu, data = message.output_link_speed, message.output_link_mtu, message.data
        return Schema_Traceroute(
            id=self._make_uint(id, bits=16, name='ID number'),
            unused=self._make_octets(unused, size=2, name='unused octets'),
            outbound_hop=self._make_uint(outbound_hop, bits=16, name='outbound hop count'),
            return_hop=self._make_uint(return_hop, bits=16, name='return hop count'),
            output_link_speed=self._make_uint(output_link_speed, bits=32, name='output link speed'),
            output_link_mtu=self._make_uint(output_link_mtu, bits=32, name='output link MTU'),
            data=data,
        )

    def _make_data_type_datagram_conversion_error(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                  message: 'Optional[Data_DatagramConversionError]' = None, /, *,
                                                  pointer: 'int' = 0, data: 'bytes' = b'',
                                                  **kwargs: 'Any') -> 'Schema_DatagramConversionError':
        """Make ICMP Datagram Conversion Error message.

        Args:
            type: ICMP type.
            message: message data.
            pointer: pointer to the problem area.
            data: copy of the datagram that could not be converted.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``pointer`` does not fit in 32 bits.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            pointer, data = message.pointer, message.data
        return Schema_DatagramConversionError(pointer=self._make_uint(pointer, bits=32, name='pointer'), data=data)

    def _make_data_type_where_are_you(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                      message: 'Optional[Data_WhereAreYou]' = None, /, *,
                                      reserved: 'bytes' = b'\x00\x00\x00\x00',
                                      extensions: 'Iterable[Data_DiscoveryExtension | Mapping[str, Any]]' = (),
                                      data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_WhereAreYou':
        """Make ICMP IPv6 Where-Are-You message.

        Args:
            type: ICMP type.
            message: message data.
            reserved: the four reserved octets.
            extensions: extensions, see :meth:`_make_discovery_extensions`.
            data: octets of the extensions, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or the
                extensions cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved = self._fill_short_read(message.reserved, size=4, model=message, field='data')
            extensions, data = message.extensions, message.data
        return Schema_WhereAreYou(reserved=self._make_octets(reserved, size=4, name='reserved octets'),
                                  data=self._make_discovery_extensions(extensions, data, message=type))

    def _make_data_type_i_am_here(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                  message: 'Optional[Data_IAmHere]' = None, /, *,
                                  seq: 'int' = 0, lifetime: 'int' = 0,
                                  extensions: 'Iterable[Data_DiscoveryExtension | Mapping[str, Any]]' = (),
                                  data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_IAmHere':
        """Make ICMP IPv6 I-Am-Here message.

        Args:
            type: ICMP type.
            message: message data.
            seq: sequence number.
            lifetime: lifetime, in hundredths of seconds.
            extensions: extensions, see :meth:`_make_discovery_extensions`.
            data: octets of the extensions, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field, or the
                extensions cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            seq, lifetime, extensions, data = message.seq, message.lifetime, message.extensions, message.data
        return Schema_IAmHere(seq=self._make_uint(seq, bits=16, name='sequence number'),
                              lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
                              data=self._make_discovery_extensions(extensions, data, message=type))

    def _make_data_type_mobile_registration_request(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                    message: 'Optional[Data_MobileRegistrationRequest]' = None, /, *,
                                                    unused: 'bytes' = b'\x00\x00', lifetime: 'int' = 0,
                                                    identification: 'int' = 0,
                                                    home_agent: 'IPv6Address | str | bytes | int' = '::',
                                                    care_of_address: 'IPv6Address | str | bytes | int' = '::',
                                                    extensions: 'Iterable[Data_DiscoveryExtension | Mapping[str, Any]]' = (),  # pylint: disable=line-too-long
                                                    data: 'bytes' = b'',
                                                    **kwargs: 'Any') -> 'Schema_MobileRegistrationRequest':
        """Make ICMP Mobile Registration Request message.

        Args:
            type: ICMP type.
            message: message data.
            unused: the two unused octets.
            lifetime: lifetime, in seconds.
            identification: identification.
            home_agent: home agent.
            care_of_address: care-of address.
            extensions: extensions, see :meth:`_make_discovery_extensions`.
            data: octets of the extensions, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not two octets, a value does not fit
                its field, or the extensions cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            unused = self._fill_short_read(message.unused, size=2, model=message, field='data')
            lifetime, identification = message.lifetime, message.identification
            home_agent, care_of_address = message.home_agent, message.care_of_address
            extensions, data = message.extensions, message.data
        return Schema_MobileRegistrationRequest(
            unused=self._make_octets(unused, size=2, name='unused octets'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            identification=self._make_uint(identification, bits=64, name='identification'),
            home_agent=home_agent,
            care_of_address=care_of_address,
            data=self._make_discovery_extensions(extensions, data, message=type),
        )

    def _make_data_type_mobile_registration_reply(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                                  message: 'Optional[Data_MobileRegistrationReply]' = None, /, *,
                                                  unused: 'bytes' = b'\x00\x00', lifetime: 'int' = 0,
                                                  identification: 'int' = 0,
                                                  extensions: 'Iterable[Data_DiscoveryExtension | Mapping[str, Any]]' = (),  # pylint: disable=line-too-long
                                                  data: 'bytes' = b'',
                                                  **kwargs: 'Any') -> 'Schema_MobileRegistrationReply':
        """Make ICMP Mobile Registration Reply message.

        Args:
            type: ICMP type.
            message: message data.
            unused: the two unused octets.
            lifetime: lifetime, in seconds.
            identification: identification, copied from the request.
            extensions: extensions, see :meth:`_make_discovery_extensions`.
            data: octets of the extensions, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``unused`` is not two octets, a value does not fit
                its field, or the extensions cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            unused = self._fill_short_read(message.unused, size=2, model=message, field='data')
            lifetime, identification = message.lifetime, message.identification
            extensions, data = message.extensions, message.data
        return Schema_MobileRegistrationReply(
            unused=self._make_octets(unused, size=2, name='unused octets'),
            lifetime=self._make_uint(lifetime, bits=16, name='lifetime'),
            identification=self._make_uint(identification, bits=64, name='identification'),
            data=self._make_discovery_extensions(extensions, data, message=type),
        )

    def _make_data_type_domain_name_request(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                            message: 'Optional[Data_DomainNameRequest]' = None, /, *,
                                            id: 'int' = 0, seq: 'int' = 0, data: 'bytes' = b'',  # pylint: disable=redefined-builtin
                                            **kwargs: 'Any') -> 'Schema_DomainNameRequest':
        """Make ICMP Domain Name Request message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier.
            seq: sequence number.
            data: octets after the sequence number.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, data = message.id, message.seq, message.data
        return Schema_DomainNameRequest(id=self._make_uint(id, bits=16, name='identifier'),
                                        seq=self._make_uint(seq, bits=16, name='sequence number'), data=data)

    def _make_data_type_domain_name_reply(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                          message: 'Optional[Data_DomainNameReply]' = None, /, *,
                                          id: 'int' = 0, seq: 'int' = 0, ttl: 'int' = 0,  # pylint: disable=redefined-builtin
                                          names: 'Iterable[Data_DomainName | Mapping[str, Any] | str]' = (),
                                          data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_DomainNameReply':
        """Make ICMP Domain Name Reply message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier, copied from the request.
            seq: sequence number, copied from the request.
            ttl: time-to-live, in seconds, signed.
            names: names, see :meth:`_make_domain_names`.
            data: octets of the names, in their place.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If both ``names`` and ``data`` are given, a value
                does not fit its field, or a name cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            id, seq, ttl, names, data = message.id, message.seq, message.ttl, message.names, message.data
        items = tuple(names)
        if items and data:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] both names and the octets in their place given')
        return Schema_DomainNameReply(
            id=self._make_uint(id, bits=16, name='identifier'),
            seq=self._make_uint(seq, bits=16, name='sequence number'),
            ttl=self._make_sint(ttl, bits=32, name='time-to-live'),
            data=self._make_domain_names(items, message=type) + bytes(data),
        )

    def _make_data_type_skip(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                             message: 'Optional[Data_SKIP]' = None, /, *,
                             version: 'int' = 1, reserved: 'int' = 0, protocol: 'int' = 0, port: 'int' = 0,
                             kij: 'Optional[Iterable[int]]' = (), crypt: 'Optional[Iterable[int]]' = (),
                             mac: 'Optional[Iterable[int]]' = (), compression: 'Optional[Iterable[int]]' = (),
                             data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_SKIP':
        """Make ICMP SKIP message.

        Args:
            type: ICMP type.
            message: message data.
            version: version.
            reserved: the four reserved bits.
            protocol: protocol of the communications end-point.
            port: port number of the communications end-point.
            kij: Kij algorithms; :data:`None`, as the other three, to write no
                list, ``data`` in their place.
            crypt: Crypt algorithms.
            mac: MAC algorithms.
            compression: compression algorithms.
            data: octets after the lists.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If some lists are :data:`None` and others are not,
                or a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, reserved, protocol, port = message.version, message.reserved, message.protocol, message.port
            kij, crypt, mac = message.kij, message.crypt, message.mac
            compression, data = message.compression, message.data
        lists = (kij, crypt, mac, compression)
        octets = b''
        if any(item is not None for item in lists):
            if any(item is None for item in lists):
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid algorithm lists: some given and '
                                    'some not, which the counts before each cannot give')
            for what, item in zip(('Kij', 'Crypt', 'MAC', 'Compression'), cast('tuple[Iterable[int], ...]', lists)):
                values = tuple(self._make_uint(value, bits=8, name=f'{what} algorithm') for value in item)
                octets += bytes([self._make_uint(len(values), bits=8, name=f'{what} algorithm count'), *values])
        return Schema_SKIP(
            version={
                'version': self._make_uint(version, bits=4, name='version'),
                'reserved': self._make_uint(reserved, bits=4, name='reserved bits'),
            },
            protocol=self._make_uint(protocol, bits=8, name='protocol'),
            port=self._make_uint(port, bits=16, name='port number'),
            data=octets + bytes(data),
        )

    def _make_data_type_photuris(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                 message: 'Optional[Data_Photuris]' = None, /, *,
                                 reserved: 'bytes' = b'\x00\x00', pointer: 'int' = 0, data: 'bytes' = b'',
                                 **kwargs: 'Any') -> 'Schema_Photuris':
        """Make ICMP Photuris message.

        Args:
            type: ICMP type.
            message: message data.
            reserved: the two reserved octets.
            pointer: offset of the Security Parameters Index in the original
                datagram.
            data: original internet headers plus the first eight octets of
                the payload.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed message body schema.

        Raises:
            ProtocolError: If ``reserved`` is not two octets, or ``pointer``
                does not fit in 16 bits.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved = self._fill_short_read(message.reserved, size=2, model=message, field='data')
            pointer, data = message.pointer, message.data
        return Schema_Photuris(reserved=self._make_octets(reserved, size=2, name='reserved octets'),
                               pointer=self._make_uint(pointer, bits=16, name='pointer'), data=data)

    def _make_data_type_experimental_mobility(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_ExperimentalMobility]' = None, /, *,
                                              subtype: 'Enum_MobilitySubtype | int' = Enum_MobilitySubtype.CARD,
                                              reserved: 'bytes' = b'\x00\x00\x00',
                                              body: 'Optional[Data_MobilityMessage | Mapping[str, Any]]' = None,
                                              data: 'bytes' = b'',
                                              **kwargs: 'Any') -> 'Schema_ExperimentalMobility':
        """Make ICMP message utilized by experimental mobility protocols.

        Args:
            type: ICMP type.
            message: message data.
            subtype: subtype.
            reserved: the three reserved octets; an FMIPv4 body lays them out,
                and nonzero ones are refused unless they match what the body
                lays out.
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

    def _make_data_type_extended_echo_request(self, type: 'Enum_Type',  # pylint: disable=redefined-builtin,unused-argument
                                              message: 'Optional[Data_ExtendedEchoRequest]' = None, /, *,
                                              id: 'int' = 0, seq: 'int' = 0, reserved: 'int' = 0,  # pylint: disable=redefined-builtin
                                              local: 'bool' = False,
                                              extension: 'Optional[Data_Extension | Mapping[str, Any]]' = None,
                                              data: 'bytes' = b'',
                                              **kwargs: 'Any') -> 'Schema_ExtendedEchoRequest':
        """Make ICMP Extended Echo Request message.

        Args:
            type: ICMP type.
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
        """Make ICMP Extended Echo Reply message.

        Args:
            type: ICMP type.
            message: message data.
            id: identifier, copied from the request.
            seq: sequence number, copied from the request.
            state: state of the ARP table entry for the probed interface.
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

    def _make_router_addresses(self, entries: 'tuple[Data_RouterAddress | Mapping[str, Any], ...]', *,
                               message: 'int') -> 'tuple[bytes, Optional[int]]':
        """Make the router address entries of a Router Advertisement message.

        Args:
            entries: each a data model, or a mapping of ``address`` and, by
                default zero and none, ``preference`` and ``data``, the words
                after the preference level
            message: type of the message

        Returns:
            Octets of the entries, and the words of each; :data:`None` without
            an entry.

        Raises:
            ProtocolError: If an item is neither, a value does not fit its
                field, its ``data`` is not a whole number of words, or two
                entries are of different sizes, which one entry size cannot
                give.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        octets, sizes = b'', set()  # type: bytes, set[int]
        for item in entries:
            if isinstance(item, Data_RouterAddress):
                address, preference, data = item.address, item.preference, item.data  # type: Any, Any, bytes
            elif isinstance(item, collections.abc.Mapping):
                self._check_entry(item, Data_RouterAddress, name=f'[TypeNo {message}] [entry]')
                address, preference, data = item.get('address'), item.get('preference', 0), bytes(item.get('data', b''))
            else:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid router address entry: {item!r}')
            if len(data) % 4:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid router address entry: '
                                    f'{len(data)} octet(s) after the preference level, not whole words')
            try:
                packed = ipaddress.IPv4Address(address).packed
            except (ValueError, TypeError) as exc:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid router address: {address!r}') from exc
            value = self._make_sint(preference, bits=32, name='preference level')
            octets += packed + value.to_bytes(4, 'big') + data
            sizes.add(2 + len(data) // 4)
        if len(sizes) > 1:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid router address entries: of '
                                f'{len(sizes)} sizes, which one entry size cannot give')
        return octets, (sizes.pop() if sizes else None)

    def _read_discovery_extensions(self, data: 'bytes', *, message: 'int',
                                   cut: 'bool') -> 'tuple[tuple[Data_DiscoveryExtension, ...], bytes]':
        """Read the extensions of an IPv6 discovery message (draft-simpson-ipv6-discov-formats-02 section 2).

        Structure of an extension, its data left as captured; a Single Pad
        (type 0) is its type octet alone:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-
           |   Extension   |    Length     |    Data ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-

        Past a cut nothing is decoded, so all of ``data`` is kept as its octets.

        Args:
            data: octets of the extensions
            message: type of the message
            cut: whether the capture cut the message short, see
                :meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP._cut_short`

        Returns:
            The extensions, in order, and the octets kept.

        Raises:
            ProtocolError: If an extension runs past ``data``.

        .. versionadded:: 1.13.0

        """
        if cut:
            return (), data
        items = []  # type: list[Data_DiscoveryExtension]
        offset = 0
        while offset < len(data):
            kind = data[offset]
            if not kind:
                items.append(Data_DiscoveryExtension(type=0, length=None, data=b''))
                offset += 1
                continue
            if offset + 2 > len(data) or offset + 2 + data[offset + 1] > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: extension {kind} past the '
                                    f'{len(data) - offset} octet(s) left')
            size = data[offset + 1]
            items.append(Data_DiscoveryExtension(type=kind, length=size, data=data[offset + 2:offset + 2 + size]))
            offset += 2 + size
        return tuple(items), b''

    def _make_discovery_extensions(self, items: 'Iterable[Data_DiscoveryExtension | Mapping[str, Any]]',
                                   data: 'bytes', *, message: 'int') -> 'bytes':
        """Make the extensions of an IPv6 discovery message.

        Args:
            items: each a data model, or a mapping of ``type``, ``data`` and, by
                default the octets of ``data``, ``length``; a Single Pad has
                neither of the last two
            data: octets of the extensions, in their place
            message: type of the message

        Returns:
            Octets of the extensions.

        Raises:
            ProtocolError: If both ``items`` and ``data`` are given, an item is
                neither, its ``length`` does not count its data, a Single Pad
                has either, or a value does not fit its field.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        octets = b''
        for item in items:
            if isinstance(item, Data_DiscoveryExtension):
                kind, length, body = item.type, item.length, item.data  # type: Any, Optional[int], bytes
            elif isinstance(item, collections.abc.Mapping):
                self._check_entry(item, Data_DiscoveryExtension, name=f'[TypeNo {message}] [extension]')
                kind, length, body = item.get('type', 0), item.get('length'), bytes(item.get('data', b''))
            else:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension: {item!r}')
            kind = self._make_uint(kind, bits=8, name='extension type')
            if not kind:
                if length is not None or body:
                    raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid Single Pad: a length or data '
                                        'given, which it has neither of')
                octets += b'\x00'
                continue
            length = len(body) if length is None else self._make_uint(length, bits=8, name='extension length')
            if length != len(body):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension length: {length}, for '
                                    f'{len(body)} octet(s) of data')
            octets += bytes([kind, length]) + body
        if octets and data:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] both extensions and the octets in their place '
                                'given')
        return octets + bytes(data)

    def _read_domain_names(self, octets: 'bytes', *, start: 'int', message: 'int') -> 'tuple[Data_DomainName, ...]':
        """Read the names of a Domain Name Reply message (:rfc:`1788#section-1.3`).

        Each name is labels as :rfc:`1035#section-3.1` writes them, and may end
        at a compression pointer, an offset from the message's Type field.

        Args:
            octets: octets of the message, from its Type field
            start: offset of the first name
            message: type of the message

        Returns:
            The names, in order.

        Raises:
            ProtocolError: If a name runs past the message, holds a label type
                other than a plain label or a pointer, or its pointers loop.

        Warns:
            ProtocolWarning: If a name is longer than the 255 octets of
                :rfc:`1788#section-1.3`, on a parse or a rebuild; refused on a
                construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        names = []  # type: list[Data_DomainName]
        pos = start
        while pos < len(octets):
            labels, literal, pointer, pos = read_name(octets, pos, alias=f'{self.alias}: [TypeNo {message}]')
            if name_length(labels) > NAME_LIMIT:
                nonconforming(f'{self.alias}: [TypeNo {message}] invalid domain name: {name_length(labels)} '
                              f'octets, over {NAME_LIMIT}')
            names.append(Data_DomainName(name=name_to_text(labels), labels=labels, literal=literal, pointer=pointer))
        return tuple(names)

    def _make_domain_names(self, items: 'tuple[Data_DomainName | Mapping[str, Any] | str, ...]', *,
                           message: 'int') -> 'bytes':
        """Make the names of a Domain Name Reply message.

        Args:
            items: each a data model; a mapping of ``labels`` or ``name`` and,
                by default every label and none, ``literal`` and ``pointer``; or
                a name in presentation form
            message: type of the message

        Returns:
            Octets of the names.

        Raises:
            ProtocolError: If an item is neither, its ``name`` and ``labels``
                disagree, or a name cannot be made, see
                :func:`~pcapkit.corekit.schema.domain_name.make_name`.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        alias = f'{self.alias}: [TypeNo {message}]'
        octets = b''
        for item in items:
            if isinstance(item, Data_DomainName):
                labels, literal, pointer = (item.labels, item.literal,
                                            item.pointer)  # type: Any, Optional[int], Optional[int]
            elif isinstance(item, collections.abc.Mapping):
                self._check_entry(item, Data_DomainName, name=f'[TypeNo {message}] [name]')
                labels, literal, pointer = item.get('labels'), item.get('literal'), item.get('pointer')
                if labels is None:
                    labels = text_to_labels(item.get('name', ''), alias=alias)
                elif 'name' in item and text_to_labels(item['name'], alias=alias) != tuple(labels):
                    raise ProtocolError(f'{alias} invalid domain name: {item["name"]!r} is not its labels')
            elif isinstance(item, str):
                labels, literal, pointer = text_to_labels(item, alias=alias), None, None
            else:
                raise ProtocolError(f'{alias} invalid domain name: {item!r}')
            octets += make_name(tuple(labels), literal=literal, pointer=pointer, alias=alias)
        return octets

    def _checksum_octets(self, data: 'bytes') -> 'bytes':
        """The octets the checksum covers.

        For an FMIPv4 message, "the Checksum and the Reserved fields are set to
        0" (:rfc:`4988#section-5.3` to :rfc:`4988#section-5.6`), the bits
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV4_RESERVED_BITS`
        gives. Under :envvar:`PCAPKIT_MIMIC` they are kept, as each engine sums
        the message as it is (:ref:`mimic-mode-icmpv4`).

        Args:
            data: Octets of the message.

        Returns:
            ``data``, with those bits 0 under no :envvar:`PCAPKIT_MIMIC` value.

        .. versionadded:: 1.13.0

        """
        if (engine_verdict(MIMIC_RULES.fmipv4_checksum) != Verdict.ACCEPT and len(data) > 5
                and data[0] == Enum_Type.ICMP_messages_utilized_by_experimental_mobility_protocols_such_as_Seamoby):
            reserved = FMIPV4_RESERVED_BITS.get(data[4])
            if reserved is not None:
                octets = bytearray(data)
                octets[5] &= ~reserved
                return bytes(octets)
        return data
