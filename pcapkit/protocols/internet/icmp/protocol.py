# -*- coding: utf-8 -*-
"""ICMP - Internet Control Message Protocol
==============================================

.. module:: pcapkit.protocols.internet.icmp.protocol

:mod:`pcapkit.protocols.internet.icmp.protocol` contains
:class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` only,
which is a base class for Internet Control Message
Protocol (ICMP) protocol family [*]_, e.g.
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` and
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`. Constructing the base gives the
one its ``version`` keyword names, from octets or from fields, and is refused
without it, since an ICMP message carries no version of its own. Its
:meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP.from_data` gives the one whose data
model it is handed (:issue:`2574`).

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol

.. versionadded:: 1.6.0

"""
import collections
import collections.abc
import ipaddress
from typing import TYPE_CHECKING, Generic, cast, overload

from pcapkit.const.icmp.card_option_type import CARDOptionType as Enum_CARDOptionType
from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as Enum_CXTPMessageType
from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode as Enum_FMIPv4AddressCode
from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as Enum_FMIPv4OptionType
from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as Enum_MobilitySubtype
from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.const.mh.lla_code import LLACode as Enum_LLACode
from pcapkit.corekit.checksum.spec import Checksum, Cover, compute_declared, verify_declared
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.short_read import (carry_cut, cut_at, cut_on_its_own, field_cut,
                                               hoist_short_read)
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.data import Data
from pcapkit.protocols.internet.icmp.const import (_SCAPY_EXTENSIONS, EXTENDED_INFORMATION_MESSAGES,
                                                   FMIPV4_CODES, FMIPV4_MESSAGES, FMIPV6_CODES,
                                                   FMIPV6_MESSAGES,
                                                   INTERFACE_IDENTIFICATION_MESSAGES,
                                                   INTERFACE_INFORMATION_MESSAGES,
                                                   MPLS_LABEL_STACK_MESSAGES, REFLECT_ALL_MESSAGES)
from pcapkit.protocols.internet.icmp.data import AddressSubObject as Data_AddressSubObject
from pcapkit.protocols.internet.icmp.data import CARDMessage as Data_CARDMessage
from pcapkit.protocols.internet.icmp.data import CARDOption as Data_CARDOption
from pcapkit.protocols.internet.icmp.data import CARDReplyOption as Data_CARDReplyOption
from pcapkit.protocols.internet.icmp.data import CARDRequestOption as Data_CARDRequestOption
from pcapkit.protocols.internet.icmp.data import CARDSignatureOption as Data_CARDSignatureOption
from pcapkit.protocols.internet.icmp.data import CARDSubOption as Data_CARDSubOption
from pcapkit.protocols.internet.icmp.data import ContextDataBlock as Data_ContextDataBlock
from pcapkit.protocols.internet.icmp.data import ContextStatus as Data_ContextStatus
from pcapkit.protocols.internet.icmp.data import CTAAMessage as Data_CTAAMessage
from pcapkit.protocols.internet.icmp.data import CTARMessage as Data_CTARMessage
from pcapkit.protocols.internet.icmp.data import CXTPMessage as Data_CXTPMessage
from pcapkit.protocols.internet.icmp.data import \
    ExtendedInformationObject as Data_ExtendedInformationObject
from pcapkit.protocols.internet.icmp.data import \
    ExtendedInterfaceInformationObject as Data_ExtendedInterfaceInformationObject
from pcapkit.protocols.internet.icmp.data import Extension as Data_Extension
from pcapkit.protocols.internet.icmp.data import ExtensionObject as Data_ExtensionObject
from pcapkit.protocols.internet.icmp.data import \
    FMIPv4LinkLayerAddressOption as Data_FMIPv4LinkLayerAddressOption
from pcapkit.protocols.internet.icmp.data import \
    FMIPv4NewIPv4AddressOption as Data_FMIPv4NewIPv4AddressOption
from pcapkit.protocols.internet.icmp.data import \
    FMIPv4NewRouterPrefixInformationOption as Data_FMIPv4NewRouterPrefixInformationOption
from pcapkit.protocols.internet.icmp.data import FMIPv4Option as Data_FMIPv4Option
from pcapkit.protocols.internet.icmp.data import HAckMessage as Data_HAckMessage
from pcapkit.protocols.internet.icmp.data import HIMessage as Data_HIMessage
from pcapkit.protocols.internet.icmp.data import \
    InterfaceIdentificationByAddress as Data_InterfaceIdentificationByAddress
from pcapkit.protocols.internet.icmp.data import \
    InterfaceIdentificationByIndex as Data_InterfaceIdentificationByIndex
from pcapkit.protocols.internet.icmp.data import \
    InterfaceIdentificationByName as Data_InterfaceIdentificationByName
from pcapkit.protocols.internet.icmp.data import \
    InterfaceInformationObject as Data_InterfaceInformationObject
from pcapkit.protocols.internet.icmp.data import LabelStackEntry as Data_LabelStackEntry
from pcapkit.protocols.internet.icmp.data import MobilityMessage as Data_MobilityMessage
from pcapkit.protocols.internet.icmp.data import MPLSLabelStackObject as Data_MPLSLabelStackObject
from pcapkit.protocols.internet.icmp.data import NameSubObject as Data_NameSubObject
from pcapkit.protocols.internet.icmp.data import \
    NodeIdentificationObject as Data_NodeIdentificationObject
from pcapkit.protocols.internet.icmp.data import PrRtAdvMessage as Data_PrRtAdvMessage
from pcapkit.protocols.internet.icmp.data import ReflectAllObject as Data_ReflectAllObject
from pcapkit.protocols.internet.icmp.data import RtSolPrMessage as Data_RtSolPrMessage
from pcapkit.protocols.internet.icmp.data import UnknownCARDOption as Data_UnknownCARDOption
from pcapkit.protocols.internet.icmp.data import UnknownCXTPMessage as Data_UnknownCXTPMessage
from pcapkit.protocols.internet.icmp.data import UnknownFMIPv4Option as Data_UnknownFMIPv4Option
from pcapkit.protocols.internet.icmp.data import UnknownObject as Data_UnknownObject
from pcapkit.protocols.internet.icmp.schema import CARDOption as Schema_CARDOption
from pcapkit.protocols.internet.icmp.schema import CARDReplyOption as Schema_CARDReplyOption
from pcapkit.protocols.internet.icmp.schema import CARDRequestOption as Schema_CARDRequestOption
from pcapkit.protocols.internet.icmp.schema import CARDSignatureOption as Schema_CARDSignatureOption
from pcapkit.protocols.internet.icmp.schema import CARDSubOption as Schema_CARDSubOption
from pcapkit.protocols.internet.icmp.schema import ContextDataBlock as Schema_ContextDataBlock
from pcapkit.protocols.internet.icmp.schema import ContextStatus as Schema_ContextStatus
from pcapkit.protocols.internet.icmp.schema import CTAAMessage as Schema_CTAAMessage
from pcapkit.protocols.internet.icmp.schema import CTARMessage as Schema_CTARMessage
from pcapkit.protocols.internet.icmp.schema import CXTPMessage as Schema_CXTPMessage
from pcapkit.protocols.internet.icmp.schema import \
    ExtendedInformationObject as Schema_ExtendedInformationObject
from pcapkit.protocols.internet.icmp.schema import Extension as Schema_Extension
from pcapkit.protocols.internet.icmp.schema import ExtensionObject as Schema_ExtensionObject
from pcapkit.protocols.internet.icmp.schema import \
    FMIPv4LinkLayerAddressOption as Schema_FMIPv4LinkLayerAddressOption
from pcapkit.protocols.internet.icmp.schema import \
    FMIPv4NewIPv4AddressOption as Schema_FMIPv4NewIPv4AddressOption
from pcapkit.protocols.internet.icmp.schema import \
    FMIPv4NewRouterPrefixInformationOption as Schema_FMIPv4NewRouterPrefixInformationOption
from pcapkit.protocols.internet.icmp.schema import FMIPv4Option as Schema_FMIPv4Option
from pcapkit.protocols.internet.icmp.schema import HAckMessage as Schema_HAckMessage
from pcapkit.protocols.internet.icmp.schema import HIMessage as Schema_HIMessage
from pcapkit.protocols.internet.icmp.schema import \
    InterfaceIdentificationObject as Schema_InterfaceIdentificationObject
from pcapkit.protocols.internet.icmp.schema import \
    InterfaceInformationObject as Schema_InterfaceInformationObject
from pcapkit.protocols.internet.icmp.schema import LabelStackEntry as Schema_LabelStackEntry
from pcapkit.protocols.internet.icmp.schema import \
    MPLSLabelStackObject as Schema_MPLSLabelStackObject
from pcapkit.protocols.internet.icmp.schema import \
    NodeIdentificationObject as Schema_NodeIdentificationObject
from pcapkit.protocols.internet.icmp.schema import PrRtAdvMessage as Schema_PrRtAdvMessage
from pcapkit.protocols.internet.icmp.schema import ReflectAllObject as Schema_ReflectAllObject
from pcapkit.protocols.internet.icmp.schema import RtSolPrMessage as Schema_RtSolPrMessage
from pcapkit.protocols.internet.icmp.schema import UnknownCARDOption as Schema_UnknownCARDOption
from pcapkit.protocols.internet.icmp.schema import UnknownCXTPMessage as Schema_UnknownCXTPMessage
from pcapkit.protocols.internet.icmp.schema import UnknownFMIPv4Option as Schema_UnknownFMIPv4Option
from pcapkit.protocols.internet.icmp.schema import UnknownObject as Schema_UnknownObject
from pcapkit.protocols.internet.internet import Internet
from pcapkit.protocols.protocol import _PT, _ST, _forwards_keywords, _nothing_to_parse
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.contextvars import constructing, frame_length
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import IO, Any, Callable, DefaultDict, Iterable, Mapping, Optional, Tuple, Type

    from mypy_extensions import DefaultArg, KwArg, NamedArg
    from typing_extensions import Literal, Self

    from pcapkit.corekit.checksum.spec import Context
    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.sentinels import NoValueType
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    ObjectParser = Callable[[Schema_ExtensionObject, NamedArg(int, 'message')], Optional[Data_ExtensionObject]]
    ObjectConstructor = Callable[[Enum_ExtensionClass, DefaultArg(Optional[Data_ExtensionObject]), KwArg(Any)],
                                 Schema_ExtensionObject]
    MobilityParser = Callable[[bytes, NamedArg(int, 'message')], Tuple[Optional[Data_MobilityMessage], bytes]]
    MobilityConstructor = Callable[[Enum_MobilitySubtype, DefaultArg(Optional[Data_MobilityMessage]), KwArg(Any)],
                                   bytes]
    CARDOptionParser = Callable[[Schema_CARDOption, NamedArg(int, 'message')], Optional[Data_CARDOption]]
    CARDOptionConstructor = Callable[[Enum_CARDOptionType, DefaultArg(Optional[Data_CARDOption]), KwArg(Any)],
                                     Schema_CARDOption]
    CXTPMessageParser = Callable[[Schema_CXTPMessage, NamedArg(int, 'message')], Optional[Data_CXTPMessage]]
    CXTPMessageConstructor = Callable[[Enum_CXTPMessageType, DefaultArg(Optional[Data_CXTPMessage]), KwArg(Any)],
                                      bytes]
    FMIPv4OptionParser = Callable[[Schema_FMIPv4Option, NamedArg(int, 'message')], Optional[Data_FMIPv4Option]]
    FMIPv4OptionConstructor = Callable[[Enum_FMIPv4OptionType, DefaultArg(Optional[Data_FMIPv4Option]),
                                        KwArg(Any)], Schema_FMIPv4Option]

__all__ = ['ICMP']


def _extension_cover(layer: 'ICMP', octets: 'bytes', schema: 'Schema_Extension', context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets a parse verifies the checksum of an ICMP Extension Structure over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the structure.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The whole structure, an all-zero checksum meaning that none was sent
        (:rfc:`4884#section-7`), warned of as the layer's alias and ``extension``.

    """
    return Cover(octets, {'absent': bytes(2)}, alias=f'{layer.alias} extension')


# NOTE: Not ``absent=True``, which would send a computed zero as all ones, as RFC 4884
# section 7 does not have it.
#: Checksum of an ICMP Extension Structure, a structure inside the message, which
#: :meth:`ICMP._read_extension` verifies and :meth:`ICMP._make_extension` computes.
_EXTENSION_CHECKSUM = Checksum(field='checksum', read=_extension_cover)


class ICMP(Internet[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Abstract base class for ICMP protocol family.

    - Internet Control Message Protocol (:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4`) [:rfc:`792`]
    - Internet Control Message Protocol for IPv6 (:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`)
      [:rfc:`4443`]

    It dispatches where the version is known, never giving an instance of this
    class (:issue:`2574`). ``version`` names the member, from octets or from
    fields, and nothing else does: an ICMP message carries no version of its
    own, and no field picks a member, so either is refused without it.
    :meth:`from_data` gives the member whose data model it is handed, and
    refuses a :obj:`dict`. See :meth:`__new__`.

    """

    #: ``version``, which names the member and which :meth:`make` does not
    #: take, as a construction keyword (:issue:`2840`).
    __keywords__ = frozenset({'version'})

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Extension object class to method mapping (:rfc:`4884#section-8`), which
    #: ICMPv4 and ICMPv6 read. A :obj:`str` value names the methods
    #: ``_read_obj_${name}`` and ``_make_obj_${name}``, falling back to
    #: ``_read_obj_none`` / ``_make_obj_none`` when they do not exist; any other
    #: value is a ``(parser, constructor)`` pair of callables. An object is
    #: decoded only in the messages its specification appends it to.
    __object__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_ExtensionClass.MPLS_Label_Stack_Class: 'mpls_label_stack',
            Enum_ExtensionClass.Interface_Information_Object: 'interface_information',
            Enum_ExtensionClass.Interface_Identification_Object: 'interface_identification',
            Enum_ExtensionClass.Extended_Information: 'extended_information',
            Enum_ExtensionClass.Node_Identification_Object: 'node_identification',
            Enum_ExtensionClass.Reflect_All: 'reflect_all',
            Enum_ExtensionClass.Extended_Interface_Information_Object: 'extended_interface_information',
        },
    )  # type: DefaultDict[Enum_ExtensionClass | int, str | tuple[ObjectParser, ObjectConstructor]]

    #: Experimental Mobility subtype to method mapping (:rfc:`4065#section-8`),
    #: which ICMPv4 and ICMPv6 read. A :obj:`str` value names the methods
    #: ``_read_mobility_${name}`` and ``_make_mobility_${name}``, falling back to
    #: ``_read_mobility_none`` / ``_make_mobility_none``; any other value is a
    #: ``(parser, constructor)`` pair of callables. The body of a subtype of
    #: :data:`~pcapkit.protocols.internet.icmp.const.FMIPV4_CODES` or
    #: :data:`~pcapkit.protocols.internet.icmp.const.FMIPV6_CODES` holds the
    #: reserved octets as well, see :meth:`_read_mobility`; ICMPv6 alone
    #: defines the methods of the latter.
    __mobility__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_MobilitySubtype.CARD: 'card',
            Enum_MobilitySubtype.CXTP: 'cxtp',
            Enum_MobilitySubtype.RtSolPr: 'rtsolpr',
            Enum_MobilitySubtype.PrRtAdv: 'prrtadv',
            Enum_MobilitySubtype.HI: 'hi',
            Enum_MobilitySubtype.HAck: 'hack',
            Enum_MobilitySubtype.RtSolPr_for_IPv4: 'rtsolpr_for_ipv4',
            Enum_MobilitySubtype.PrRtAdv_for_IPv4: 'prrtadv_for_ipv4',
            Enum_MobilitySubtype.HI_for_IPv4: 'hi_for_ipv4',
            Enum_MobilitySubtype.HAck_for_IPv4: 'hack_for_ipv4',
        },
    )  # type: DefaultDict[Enum_MobilitySubtype | int, str | tuple[MobilityParser, MobilityConstructor]]

    #: CARD option type to method mapping (:rfc:`4066#section-5.1.2`), which
    #: ICMPv4 and ICMPv6 read. A :obj:`str` value names the methods ``_read_card_${name}``
    #: and ``_make_card_${name}``, falling back to ``_read_card_none`` /
    #: ``_make_card_none``; any other value is a ``(parser, constructor)`` pair
    #: of callables. An option is decoded only on a member :rfc:`4065` allocates
    #: its type for.
    __card_option__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_CARDOptionType.CARD_MN_AR_signature_option: 'signature',
            Enum_CARDOptionType.CARD_Request_option: 'request',
            Enum_CARDOptionType.CARD_Reply_option: 'reply',
        },
    )  # type: DefaultDict[Enum_CARDOptionType | int, str | tuple[CARDOptionParser, CARDOptionConstructor]]

    #: CXTP message type to method mapping (:rfc:`4067#section-3.2`), which
    #: ICMPv4 and ICMPv6 read, for the CXTP messages ICMP carries. A :obj:`str` value
    #: names the methods ``_read_cxtp_${name}`` and ``_make_cxtp_${name}``,
    #: falling back to ``_read_cxtp_none`` / ``_make_cxtp_none``; any other
    #: value is a ``(parser, constructor)`` pair of callables.
    __cxtp_message__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_CXTPMessageType.CTAR: 'ctar',
            Enum_CXTPMessageType.CTAA: 'ctaa',
        },
    )  # type: DefaultDict[Enum_CXTPMessageType | int, str | tuple[CXTPMessageParser, CXTPMessageConstructor]]

    #: FMIPv4 option type to method mapping (:rfc:`4988#section-6`), which ICMPv4
    #: reads, for the FMIPv4 messages it carries. A :obj:`str` value names the methods
    #: ``_read_fmipv4_${name}`` and ``_make_fmipv4_${name}``, falling back to
    #: ``_read_fmipv4_none`` / ``_make_fmipv4_none``; any other value is a
    #: ``(parser, constructor)`` pair of callables.
    __fmipv4_option__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_FMIPv4OptionType.Link_Layer_Address_Option_Format: 'lla',
            Enum_FMIPv4OptionType.New_IPv4_Address: 'address',
            Enum_FMIPv4OptionType.New_Router_Prefix_Information: 'prefix',
        },
    )  # type: DefaultDict[Enum_FMIPv4OptionType | int, str | tuple[FMIPv4OptionParser, FMIPv4OptionConstructor]]

    #: Code of the message a member's ``read`` or ``make`` is at, by which
    #: :meth:`_object_in_scope` scopes the Extended Information Object
    #: (:rfc:`8883#section-3.1`).
    _message_code = None  # type: Optional[int]

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ICMP"], Literal["ICMPv6"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ICMP', 'ICMPv6')

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: As :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance; on this class, an instance of the member whose data
            model ``data`` is.

        Raises:
            ProtocolError: If ``data`` is neither member's data model, on this
                class. A :obj:`dict` is refused: it carries no version, and its
                keys need not tell the members apart, as an Echo message's do not.

        """
        if cls is not ICMP:
            return super().from_data(data, **kwargs)

        from pcapkit.protocols.internet.icmpv4.data import ICMPv4 as Data_ICMPv4  # isort: skip # pylint: disable=line-too-long,import-outside-toplevel
        from pcapkit.protocols.internet.icmpv6.data import ICMPv6 as Data_ICMPv6  # isort: skip # pylint: disable=line-too-long,import-outside-toplevel
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4  # isort: skip # pylint: disable=import-outside-toplevel
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6  # isort: skip # pylint: disable=import-outside-toplevel

        if isinstance(data, Data_ICMPv4):
            return cast('Self', ICMPv4.from_data(data, **kwargs))
        if isinstance(data, Data_ICMPv6):
            return cast('Self', ICMPv6.from_data(data, **kwargs))
        raise ProtocolError('ICMP: invalid data: must be an ICMPv4 or ICMPv6 data model')

    @classmethod
    def register_object(cls, code: 'Enum_ExtensionClass',
                        meth: 'str | tuple[ObjectParser, ObjectConstructor]') -> 'None':
        """Register an extension object parser.

        Args:
            code: Class-Num of the object.
            meth: Name ``X`` of the ``_read_obj_X`` and ``_make_obj_X`` methods,
                or a ``(parser, constructor)`` pair of callables, see
                :attr:`__object__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__object__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'extension object {code} already registered, overwriting', RegistryWarning)
        cls.__object__[code] = meth

    @classmethod
    def register_mobility(cls, code: 'Enum_MobilitySubtype',
                          meth: 'str | tuple[MobilityParser, MobilityConstructor]') -> 'None':
        """Register an Experimental Mobility message body parser.

        Args:
            code: Subtype of the message.
            meth: Name ``X`` of the ``_read_mobility_X`` and ``_make_mobility_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__mobility__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__mobility__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'mobility subtype {code} already registered, overwriting', RegistryWarning)
        cls.__mobility__[code] = meth

    @classmethod
    def register_card_option(cls, code: 'Enum_CARDOptionType',
                             meth: 'str | tuple[CARDOptionParser, CARDOptionConstructor]') -> 'None':
        """Register a CARD option parser.

        Args:
            code: Type of the option.
            meth: Name ``X`` of the ``_read_card_X`` and ``_make_card_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__card_option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__card_option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'CARD option {code} already registered, overwriting', RegistryWarning)
        cls.__card_option__[code] = meth

    @classmethod
    def register_cxtp_message(cls, code: 'Enum_CXTPMessageType',
                              meth: 'str | tuple[CXTPMessageParser, CXTPMessageConstructor]') -> 'None':
        """Register a CXTP message parser.

        Args:
            code: Type of the message.
            meth: Name ``X`` of the ``_read_cxtp_X`` and ``_make_cxtp_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__cxtp_message__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__cxtp_message__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'CXTP message {code} already registered, overwriting', RegistryWarning)
        cls.__cxtp_message__[code] = meth

    @classmethod
    def register_fmipv4_option(cls, code: 'Enum_FMIPv4OptionType',
                               meth: 'str | tuple[FMIPv4OptionParser, FMIPv4OptionConstructor]') -> 'None':
        """Register an FMIPv4 option parser.

        Args:
            code: Type of the option.
            meth: Name ``X`` of the ``_read_fmipv4_X`` and ``_make_fmipv4_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__fmipv4_option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__fmipv4_option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'FMIPv4 option {code} already registered, overwriting', RegistryWarning)
        cls.__fmipv4_option__[code] = meth

    ##########################################################################
    # Data models.
    ##########################################################################

    if not TYPE_CHECKING:
        # NOTE: For the docs' class signature (#1860): mypy rejects each overload of an abstract
        # class's ``__init__``, so it reads the one below and refuses this base as ``abstract`` (#3081).
        @overload  # pragma: no cover
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[4, 6]]' = ...,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload  # pragma: no cover
        def __init__(self, *, version: 'Optional[Literal[4, 6]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...

    def __init__(self, file: 'IO[bytes] | bytes | NoValueType' = NO_VALUE,  # pylint: disable=super-init-not-called
                 length: 'Optional[int]' = None, /, *,
                 version: 'Optional[Literal[4, 6]]' = None,
                 layer: 'Optional[str]' = None,
                 protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = None,
                 context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                 **fields: 'Any') -> 'None':
        """Parse a protocol instance from its octets, or construct one from its fields.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            version: Version of ICMP, ``4`` or ``6``: the member :meth:`__new__` picks, which must be this
                class's own.
            layer: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            protocol: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            context: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.
            **fields: As :meth:`Protocol.__init__
                <pcapkit.protocols.protocol.Protocol.__init__>`.

        Raises:
            ProtocolError: If ``version`` names neither member, or is not this
                class's own version: that of the member it is or derives from,
                which a subclass outside the members does not have.

        .. versionchanged:: 1.8.0

           ``version`` is checked against the member, as
           :meth:`from_fields` checks it, rather than handed on (:issue:`2840`).

        """
        if file is NO_VALUE:
            if version is not None:
                fields['version'] = version
            self._construct(context, self._call_fields(length, layer, protocol, fields))
            return
        file = cast('IO[bytes] | bytes', file)
        if version is not None:
            type(self)._construction_member({'version': version})
        # NOTE: ``_parse``, as the base's ``__init__`` takes no ``version`` (#2840).
        self._parse(file, length, fields, layer=layer, protocol=protocol, context=context)

    def __new__(cls, file: 'Optional[IO[bytes] | bytes] | NoValueType' = NO_VALUE,
                length: 'Optional[int]' = None, /, **kwargs: 'Any') -> 'ICMP':
        """Create the member a parse or a construction of this class describes.

        The ``version`` keyword names the member, and nothing else does: an ICMP
        message carries no version of its own. That member's ``__init__`` then
        runs with the same arguments. A subclass of this class is created as
        itself.

        Args:
            file: Source packet stream; omitted to construct.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            An uninitialised instance of the member.

        Raises:
            TypeError: If ``file`` is :obj:`None`, on this class.
            ProtocolError: If ``version`` is missing, or names neither member:
                the IP layer names the version, by protocol number 1 or 58.

        """
        if cls is not ICMP:
            return super().__new__(cls, file, length, **kwargs)
        if file is NO_VALUE:
            member = cls._construction_member(kwargs)
            return member.__new__(member)
        if file is None:
            raise _nothing_to_parse(ICMP)
        version = kwargs.get('version')
        if version is None:
            raise ProtocolError('ICMP: no version field; pass version=4 or version=6, '
                                'or parse with ICMPv4 or ICMPv6')
        member = cls._member_of_version(version)
        return member.__new__(member, file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_obj_none(self, schema: 'Schema_UnknownObject', *, message: 'int') -> 'Data_UnknownObject':  # pylint: disable=unused-argument
        """Read an extension object not decoded.

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data.

        .. versionadded:: 1.13.0

        """
        return Data_UnknownObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            data=schema.data,
        )

    def _read_obj_mpls_label_stack(self, schema: 'Schema_MPLSLabelStackObject', *,
                                   message: 'int') -> 'Optional[Data_MPLSLabelStackObject]':  # pylint: disable=unused-argument
        """Read the MPLS Label Stack object.

        Structure of the Incoming MPLS Label Stack object [:rfc:`4950#section-5`]:

        .. code-block:: text

                           Class-Num = 1, MPLS Label Stack Class
                           C-Type = 1, Incoming MPLS Label Stack
                           Length = 4 + 4 * (number of MPLS LSEs)

                      0             1             2            3
              +-------------+-------------+-------------+-------------+
              |              Label               |EXP |S|     TTL     |
              +-------------+-------------+-------------+-------------+
              |                                                       |
              |       // Remaining MPLS Label Stack Entries //        |
              |                                                       |
              +-------------+-------------+-------------+-------------+

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            for a C-Type other than 1, which IANA leaves unassigned or reserved,
            or for octets past the last whole entry, which :meth:`_read_extension`
            warns of.

        .. versionadded:: 1.13.0

        """
        if schema.c_type != 1 or schema.data:
            return None
        return Data_MPLSLabelStackObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            entries=tuple(Data_LabelStackEntry(
                label=entry.entry['label'],
                exp=entry.entry['exp'],
                s=bool(entry.entry['s']),
                ttl=entry.entry['ttl'],
            ) for entry in schema.entries),
        )

    def _read_obj_interface_information(self, schema: 'Schema_InterfaceInformationObject', *,
                                        message: 'int') -> 'Optional[Data_InterfaceInformationObject]':  # pylint: disable=unused-argument
        """Read the Interface Information Object.

        Structure of the Interface Information Object's C-Type
        [:rfc:`5837#section-4.1`]:

        .. code-block:: text

           Bit     0       1       2       3       4       5       6       7
               +-------+-------+-------+-------+-------+-------+-------+-------+
               | Interface Role| Rsvd1 | Rsvd2 |ifIndex| IPAddr|  name |  MTU  |
               +-------+-------+-------+-------+-------+-------+-------+-------+

        The ifIndex, the IP Address Sub-Object, the Interface Name Sub-Object and
        the MTU follow, each if its bit is set, in that order.

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            as :meth:`_read_sub_objects` says.

        .. versionadded:: 1.13.0

        """
        pieces = self._read_sub_objects(schema)
        if pieces is None:
            return None
        return Data_InterfaceInformationObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            role=schema.c_type >> 6,
            reserved_1=schema.c_type >> 5 & 1,
            reserved_2=schema.c_type >> 4 & 1,
            if_index=schema.if_index,
            address=pieces[0],
            name=pieces[1],
            mtu=schema.mtu,
            data=schema.data,
        )

    def _read_obj_interface_identification(self, schema: 'Schema_InterfaceIdentificationObject', *,
                                           message: 'int') -> 'Optional[Data_ExtensionObject]':  # pylint: disable=unused-argument
        """Read the Interface Identification Object.

        Its C-Type says how it identifies the interface [:rfc:`8335#section-2.1`]:
        by name (1), its payload the name padded with ASCII NUL; by index (2), its
        payload the if-index; or by address (3), its payload as below:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            AFI                | Address Length|   Reserved    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                Address   ....

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            for a C-Type IANA leaves reserved or unassigned, or for an object by
            index whose length is not eight.

        Warns:
            ProtocolWarning: For an object by index whose length is not eight, or
                one by address whose Address Length runs past its address, on a
                parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if schema.c_type == 1:
            return Data_InterfaceIdentificationByName(
                length=schema.length,
                class_num=schema.class_num,
                c_type=schema.c_type,
                name=cast('bytes', schema.name),
            )
        # NOTE: Wireshark reads the object checking neither rule (epan/dissectors/packet-icmp.c).
        mimic = self._mimic(wireshark='accept')
        if schema.c_type == 2:
            if schema.length != 8:
                nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid Interface Identification '
                              f'Object length: {schema.length}, not 8 for an index', mimic=mimic)
                return None
            return Data_InterfaceIdentificationByIndex(
                length=schema.length,
                class_num=schema.class_num,
                c_type=schema.c_type,
                if_index=cast('int', schema.if_index),
            )
        if schema.c_type == 3:
            address, size = cast('bytes', schema.address), cast('int', schema.address_length)
            if size > len(address):
                nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid Address Length: '
                              f'{size}, past the {len(address)} octet(s) of the address', mimic=mimic)
            return Data_InterfaceIdentificationByAddress(
                length=schema.length,
                class_num=schema.class_num,
                c_type=schema.c_type,
                afi=cast('int', schema.afi),
                address_length=size,
                reserved=cast('int', schema.reserved),
                address=address,
            )
        return None

    def _read_obj_extended_information(self, schema: 'Schema_ExtendedInformationObject', *,
                                       message: 'int') -> 'Optional[Data_ExtendedInformationObject]':  # pylint: disable=unused-argument
        """Read the Extended Information Object.

        It is read in an ICMPv6 Destination Unreachable of Code 8, Headers too
        long, alone, see :meth:`_object_in_scope`. Structure of the Extended
        Information Object of the Pointer sub-type [:rfc:`8883#section-3.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             Length            |   Class-Num   |   C-Type      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Pointer                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            for a C-Type other than 1, which IANA leaves reserved or unassigned,
            or for a length other than 8.

        Warns:
            ProtocolWarning: If the length is not 8, on a parse or a rebuild;
                refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if schema.c_type != 1:
            return None
        if schema.length != 8:
            nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid Extended Information Object '
                          f'length: {schema.length}, not 8 for a pointer')
            return None
        return Data_ExtendedInformationObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            pointer=cast('int', schema.pointer),
        )

    def _read_obj_node_identification(self, schema: 'Schema_NodeIdentificationObject', *,
                                      message: 'int') -> 'Optional[Data_NodeIdentificationObject]':  # pylint: disable=unused-argument
        """Read the Node Identification Object.

        Structure of the Node Identification Object's C-Type
        (draft-fenner-intarea-extended-icmp-hostid-01 section 3.1):

        .. code-block:: text

           Bit     0       1       2       3       4       5       6       7
               +-------+-------+-------+-------+-------+-------+-------+-------+
               |               Reserved                | IPAddr|  name | Rsvd2 |
               +-------+-------+-------+-------+-------+-------+-------+-------+

        The Node IP Address Sub-Object and the Node Name Sub-Object follow, each
        if its bit is set, in that order.

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            as :meth:`_read_sub_objects` says.

        .. versionadded:: 1.13.0

        """
        pieces = self._read_sub_objects(schema)
        if pieces is None:
            return None
        return Data_NodeIdentificationObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            reserved=schema.c_type >> 3,
            reserved_2=schema.c_type & 1,
            address=pieces[0],
            name=pieces[1],
            data=schema.data,
        )

    def _read_obj_reflect_all(self, schema: 'Schema_ReflectAllObject', *,
                              message: 'int') -> 'Optional[Data_ReflectAllObject]':  # pylint: disable=unused-argument
        """Read the Reflect All Object.

        Its payload, after the object header of :rfc:`4884#section-8`, is a
        request's placeholder, or the request a reply reflects from its IPv6
        header on, as its C-Type says (draft-ietf-6man-icmpv6-reflection-19
        section 5). :meth:`_read_probe` checks the rules on a request's.

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            for a C-Type other than 0 to 2, which IANA leaves unassigned.

        .. versionadded:: 1.13.0

        """
        if schema.c_type > 2:
            return None
        return Data_ReflectAllObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            data=schema.data,
        )

    def _read_obj_extended_interface_information(self, schema: 'Schema_InterfaceInformationObject', *,
                                                 message: 'int') -> 'Optional[Data_ExtendedInterfaceInformationObject]':  # pylint: disable=unused-argument
        """Read the Extended Interface Information Object.

        Structure of the Extended Interface Information Object's C-Type
        (draft-mitchell-intarea-rfc5837bis-02 section 5.1):

        .. code-block:: text

           Bit     0       1       2       3       4       5       6       7
               +-------+-------+-------+-------+-------+-------+-------+-------+
               |    Extended Interface Role    |ifIndex| IPAddr|  name |  MTU  |
               +-------+-------+-------+-------+-------+-------+-------+-------+

        The pieces follow as in :meth:`_read_obj_interface_information`.

        Args:
            schema: parsed object schema
            message: type of the message the object is appended to

        Returns:
            Parsed object data; :data:`None`, to read the object as not decoded,
            as :meth:`_read_sub_objects` says.

        .. versionadded:: 1.13.0

        """
        pieces = self._read_sub_objects(schema)
        if pieces is None:
            return None
        return Data_ExtendedInterfaceInformationObject(
            length=schema.length,
            class_num=schema.class_num,
            c_type=schema.c_type,
            role=schema.c_type >> 4,
            if_index=schema.if_index,
            address=pieces[0],
            name=pieces[1],
            mtu=schema.mtu,
            data=schema.data,
        )

    def _read_mobility_none(self, data: 'bytes', *,
                            message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':  # pylint: disable=unused-argument
        """Read the body of an Experimental Mobility message of a subtype not decoded.

        Args:
            data: octets after the subtype and the reserved octets
            message: type of the message

        Returns:
            No body, and ``data``, which the message keeps as its octets.

        .. versionadded:: 1.13.0

        """
        return None, data

    def _read_mobility_card(self, data: 'bytes', *, message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of a CARD message.

        Structure of a CARD option [:rfc:`4066#section-5.1.2`], the body
        holding one or more:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |Vers.|        ...              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                              ...                              ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Each option is read by the method :attr:`__card_option__` registers for
        its type, see :meth:`_read_card_options`.

        Args:
            data: octets after the subtype and the reserved octets
            message: type of the message

        Returns:
            The body, and no octets after it.

        Raises:
            ProtocolError: If an option length is zero or runs past ``data``.

        Warns:
            ProtocolWarning: If a CARD Reply option comes without the SEND
                Signature option an access router signs it with
                (:rfc:`4066#section-6.3`), CARD option 137 of ICMPv4 or Neighbor
                Discovery option 12 of ICMPv6, on a parse or a rebuild; refused on
                a construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        options = self._read_card_options(data, message=message)
        # NOTE: No engine reads a CARD body, so the rule holds under every PCAPKIT_MIMIC value (#3810).
        signature = (Enum_CARDOptionType.CARD_MN_AR_signature_option if self.alias == 'ICMPv4'
                     else Enum_NDOption.RSA_Signature_option)
        if (any(isinstance(option, Data_CARDReplyOption) for option in options)
                and all(option.type != signature for option in options)):
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid CARD Reply: no SEND Signature option')
        return Data_CARDMessage(options=options), b''

    def _read_mobility_cxtp(self, data: 'bytes', *, message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of a CXTP message.

        Structure of the first word of a CXTP message [:rfc:`4067#section-2.5`],
        a CTAR or a CTAA (:rfc:`4067#section-3.2`):

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Vers.|   Type  |V|             |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The message is read by the method :attr:`__cxtp_message__` registers for
        its type, and as not decoded for a version other than 1, which
        :rfc:`4067#section-2.2` does not lay out.

        Args:
            data: octets after the subtype and the reserved octets
            message: type of the message

        Returns:
            The message, and the octets after its length.

        Raises:
            ProtocolError: If ``data`` holds no message header, or its length is
                short of its header or of the fields its type lays out, or runs
                past ``data``.

        .. versionadded:: 1.13.0

        """
        if len(data) < 4:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: {len(data)} octet(s) hold no '
                                'CXTP message header')
        size = int.from_bytes(data[2:4], 'big')
        if size < 4 or size > len(data):
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: CXTP message length {size}, '
                                f'short of its header or past the {len(data)} octet(s) of the body')
        octets, code = data[:size], Enum_CXTPMessageType.get(data[0] & 0x1F)
        name = self._lookup_registry(self.__cxtp_message__, code) if data[0] >> 5 == 1 else 'none'
        if isinstance(name, str):
            meth = cast('CXTPMessageParser', getattr(self, f'_read_cxtp_{name}', self._read_cxtp_none))
        else:
            meth = name[0]

        model = None  # type: Optional[Data_CXTPMessage]
        if meth != self._read_cxtp_none:  # pylint: disable=comparison-with-callable
            schema = Schema_CXTPMessage.registry[code].unpack(  # pylint: disable=unsubscriptable-object
                octets, size, carry_cut({}))
            if cut_at(schema) is not None:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: CXTP message length '
                                    f'{size}, short of the fields of its type {code}')
            model = meth(schema, message=message)
        if model is None:
            unknown = cast('Schema_UnknownCXTPMessage', Schema_UnknownCXTPMessage.unpack(  # type: ignore[call-arg,misc]
                octets, size, carry_cut({})))
            model = self._read_cxtp_none(unknown, message=message)
        return model, data[size:]

    def _read_mobility_rtsolpr_for_ipv4(self, data: 'bytes', *,
                                        message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv4 Router Solicitation for Proxy Advertisement message.

        Structure of the message [:rfc:`4988#section-5.3`]:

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

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body, its options each read by the method
            :attr:`__fmipv4_option__` registers for its type, and no octets
            after it; or, where the data ends inside an option on its own, no
            body and the octets after the reserved octets.

        Raises:
            ProtocolError: If an option length is zero, or runs past ``data``
                inside a frame or on a construction.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored by the receiver" (RFC 4988 section 5.3), so it is kept as read.
        schema = cast('Schema_RtSolPrMessage', Schema_RtSolPrMessage.unpack(  # type: ignore[call-arg,misc]
            data, len(data), {}))
        options = self._read_fmipv4_options(schema.data, message=message)
        if options is None:
            return None, data[3:]
        return Data_RtSolPrMessage(reserved=schema.reserved, id=schema.id, options=options), b''

    def _read_mobility_prrtadv_for_ipv4(self, data: 'bytes', *,
                                        message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv4 Proxy Router Advertisement message.

        Structure of the message [:rfc:`4988#section-5.4`]:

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

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body, its options each read by the method
            :attr:`__fmipv4_option__` registers for its type, and no octets
            after it; or, where the data ends inside an option on its own, no
            body and the octets after the reserved octets.

        Raises:
            ProtocolError: If an option length is zero, or runs past ``data``
                inside a frame or on a construction.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored by the receiver" (RFC 4988 section 5.4), so it is kept as read.
        schema = cast('Schema_PrRtAdvMessage', Schema_PrRtAdvMessage.unpack(  # type: ignore[call-arg,misc]
            data, len(data), {}))
        options = self._read_fmipv4_options(schema.data, message=message)
        if options is None:
            return None, data[3:]
        return Data_PrRtAdvMessage(reserved=schema.reserved, id=schema.id, options=options), b''

    def _read_mobility_hi_for_ipv4(self, data: 'bytes', *,
                                   message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv4 Handover Initiate message.

        Structure of the message [:rfc:`4988#section-5.5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |     Code      |          Checksum             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Subtype     |S|U| Reserved  |          Identifier           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Options ...
           +-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body, its options each read by the method
            :attr:`__fmipv4_option__` registers for its type, and no octets
            after it; or, where the data ends inside an option on its own, no
            body and the octets after the reserved octets.

        Raises:
            ProtocolError: If an option length is zero, or runs past ``data``
                inside a frame or on a construction.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored by the receiver" (RFC 4988 section 5.5), so it is kept as read.
        schema = cast('Schema_HIMessage', Schema_HIMessage.unpack(  # type: ignore[call-arg,misc]
            data, len(data), {}))
        options = self._read_fmipv4_options(schema.data, message=message)
        if options is None:
            return None, data[3:]
        flags = schema.flags
        return Data_HIMessage(s=bool(flags['s']), u=bool(flags['u']), reserved=flags['reserved'], id=schema.id,
                              options=options), b''

    def _read_mobility_hack_for_ipv4(self, data: 'bytes', *,
                                     message: 'int') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an FMIPv4 Handover Acknowledge message.

        Structure of the message [:rfc:`4988#section-5.6`]:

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

        Args:
            data: octets after the subtype
            message: type of the message

        Returns:
            The body, its options each read by the method
            :attr:`__fmipv4_option__` registers for its type, and no octets
            after it; or, where the data ends inside an option on its own, no
            body and the octets after the reserved octets.

        Raises:
            ProtocolError: If an option length is zero, or runs past ``data``
                inside a frame or on a construction.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field is "ignored by the receiver" (RFC 4988 section 5.6), so it is kept as read.
        # NOTE: An NCoA option is required only if the HI answered set its S flag (RFC 4988 section 5.6), which
        # this message does not hold, so its absence is not checked.
        schema = cast('Schema_HAckMessage', Schema_HAckMessage.unpack(  # type: ignore[call-arg,misc]
            data, len(data), {}))
        options = self._read_fmipv4_options(schema.data, message=message)
        if options is None:
            return None, data[3:]
        return Data_HAckMessage(reserved=schema.reserved, id=schema.id, options=options), b''

    def _read_card_none(self, schema: 'Schema_UnknownCARDOption', *,
                        message: 'int') -> 'Data_UnknownCARDOption':  # pylint: disable=unused-argument
        """Read a CARD option not decoded.

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_UnknownCARDOption(
            type=schema.type,
            length=schema.length,
            data=schema.data,
        )

    def _read_card_signature(self, schema: 'Schema_CARDSignatureOption', *,
                             message: 'int') -> 'Data_CARDSignatureOption':  # pylint: disable=unused-argument
        """Read the CARD MN-AR signature option.

        Structure of the option, SEND's RSA Signature option
        [:rfc:`3971#section-5.2`], which an IPv4 CARD Reply carries
        [:rfc:`4066#section-6.3`]:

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

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        # NOTE: The Reserved field "MUST be ignored by the receiver" (RFC 3971 section 5.2), so it is kept as read.
        return Data_CARDSignatureOption(
            type=schema.type,
            length=schema.length,
            reserved=schema.reserved,
            key_hash=schema.key_hash,
            signature=schema.signature,
        )

    def _read_card_request(self, schema: 'Schema_CARDRequestOption', *,
                           message: 'int') -> 'Optional[Data_CARDRequestOption]':
        """Read the CARD Request option.

        Structure of the CARD Request option [:rfc:`4066#section-5.1.2.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |Vers.|P|C|A|T|     Reserved    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Sequence Number                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Sub-Options
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+ -  -  -

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data; :data:`None`, to read the option as not
            decoded, for a version other than 1, which the RFC does not lay out.

        Raises:
            ProtocolError: If a sub-option length is zero or runs past the option.

        Warns:
            ProtocolWarning: If the T flag is set, which the MN-AR interface ICMP
                carries does not take, or the A flag without the C flag, on a
                parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        flags = schema.flags
        if flags['version'] != 1:
            return None
        sub_options = self._read_card_sub_options(schema.data, code=schema.type, message=message)
        if flags['t']:
            nonconforming(f'{self.alias}: [TypeNo {message}] [CARD {schema.type}] invalid flags: T set on the '
                          'MN-AR interface')
        if flags['a'] and not flags['c']:
            nonconforming(f'{self.alias}: [TypeNo {message}] [CARD {schema.type}] invalid flags: A set without C')
        return Data_CARDRequestOption(
            type=schema.type,
            length=schema.length,
            version=flags['version'],
            p=bool(flags['p']),
            c=bool(flags['c']),
            a=bool(flags['a']),
            t=bool(flags['t']),
            reserved=flags['reserved'],
            sequence=schema.sequence,
            sub_options=sub_options,
        )

    def _read_card_reply(self, schema: 'Schema_CARDReplyOption', *,
                         message: 'int') -> 'Optional[Data_CARDReplyOption]':
        """Read the CARD Reply option.

        Structure of the CARD Reply option [:rfc:`4066#section-5.1.2.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |Vers.|P|U|L|     Reserved      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         Sequence Number                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Sub-Options
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+ - - -

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data; :data:`None`, to read the option as not
            decoded, for a version other than 1, which the RFC does not lay out.

        Raises:
            ProtocolError: If a sub-option length is zero or runs past the option.

        Warns:
            ProtocolWarning: If the U flag is set, which a reply to a mobile node
                does not take, on a parse or a rebuild; refused on a
                construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        flags = schema.flags
        if flags['version'] != 1:
            return None
        sub_options = self._read_card_sub_options(schema.data, code=schema.type, message=message)
        if flags['u']:
            nonconforming(f'{self.alias}: [TypeNo {message}] [CARD {schema.type}] invalid flags: U set on a reply '
                          'to a mobile node')
        return Data_CARDReplyOption(
            type=schema.type,
            length=schema.length,
            version=flags['version'],
            p=bool(flags['p']),
            u=bool(flags['u']),
            l=bool(flags['l']),
            reserved=flags['reserved'],
            sequence=schema.sequence,
            sub_options=sub_options,
        )

    def _read_cxtp_none(self, schema: 'Schema_UnknownCXTPMessage', *,
                        message: 'int') -> 'Data_UnknownCXTPMessage':  # pylint: disable=unused-argument
        """Read a CXTP message not decoded.

        Args:
            schema: parsed message schema
            message: type of the ICMP message

        Returns:
            Parsed message data.

        .. versionadded:: 1.13.0

        """
        return Data_UnknownCXTPMessage(
            version=schema.header['version'],
            type=Enum_CXTPMessageType.get(schema.header['type']),
            v=bool(schema.header['v']),
            length=schema.length,
            flags=schema.header['flags'],
            data=schema.data,
        )

    def _read_cxtp_ctar(self, schema: 'Schema_CTARMessage', *, message: 'int') -> 'Data_CTARMessage':
        """Read the Context Transfer Activate Request message.

        Structure of the CTAR message [:rfc:`4067#section-2.5.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Vers.|   Type  |V|A| Reserved  |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                   MN's Previous IP Address                    ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                  Previous (New) AR IP Address                 ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                        Sequence Number                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                     MN Authorization Token                    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            Requested Context Data Block (if present)          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           ........                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message schema
            message: type of the ICMP message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If a context data block is malformed, see
                :meth:`_read_cxtp_blocks`.

        .. versionadded:: 1.13.0

        """
        return Data_CTARMessage(
            version=schema.header['version'],
            type=Enum_CXTPMessageType.get(schema.header['type']),
            v=bool(schema.header['v']),
            length=schema.length,
            a=bool(schema.header['flags'] >> 6),
            reserved=schema.header['flags'] & 0x3F,
            previous_address=ipaddress.ip_address(schema.previous_address),
            ar_address=ipaddress.ip_address(schema.ar_address),
            sequence=schema.sequence,
            token=schema.token,
            blocks=self._read_cxtp_blocks(schema.data, message=message),
        )

    def _read_cxtp_ctaa(self, schema: 'Schema_CTAAMessage', *, message: 'int') -> 'Data_CTAAMessage':
        """Read the Context Transfer Activate Acknowledge message.

        Structure of the CTAA message [:rfc:`4067#section-2.5.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Vers.|  Type   |V|  Reserved   |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~              Mobile Node's Previous IP address                ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |       FPT (if present)        |  Status code  |   Reserved    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           ........                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed message schema
            message: type of the ICMP message

        Returns:
            Parsed message data.

        Raises:
            ProtocolError: If the octets after the address are no whole number
                of FPT and status code entries.

        .. versionadded:: 1.13.0

        """
        if len(schema.data) % 4:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] [CXTP {schema.header["type"]}] invalid format: '
                                f'{len(schema.data)} octet(s) of FPT entries, not a multiple of 4')
        statuses = []  # type: list[Data_ContextStatus]
        for offset in range(0, len(schema.data), 4):
            entry = cast('Schema_ContextStatus', Schema_ContextStatus.unpack(  # type: ignore[call-arg,misc]
                schema.data[offset:offset + 4], 4, {}))
            statuses.append(Data_ContextStatus(fpt=entry.fpt, status=entry.status, reserved=entry.reserved))
        return Data_CTAAMessage(
            version=schema.header['version'],
            type=Enum_CXTPMessageType.get(schema.header['type']),
            v=bool(schema.header['v']),
            length=schema.length,
            reserved=schema.header['flags'],
            previous_address=ipaddress.ip_address(schema.previous_address),
            statuses=tuple(statuses),
        )

    def _read_fmipv4_none(self, schema: 'Schema_UnknownFMIPv4Option', *,
                          message: 'int') -> 'Data_UnknownFMIPv4Option':  # pylint: disable=unused-argument
        """Read an FMIPv4 option not decoded.

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_UnknownFMIPv4Option(
            type=schema.type,
            length=schema.length,
            data=schema.data,
        )

    def _read_fmipv4_lla(self, schema: 'Schema_FMIPv4LinkLayerAddressOption', *,
                         message: 'int') -> 'Data_FMIPv4LinkLayerAddressOption':
        """Read the FMIPv4 Link-Layer Address option.

        Structure of the option [:rfc:`4988#section-6.1`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Option-Code  |     LLA ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The address keeps the padding after it, as captured: its length is the
        link's, which the option does not carry.

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        Warns:
            ProtocolWarning: If the Option-Code is not one of the 0 to 7 the RFC
                gives, on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        # NOTE: RFC 4988 section 6 fixes the Option-Codes as RFC 4068's 0 to 7, whatever MH's registry holds.
        if schema.code > 7:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Option-Code: '
                          f'{int(schema.code)}, not 0 to 7')
        return Data_FMIPv4LinkLayerAddressOption(
            type=schema.type,
            length=schema.length,
            code=schema.code,
            lla=schema.lla,
        )

    def _read_fmipv4_address(self, schema: 'Schema_FMIPv4NewIPv4AddressOption', *,
                             message: 'int') -> 'Data_FMIPv4NewIPv4AddressOption':
        """Read the FMIPv4 New IPv4 Address option.

        Structure of the option [:rfc:`4988#section-6.2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Option-Code  |    Reserved   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      New IPv4 Address                         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        Warns:
            ProtocolWarning: If the Option-Code is not one of the 1 to 3 the RFC
                gives, or the Reserved field, which it sets to zero, is not, on a
                parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if not 1 <= schema.code <= 3:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Option-Code: '
                          f'{int(schema.code)}, not 1 to 3')
        if schema.reserved:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Reserved field: '
                          f'{schema.reserved:#04x}, not zero')
        return Data_FMIPv4NewIPv4AddressOption(
            type=schema.type,
            length=schema.length,
            code=schema.code,
            reserved=schema.reserved,
            address=schema.address,
        )

    def _read_fmipv4_prefix(self, schema: 'Schema_FMIPv4NewRouterPrefixInformationOption', *,
                            message: 'int') -> 'Data_FMIPv4NewRouterPrefixInformationOption':
        """Read the FMIPv4 New Router Prefix Information option.

        Structure of the option [:rfc:`4988#section-6.3`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Type      |    Length     |  Option-Code  | Prefix-Length |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                           Reserved                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed option schema
            message: type of the message

        Returns:
            Parsed option data.

        Warns:
            ProtocolWarning: If the Option-Code is not the 0 the RFC gives, the
                Prefix-Length is past the 32 bits of an IPv4 address, or the
                Reserved field, which it sets to zero, is not, on a parse or a
                rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if schema.code:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Option-Code: '
                          f'{schema.code}, not 0')
        if schema.prefix_length > ipaddress.IPV4LENGTH:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Prefix-Length: '
                          f'{schema.prefix_length}, not 0 to {ipaddress.IPV4LENGTH}')
        if schema.reserved:
            nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {schema.type}] invalid Reserved field: '
                          f'{schema.reserved:#010x}, not zero')
        return Data_FMIPv4NewRouterPrefixInformationOption(
            type=schema.type,
            length=schema.length,
            code=schema.code,
            prefix_length=schema.prefix_length,
            reserved=schema.reserved,
        )

    def _make_obj_none(self, code: 'Enum_ExtensionClass', message: 'Optional[Data_UnknownObject]' = None, /, *,  # pylint: disable=unused-argument
                       c_type: 'int' = 0, data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_UnknownObject':
        """Make an extension object not decoded.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type of the object.
            data: object payload.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type = message.c_type
            data = message.data
        return Schema_UnknownObject(
            length=self._make_uint(4 + len(data), bits=16, name='extension object length'),
            class_num=code,
            c_type=self._make_uint(c_type, bits=8, name='c_type'),
            data=data,
        )

    def _make_obj_mpls_label_stack(self, code: 'Enum_ExtensionClass',  # pylint: disable=unused-argument
                                   message: 'Optional[Data_MPLSLabelStackObject]' = None, /, *,
                                   c_type: 'int' = 1,
                                   entries: 'Iterable[Data_LabelStackEntry | Mapping[str, Any]]' = (),
                                   data: 'bytes' = b'',
                                   **kwargs: 'Any') -> 'Schema_MPLSLabelStackObject':
        """Make the MPLS Label Stack object.

        C-Type 1, the Incoming MPLS Label Stack, lays out ``entries``; any
        other, which IANA leaves reserved or unassigned, lays out nothing, and
        its payload is ``data``.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, 1 for the Incoming MPLS Label Stack.
            entries: label stack entries, top of the stack first, each a data
                model or a mapping of ``label``, ``exp``, ``s`` and ``ttl``; of
                C-Type 1 alone.
            data: object payload, of a C-Type other than 1 alone.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If an entry is neither, a value does not fit its
                field, or ``entries`` or ``data`` is given for a C-Type that
                does not lay it out.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, entries = message.c_type, message.entries
        c_type, entries = self._make_uint(c_type, bits=8, name='c_type'), tuple(entries)
        if c_type != 1 and entries:
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid MPLS Label Stack Object: entries for '
                                f'C-Type {c_type}, which lays out none')
        if c_type == 1 and data:
            # NOTE: A payload of whole words after the entries reads back as more of them.
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid MPLS Label Stack Object: data for '
                                'C-Type 1, which lays out entries alone')
        items = []
        for entry in entries:
            if isinstance(entry, Data_LabelStackEntry):
                label, exp, s, ttl = entry.label, entry.exp, entry.s, entry.ttl
            elif isinstance(entry, collections.abc.Mapping):
                self._check_keywords(entry, ('label', 'exp', 's', 'ttl'), name=f'[ClassNum {code}] [entry]')
                label, exp, s, ttl = (entry.get('label', 0), entry.get('exp', 0),
                                      entry.get('s', False), entry.get('ttl', 0))
            else:
                raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid label stack entry: {entry!r}')
            items.append(Schema_LabelStackEntry(entry={
                'label': self._make_uint(label, bits=20, name='label'),
                'exp': self._make_uint(exp, bits=3, name='exp'),
                's': self._make_uint(s, bits=1, name='s'),
                'ttl': self._make_uint(ttl, bits=8, name='ttl'),
            }))
        return Schema_MPLSLabelStackObject(
            length=self._make_uint(4 + 4 * len(items) + len(data), bits=16, name='extension object length'),
            class_num=code,
            c_type=c_type,
            entries=items,
            data=data,
        )

    def _make_obj_interface_information(self, code: 'Enum_ExtensionClass',  # pylint: disable=unused-argument
                                        message: 'Optional[Data_InterfaceInformationObject]' = None, /, *,
                                        c_type: 'Optional[int]' = None, role: 'int' = 0, reserved_1: 'int' = 0,
                                        reserved_2: 'int' = 0, if_index: 'Optional[int]' = None,
                                        address: 'Optional[Data_AddressSubObject | Mapping[str, Any] | Any]' = None,
                                        name: 'Optional[Data_NameSubObject | Mapping[str, Any] | bytes | str]' = None,
                                        mtu: 'Optional[int]' = None, data: 'bytes' = b'',
                                        **kwargs: 'Any') -> 'Schema_InterfaceInformationObject':
        """Make the Interface Information Object.

        Its C-Type is the role, the reserved bits and the bits of the pieces
        given.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, by default the one its fields give.
            role: interface role.
            reserved_1: reserved 1 bit.
            reserved_2: reserved 2 bit.
            if_index: ifIndex.
            address: IP Address Sub-Object, see :meth:`_make_sub_objects`.
            name: Interface Name Sub-Object, see :meth:`_make_sub_objects`.
            mtu: MTU.
            data: octets after the pieces.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field, or ``c_type`` is
                not the C-Type its fields give.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, role, reserved_1, reserved_2 = message.c_type, message.role, message.reserved_1, message.reserved_2
            if_index, address, name, mtu, data = (message.if_index, message.address, message.name,
                                                  message.mtu, message.data)
        flags = (self._make_uint(role, bits=2, name='role') << 6
                 | self._make_uint(reserved_1, bits=1, name='reserved_1') << 5
                 | self._make_uint(reserved_2, bits=1, name='reserved_2') << 4)
        return cast('Schema_InterfaceInformationObject', self._make_sub_objects(
            Schema_InterfaceInformationObject, code, flags,
            c_type=c_type, if_index=if_index, address=address, name=name, mtu=mtu, data=data,
        ))

    def _make_obj_interface_identification(self, code: 'Enum_ExtensionClass',  # pylint: disable=too-many-arguments,unused-argument
                                           message: 'Optional[Data_ExtensionObject]' = None, /, *,
                                           c_type: 'Optional[int]' = None, name: 'Optional[bytes | str]' = None,
                                           if_index: 'Optional[int]' = None, afi: 'Optional[int]' = None,
                                           address_length: 'Optional[int]' = None, reserved: 'int' = 0,
                                           address: 'Optional[bytes | Any]' = None, data: 'bytes' = b'',
                                           **kwargs: 'Any') -> 'Schema_InterfaceIdentificationObject':
        """Make the Interface Identification Object.

        C-Types 1 to 3 lay out a name, an index and an address; any other,
        which IANA leaves reserved or unassigned, lays out nothing, and its
        payload is ``data``.

        Args:
            code: Class-Num of the object.
            message: object data, an
                :class:`~pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByName`,
                :class:`~pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByIndex` or
                :class:`~pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByAddress`.
            c_type: C-Type; by default 1, 2 or 3 as ``name``, ``if_index`` or
                ``address`` is given.
            name: interface name, padded with ASCII NUL to a whole number of
                words.
            if_index: if-index.
            afi: address family identifier; by default that of ``address``
                given as an IP address.
            address_length: significant octets of ``address``; by default all of
                them.
            reserved: reserved octet.
            address: address, as octets or an IP address, padded with zeros to a
                whole number of words.
            data: object payload, of a C-Type other than 1 to 3 alone.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If the one of ``name``, ``if_index`` and ``address``
                its C-Type lays out is not given, a field it does not lay out
                is, ``afi`` is not the family of an IP address given, or a value
                does not fit its field.

        .. versionadded:: 1.13.0

        """
        if isinstance(message, Data_InterfaceIdentificationByName):
            c_type, name = message.c_type, message.name
        elif isinstance(message, Data_InterfaceIdentificationByIndex):
            c_type, if_index = message.c_type, message.if_index
        elif isinstance(message, Data_InterfaceIdentificationByAddress):
            c_type, afi, address_length = message.c_type, message.afi, message.address_length
            reserved, address = message.reserved, message.address
        if c_type is None:
            c_type = 1 if name is not None else 2 if if_index is not None else 3 if address is not None else None
        else:
            c_type = self._make_uint(c_type, bits=8, name='c_type')
        given = {'name': name, 'if_index': if_index, 'afi': afi, 'address_length': address_length,
                 'reserved': reserved or None, 'address': address, 'data': data or None}
        keys = ('name', 'if_index', 'afi', 'address_length', 'reserved', 'address')
        fields = dict.fromkeys(keys)  # type: dict[str, Any]
        if c_type not in (None, 1, 2, 3):
            size = 4 + len(data)
        elif c_type == 1 and name is not None:
            octets = name.encode('utf-8') if isinstance(name, str) else bytes(name)
            fields['name'] = octets + bytes(-len(octets) % 4)
            size = 4 + len(fields['name'])
        elif c_type == 2 and if_index is not None:
            fields['if_index'] = self._make_uint(if_index, bits=32, name='if_index')
            size = 8
        elif c_type == 3 and address is not None:
            if isinstance(address, (bytes, bytearray)):
                octets = bytes(address)
            else:
                ip = parse_ip_address(address, f'{self.alias}: [ClassNum {code}] address')
                octets, family = ip.packed, 1 if ip.version == 4 else 2
                afi = family if afi is None else self._make_uint(afi, bits=16, name='afi')
                if afi != family:
                    raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid AFI: {afi}, not {family} '
                                        f'for an IPv{ip.version} address')
            if afi is None:
                raise ProtocolError(f'{self.alias}: [ClassNum {code}] no AFI for an address given as octets')
            fields.update(
                afi=self._make_uint(afi, bits=16, name='afi'),
                address_length=self._make_uint(len(octets) if address_length is None else address_length,
                                               bits=8, name='address_length'),
                reserved=self._make_uint(reserved, bits=8, name='reserved'),
                address=octets + bytes(-len(octets) % 4),
            )
            size = 8 + len(fields['address'])
        else:
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid Interface Identification Object: '
                                f'C-Type {c_type!r} with no name, index or address it lays out')
        laid = {1: ('name',), 2: ('if_index',),
                3: ('afi', 'address_length', 'reserved', 'address')}.get(c_type, ('data',))
        stray = [key for key, value in given.items() if value is not None and key not in laid]
        if stray:
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid Interface Identification Object: '
                                f'{", ".join(stray)} given, which C-Type {c_type} does not lay out')
        return Schema_InterfaceIdentificationObject(
            length=self._make_uint(size, bits=16, name='extension object length'),
            class_num=code,
            c_type=c_type,
            data=data if c_type not in (1, 2, 3) else b'',
            **fields,
        )

    def _make_obj_extended_information(self, code: 'Enum_ExtensionClass',  # pylint: disable=unused-argument
                                       message: 'Optional[Data_ExtendedInformationObject]' = None, /, *,
                                       c_type: 'int' = 1, pointer: 'Optional[int]' = None, data: 'bytes' = b'',
                                       **kwargs: 'Any') -> 'Schema_ExtendedInformationObject':
        """Make the Extended Information Object.

        It is made in an ICMPv6 Destination Unreachable of Code 8 alone, see
        :meth:`_make_object`. C-Type 1, the Pointer sub-type, lays out
        ``pointer``; any other, which IANA leaves reserved or unassigned, lays
        out nothing, and ``data`` follows what it lays out.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, 1 for the Pointer sub-type.
            pointer: octet offset within the invoking packet where a limit was
                exceeded, 0 if not given; of C-Type 1 alone.
            data: octets after what the C-Type lays out.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field, or ``pointer`` is
                given for a C-Type that lays out none.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, pointer, data = message.c_type, message.pointer, b''
        c_type = self._make_uint(c_type, bits=8, name='c_type')
        if c_type == 1:
            pointer = self._make_uint(0 if pointer is None else pointer, bits=32, name='pointer')
        elif pointer is not None:
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid Extended Information Object: a pointer '
                                f'for C-Type {c_type}, which lays out none')
        return Schema_ExtendedInformationObject(
            length=self._make_uint((8 if c_type == 1 else 4) + len(data), bits=16, name='extension object length'),
            class_num=code,
            c_type=c_type,
            pointer=pointer,
            data=data,
        )

    def _make_obj_node_identification(self, code: 'Enum_ExtensionClass',  # pylint: disable=unused-argument
                                      message: 'Optional[Data_NodeIdentificationObject]' = None,
                                      /, *, c_type: 'Optional[int]' = None, reserved: 'int' = 0, reserved_2: 'int' = 0,
                                      address: 'Optional[Data_AddressSubObject | Mapping[str, Any] | Any]' = None,
                                      name: 'Optional[Data_NameSubObject | Mapping[str, Any] | bytes | str]' = None,
                                      data: 'bytes' = b'', **kwargs: 'Any') -> 'Schema_NodeIdentificationObject':
        """Make the Node Identification Object.

        Its C-Type is the reserved bits and the bits of the pieces given.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, by default the one its fields give.
            reserved: reserved bits 0 to 4.
            reserved_2: Rsvd2 bit.
            address: Node IP Address Sub-Object, see :meth:`_make_sub_objects`.
            name: Node Name Sub-Object, see :meth:`_make_sub_objects`.
            data: octets after the pieces.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field, or ``c_type`` is
                not the C-Type its fields give.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, reserved, reserved_2 = message.c_type, message.reserved, message.reserved_2
            address, name, data = message.address, message.name, message.data
        flags = (self._make_uint(reserved, bits=5, name='reserved') << 3
                 | self._make_uint(reserved_2, bits=1, name='reserved_2'))
        return cast('Schema_NodeIdentificationObject', self._make_sub_objects(
            Schema_NodeIdentificationObject, code, flags, c_type=c_type, address=address, name=name, data=data,
        ))

    def _make_obj_reflect_all(self, code: 'Enum_ExtensionClass', message: 'Optional[Data_ReflectAllObject]' = None,  # pylint: disable=unused-argument
                              /, *, c_type: 'int' = 0, data: 'bytes' = b'',
                              **kwargs: 'Any') -> 'Schema_ReflectAllObject':
        """Make the Reflect All Object.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, 0 for a request.
            data: object payload.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, data = message.c_type, message.data
        return Schema_ReflectAllObject(
            length=self._make_uint(4 + len(data), bits=16, name='extension object length'),
            class_num=code,
            c_type=self._make_uint(c_type, bits=8, name='c_type'),
            data=data,
        )

    def _make_obj_extended_interface_information(self, code: 'Enum_ExtensionClass',  # pylint: disable=unused-argument
                                                 message: 'Optional[Data_ExtendedInterfaceInformationObject]' = None,
                                                 /, *, c_type: 'Optional[int]' = None, role: 'int' = 0,
                                                 if_index: 'Optional[int]' = None,
                                                 address: 'Optional[Data_AddressSubObject | Mapping[str, Any] | Any]' = None,  # pylint: disable=line-too-long
                                                 name: 'Optional[Data_NameSubObject | Mapping[str, Any] | bytes | str]' = None,  # pylint: disable=line-too-long
                                                 mtu: 'Optional[int]' = None, data: 'bytes' = b'',
                                                 **kwargs: 'Any') -> 'Schema_InterfaceInformationObject':
        """Make the Extended Interface Information Object.

        Its C-Type is the role and the bits of the pieces given.

        Args:
            code: Class-Num of the object.
            message: object data.
            c_type: C-Type, by default the one its fields give.
            role: extended interface role.
            if_index: ifIndex.
            address: IP Address Sub-Object, see :meth:`_make_sub_objects`.
            name: Interface Name Sub-Object, see :meth:`_make_sub_objects`.
            mtu: MTU.
            data: octets after the pieces.
            **kwargs: arbitrary keyword arguments.

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field, or ``c_type`` is
                not the C-Type its fields give.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            c_type, role = message.c_type, message.role
            if_index, address, name, mtu, data = (message.if_index, message.address, message.name,
                                                  message.mtu, message.data)
        return cast('Schema_InterfaceInformationObject', self._make_sub_objects(
            Schema_InterfaceInformationObject, code, self._make_uint(role, bits=4, name='role') << 4,
            c_type=c_type, if_index=if_index, address=address, name=name, mtu=mtu, data=data,
        ))

    def _make_mobility_none(self, code: 'Enum_MobilitySubtype', message: 'Optional[Data_MobilityMessage]' = None, /,  # pylint: disable=unused-argument
                            **kwargs: 'Any') -> 'bytes':
        """Make the body of an Experimental Mobility message of a subtype not decoded.

        Args:
            code: subtype of the message
            message: body data
            **kwargs: arbitrary keyword arguments

        Returns:
            Never: such a body has no layout to make it by.

        Raises:
            ProtocolError: Always; its octets go in the message's ``data``.

        .. versionadded:: 1.13.0

        """
        raise ProtocolError(f'{self.alias}: [Subtype {code}] no layout to make a body by; give its octets as data')

    def _make_mobility_card(self, code: 'Enum_MobilitySubtype', message: 'Optional[Data_CARDMessage]' = None, /, *,  # pylint: disable=unused-argument
                            options: 'Iterable[Data | Mapping[str, Any]]' = (),
                            **kwargs: 'Any') -> 'bytes':
        """Make the body of a CARD message.

        Args:
            code: subtype of the message
            message: body data
            options: options, see :meth:`_make_card_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body.

        Raises:
            ProtocolError: If an option cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            options = message.options
        return self._make_card_options(options)

    @_forwards_keywords
    def _make_mobility_cxtp(self, code: 'Enum_MobilitySubtype', message: 'Optional[Data_CXTPMessage]' = None, /, *,
                            type: 'Enum_CXTPMessageType | int' = Enum_CXTPMessageType.CTAR,  # pylint: disable=redefined-builtin
                            **kwargs: 'Any') -> 'bytes':
        """Make the body of a CXTP message.

        Args:
            code: subtype of the message
            message: message data
            type: CXTP message type, whose constructor :attr:`__cxtp_message__`
                registers takes ``kwargs``
            **kwargs: keywords of that constructor

        Returns:
            Octets of the body.

        Raises:
            ProtocolError: If a value does not fit its field.
            UnexpectedKeyword: If ``kwargs`` hold a key that constructor does not take.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            type = message.type
        type = self._make_index(type, Enum_CXTPMessageType, bits=5, name='CXTP message type')
        unknown = isinstance(message, Data_UnknownCXTPMessage)
        name = 'none' if unknown else self._lookup_registry(self.__cxtp_message__, type)
        if isinstance(name, str):
            meth = cast('CXTPMessageConstructor', getattr(self, f'_make_cxtp_{name}', self._make_cxtp_none))
        else:
            meth = name[1]
        if message is not None:
            return meth(type, message)
        self._check_builder(meth, kwargs, name=f'[Subtype {code}] [CXTP {type}]')
        return meth(type, **kwargs)

    def _make_mobility_rtsolpr_for_ipv4(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                                        message: 'Optional[Data_RtSolPrMessage]' = None, /, *,
                                        reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                                        options: 'Iterable[Data_FMIPv4Option | Mapping[str, Any]]' = (),
                                        **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv4 Router Solicitation for Proxy Advertisement message.

        Args:
            code: subtype of the message
            message: body data
            reserved: reserved bits
            id: identifier
            options: options, see :meth:`_make_fmipv4_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on.

        Raises:
            ProtocolError: If a value does not fit its field, or an option
                cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved, id, options = message.reserved, message.id, message.options
        return Schema_RtSolPrMessage(reserved=self._make_uint(reserved, bits=8, name='reserved bits'),
                                     id=self._make_uint(id, bits=16, name='identifier'),
                                     data=self._make_fmipv4_options(options)).pack()

    def _make_mobility_prrtadv_for_ipv4(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                                        message: 'Optional[Data_PrRtAdvMessage]' = None, /, *,
                                        reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                                        options: 'Iterable[Data_FMIPv4Option | Mapping[str, Any]]' = (),
                                        **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv4 Proxy Router Advertisement message.

        Args:
            code: subtype of the message
            message: body data
            reserved: reserved bits
            id: identifier
            options: options, see :meth:`_make_fmipv4_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on.

        Raises:
            ProtocolError: If a value does not fit its field, or an option
                cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved, id, options = message.reserved, message.id, message.options
        return Schema_PrRtAdvMessage(reserved=self._make_uint(reserved, bits=8, name='reserved bits'),
                                     id=self._make_uint(id, bits=16, name='identifier'),
                                     data=self._make_fmipv4_options(options)).pack()

    def _make_mobility_hi_for_ipv4(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                                   message: 'Optional[Data_HIMessage]' = None, /, *,
                                   s: 'bool' = False, u: 'bool' = False, reserved: 'int' = 0,
                                   id: 'int' = 0,  # pylint: disable=redefined-builtin
                                   options: 'Iterable[Data_FMIPv4Option | Mapping[str, Any]]' = (),
                                   **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv4 Handover Initiate message.

        Args:
            code: subtype of the message
            message: body data
            s: S flag
            u: U flag
            reserved: reserved bits
            id: identifier
            options: options, see :meth:`_make_fmipv4_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on.

        Raises:
            ProtocolError: If a value does not fit its field, or an option
                cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            s, u, reserved, id, options = message.s, message.u, message.reserved, message.id, message.options
        return Schema_HIMessage(
            flags={
                's': self._make_uint(s, bits=1, name='s'),
                'u': self._make_uint(u, bits=1, name='u'),
                'reserved': self._make_uint(reserved, bits=6, name='reserved bits'),
            },
            id=self._make_uint(id, bits=16, name='identifier'),
            data=self._make_fmipv4_options(options),
        ).pack()

    def _make_mobility_hack_for_ipv4(self, code: 'Enum_MobilitySubtype',  # pylint: disable=unused-argument
                                     message: 'Optional[Data_HAckMessage]' = None, /, *,
                                     reserved: 'int' = 0, id: 'int' = 0,  # pylint: disable=redefined-builtin
                                     options: 'Iterable[Data_FMIPv4Option | Mapping[str, Any]]' = (),
                                     **kwargs: 'Any') -> 'bytes':
        """Make the body of an FMIPv4 Handover Acknowledge message.

        Args:
            code: subtype of the message
            message: body data
            reserved: reserved bits
            id: identifier
            options: options, see :meth:`_make_fmipv4_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the body, from the reserved octets of the message on.

        Raises:
            ProtocolError: If a value does not fit its field, or an option
                cannot be made.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved, id, options = message.reserved, message.id, message.options
        return Schema_HAckMessage(reserved=self._make_uint(reserved, bits=8, name='reserved bits'),
                                  id=self._make_uint(id, bits=16, name='identifier'),
                                  data=self._make_fmipv4_options(options)).pack()

    def _make_card_none(self, code: 'Enum_CARDOptionType', message: 'Optional[Data_UnknownCARDOption]' = None, /, *,  # pylint: disable=unused-argument
                        data: 'bytes' = b'\x00\x00\x00\x00\x00\x00', **kwargs: 'Any') -> 'Schema_UnknownCARDOption':
        """Make a CARD option not decoded.

        Args:
            code: option type
            message: option data
            data: octets after the type and the length, by default the zeros
                filling one 8-octet unit
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the option is no whole number of 8-octet units.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            data = message.data
        data = bytes(data)
        if (2 + len(data)) % 8:
            raise ProtocolError(f'{self.alias}: [CARD {code}] invalid option data: {len(data)} octet(s), not a '
                                'whole number of 8-octet units with the type and the length')
        return Schema_UnknownCARDOption(
            type=code,
            length=self._make_uint((2 + len(data)) // 8, bits=8, name='CARD option length'),
            data=data,
        )

    def _make_card_signature(self, code: 'Enum_CARDOptionType', message: 'Optional[Data_CARDSignatureOption]' = None,  # pylint: disable=unused-argument
                             /, *, reserved: 'int' = 0, key_hash: 'bytes' = bytes(16), signature: 'bytes' = b'',
                             **kwargs: 'Any') -> 'Schema_CARDSignatureOption':
        """Make the CARD MN-AR signature option.

        Args:
            code: option type
            message: option data
            reserved: reserved bits
            key_hash: key hash
            signature: digital signature, padded with zeros to a whole number of
                8-octet units
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            reserved, key_hash, signature = message.reserved, message.key_hash, message.signature
        signature = bytes(signature) + bytes(-(20 + len(signature)) % 8)
        return Schema_CARDSignatureOption(
            type=code,
            length=self._make_uint((20 + len(signature)) // 8, bits=8, name='CARD option length'),
            reserved=self._make_uint(reserved, bits=16, name='CARD reserved bits'),
            key_hash=self._make_octets(key_hash, size=16, name='key hash'),
            signature=signature,
        )

    def _make_card_request(self, code: 'Enum_CARDOptionType', message: 'Optional[Data_CARDRequestOption]' = None, /, *,  # pylint: disable=unused-argument
                           version: 'int' = 1, p: 'bool' = False, c: 'bool' = False, a: 'bool' = False,
                           t: 'bool' = False, reserved: 'int' = 0, sequence: 'int' = 0,
                           sub_options: 'Iterable[Data_CARDSubOption | Mapping[str, Any]]' = (),
                           **kwargs: 'Any') -> 'Schema_CARDRequestOption':
        """Make the CARD Request option.

        Args:
            code: option type
            message: option data
            version: version
            p: P flag
            c: C flag
            a: A flag
            t: T flag
            reserved: reserved bits
            sequence: sequence number
            sub_options: sub-options, see :meth:`_make_card_sub_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, p, c, a, t = message.version, message.p, message.c, message.a, message.t
            reserved, sequence, sub_options = message.reserved, message.sequence, message.sub_options
        octets = self._make_card_sub_options(sub_options, code=code)
        return Schema_CARDRequestOption(
            type=code,
            length=self._make_uint((8 + len(octets)) // 8, bits=8, name='CARD option length'),
            flags={
                'version': self._make_uint(version, bits=3, name='CARD version'),
                'p': self._make_uint(p, bits=1, name='p'),
                'c': self._make_uint(c, bits=1, name='c'),
                'a': self._make_uint(a, bits=1, name='a'),
                't': self._make_uint(t, bits=1, name='t'),
                'reserved': self._make_uint(reserved, bits=9, name='CARD reserved bits'),
            },
            sequence=self._make_uint(sequence, bits=32, name='sequence'),
            data=octets,
        )

    def _make_card_reply(self, code: 'Enum_CARDOptionType', message: 'Optional[Data_CARDReplyOption]' = None, /, *,  # pylint: disable=unused-argument
                         version: 'int' = 1, p: 'bool' = False, u: 'bool' = False, l: 'bool' = False,
                         reserved: 'int' = 0, sequence: 'int' = 0,
                         sub_options: 'Iterable[Data_CARDSubOption | Mapping[str, Any]]' = (),
                         **kwargs: 'Any') -> 'Schema_CARDReplyOption':
        """Make the CARD Reply option.

        Args:
            code: option type
            message: option data
            version: version
            p: P flag
            u: U flag
            l: L flag
            reserved: reserved bits
            sequence: sequence number
            sub_options: sub-options, see :meth:`_make_card_sub_options`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, p, u, l = message.version, message.p, message.u, message.l
            reserved, sequence, sub_options = message.reserved, message.sequence, message.sub_options
        octets = self._make_card_sub_options(sub_options, code=code)
        return Schema_CARDReplyOption(
            type=code,
            length=self._make_uint((8 + len(octets)) // 8, bits=8, name='CARD option length'),
            flags={
                'version': self._make_uint(version, bits=3, name='CARD version'),
                'p': self._make_uint(p, bits=1, name='p'),
                'u': self._make_uint(u, bits=1, name='u'),
                'l': self._make_uint(l, bits=1, name='l'),
                'reserved': self._make_uint(reserved, bits=10, name='CARD reserved bits'),
            },
            sequence=self._make_uint(sequence, bits=32, name='sequence'),
            data=octets,
        )

    def _make_cxtp_none(self, code: 'Enum_CXTPMessageType', message: 'Optional[Data_UnknownCXTPMessage]' = None, /, *,  # pylint: disable=unused-argument
                        version: 'int' = 1, v: 'bool' = False, flags: 'int' = 0, data: 'bytes' = b'',
                        **kwargs: 'Any') -> 'bytes':
        """Make a CXTP message not decoded.

        Args:
            code: message type
            message: message data
            version: version
            v: V flag
            flags: the 7 bits after the V flag
            data: octets after the length
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the message.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, v, flags, data = message.version, message.v, message.flags, message.data
        data = bytes(data)
        return Schema_UnknownCXTPMessage(
            header={
                'version': self._make_uint(version, bits=3, name='CXTP version'),
                'type': code,
                'v': self._make_uint(v, bits=1, name='v'),
                'flags': self._make_uint(flags, bits=7, name='CXTP flags'),
            },
            length=self._make_uint(4 + len(data), bits=16, name='CXTP message length'),
            data=data,
        ).pack()

    def _make_cxtp_ctar(self, code: 'Enum_CXTPMessageType', message: 'Optional[Data_CTARMessage]' = None, /, *,  # pylint: disable=too-many-arguments,unused-argument
                        version: 'int' = 1, a: 'bool' = False, reserved: 'int' = 0,
                        previous_address: 'Optional[IPv4Address | IPv6Address | str | bytes | int]' = None,
                        ar_address: 'Optional[IPv4Address | IPv6Address | str | bytes | int]' = None,
                        sequence: 'int' = 0, token: 'bytes' = b'\x00\x00\x00\x00',
                        blocks: 'Iterable[Data_ContextDataBlock | Mapping[str, Any]]' = (),
                        **kwargs: 'Any') -> 'bytes':
        """Make the Context Transfer Activate Request message.

        Its V flag and its length are those of what it holds.

        Args:
            code: message type
            message: message data
            version: version
            a: A flag
            reserved: reserved bits
            previous_address: MN's previous IP address
            ar_address: previous or new AR IP address, of the same family
            sequence: sequence number
            token: MN authorization token
            blocks: requested context data blocks, see :meth:`_make_cxtp_blocks`
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the message.

        Raises:
            ProtocolError: If an address is missing, or the two are of different
                families, which the one V flag cannot say, or a value does not
                fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, a, reserved = message.version, message.a, message.reserved
            previous_address, ar_address = message.previous_address, message.ar_address
            sequence, token, blocks = message.sequence, message.token, message.blocks
        previous, router = self._make_cxtp_addresses(code, previous_address, ar_address)
        octets = self._make_cxtp_blocks(blocks, code=code)
        return Schema_CTARMessage(
            header={
                'version': self._make_uint(version, bits=3, name='CXTP version'),
                'type': code,
                'v': int(previous.version == 4),
                'flags': self._make_uint(a, bits=1, name='a') << 6 | self._make_uint(reserved, bits=6,
                                                                                     name='CXTP reserved bits'),
            },
            length=self._make_uint(12 + 2 * len(previous.packed) + len(octets), bits=16, name='CXTP message length'),
            previous_address=previous.packed,
            ar_address=router.packed,
            sequence=self._make_uint(sequence, bits=32, name='sequence'),
            token=self._make_octets(token, size=4, name='token'),
            data=octets,
        ).pack()

    def _make_cxtp_ctaa(self, code: 'Enum_CXTPMessageType', message: 'Optional[Data_CTAAMessage]' = None, /, *,  # pylint: disable=unused-argument
                        version: 'int' = 1, reserved: 'int' = 0,
                        previous_address: 'Optional[IPv4Address | IPv6Address | str | bytes | int]' = None,
                        statuses: 'Iterable[Data_ContextStatus | Mapping[str, Any]]' = (),
                        **kwargs: 'Any') -> 'bytes':
        """Make the Context Transfer Activate Acknowledge message.

        Its V flag and its length are those of what it holds.

        Args:
            code: message type
            message: message data
            version: version
            reserved: reserved bits
            previous_address: MN's previous IP address
            statuses: FPTs not transferred, each a data model or a mapping of
                ``fpt``, ``status`` and ``reserved``
            **kwargs: arbitrary keyword arguments

        Returns:
            Octets of the message.

        Raises:
            ProtocolError: If the address is missing, an entry is neither, or a
                value does not fit its field.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            version, reserved = message.version, message.reserved
            previous_address, statuses = message.previous_address, message.statuses
        previous = self._make_cxtp_addresses(code, previous_address)[0]
        octets = b''
        for item in statuses:
            if isinstance(item, Data_ContextStatus):
                fpt, status, extra = item.fpt, item.status, item.reserved
            elif isinstance(item, collections.abc.Mapping):
                self._check_keywords(item, ('fpt', 'status', 'reserved'), name=f'[CXTP {code}] [status]')
                fpt, status, extra = item.get('fpt', 0), item.get('status', 0), item.get('reserved', 0)
            else:
                raise ProtocolError(f'{self.alias}: [CXTP {code}] invalid FPT entry: {item!r}')
            octets += Schema_ContextStatus(
                fpt=self._make_uint(fpt, bits=16, name='fpt'),
                status=self._make_uint(status, bits=8, name='status'),
                reserved=self._make_uint(extra, bits=8, name='reserved'),
            ).pack()
        return Schema_CTAAMessage(
            header={
                'version': self._make_uint(version, bits=3, name='CXTP version'),
                'type': code,
                'v': int(previous.version == 4),
                'flags': self._make_uint(reserved, bits=7, name='CXTP reserved bits'),
            },
            length=self._make_uint(4 + len(previous.packed) + len(octets), bits=16, name='CXTP message length'),
            previous_address=previous.packed,
            data=octets,
        ).pack()

    def _make_fmipv4_none(self, type: 'Enum_FMIPv4OptionType',  # pylint: disable=redefined-builtin,unused-argument
                          message: 'Optional[Data_UnknownFMIPv4Option]' = None, /, *,
                          data: 'bytes' = b'\x00\x00\x00\x00\x00\x00',
                          **kwargs: 'Any') -> 'Schema_UnknownFMIPv4Option':
        """Make an FMIPv4 option not decoded.

        Args:
            type: option type
            message: option data
            data: octets after the type and the length, by default the zeros
                filling one 8-octet unit
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the option is no whole number of 8-octet units.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            data = message.data
        data = bytes(data)
        if (2 + len(data)) % 8:
            raise ProtocolError(f'{self.alias}: [FMIPv4 {type}] invalid option data: {len(data)} octet(s), not a '
                                'whole number of 8-octet units with the type and the length')
        return Schema_UnknownFMIPv4Option(
            type=type,
            length=self._make_uint((2 + len(data)) // 8, bits=8, name='FMIPv4 option length'),
            data=data,
        )

    def _make_fmipv4_lla(self, type: 'Enum_FMIPv4OptionType',  # pylint: disable=redefined-builtin,unused-argument
                         message: 'Optional[Data_FMIPv4LinkLayerAddressOption]' = None, /, *,
                         code: 'Enum_LLACode | int' = Enum_LLACode.Wildcard, lla: 'bytes' = b'',
                         **kwargs: 'Any') -> 'Schema_FMIPv4LinkLayerAddressOption':
        """Make the FMIPv4 Link-Layer Address option.

        The option's total size "MUST be a multiple of 8 octets", and to pad it
        "the padN option [rfc2460] MUST be used" (:rfc:`4988#section-6.1`), so an
        address short of whole units is padded with one: of nine octets where one
        is short, since a PadN option holds two at least (:rfc:`2460#section-4.2`).

        Args:
            type: option type
            message: option data
            code: Option-Code
            lla: link-layer address, and any padding after it
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            code, lla = message.code, message.lla
        lla = bytes(lla)
        pad = -(3 + len(lla)) % 8
        if pad:
            pad += 8 if pad == 1 else 0
            lla += bytes([1, pad - 2]) + bytes(pad - 2)
        return Schema_FMIPv4LinkLayerAddressOption(
            type=type,
            length=self._make_uint((3 + len(lla)) // 8, bits=8, name='FMIPv4 option length'),
            code=self._make_index(code, Enum_LLACode, bits=8, name='Option-Code'),
            lla=lla,
        )

    def _make_fmipv4_address(self, type: 'Enum_FMIPv4OptionType',  # pylint: disable=redefined-builtin,unused-argument
                             message: 'Optional[Data_FMIPv4NewIPv4AddressOption]' = None, /, *,
                             code: 'Enum_FMIPv4AddressCode | int' = Enum_FMIPv4AddressCode.Previous_CoA,
                             reserved: 'int' = 0,
                             address: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104  # not a bind
                             **kwargs: 'Any') -> 'Schema_FMIPv4NewIPv4AddressOption':
        """Make the FMIPv4 New IPv4 Address option.

        Args:
            type: option type
            message: option data
            code: Option-Code, which names the address carried
            reserved: Reserved field
            address: IPv4 address
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.
            FieldValueError: If ``address`` is no IPv4 address.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            code, reserved, address = message.code, message.reserved, message.address
        return Schema_FMIPv4NewIPv4AddressOption(
            type=type,
            length=1,
            code=self._make_index(code, Enum_FMIPv4AddressCode, bits=8, name='Option-Code'),
            reserved=self._make_uint(reserved, bits=8, name='Reserved field'),
            address=cast('IPv4Address', parse_ip_address(address, f'{self.alias}: [FMIPv4 {type}] address',
                                                          version=4)),
        )

    def _make_fmipv4_prefix(self, type: 'Enum_FMIPv4OptionType',  # pylint: disable=redefined-builtin,unused-argument
                            message: 'Optional[Data_FMIPv4NewRouterPrefixInformationOption]' = None, /, *,
                            code: 'int' = 0, prefix_length: 'int' = ipaddress.IPV4LENGTH, reserved: 'int' = 0,
                            **kwargs: 'Any') -> 'Schema_FMIPv4NewRouterPrefixInformationOption':
        """Make the FMIPv4 New Router Prefix Information option.

        Args:
            type: option type
            message: option data
            code: Option-Code
            prefix_length: leading bits of the NAR's IP address that are its
                network number
            reserved: Reserved field
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a value does not fit its field.

        .. versionadded:: 1.13.0

        """
        if message is not None:
            code, prefix_length, reserved = message.code, message.prefix_length, message.reserved
        return Schema_FMIPv4NewRouterPrefixInformationOption(
            type=type,
            length=1,
            code=self._make_uint(code, bits=8, name='Option-Code'),
            prefix_length=self._make_uint(prefix_length, bits=8, name='Prefix-Length'),
            reserved=self._make_uint(reserved, bits=32, name='Reserved field'),
        )

    @staticmethod
    def _member_of_version(version: 'Any') -> 'Type[ICMP]':
        """The member a ``version`` of ``4`` or ``6`` names.

        Args:
            version: Version of ICMP.

        Returns:
            :class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` or
            :class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`.

        Raises:
            ProtocolError: If ``version`` is neither, or is no :obj:`int`: a
                :obj:`bool` or a :obj:`float` is refused even where it equals one.

        """
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4  # isort: skip # pylint: disable=import-outside-toplevel
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6  # isort: skip # pylint: disable=import-outside-toplevel

        if isinstance(version, int) and not isinstance(version, bool):
            if version == 4:
                return cast('Type[ICMP]', ICMPv4)
            if version == 6:
                return cast('Type[ICMP]', ICMPv6)
        raise ProtocolError(f'ICMP: invalid version: {version!r}')

    @classmethod
    def _construction_member(cls, fields: 'dict[str, Any]') -> 'Type[Self]':
        """The member :meth:`from_fields`, :meth:`from_data` and a call given no file construct.

        On this class, the member ``version`` names; on another, the class itself, of
        which ``version`` must name the member it is or derives from. ``version`` is
        taken out of ``fields``, as :meth:`make` does not read it.

        Args:
            fields: Construction keywords.

        Returns:
            The member, or the class itself.

        Raises:
            ProtocolError: If, on this class, ``version`` is missing; if it names
                neither member; or if it is not the class's own version, which a
                subclass outside the members does not have.

        .. versionadded:: 1.8.0

        """
        version = fields.pop('version', None)
        if cls is ICMP:
            if version is None:
                raise ProtocolError('ICMP: no version to build with; pass version=4 or version=6')
            return cast('Type[Self]', cls._member_of_version(version))
        if version is not None and not issubclass(cls, cls._member_of_version(version)):
            from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4  # isort: skip # pylint: disable=import-outside-toplevel
            from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6  # isort: skip # pylint: disable=import-outside-toplevel

            if not issubclass(cls, (ICMPv4, ICMPv6)):
                raise ProtocolError(f'{cls.__name__}: no version of its own to match '
                                    f'version={version!r}')
            raise ProtocolError(f'{cls.__name__}: version={version!r} names another member')
        return cls

    def _cut_short(self, schema: 'Schema', name: 'Optional[str]' = None) -> 'bool':
        """Tell whether the capture cut a message body short.

        Args:
            schema: parsed message body schema
            name: its field a check reads; :data:`None` for the whole body

        Returns:
            Whether the body or the header records a short read
            (:issue:`3888`), this is the header :meth:`from_data` makes from
            the data model of a message the capture cut (:issue:`3880`), or
            the frame it runs to the end of was cut. Given ``name``, whether
            the body's record ends the data before that field's end, behind IP
            as on its own, which
            :func:`~pcapkit.corekit.schema.short_read.cut_on_its_own` tells on
            its own alone (:issue:`3888`).

        .. versionadded:: 1.13.0

        """
        if name is not None:
            # NOTE: A field the body's record ends the data in or before holds a zero the cut left, behind IP as on its
            # own, as a cut is a short read (#2880).
            return field_cut(schema, name)
        # NOTE: The header records a cut its body reads as whole within the octets captured, as past a HAAD Reply's
        # whole addresses (#3888).
        # NOTE: The header ``from_data`` makes from a cut data model holds zeros past the octets captured and records
        # the cut on itself alone, so its body reads as cut, as the parse it rebuilds read it (#2880, #3880).
        lengths = frame_length.get()
        return (cut_at(schema) is not None or cut_at(self.__header__) is not None
                or cut_at(self) is not None or (lengths is not None and lengths[1] > lengths[0]))

    def _read_original_datagram(self, data: 'bytes', *, words: 'int', unit: 'int', message: 'int',
                                cut: 'bool') -> 'tuple[bytes, Optional[Data_Extension]]':
        """Split the original datagram field of a message from the ICMP Extension Structure after it.

        The length attribute counts the field in words of ``unit`` octets
        (:rfc:`4884#section-3`), and a zero says there is no extension
        (:rfc:`4884#section-5.4`). An extension begins 128 octets or more into
        the field (:rfc:`4884#section-5.1`), so none follows an attribute
        counting fewer, and the octets after it are the field's, as are fewer
        than an extension header under a :data:`~pcapkit.utilities.config.MIMIC`
        of ``wireshark``. Past a cut nothing is decoded, so all of ``data`` is
        the field.

        Args:
            data: octets after the second word of the message
            words: its length attribute
            unit: octets in a word, four for ICMPv4 and eight for ICMPv6
            message: type of the message
            cut: whether the capture cut the message short, see :meth:`_cut_short`

        Returns:
            The original datagram field, and the extension structure after it, if any.

        Raises:
            ProtocolError: If the octets after the field are no extension
                structure, see :meth:`_read_extension`.

        Warns:
            ProtocolWarning: If the length attribute runs past ``data``, or counts
                fewer than the 128 octets an extension follows with octets after
                it (:rfc:`4884#section-3`), on a parse or a rebuild; refused on a
                construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        size = words * unit
        if not words or size >= len(data) or cut:
            if size > len(data) and not cut:
                nonconforming(f'{self.alias}: [TypeNo {message}] invalid length attribute: {words} words, '
                              f'past the {len(data)} octet(s) of the original datagram field')
            return data, None
        if size < 128:
            # NOTE: Neither Wireshark nor Scapy 2.8.0 checks the attribute.
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid length attribute: {words} words, short of '
                          'the 128 octets of original datagram an extension follows',
                          mimic=self._mimic(wireshark='accept',
                                            scapy='accept' if (self.alias, message) in _SCAPY_EXTENSIONS else None))
            return data, None
        extension = self._read_extension(data[size:], message=message)
        return (data, None) if extension is None else (data[:size], extension)

    def _make_original_datagram(self, data: 'bytes', extension: 'Optional[Data_Extension | Mapping[str, Any]]',
                                words: 'Optional[int]', *, unit: 'int', message: 'int',
                                model: 'Any' = None) -> 'tuple[bytes, int]':
        """Join the original datagram field of a message and the ICMP Extension Structure after it.

        Without ``words``, the field before an extension is zero-padded to a
        whole number of words and to at least 128 octets, and the length
        attribute counts it (:rfc:`4884#section-3`); without an extension it is
        zero.

        Args:
            data: original datagram field
            extension: extension structure, see :meth:`_make_extension`
            words: length attribute
            unit: octets in a word, four for ICMPv4 and eight for ICMPv6
            message: type of the message
            model: data model the message is rebuilt from, whose short read keeps
                the octets captured past its field in ``data``

        Returns:
            The octets after the second word of the message, and its length
            attribute.

        Raises:
            ProtocolError: If ``words`` does not fit in an octet, or, before an
                extension, is zero, which says there is none
                (:rfc:`4884#section-5.4`), or counts fewer than the 128 octets an
                extension follows (:rfc:`4884#section-3`), where no parse reads
                it back.

        Warns:
            ProtocolWarning: If ``words`` does not count ``data``, on a rebuild;
                refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        data = bytes(data)
        octets = b''
        if extension is not None:
            octets = self._make_extension(extension, message=message)
            if words is None:
                size = max(-(-len(data) // unit) * unit, 128)
                data = data.ljust(size, b'\x00')
                words = size // unit
        if words is None:
            return data, 0
        words = self._make_uint(words, bits=8, name='length attribute')
        record = cut_at(model) if isinstance(model, collections.abc.Mapping) else None
        if extension is not None and not words:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid length attribute: 0 words before an '
                                'extension, which a zero says there is none of')
        if extension is not None and words * unit < 128:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid length attribute: {words} words before '
                                'an extension, short of the 128 octets of original datagram it follows')
        if words and words * unit != len(data) and record is None:
            mimic = None  # type: Optional[Literal['accept', 'refuse']]
            if extension is None and words * unit < min(len(data), 128):
                # NOTE: The attribute short of 128 octets that _read_original_datagram reads silently under
                # Wireshark and Scapy 2.8.0 builds silently under them.
                mimic = self._mimic(wireshark='accept',
                                    scapy='accept' if (self.alias, message) in _SCAPY_EXTENSIONS else None)
            elif extension is None and words * unit < len(data) < words * unit + 4:
                # NOTE: Fewer octets than an extension header past the attribute, which _read_original_datagram
                # keeps in the field under Wireshark.
                mimic = self._mimic(wireshark='accept')
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid length attribute: {words} words, for an '
                          f'original datagram field of {len(data)} octet(s)', mimic=mimic)
        return data + octets, words

    def _read_extension(self, data: 'bytes', *, message: 'int') -> 'Optional[Data_Extension]':
        """Read an ICMP Extension Structure.

        Structure of the ICMP Extension Header [:rfc:`4884#section-7`], one or
        more objects after it [:rfc:`4884#section-8`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Version|      (Reserved)       |           Checksum            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             Length            |   Class-Num   |   C-Type      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                   // (Object payload) //                      |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Each object is read by the method :attr:`__object__` registers for its
        Class-Num, in the messages its specification appends it to, and as not
        decoded anywhere else, since an object a receiver does not recognise
        makes no message malformed (:rfc:`4884#section-7`). Under
        :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, the checksum is
        verified (:rfc:`4884#section-9`) over the whole structure
        (:rfc:`4884#section-7`), all zeros reading as
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`.
        A :data:`~pcapkit.utilities.config.MIMIC` of ``wireshark`` reads no
        object past a version other than 1 and 2, keeping the octets after the
        header as ``data``.

        Args:
            data: octets of the structure
            message: type of the message it is appended to

        Returns:
            Parsed extension structure; :data:`None` for ``data`` short of a
            header under a :data:`~pcapkit.utilities.config.MIMIC` of
            ``wireshark``, which the caller keeps as octets.

        Raises:
            ProtocolError: If ``data`` holds no header, but under a
                :data:`~pcapkit.utilities.config.MIMIC` of ``wireshark``; an
                object length is short of its header or runs past ``data``; or
                one to three octets follow the objects, which that
                :data:`~pcapkit.utilities.config.MIMIC` keeps as ``excess``
                instead.

        Warns:
            ProtocolWarning: If the version is not 2, the reserved bits are not
                zero, an object length is not a whole number of words, there is
                no object, or two Interface Information or Extended Interface
                Information objects give one role (:rfc:`5837#section-4.5`), on a
                parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if len(data) < 4:
            # NOTE: Wireshark returns on fewer octets than a header, flagging none (dissect_icmp_extension).
            if config.MIMIC == 'wireshark':
                return None
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: {len(data)} octet(s) past '
                                'the original datagram hold no extension header')
        schema = cast('Schema_Extension', Schema_Extension.unpack(data, len(data), {}))  # type: ignore[call-arg,misc]
        version, reserved = schema.version['version'], schema.version['reserved']
        # NOTE: Wireshark checks none of these rules but reads nothing past a version other than 1 or 2;
        # Scapy 2.8.0 reads the structure only after the original datagram of an error, and checks none either.
        scapy = 'accept' if (self.alias, message) in _SCAPY_EXTENSIONS else None  # type: Optional[Literal['accept']]
        mimic = self._mimic(wireshark='accept', scapy=scapy)
        if version != 2:
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension version: {version}, not 2',
                          mimic=mimic)
        undecoded = version not in (1, 2) and config.MIMIC == 'wireshark'
        if reserved:
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension reserved bits: {reserved:#05x}, not 0',
                          mimic=mimic)

        objects = []  # type: list[Data_ExtensionObject]
        octets, offset = schema.data, 0
        while not undecoded and len(octets) - offset >= 4:
            size = self._read_uint(octets, offset, size=2, what='extension object header')
            if size < 4 or offset + size > len(octets):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: extension object length '
                                    f'{size}, short of its header or past the {len(octets) - offset} octet(s) left')
            if size % 4:
                nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension object length: {size}, '
                              'not a multiple of 4', mimic=mimic)
            item = octets[offset:offset + size]  # pylint: disable=unsubscriptable-object
            objects.append(self._read_object(item, message=message))
            offset += size
        # NOTE: Wireshark reads objects while an object header fits, and flags none of the octets it
        # leaves (dissect_icmp_extension, dissectors/packet-icmp.c).
        excess = b'' if undecoded else octets[offset:]  # pylint: disable=unsubscriptable-object
        if excess and config.MIMIC != 'wireshark':
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: {len(excess)} trailing octet(s), '
                                'short of an extension object header')
        if not objects:
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension structure: no object', mimic=mimic)

        # NOTE: Neither Wireshark nor Scapy 2.8.0 decodes an Extended Interface Information Object.
        roles = set()  # type: set[tuple[int, int]]
        for model in objects:
            if isinstance(model, (Data_InterfaceInformationObject, Data_ExtendedInterfaceInformationObject)):
                if (model.class_num, model.role) in roles:
                    nonconforming(f'{self.alias}: [TypeNo {message}] [ClassNum {model.class_num}] two objects '
                                  f'of role {model.role}',
                                  mimic=mimic if model.class_num == Enum_ExtensionClass.Interface_Information_Object
                                  else None)
                roles.add((model.class_num, model.role))

        extension = Data_Extension(
            version=version,
            reserved=reserved,
            checksum=schema.checksum,
            objects=tuple(objects),
        )
        if excess:
            extension.__update__([('excess', excess)])
        if undecoded and octets:
            extension.__update__([('data', octets)])
        verify_declared(self, extension, spec=_EXTENSION_CHECKSUM, octets=data, schema=schema)
        return extension

    def _make_extension(self, extension: 'Data_Extension | Mapping[str, Any]', *, message: 'int') -> 'bytes':
        """Make an ICMP Extension Structure.

        Args:
            extension: a data model, or a mapping of ``version`` (2 by default),
                ``reserved`` (0), ``checksum`` (:data:`None`), ``objects``,
                each a data model or a mapping, see :meth:`_make_object`,
                ``excess`` (no octets), and ``data`` (no octets), the octets in
                place of the objects that :meth:`_read_extension` keeps. A
                :data:`None` checksum is computed when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off.
            message: type of the message it is appended to

        Returns:
            Octets of the structure.

        Raises:
            ProtocolError: If ``extension`` is neither, a value does not fit
                its field, or ``excess`` is not :obj:`bytes` of 3 octets or
                fewer, or is given where :data:`~pcapkit.utilities.config.MIMIC`
                is not ``wireshark``, as :meth:`_read_extension` refuses it; or
                if ``data`` is not :obj:`bytes`, or it, or objects or an excess,
                are given where :meth:`_read_extension` reads them back as the
                other.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        if isinstance(extension, Data_Extension):
            version, reserved = extension.version, extension.reserved
            checksum, objects = extension.checksum, extension.objects  # type: Optional[bytes], Iterable[Any]
        elif isinstance(extension, collections.abc.Mapping):
            self._check_keywords(extension, ('version', 'reserved', 'checksum', 'objects', 'excess', 'data',
                                             'checksum_status'), name=f'[TypeNo {message}] [extension]')
            version, reserved = extension.get('version', 2), extension.get('reserved', 0)
            checksum, objects = extension.get('checksum'), extension.get('objects', ())
        else:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension: {extension!r}')
        excess, data, objects = extension.get('excess', b''), extension.get('data', b''), tuple(objects)
        if not isinstance(excess, (bytes, bytearray)) or len(excess) > 3:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension excess: {excess!r}, not 3 octets '
                                'or fewer')
        if excess and config.MIMIC != 'wireshark':
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: {len(excess)} trailing octet(s), '
                                'short of an extension object header')
        version = self._make_uint(version, bits=4, name='extension version')
        undecoded = version not in (1, 2) and config.MIMIC == 'wireshark'
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension data: {data!r}, not octets')
        if data and not undecoded:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension data: read back as objects '
                                f'after version {version}')
        if (objects or excess) and undecoded:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension structure: objects or an '
                                f'excess after version {version}, read back as data under Wireshark')

        schema = Schema_Extension(
            version={
                'version': version,
                'reserved': self._make_uint(reserved, bits=12, name='extension reserved bits'),
            },
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2,
                                                                           name='extension checksum'),
            data=bytes(data) + b''.join(self._make_object(item, message=message).pack() for item in objects)
            + bytes(excess),
        )
        compute_declared(self, schema, checksum, spec=_EXTENSION_CHECKSUM)
        return schema.pack()

    def _object_in_scope(self, code: 'Enum_ExtensionClass', message: 'int') -> 'bool':
        """Tell whether the specification of an object class appends it to a message.

        Args:
            code: Class-Num of the object.
            message: type of the message

        Returns:
            Whether ``message`` of this member is one the object's specification
            names, at the code of the message read or made for an Extended
            Information Object, which it names in Code 8 of an ICMPv6
            Destination Unreachable alone (:rfc:`8883#section-3.1`);
            :data:`True` for a class whose specification is not followed here.

        .. versionadded:: 1.13.0

        """
        if code == Enum_ExtensionClass.MPLS_Label_Stack_Class:
            return (self.alias, message) in MPLS_LABEL_STACK_MESSAGES
        if code in (Enum_ExtensionClass.Interface_Information_Object, Enum_ExtensionClass.Node_Identification_Object,
                    Enum_ExtensionClass.Extended_Interface_Information_Object):
            return (self.alias, message) in INTERFACE_INFORMATION_MESSAGES
        if code == Enum_ExtensionClass.Interface_Identification_Object:
            return (self.alias, message) in INTERFACE_IDENTIFICATION_MESSAGES
        if code == Enum_ExtensionClass.Extended_Information:
            return (self.alias, message, self._message_code) in EXTENDED_INFORMATION_MESSAGES
        if code == Enum_ExtensionClass.Reflect_All:
            return (self.alias, message) in REFLECT_ALL_MESSAGES
        return True

    def _read_object(self, octets: 'bytes', *, message: 'int') -> 'Data_ExtensionObject':
        """Read an extension object, as not decoded where its reader cannot.

        Args:
            octets: octets of the object, as its length gives them
            message: type of the message it is appended to

        Returns:
            Parsed object data.

        Warns:
            ProtocolWarning: If the pieces its C-Type lays out run past its
                length, on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        code = cast('Enum_ExtensionClass', octets[2])  # get() refuses class 0; an int keys a member's entry
        name = self._lookup_registry(self.__object__, code) if self._object_in_scope(code, message) else 'none'
        if isinstance(name, str):
            meth = cast('ObjectParser', getattr(self, f'_read_obj_{name}', self._read_obj_none))
        else:
            meth = name[0]

        model = None  # type: Optional[Data_ExtensionObject]
        if meth != self._read_obj_none:  # pylint: disable=comparison-with-callable
            schema = Schema_ExtensionObject.registry[code].unpack(  # pylint: disable=unsubscriptable-object
                octets, len(octets), carry_cut({}))
            if cut_at(schema) is not None:
                # NOTE: Wireshark reads the pieces of an MPLS Label Stack or Interface Information Object
                # that fit, unflagged (epan/dissectors/packet-icmp.c).
                nonconforming(f'{self.alias}: [TypeNo {message}] [ClassNum {code}] invalid format: the pieces '
                              f'its C-Type {schema.c_type:#04x} lays out run past its length of {len(octets)}',
                              mimic=self._mimic(wireshark='accept') if code in (
                                  Enum_ExtensionClass.MPLS_Label_Stack_Class,
                                  Enum_ExtensionClass.Interface_Information_Object,
                              ) else None)
            else:
                model = meth(schema, message=message)
        if model is None:
            unknown = cast('Schema_UnknownObject', Schema_UnknownObject.unpack(  # type: ignore[call-arg,misc]
                octets, len(octets), carry_cut({})))
            model = self._read_obj_none(unknown, message=message)
        return model

    def _make_object(self, item: 'Data_ExtensionObject | Mapping[str, Any]', *,
                     message: 'int') -> 'Schema_ExtensionObject':
        """Make an extension object.

        Args:
            item: a data model, an
                :class:`~pcapkit.protocols.internet.icmp.data.UnknownObject` made
                as its octets anywhere; or a mapping of ``class_num`` and the
                keywords of the constructor :attr:`__object__` registers for it.
            message: type of the message it is appended to

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If ``item`` is neither, has no ``class_num``, or is not
                an :class:`~pcapkit.protocols.internet.icmp.data.UnknownObject` of
                a class whose specification does not append it to ``message``,
                or to its code, see :meth:`_object_in_scope`.
            UnexpectedKeyword: If a mapping holds a key the constructor does not
                take.

        .. versionadded:: 1.13.0

        """
        if isinstance(item, Data_ExtensionObject):
            code, fields = item.class_num, None  # type: Enum_ExtensionClass, Optional[dict[str, Any]]
            unknown = isinstance(item, Data_UnknownObject)
        elif isinstance(item, collections.abc.Mapping):
            fields = dict(item)
            if 'class_num' not in fields:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] extension object has no class_num')
            code = self._make_index(fields.pop('class_num'), Enum_ExtensionClass, bits=8, name='class_num')
            unknown = False
        else:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid extension object: {item!r}')
        if not unknown and not self._object_in_scope(code, message):
            if code == Enum_ExtensionClass.Extended_Information:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] [ClassNum {code}] extension object not '
                                    f'appended to code {self._message_code} of this message type by its '
                                    'specification')
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] [ClassNum {code}] extension object not '
                                'appended to this message type by its specification')

        name = 'none' if unknown else self._lookup_registry(self.__object__, code)
        if isinstance(name, str):
            meth = cast('ObjectConstructor', getattr(self, f'_make_obj_{name}', self._make_obj_none))
        else:
            meth = name[1]
        self._check_builder(meth, item if fields is None else fields, name=f'[ClassNum {code}]')
        if fields is None:
            return meth(code, cast('Data_ExtensionObject', item))
        return meth(code, **fields)

    def _read_sub_objects(self, schema: 'Schema_InterfaceInformationObject | Schema_NodeIdentificationObject',
                         ) -> 'Optional[tuple[Optional[Data_AddressSubObject], Optional[Data_NameSubObject]]]':
        """Read the IP Address and Name Sub-Objects of an object.

        Structure of the sub-objects [:rfc:`5837#section-4.2`,
        :rfc:`5837#section-4.3`], shared by the Interface Information, Node
        Identification and Extended Interface Information objects:

        .. code-block:: text

                      0                            31
                     +-------+-------+-------+-------+
                     |      AFI      |    Reserved   |
                     +-------+-------+-------+-------+
                     |         IP Address   ....

                octet    0        1                                   63
                     +--------+-----------................-----------------+
                     | length |   interface name octets 1-63               |
                     +--------+-----------................-----------------+

        Args:
            schema: parsed object schema

        Returns:
            The sub-objects present; :data:`None`, to read the object as not
            decoded, for an AFI other than 1 and 2, whose address has no length
            known.

        Warns:
            ProtocolWarning: For such an AFI, an address not of the family of
                the datagram the message answers, or a name length that is not a
                multiple of 4 from 4 to 64, on a parse or a rebuild; refused on a
                construction (see :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        address = name = None
        # NOTE: Wireshark and Scapy 2.8.0 read the sub-objects of the Interface Information Object alone, checking
        # no AFI nor, but for Wireshark's flag on a zero, name length; Scapy misreads an AFI other than 1 and 2.
        decoded = schema.class_num == Enum_ExtensionClass.Interface_Information_Object
        if schema.afi is not None:
            if schema.afi not in (1, 2):
                nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid IP Address Sub-Object AFI: '
                              f'{schema.afi}, not 1 or 2', mimic=self._mimic(wireshark='accept') if decoded else None)
                return None
            if schema.afi != (1 if self.alias == 'ICMPv4' else 2):
                nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid IP Address Sub-Object AFI: '
                              f'{schema.afi}, not the family of the datagram the message answers',
                              mimic=self._mimic(wireshark='accept', scapy='accept') if decoded else None)
            address = Data_AddressSubObject(
                afi=schema.afi,
                reserved=cast('bytes', schema.afi_reserved),
                address=ipaddress.ip_address(cast('bytes', schema.address)),
            )
        if schema.name_length is not None:
            if not 4 <= schema.name_length <= 64 or schema.name_length % 4:
                nonconforming(f'{self.alias}: [ClassNum {schema.class_num}] invalid Name Sub-Object length: '
                              f'{schema.name_length}, not a multiple of 4 from 4 to 64',
                              mimic=self._mimic(wireshark='accept' if schema.name_length else None,
                                                scapy='accept') if decoded else None)
            name = Data_NameSubObject(
                length=schema.name_length,
                name=cast('bytes', schema.name),
            )
        return address, name

    def _make_sub_objects(self, schema: 'Type[Schema_InterfaceInformationObject | Schema_NodeIdentificationObject]',
                         code: 'Enum_ExtensionClass', flags: 'int', *, c_type: 'Optional[int]' = None,
                         if_index: 'Optional[int]' = None,
                         address: 'Optional[Data_AddressSubObject | Mapping[str, Any] | Any]' = None,
                         name: 'Optional[Data_NameSubObject | Mapping[str, Any] | bytes | str]' = None,
                         mtu: 'Optional[int]' = None,
                         data: 'bytes' = b'') -> 'Schema_InterfaceInformationObject | Schema_NodeIdentificationObject':
        """Make an object of the pieces its C-Type says are present.

        Args:
            schema: object schema class
            code: Class-Num of the object
            flags: bits of the C-Type other than those of the pieces
            c_type: C-Type given, by default the one ``flags`` and the pieces
                give
            if_index: ifIndex
            address: IP Address Sub-Object: a data model, a mapping of
                ``address`` and, by default those of its family and zeros,
                ``afi`` and ``reserved``, or an IP address
            name: Name Sub-Object: a data model, a mapping of ``name`` and, by
                default the name padded with ASCII NUL to a whole number of
                words, ``length``, or the name itself, as :obj:`str` in UTF-8
            mtu: MTU
            data: octets after the pieces

        Returns:
            Constructed object schema.

        Raises:
            ProtocolError: If a value does not fit its field, an ``afi`` does
                not name the family of its address, or ``c_type`` is not the
                C-Type ``flags`` and the pieces give.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        derived, size = flags, 4 + len(data)
        fields = dict.fromkeys(('afi', 'afi_reserved', 'address', 'name_length', 'name'))  # type: dict[str, Any]
        if schema is Schema_InterfaceInformationObject:
            fields.update(if_index=None, mtu=None)
            if if_index is not None:
                derived |= 0x08
                fields['if_index'] = self._make_uint(if_index, bits=32, name='if_index')
                size += 4
            if mtu is not None:
                derived |= 0x01
                fields['mtu'] = self._make_uint(mtu, bits=32, name='mtu')
                size += 4
        if address is not None:
            if isinstance(address, Data_AddressSubObject):
                afi, reserved, value = address.afi, address.reserved, address.address  # type: Optional[int], Any, Any
            elif isinstance(address, collections.abc.Mapping):
                self._check_keywords(address, ('afi', 'reserved', 'address'), name=f'[ClassNum {code}] [address]')
                afi, reserved, value = address.get('afi'), address.get('reserved', b'\x00\x00'), address.get('address')
            else:
                afi, reserved, value = None, b'\x00\x00', address
            ip = parse_ip_address(value, f'{self.alias}: [ClassNum {code}] IP address')
            family = 1 if ip.version == 4 else 2
            afi = family if afi is None else self._make_uint(afi, bits=16, name='afi')
            if afi != family:
                raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid AFI: {afi}, not {family} '
                                    f'for an IPv{ip.version} address')
            derived |= 0x04
            fields.update(afi=afi, afi_reserved=self._make_octets(reserved, size=2, name='afi reserved octets'),
                          address=ip.packed)
            size += 4 + len(ip.packed)
        if name is not None:
            if isinstance(name, Data_NameSubObject):
                length, text = name.length, name.name  # type: Optional[int], Any
            elif isinstance(name, collections.abc.Mapping):
                self._check_keywords(name, ('length', 'name'), name=f'[ClassNum {code}] [name]')
                length, text = name.get('length'), name.get('name', b'')
            else:
                length, text = None, name
            octets = text.encode('utf-8') if isinstance(text, str) else bytes(text)
            if length is None:
                octets += bytes(-(len(octets) + 1) % 4)
                length = len(octets) + 1
            derived |= 0x02
            fields.update(name_length=self._make_uint(length, bits=8, name='name length'), name=octets)
            size += 1 + len(octets)
        if c_type is not None and self._make_uint(c_type, bits=8, name='c_type') != derived:
            raise ProtocolError(f'{self.alias}: [ClassNum {code}] invalid C-Type: {c_type:#04x}, not the '
                                f'{derived:#04x} its fields give')
        return schema(
            length=self._make_uint(size, bits=16, name='extension object length'),
            class_num=code,
            c_type=derived,
            data=data,
            **fields,
        )

    def _read_probe(self, data: 'bytes', *, local: 'bool', message: 'int',
                    cut: 'bool') -> 'tuple[Optional[Data_Extension], bytes]':
        """Read the ICMP Extension Structure of an Extended Echo Request (:rfc:`8335#section-2`).

        A Reflect All Object, in a message its specification appends one to,
        stands in for the Interface Identification Object
        (draft-ietf-6man-icmpv6-reflection-19 section 5). Past a cut nothing is
        decoded, so all of ``data`` is kept as its octets, as are fewer than an
        extension header under a :data:`~pcapkit.utilities.config.MIMIC` of
        ``wireshark``.

        Args:
            data: octets after the second word of the message
            local: its L bit
            message: type of the message
            cut: whether the capture cut the message short, see :meth:`_cut_short`

        Returns:
            The extension structure, if decoded, and the octets kept.

        Raises:
            ProtocolError: If ``data`` is no extension structure, see :meth:`_read_extension`.

        Warns:
            ProtocolWarning: If there is no extension structure, it holds not
                exactly one Interface Identification Object, or with the L bit
                clear the object identifies no interface by address; or if it
                holds a Reflect All Object among others, or of a C-Type other
                than 0; on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        if cut:
            return None, data
        # NOTE: Wireshark reads the request checking none of these rules (epan/dissectors/packet-icmp.c,
        # packet-icmpv6.c).
        mimic = self._mimic(wireshark='accept')
        if not data:
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid format: no extension structure identifies '
                          'the probed interface', mimic=mimic)
            return None, b''
        extension = self._read_extension(data, message=message)
        if extension is None:
            return None, data
        reflect = cast('Enum_ExtensionClass', Enum_ExtensionClass.Reflect_All)
        if self._object_in_scope(reflect, message) and any(item.class_num == reflect for item in extension.objects):
            # NOTE: A Reflect All Object stands in for the Interface Identification Object
            # (draft-ietf-6man-icmpv6-reflection-19 section 5); no engine decodes it, so its rules are as unset.
            if len(extension.objects) != 1:
                nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension structure: '
                              f'{len(extension.objects)} objects, not a Reflect All Object alone')
            elif extension.objects[0].c_type:
                nonconforming(f'{self.alias}: [TypeNo {message}] invalid Reflect All Object: C-Type '
                              f'{extension.objects[0].c_type}, not 0 for a request')
            return extension, b''
        objects = [item for item in extension.objects
                   if item.class_num == Enum_ExtensionClass.Interface_Identification_Object]
        if len(objects) != 1:
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension structure: {len(objects)} Interface '
                          'Identification Objects, not exactly one', mimic=mimic)
        elif not local and not isinstance(objects[0], Data_InterfaceIdentificationByAddress):
            nonconforming(f'{self.alias}: [TypeNo {message}] invalid extension structure: L bit clear, but the '
                          'Interface Identification Object identifies no interface by address', mimic=mimic)
        return extension, b''

    def _mobility_in_scope(self, code: 'Enum_MobilitySubtype', message: 'int') -> 'bool':
        """Tell whether the specification of an Experimental Mobility subtype carries it in a message.

        Args:
            code: subtype of the message
            message: type of the message

        Returns:
            Whether ``message`` of this member is one the subtype's specification
            names; :data:`True` for a subtype whose specification is not followed
            here.

        .. versionadded:: 1.13.0

        """
        if code in FMIPV4_CODES:
            return (self.alias, message) in FMIPV4_MESSAGES
        if code in FMIPV6_CODES:
            return (self.alias, message) in FMIPV6_MESSAGES
        return True

    def _read_mobility(self, data: 'bytes', *, code: 'Enum_MobilitySubtype', message: 'int', reserved: 'bytes',
                       cut: 'bool') -> 'tuple[Optional[Data_MobilityMessage], bytes]':
        """Read the body of an Experimental Mobility message (:rfc:`4065#section-8`).

        The body is read by the method :attr:`__mobility__` registers for its
        subtype, and as not decoded in a message its specification does not
        carry it in, see :meth:`_mobility_in_scope`. An FMIPv4 or FMIPv6 message
        lays out the reserved octets (:rfc:`4988#section-5`,
        :rfc:`4068#section-6`), so the reader of a subtype of
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV4_CODES` or
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV6_CODES` reads them
        ahead of ``data``. Past a cut nothing is decoded, so all of ``data`` is
        kept as its octets.

        Args:
            data: octets after the subtype and the reserved octets
            code: subtype of the message
            message: type of the message
            reserved: the reserved octets
            cut: whether the capture cut the message short, see :meth:`_cut_short`

        Returns:
            The body, if decoded, and the octets kept.

        Raises:
            ProtocolError: If the body is malformed, as its reader says.

        .. versionadded:: 1.13.0

        """
        decoded = not cut and self._mobility_in_scope(code, message)
        name = self._lookup_registry(self.__mobility__, code) if decoded else 'none'
        if isinstance(name, str):
            meth = cast('MobilityParser', getattr(self, f'_read_mobility_{name}', self._read_mobility_none))
        else:
            meth = name[0]
        laid_out = code in FMIPV4_CODES or code in FMIPV6_CODES
        if laid_out and meth != self._read_mobility_none:  # pylint: disable=comparison-with-callable
            return meth(reserved + data, message=message)
        return meth(data, message=message)

    def _make_mobility(self, code: 'Enum_MobilitySubtype', body: 'Data_MobilityMessage | Mapping[str, Any]', *,
                       message: 'int', reserved: 'bytes') -> 'tuple[bytes, bytes]':
        """Make the body of an Experimental Mobility message.

        The body of a subtype of
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV4_CODES` or
        :data:`~pcapkit.protocols.internet.icmp.const.FMIPV6_CODES` lays out the
        reserved octets (:rfc:`4988#section-5`, :rfc:`4068#section-6`), so its
        first three octets are made in their place.

        Args:
            code: subtype of the message
            body: a data model, or a mapping of the keywords of the constructor
                :attr:`__mobility__` registers for ``code``
            message: type of the message
            reserved: the reserved octets

        Returns:
            The reserved octets, and the octets of the body after them.

        Raises:
            ProtocolError: If ``body`` is neither, or cannot be made; if the
                specification of ``code`` does not carry it in ``message``, see
                :meth:`_mobility_in_scope`; or if ``reserved`` is not three
                octets, or is nonzero and not those an FMIPv4 or FMIPv6 body lays
                out.
            UnexpectedKeyword: If a mapping holds a key the constructor does not take.

        .. versionadded:: 1.13.0

        """
        reserved = self._make_octets(reserved, size=3, name='reserved octets')
        if not self._mobility_in_scope(code, message):
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] [Subtype {code}] Experimental Mobility body not '
                                'carried by this message type by its specification')
        name = self._lookup_registry(self.__mobility__, code)
        if isinstance(name, str):
            meth = cast('MobilityConstructor', getattr(self, f'_make_mobility_{name}', self._make_mobility_none))
        else:
            meth = name[1]
        if isinstance(body, Data_MobilityMessage):
            self._check_builder(meth, body, name=f'[TypeNo {message}] [Subtype {code}]')
            octets = meth(code, body)
        elif isinstance(body, collections.abc.Mapping):
            fields = dict(body)
            self._check_builder(meth, fields, name=f'[TypeNo {message}] [Subtype {code}]')
            octets = meth(code, **fields)
        else:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid Experimental Mobility body: {body!r}')
        if code not in FMIPV4_CODES and code not in FMIPV6_CODES:
            return reserved, octets
        if any(reserved) and reserved != octets[:3]:
            raise ProtocolError(f'{self.alias}: [TypeNo {message}] [Subtype {code}] invalid reserved octets: '
                                f'{reserved.hex()}, not the {octets[:3].hex()} the body lays out')
        return octets[:3], octets[3:]

    def _card_option_in_scope(self, code: 'Enum_CARDOptionType') -> 'bool':
        """Tell whether :rfc:`4065` allocates a CARD option type for this member.

        Args:
            code: type of the option

        Returns:
            :data:`False` for type 137, the MN-AR signature option, on any member
            but ICMPv4, as it is allocated for IPv4 alone (:rfc:`4065#section-3`);
            :data:`True` for any other type.

        .. versionadded:: 1.13.0

        """
        return code != Enum_CARDOptionType.CARD_MN_AR_signature_option or self.alias == 'ICMPv4'

    def _read_card_nd_option(self, octets: 'bytes', *, message: 'int') -> 'Optional[Data]':  # pylint: disable=unused-argument
        """Read a Neighbor Discovery option a CARD message carries among its CARD options.

        Args:
            octets: octets of the option
            message: type of the message

        Returns:
            :data:`None`, to read the option as a CARD option, as ICMPv4
            carries no Neighbor Discovery option.

        .. versionadded:: 1.13.0

        """
        return None

    def _make_card_nd_option(self, item: 'Any') -> 'Optional[bytes]':  # pylint: disable=unused-argument
        """Make a Neighbor Discovery option among the options of a CARD message.

        Args:
            item: an item of the options, see :meth:`_make_card_options`

        Returns:
            :data:`None`, to make ``item`` as a CARD option, as ICMPv4 carries
            no Neighbor Discovery option.

        .. versionadded:: 1.13.0

        """
        return None

    def _read_card_options(self, data: 'bytes', *, message: 'int') -> 'tuple[Data, ...]':
        """Read the options of a CARD message, each by the method :attr:`__card_option__` registers for its type.

        An option whose length ends inside the fields of its type is read as not
        decoded, as is one of a type without a row of :rfc:`4065`, which
        :class:`~pcapkit.const.icmp.card_option_type.CARDOptionType` has no
        member for, or one it does not allocate for this member, see
        :meth:`_card_option_in_scope`. A Neighbor Discovery option the member
        reads among them, as ICMPv6 does SEND's RSA Signature option, is read
        by :meth:`_read_card_nd_option`.

        Args:
            data: octets of the options
            message: type of the message

        Returns:
            The options, in order.

        Raises:
            ProtocolError: If an option length is zero or runs past ``data``.

        Warns:
            ProtocolWarning: If an option length ends inside the fields of its
                type, on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        options = []  # type: list[Data]
        offset = 0
        while offset < len(data):
            size = 8 * data[offset + 1] if offset + 1 < len(data) else 0
            if not size or offset + size > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: CARD option of '
                                    f'{size} octet(s), none or past the {len(data) - offset} octet(s) left')
            # NOTE: get() refuses a type without a row of RFC 4065, so an int keys a member's entry; the RSA
            # Signature option an IPv6 CARD Reply carries (RFC 4066 section 6.3) goes to _read_card_nd_option.
            octets, code = data[offset:offset + size], cast('Enum_CARDOptionType', data[offset])
            nd_option = self._read_card_nd_option(octets, message=message)
            if nd_option is not None:
                options.append(nd_option)
                offset += size
                continue
            name = self._lookup_registry(self.__card_option__, code) if self._card_option_in_scope(code) else 'none'
            if isinstance(name, str):
                meth = cast('CARDOptionParser', getattr(self, f'_read_card_{name}', self._read_card_none))
            else:
                meth = name[0]
            model = None  # type: Optional[Data_CARDOption]
            if meth != self._read_card_none:  # pylint: disable=comparison-with-callable
                schema = Schema_CARDOption.registry[code].unpack(  # pylint: disable=unsubscriptable-object
                    octets, size, carry_cut({}))
                if cut_at(schema) is None:
                    model = meth(schema, message=message)
                else:
                    # NOTE: As an option whose Length ends inside its fields is warned of and read on (#3236);
                    # a cut never reaches here, see _read_mobility.
                    nonconforming(f'{self.alias}: [TypeNo {message}] [CARD {code}] invalid option length: '
                                  f'{size} octet(s), short of the fields of its type')
            if model is None:
                unknown = Schema_UnknownCARDOption.unpack(  # type: ignore[call-arg,misc]
                    octets, size, carry_cut({}))  # type: Schema_UnknownCARDOption
                model = self._read_card_none(unknown, message=message)
            options.append(model)
            offset += size
        return tuple(options)

    def _make_card_options(self, items: 'Iterable[Data | Mapping[str, Any]]') -> 'bytes':
        """Make the options of a CARD message.

        Args:
            items: each a data model, an
                :class:`~pcapkit.protocols.internet.icmp.data.UnknownCARDOption`
                made as its octets; or a mapping of ``type`` and the keywords of
                the constructor :attr:`__card_option__` registers for it; or a
                Neighbor Discovery option the member makes among them, as ICMPv6
                does SEND's RSA Signature option, see :meth:`_make_card_nd_option`

        Returns:
            Octets of the options.

        Raises:
            ProtocolError: If an item is neither, has no ``type``, or is not an
                :class:`~pcapkit.protocols.internet.icmp.data.UnknownCARDOption`
                of a type :meth:`_card_option_in_scope` refuses; or if it holds
                the fields of SEND's RSA Signature option, Neighbor Discovery
                option 12, which a member making no Neighbor Discovery option,
                as ICMPv4, does not take for a CARD option.
            UnexpectedKeyword: If a mapping holds a key the constructor does not take.

        .. versionadded:: 1.13.0

        """
        octets = b''
        for item in items:
            nd_option = self._make_card_nd_option(item)
            if nd_option is not None:
                octets += nd_option
                continue
            if isinstance(item, Data_CARDOption):
                code, fields = item.type, None  # type: Enum_CARDOptionType, Optional[dict[str, Any]]
                unknown = isinstance(item, Data_UnknownCARDOption)
            elif isinstance(item, collections.abc.Mapping):
                fields = dict(item)
                if 'type' not in fields:
                    raise ProtocolError(f'{self.alias}: CARD option has no type')
                code = self._make_index(fields.pop('type'), Enum_CARDOptionType, bits=8, name='CARD option type')
                unknown = False
                # NOTE: ICMPv6 makes ND option 12 in _make_card_nd_option, so one reaching here is not a CARD option.
                if code == Enum_NDOption.RSA_Signature_option and fields.keys() & {'reserved', 'key_hash', 'signature'}:
                    raise ProtocolError(f'{self.alias}: [CARD {code}] invalid CARD option: ND option 12 is not a CARD '
                                        f'option in {self.alias}')
            else:
                raise ProtocolError(f'{self.alias}: invalid CARD option: {item!r}')
            if not unknown and not self._card_option_in_scope(code):
                raise ProtocolError(f'{self.alias}: [CARD {code}] CARD option type not allocated for this member '
                                    'by its specification')
            name = 'none' if unknown else self._lookup_registry(self.__card_option__, code)
            if isinstance(name, str):
                meth = cast('CARDOptionConstructor', getattr(self, f'_make_card_{name}', self._make_card_none))
            else:
                meth = name[1]
            if fields is None:
                octets += meth(code, cast('Data_CARDOption', item)).pack()
            else:
                self._check_builder(meth, fields, name=f'[CARD {code}]')
                octets += meth(code, **fields).pack()
        return octets

    def _read_card_sub_options(self, data: 'bytes', *, code: 'int',
                               message: 'int') -> 'tuple[Data_CARDSubOption, ...]':
        """Read the sub-options of a CARD option (:rfc:`4066#section-5.1.3`).

        Structure of a sub-option, whose data is left as captured:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Sub-Option Type|Sub-Option Len |       Sub-Option Data . . .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            data: octets of the sub-options
            code: type of the option holding them
            message: type of the message

        Returns:
            The sub-options, in order.

        Raises:
            ProtocolError: If a sub-option length is zero or runs past ``data``.

        .. versionadded:: 1.13.0

        """
        items = []  # type: list[Data_CARDSubOption]
        offset = 0
        while offset < len(data):
            size = 8 * data[offset + 1] if offset + 1 < len(data) else 0
            if not size or offset + size > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] [CARD {code}] invalid format: sub-option of '
                                    f'{size} octet(s), none or past the {len(data) - offset} octet(s) left')
            schema = cast('Schema_CARDSubOption', Schema_CARDSubOption.unpack(  # type: ignore[call-arg,misc]
                data[offset:offset + size], size, {}))
            items.append(Data_CARDSubOption(type=schema.type, length=schema.length, data=schema.data))
            offset += size
        return tuple(items)

    def _make_card_sub_options(self, items: 'Iterable[Data_CARDSubOption | Mapping[str, Any]]', *,
                               code: 'int') -> 'bytes':
        """Make the sub-options of a CARD option.

        Args:
            items: each a data model, or a mapping of ``type``, ``data`` and, by
                default ``data`` padded with zeros to a whole number of 8-octet
                units, ``length``
            code: type of the option holding them

        Returns:
            Octets of the sub-options.

        Raises:
            ProtocolError: If an item is neither, its ``length`` does not count
                it, or a value does not fit its field.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        octets = b''
        for item in items:
            if isinstance(item, Data_CARDSubOption):
                kind, length, data = item.type, item.length, item.data  # type: Any, Optional[int], bytes
            elif isinstance(item, collections.abc.Mapping):
                self._check_keywords(item, ('type', 'length', 'data'), name=f'[CARD {code}] [sub-option]')
                kind, length, data = item.get('type', 0), item.get('length'), bytes(item.get('data', b''))
            else:
                raise ProtocolError(f'{self.alias}: [CARD {code}] invalid sub-option: {item!r}')
            if length is None:
                data += bytes(-(2 + len(data)) % 8)
                length = (2 + len(data)) // 8
            elif 8 * length != 2 + len(data):
                raise ProtocolError(f'{self.alias}: [CARD {code}] invalid sub-option length: {length}, for '
                                    f'{2 + len(data)} octet(s)')
            octets += Schema_CARDSubOption(
                type=self._make_uint(kind, bits=8, name='sub-option type'),
                length=self._make_uint(length, bits=8, name='sub-option length'),
                data=data,
            ).pack()
        return octets

    def _read_cxtp_blocks(self, data: 'bytes', *, message: 'int') -> 'tuple[Data_ContextDataBlock, ...]':
        """Read the Context Data Blocks of a CXTP message (:rfc:`4067#section-2.4`).

        Structure of a Context Data Block, whose data is left as captured:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Feature Profile Type (FPT)  |  Length       |P|  Reserved   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                   Presence Vector (if P = 1)                  |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           ~                              Data                             ~
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        A length of zero is the four octets a request typically holds alone.

        Args:
            data: octets of the blocks
            message: type of the message

        Returns:
            The blocks, in order.

        Raises:
            ProtocolError: If a block runs past ``data``, or is short of its
                presence vector.

        .. versionadded:: 1.13.0

        """
        blocks = []  # type: list[Data_ContextDataBlock]
        offset = 0
        while offset < len(data):
            size = max(8 * data[offset + 2], 4) if offset + 2 < len(data) else 0
            if not size or offset + size > len(data) or data[offset + 3] & 0x80 and size < 8:
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: context data block of '
                                    f'{size} octet(s), past the {len(data) - offset} octet(s) left or short of '
                                    'its presence vector')
            schema = cast('Schema_ContextDataBlock', Schema_ContextDataBlock.unpack(  # type: ignore[call-arg,misc]
                data[offset:offset + size], size, {}))
            blocks.append(Data_ContextDataBlock(
                fpt=schema.fpt,
                length=schema.length,
                p=bool(schema.flags['p']),
                reserved=schema.flags['reserved'],  # pylint: disable=unsubscriptable-object
                presence_vector=schema.presence_vector,
                data=schema.data,
            ))
            offset += size
        return tuple(blocks)

    def _make_cxtp_blocks(self, items: 'Iterable[Data_ContextDataBlock | Mapping[str, Any]]', *,
                          code: 'int') -> 'bytes':
        """Make the Context Data Blocks of a CXTP message.

        Args:
            items: each a data model, or a mapping of ``fpt``, ``reserved``,
                ``presence_vector``, ``data`` and, by default ``data`` padded
                with zeros to a whole number of 8-octet units, ``length``; the P
                flag is whether there is a presence vector
            code: type of the message

        Returns:
            Octets of the blocks.

        Raises:
            ProtocolError: If an item is neither, its ``length`` does not count
                it, or a value does not fit its field.
            UnexpectedKeyword: If a mapping holds any other key.

        .. versionadded:: 1.13.0

        """
        octets = b''
        for item in items:
            if isinstance(item, Data_ContextDataBlock):
                fpt, length, reserved = item.fpt, item.length, item.reserved  # type: Any, Optional[int], Any
                vector, data = item.presence_vector, item.data  # type: Optional[int], bytes
            elif isinstance(item, collections.abc.Mapping):
                self._check_keywords(item, ('fpt', 'length', 'p', 'reserved', 'presence_vector', 'data'),
                                     name=f'[CXTP {code}] [block]')
                fpt, length, reserved = item.get('fpt', 0), item.get('length'), item.get('reserved', 0)
                vector, data = item.get('presence_vector'), bytes(item.get('data', b''))
            else:
                raise ProtocolError(f'{self.alias}: [CXTP {code}] invalid context data block: {item!r}')
            head = 4 if vector is None else 8
            if length is None:
                data += bytes(-(head + len(data)) % 8)
                length = (head + len(data)) // 8
            elif max(8 * length, 4) != head + len(data):
                raise ProtocolError(f'{self.alias}: [CXTP {code}] invalid context data block length: {length}, '
                                    f'for {head + len(data)} octet(s)')
            octets += Schema_ContextDataBlock(
                fpt=self._make_uint(fpt, bits=16, name='fpt'),
                length=self._make_uint(length, bits=8, name='context data block length'),
                flags={
                    'p': int(vector is not None),
                    'reserved': self._make_uint(reserved, bits=7, name='context data block reserved bits'),
                },
                presence_vector=None if vector is None else self._make_uint(vector, bits=32, name='presence vector'),
                data=data,
            ).pack()
        return octets

    def _make_cxtp_addresses(self, code: 'int', *addresses: 'Any') -> 'list[IPv4Address | IPv6Address]':
        """Check the addresses of a CXTP message, which its one V flag gives the family of.

        Args:
            code: type of the message
            *addresses: the addresses, as the caller gave them

        Returns:
            The addresses.

        Raises:
            ProtocolError: If an address is missing or invalid, or two are of
                different families.

        .. versionadded:: 1.13.0

        """
        if any(value is None for value in addresses):
            raise ProtocolError(f'{self.alias}: [CXTP {code}] no address given')
        values = [parse_ip_address(value, f'{self.alias}: [CXTP {code}] address') for value in addresses]
        if len({value.version for value in values}) > 1:
            raise ProtocolError(f'{self.alias}: [CXTP {code}] invalid addresses: of two families, which one V '
                                'flag cannot give')
        return values

    def _read_fmipv4_options(self, data: 'bytes', *, message: 'int') -> 'Optional[tuple[Data_FMIPv4Option, ...]]':
        """Read the options of an FMIPv4 message, each by the method :attr:`__fmipv4_option__` gives its type.

        An option whose length ends inside or past the fields of its type is read
        as not decoded, as is one of a type without a row of :rfc:`4988`, which
        :class:`~pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType` has no
        member for. Parsed on its own, the end of the data is a cut
        (:issue:`2880`): an option it ends inside is recorded as the message's
        cut, as its schema records it, and no option is read.

        Args:
            data: octets of the options
            message: type of the message

        Returns:
            The options, in order; :data:`None` where the data ends inside one on
            its own.

        Raises:
            ProtocolError: If an option length is zero, or runs past ``data``
                inside a frame or on a construction.

        Warns:
            ProtocolWarning: If an option length ends inside or past the fields of
                its type, on a parse or a rebuild; refused on a construction (see
                :func:`~pcapkit.utilities.conformance.nonconforming`).

        .. versionadded:: 1.13.0

        """
        units = []  # type: list[bytes]
        offset = 0
        while offset < len(data):
            size = 8 * data[offset + 1] if offset + 1 < len(data) else 0
            # NOTE: On its own, data ending before an option's Length or the octets it counts is a cut (#2880), found
            # before any option is read, as its rebuild reads none (#3880); in a frame or a construction it overruns.
            if offset + max(size, 2) > len(data) and constructing.get() is None:
                option = Schema_UnknownFMIPv4Option.unpack(  # type: ignore[call-arg,misc]
                    data[offset:], size, carry_cut({}))  # type: Schema_UnknownFMIPv4Option
                if cut_on_its_own(option):
                    hoist_short_read(self.__header__, 'data', (option,))
                    return None
            if not size or offset + size > len(data):
                raise ProtocolError(f'{self.alias}: [TypeNo {message}] invalid format: FMIPv4 option of '
                                    f'{size} octet(s), none or past the {len(data) - offset} octet(s) left')
            units.append(data[offset:offset + size])
            offset += size
        options = []  # type: list[Data_FMIPv4Option]
        for octets in units:
            # NOTE: get() refuses a type without a row of RFC 4988, which is read as not decoded; an int keys a
            # member's entry.
            size, code = len(octets), cast('Enum_FMIPv4OptionType', octets[0])
            name = self._lookup_registry(self.__fmipv4_option__, code)
            if isinstance(name, str):
                meth = cast('FMIPv4OptionParser', getattr(self, f'_read_fmipv4_{name}', self._read_fmipv4_none))
            else:
                meth = name[0]
            model = None  # type: Optional[Data_FMIPv4Option]
            if meth != self._read_fmipv4_none:  # pylint: disable=comparison-with-callable
                schema = Schema_FMIPv4Option.registry[code].unpack(  # pylint: disable=unsubscriptable-object
                    octets, size, carry_cut({}))
                short = cut_at(schema) is not None
                if not short and len(schema) == size:
                    model = meth(schema, message=message)
                else:
                    # NOTE: As an option whose Length disagrees with its fields is warned of and read on (#3236);
                    # a cut never reaches here, see _read_mobility.
                    nonconforming(f'{self.alias}: [TypeNo {message}] [FMIPv4 {code}] invalid option length: '
                                  f'{size} octet(s), {"short of" if short else "past"} the fields of its type')
            if model is None:
                unknown = Schema_UnknownFMIPv4Option.unpack(  # type: ignore[call-arg,misc]
                    octets, size, carry_cut({}))  # type: Schema_UnknownFMIPv4Option
                model = self._read_fmipv4_none(unknown, message=message)
            options.append(model)
        return tuple(options)

    def _make_fmipv4_options(self, items: 'Iterable[Data_FMIPv4Option | Mapping[str, Any]]') -> 'bytes':
        """Make the options of an FMIPv4 message.

        Args:
            items: each a data model, an
                :class:`~pcapkit.protocols.internet.icmp.data.UnknownFMIPv4Option`
                made as its octets; or a mapping of ``type`` and the keywords of
                the constructor :attr:`__fmipv4_option__` registers for it

        Returns:
            Octets of the options.

        Raises:
            ProtocolError: If an item is neither, or has no ``type``.
            UnexpectedKeyword: If a mapping holds a key the constructor does not take.

        .. versionadded:: 1.13.0

        """
        octets = b''
        for item in items:
            if isinstance(item, Data_FMIPv4Option):
                code, fields = item.type, None  # type: Enum_FMIPv4OptionType, Optional[dict[str, Any]]
                unknown = isinstance(item, Data_UnknownFMIPv4Option)
            elif isinstance(item, collections.abc.Mapping):
                fields = dict(item)
                if 'type' not in fields:
                    raise ProtocolError(f'{self.alias}: FMIPv4 option has no type')
                code = self._make_index(fields.pop('type'), Enum_FMIPv4OptionType, bits=8, name='FMIPv4 option type')
                unknown = False
            else:
                raise ProtocolError(f'{self.alias}: invalid FMIPv4 option: {item!r}')
            name = 'none' if unknown else self._lookup_registry(self.__fmipv4_option__, code)
            if isinstance(name, str):
                meth = cast('FMIPv4OptionConstructor', getattr(self, f'_make_fmipv4_{name}', self._make_fmipv4_none))
            else:
                meth = name[1]
            if fields is None:
                octets += meth(code, cast('Data_FMIPv4Option', item)).pack()
            else:
                self._check_builder(meth, fields, name=f'[FMIPv4 {code}]')
                octets += meth(code, **fields).pack()
        return octets

    @staticmethod
    def _mimic(*, wireshark: 'Optional[Literal["accept", "refuse"]]' = None,
               dpkt: 'Optional[Literal["accept", "refuse"]]' = None,
               scapy: 'Optional[Literal["accept", "refuse"]]' = None) -> 'Optional[Literal["accept", "refuse"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Args:
            wireshark: What Wireshark does with it.
            dpkt: What dpkt does with it.
            scapy: What Scapy does with it.

        Returns:
            The value given for the engine named; :data:`None`, for an engine
            given none, which reads as unset, and when none is named.

        .. versionadded:: 1.13.0

        """
        return {'wireshark': wireshark, 'dpkt': dpkt, 'scapy': scapy}.get(cast('str', config.MIMIC))

    def _check_reserved(self, message: 'Data', *, bits: 'Mapping[str, Any]', readers: 'Mapping[str, frozenset[str]]',
                        where: 'Optional[Mapping[str, Any]]' = None, spare: 'Optional[Mapping[str, Any]]' = None,
                        option: 'Optional[Type[Data]]' = None) -> 'None':
        """Check the reserved bits of a message, and of the options and entries it holds.

        A bit ``bits`` gives, where ``where`` holds, is one a sender zeroes, so
        one set breaks a value rule; one ``spare`` gives, which no RFC zeroes,
        is an anomaly (:issue:`3234`). A receiver ignores both (:rfc:`792`,
        :rfc:`4861#section-6.1.1`), so a parse only warns, reading the message
        on. The warning calls the bits of a Flags field, which a registry
        assigns, unassigned, and any other reserved.

        Args:
            message: parsed message data
            bits: reserved bits, by the data model of the message, option or
                entry holding them and its field: a mask of them, :data:`None`
                where the whole field is reserved, :obj:`bytes` masking its
                leading octets, or the field holding an IPv6 prefix's length,
                past which the prefix's bits are reserved
            readers: data models whose fields each engine reads silently, by
                :data:`~pcapkit.utilities.config.MIMIC` value
            where: fields of ``bits`` reserved only where another field of
                their data model holds one of the values given, as that field's
                name and the values, by data model and field
            spare: bits no RFC has a sender zero, as ``bits`` gives them
            option: data model of the options a message holds, which a warning
                names by type

        Raises:
            ProtocolError: On a construction, if a bit of ``bits`` is set,
                unless :data:`~pcapkit.utilities.config.MIMIC` names an engine
                ``readers`` gives as reading its field, which reads and builds
                it silently.

        Warns:
            ProtocolWarning: If a bit of ``bits`` is set, on a parse or a
                rebuild, or one of ``spare``, on a construction too, unless
                that engine reads its field.

        .. versionadded:: 1.13.0

        """
        engine = readers.get(cast('str', config.MIMIC), frozenset())
        pending = [(message, f'[TypeNo {message["type"]}]', '')]  # type: list[tuple[Data, str, str]]
        while pending:
            data, tag, entry = pending.pop(0)
            name = type(data).__name__
            limits = cast('Mapping[str, tuple[str, Any]]', (where or {}).get(name, {}))
            mimic = 'accept' if name in engine else None  # type: Optional[Literal["accept"]]
            for table, report in ((bits, nonconforming), (spare or {}, anomalous)):
                for field, spec in cast('Mapping[str, Optional[int | bytes | str]]', table.get(name, {})).items():
                    kind = 'unassigned' if field in ('flags', 'bits') else 'reserved'
                    value, limit = data.get(field), limits.get(field)
                    if value is None or limit is not None and data.get(limit[0]) not in limit[1]:
                        continue
                    if isinstance(spec, str):  # a prefix, held as given on a construction
                        value = ipaddress.IPv6Address(value)
                    elif isinstance(spec, bytes):
                        value = value.ljust(len(spec), b'\x00')[:len(spec)]
                    found = int.from_bytes(value, 'big') if isinstance(value, bytes) else int(value)
                    if isinstance(spec, str):
                        found &= (1 << 128 - min(data[spec], 128)) - 1
                    elif spec is not None:
                        found &= int.from_bytes(spec, 'big') if isinstance(spec, bytes) else spec
                    if found:
                        report(f'{self.alias}: {tag} invalid {entry}{field}: {kind} bits {found:#x}, not 0',
                               mimic=mimic)
            for value in data.values():
                items = ([item for _, item in value.items(multi=True)] if isinstance(value, OrderedMultiDict)
                         else value if isinstance(value, tuple) else (value,))
                pending.extend((item, f'[OptNo {item["type"]}]', '') if option is not None and isinstance(item, option)
                               else (item, tag, f'{type(item).__name__} ') for item in items if isinstance(item, Data))
