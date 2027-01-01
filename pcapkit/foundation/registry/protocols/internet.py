# -*- coding: utf-8 -*-
"""Internet Layer Protocol Registries
========================================

.. module:: pcapkit.foundation.registry.protocols.internet

This module provides the registries of the internet layer protocols in
:mod:`pcapkit.protocols.internet`.

.. versionadded:: 1.6.0

   Moved here from the single :file:`pcapkit/foundation/registry/protocols.py`
   module. The :mod:`pcapkit.foundation.registry.protocols` package exports
   this module's functions (:issue:`2578`).

"""
from typing import TYPE_CHECKING

from pcapkit.const.hip.parameter import Parameter as HIP_Parameter
from pcapkit.const.icmp.card_option_type import CARDOptionType as ICMP_CARDOptionType
from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as ICMP_CXTPMessageType
from pcapkit.const.icmp.extension_class import ExtensionClass as ICMP_ExtensionClass
from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as ICMP_FMIPv4OptionType
from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as ICMP_MobilitySubtype
from pcapkit.const.icmp.type import Type as ICMPv4_Type
from pcapkit.const.icmpv6.nd_option import NDOption as ICMPv6_NDOption
from pcapkit.const.icmpv6.type import Type as ICMPv6_Type
from pcapkit.const.ipv4.option_number import OptionNumber as IPv4_OptionNumber
from pcapkit.const.ipv6.option import Option as IPv6_Option
from pcapkit.const.ipv6.routing import Routing as IPv6_Routing
from pcapkit.const.ipv6.srh_tlv import SRHTLV as IPv6_SRHTLV
from pcapkit.const.ipx.packet import Packet as IPX_Packet
from pcapkit.const.mh.cga_extension import CGAExtension as MH_CGAExtension
from pcapkit.const.mh.option import Option as MH_Option
from pcapkit.const.mh.packet import Packet as MH_Packet
from pcapkit.const.mh.traffic_selector import TrafficSelector as MH_TrafficSelector
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.cga.schema import CGAExtension as Schema_MH_CGAExtension
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.foundation.registry.protocols.protocol import (_check_code, _check_meth, _held_entries,
                                                            _register_name, _restoring)
from pcapkit.protocols.internet.hip.protocol import HIP
from pcapkit.protocols.internet.hip.schema import Parameter as Schema_HIP_Parameter
from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
from pcapkit.protocols.internet.hopopt.schema import Option as Schema_HOPOPT_Option
from pcapkit.protocols.internet.icmp.protocol import ICMP
from pcapkit.protocols.internet.icmp.schema import CARDOption as Schema_ICMP_CARDOption
from pcapkit.protocols.internet.icmp.schema import CXTPMessage as Schema_ICMP_CXTPMessage
from pcapkit.protocols.internet.icmp.schema import ExtensionObject as Schema_ICMP_ExtensionObject
from pcapkit.protocols.internet.icmp.schema import FMIPv4Option as Schema_ICMP_FMIPv4Option
from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
from pcapkit.protocols.internet.icmpv6.schema import NDOption as Schema_ICMPv6_NDOption
from pcapkit.protocols.internet.internet import Internet
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv4.schema import Option as Schema_IPv4_Option
from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
from pcapkit.protocols.internet.ipv6_opts.schema import Option as Schema_IPv6_Opts_Option
from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route
from pcapkit.protocols.internet.ipv6_route.schema import TLV as Schema_IPv6_Route_TLV
from pcapkit.protocols.internet.ipv6_route.schema import \
    RoutingType as Schema_IPv6_Route_RoutingType
from pcapkit.protocols.internet.ipx.protocol import IPX
from pcapkit.protocols.internet.mh.protocol import MH
from pcapkit.protocols.internet.mh.schema import Option as Schema_MH_Option
from pcapkit.protocols.internet.mh.schema import Packet as Schema_MH_Packet
from pcapkit.utilities.exceptions import RegistryError
from pcapkit.utilities.logging import get_logger

if TYPE_CHECKING:
    from typing import Any, Callable, Optional, Type

    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.hip.protocol import \
        ParameterConstructor as HIP_ParameterConstructor
    from pcapkit.protocols.internet.hip.protocol import ParameterParser as HIP_ParameterParser
    from pcapkit.protocols.internet.hopopt.protocol import \
        OptionConstructor as HOPOPT_OptionConstructor
    from pcapkit.protocols.internet.hopopt.protocol import OptionParser as HOPOPT_OptionParser
    from pcapkit.protocols.internet.icmp.protocol import \
        CARDOptionConstructor as ICMP_CARDOptionConstructor
    from pcapkit.protocols.internet.icmp.protocol import CARDOptionParser as ICMP_CARDOptionParser
    from pcapkit.protocols.internet.icmp.protocol import \
        CXTPMessageConstructor as ICMP_CXTPMessageConstructor
    from pcapkit.protocols.internet.icmp.protocol import CXTPMessageParser as ICMP_CXTPMessageParser
    from pcapkit.protocols.internet.icmp.protocol import \
        FMIPv4OptionConstructor as ICMP_FMIPv4OptionConstructor
    from pcapkit.protocols.internet.icmp.protocol import \
        FMIPv4OptionParser as ICMP_FMIPv4OptionParser
    from pcapkit.protocols.internet.icmp.protocol import \
        MobilityConstructor as ICMP_MobilityConstructor
    from pcapkit.protocols.internet.icmp.protocol import MobilityParser as ICMP_MobilityParser
    from pcapkit.protocols.internet.icmp.protocol import ObjectConstructor as ICMP_ObjectConstructor
    from pcapkit.protocols.internet.icmp.protocol import ObjectParser as ICMP_ObjectParser
    from pcapkit.protocols.internet.icmpv6.protocol import \
        OptionConstructor as ICMPv6_OptionConstructor
    from pcapkit.protocols.internet.icmpv6.protocol import OptionParser as ICMPv6_OptionParser
    from pcapkit.protocols.internet.ipv4.protocol import OptionConstructor as IPv4_OptionConstructor
    from pcapkit.protocols.internet.ipv4.protocol import OptionParser as IPv4_OptionParser
    from pcapkit.protocols.internet.ipv6_opts.protocol import \
        OptionConstructor as IPv6_Opts_OptionConstructor
    from pcapkit.protocols.internet.ipv6_opts.protocol import OptionParser as IPv6_Opts_OptionParser
    from pcapkit.protocols.internet.ipv6_route.protocol import \
        TLVConstructor as IPv6_Route_TLVConstructor
    from pcapkit.protocols.internet.ipv6_route.protocol import TLVParser as IPv6_Route_TLVParser
    from pcapkit.protocols.internet.ipv6_route.protocol import \
        TypeConstructor as IPv6_Route_TypeConstructor
    from pcapkit.protocols.internet.ipv6_route.protocol import TypeParser as IPv6_Route_TypeParser
    from pcapkit.protocols.internet.mh.protocol import \
        ExtensionConstructor as MH_ExtensionConstructor
    from pcapkit.protocols.internet.mh.protocol import ExtensionParser as MH_ExtensionParser
    from pcapkit.protocols.internet.mh.protocol import OptionConstructor as MH_OptionConstructor
    from pcapkit.protocols.internet.mh.protocol import OptionParser as MH_OptionParser
    from pcapkit.protocols.internet.mh.protocol import PacketConstructor as MH_PacketConstructor
    from pcapkit.protocols.internet.mh.protocol import PacketParser as MH_PacketParser
    from pcapkit.protocols.protocol import ProtocolBase

__all__ = [
    'register_transtype',
    'register_ipx',
    'register_icmp_type', 'register_icmpv6_option',
    'register_icmp_object', 'register_icmp_mobility', 'register_icmp_card_option', 'register_icmp_cxtp_message',
    'register_icmp_fmipv4_option',
    'register_ipv4_option', 'register_hip_parameter', 'register_hopopt_option',
    'register_ipv6_opts_option', 'register_ipv6_route_routing', 'register_ipv6_route_srh_tlv',
    'register_mh_message', 'register_mh_option', 'register_mh_extension',
    'register_mh_selector', 'register_mh_multicast',
]

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)


###############################################################################
# Internet Layer Registries
###############################################################################


# NOTE: pcapkit.protocols.internet.internet.Internet.__proto__
def register_transtype(code: 'TransType', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
    r"""Register a new protocol class.

    The function will register the given protocol class to the
    :data:`pcapkit.protocols.internet.internet.Internet.__proto__` registry.

    Arguments:
        code: protocol code as in :class:`~pcapkit.const.reg.transtype.TransType`
        protocol: module descriptor or a
            :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.reg.transtype.TransType`
            member, e.g. a member of another enum, or ``protocol``
            is not a :class:`~pcapkit.protocols.protocol.ProtocolBase`
            subclass.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, Enum_TransType, Internet)  # type: ignore[type-abstract]

    with _restoring() as held:
        held.extend(_held_entries(Internet, code))
        Internet.register(code, protocol)
        logger.debug('registered transtype protocol: %s', code.name)

        # register protocol to protocol registry
        if isinstance(protocol, ModuleDescriptor):
            protocol = protocol.klass
        _register_name(protocol, (Internet, code))


# NOTE: pcapkit.protocols.internet.ipx.protocol.IPX.__proto__
def register_ipx(code: 'int | IPX_Packet', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
    r"""Register a new protocol class.

    The function will register the given protocol class to the
    :data:`pcapkit.protocols.internet.ipx.protocol.IPX.__proto__` registry.

    Arguments:
        code: IPX Packet Type, as in :class:`~pcapkit.const.ipx.packet.Packet`
        protocol: module descriptor or a
            :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

    Important:
        Unlike :func:`register_transtype`, ``code`` is an IPX Packet Type, **not**
        an IP protocol number: :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`
        keeps a registry of its own (:issue:`2169`).

    Raises:
        RegistryError: If ``code`` is neither an :class:`int` (a :class:`bool`
            is not accepted, even though it is one) nor a
            :class:`~pcapkit.const.ipx.packet.Packet` member, e.g. a
            :class:`~pcapkit.const.reg.transtype.TransType` member, or is an
            :class:`int` outside the 8-bit Packet Type's ``0`` to ``255``, or
            ``protocol`` is not a :class:`~pcapkit.protocols.protocol.ProtocolBase`
            subclass.

    .. versionadded:: 1.6.0

    .. versionchanged:: 1.12.1

       Refuses an :class:`int` outside the 8-bit Packet Type's ``0`` to ``255``
       (:issue:`3777`).

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, IPX_Packet, IPX, number=True)

    with _restoring() as held:
        held.extend(_held_entries(IPX, code))
        IPX.register(code, protocol)
        logger.debug('registered IPX packet type protocol: %s', code)

        # register protocol to protocol registry
        if isinstance(protocol, ModuleDescriptor):
            protocol = protocol.klass
        _register_name(protocol, (IPX, code))


# NOTE: pcapkit.protocols.internet.ipv4.protocol.IPv4.__option__
def register_ipv4_option(code: 'IPv4_OptionNumber', meth: 'str | tuple[IPv4_OptionParser, IPv4_OptionConstructor]', *,
                         schema: 'Optional[Type[Schema_IPv4_Option]]' = None) -> 'None':
    """Register an option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.ipv4.protocol.IPv4.__option__` registry.

    Args:
        code: :class:`IPv4 <pcapkit.protocols.internet.ipv4.protocol.IPv4>` option code as
            in :class:`~pcapkit.const.ipv4.option_number.OptionNumber`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name
            an existing ``_read_opt_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.ipv4.schema.Option`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.ipv4.option_number.OptionNumber`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, IPv4_OptionNumber, IPv4)
    _check_meth(meth, IPv4)
    if isinstance(meth, str) and not hasattr(IPv4, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid IPv4 option parser function')

    with _restoring() as held:
        held.extend(_held_entries(IPv4, code, '__option__'))
        IPv4.register_option(code, meth)
        if schema is not None:
            Schema_IPv4_Option.register(code, schema)
    logger.debug('registered IPv4 option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmpv4.protocol.ICMPv4.__type__, pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__type__
def register_icmp_type(code: 'ICMPv4_Type | ICMPv6_Type',
                       meth: 'str | tuple[Callable[..., Any], Callable[..., Any]]') -> 'None':
    """Register a message body parser.

    The function will register the given message body parser to the
    :data:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4.__type__` registry when
    ``code`` is an ICMPv4 type, or to
    :data:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__type__` when it is an
    ICMPv6 type. Each registry is written by that class's own
    :meth:`register_type` classmethod.

    Args:
        code: ICMP type as in :class:`~pcapkit.const.icmp.type.Type` or
            :class:`~pcapkit.const.icmpv6.type.Type`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the message body. A name names the
            ``_read_data_type_*`` and ``_make_data_type_*`` methods of the
            protocol, and has to name an existing ``_read_data_type_*`` one.

    Raises:
        RegistryError: If ``code`` is not a member of either ICMP type enum,
            or ``meth`` is a name with no matching ``_read_data_type_*`` method, or neither a name
            nor a pair of two callables.

    """
    kind, protocol = (ICMPv6_Type, ICMPv6) if isinstance(code, ICMPv6_Type) else (ICMPv4_Type, ICMPv4)
    _check_code(code, kind, protocol)
    _check_meth(meth, protocol)
    if isinstance(meth, str) and not hasattr(protocol, f'_read_data_type_{meth}'):
        raise RegistryError('method must be a valid ICMP message parser function')

    protocol.register_type(code, meth)
    logger.debug('registered ICMP type parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__option__
def register_icmpv6_option(code: 'ICMPv6_NDOption',
                           meth: 'str | tuple[ICMPv6_OptionParser, ICMPv6_OptionConstructor]', *,
                           schema: 'Optional[Type[Schema_ICMPv6_NDOption]]' = None) -> 'None':
    """Register a Neighbor Discovery option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.__option__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` ND
            option type as in :class:`~pcapkit.const.icmpv6.nd_option.NDOption`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name
            an existing ``_read_opt_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.icmpv6.schema.NDOption`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.icmpv6.nd_option.NDOption`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.9.0

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, ICMPv6_NDOption, ICMPv6)
    _check_meth(meth, ICMPv6)
    if isinstance(meth, str) and not hasattr(ICMPv6, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid ICMPv6 ND option parser function')

    with _restoring() as held:
        held.extend(_held_entries(ICMPv6, code, '__option__'))
        ICMPv6.register_option(code, meth)
        if schema is not None:
            Schema_ICMPv6_NDOption.register(code, schema)
    logger.debug('registered ICMPv6 ND option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmp.protocol.ICMP.__object__
def register_icmp_object(code: 'ICMP_ExtensionClass',
                         meth: 'str | tuple[ICMP_ObjectParser, ICMP_ObjectConstructor]', *,
                         schema: 'Optional[Type[Schema_ICMP_ExtensionObject]]' = None) -> 'None':
    """Register an ICMP extension object parser.

    The function will register the given object parser to the
    :data:`pcapkit.protocols.internet.icmp.protocol.ICMP.__object__` registry,
    which ICMPv4 and ICMPv6 read.

    Args:
        code: Class-Num of the object (:rfc:`4884#section-8`) as in
            :class:`~pcapkit.const.icmp.extension_class.ExtensionClass`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the object. A name names the
            ``_read_obj_*`` and ``_make_obj_*`` methods, and has to name
            an existing ``_read_obj_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the object.
            It should be a subclass of :class:`pcapkit.protocols.internet.icmp.schema.ExtensionObject`.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.icmp.extension_class.ExtensionClass` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_obj_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, ICMP_ExtensionClass, ICMP)  # type: ignore[type-abstract]
    _check_meth(meth, ICMP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(ICMP, f'_read_obj_{meth}'):
        raise RegistryError('method must be a valid ICMP extension object parser function')

    with _restoring() as held:
        held.extend(_held_entries(ICMP, code, '__object__'))
        ICMP.register_object(code, meth)
        if schema is not None:
            Schema_ICMP_ExtensionObject.register(code, schema)
    logger.debug('registered ICMP extension object parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmp.protocol.ICMP.__mobility__
def register_icmp_mobility(code: 'ICMP_MobilitySubtype',
                           meth: 'str | tuple[ICMP_MobilityParser, ICMP_MobilityConstructor]') -> 'None':
    """Register an ICMP Experimental Mobility message body parser.

    The function will register the given body parser to the
    :data:`pcapkit.protocols.internet.icmp.protocol.ICMP.__mobility__` registry,
    which ICMPv4 and ICMPv6 read.

    Args:
        code: Subtype of the message (:rfc:`4065#section-8`) as in
            :class:`~pcapkit.const.icmp.mobility_subtype.MobilitySubtype`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the body. A name names the
            ``_read_mobility_*`` and ``_make_mobility_*`` methods, and has to
            name an existing ``_read_mobility_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.icmp.mobility_subtype.MobilitySubtype` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_mobility_*`` method, or neither a name nor a pair
            of two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, ICMP_MobilitySubtype, ICMP)  # type: ignore[type-abstract]
    _check_meth(meth, ICMP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(ICMP, f'_read_mobility_{meth}'):
        raise RegistryError('method must be a valid ICMP Experimental Mobility parser function')

    ICMP.register_mobility(code, meth)
    logger.debug('registered ICMP Experimental Mobility parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmp.protocol.ICMP.__card_option__
def register_icmp_card_option(code: 'ICMP_CARDOptionType',
                              meth: 'str | tuple[ICMP_CARDOptionParser, ICMP_CARDOptionConstructor]', *,
                              schema: 'Optional[Type[Schema_ICMP_CARDOption]]' = None) -> 'None':
    """Register a CARD option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.icmp.protocol.ICMP.__card_option__` registry,
    which ICMPv4 and ICMPv6 read.

    Args:
        code: Type of the option (:rfc:`4066#section-5.1.2`) as in
            :class:`~pcapkit.const.icmp.card_option_type.CARDOptionType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_card_*`` and ``_make_card_*`` methods, and has to name
            an existing ``_read_card_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.icmp.schema.CARDOption`.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.icmp.card_option_type.CARDOptionType` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_card_*`` method, or neither a name nor a pair of
            two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, ICMP_CARDOptionType, ICMP)  # type: ignore[type-abstract]
    _check_meth(meth, ICMP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(ICMP, f'_read_card_{meth}'):
        raise RegistryError('method must be a valid CARD option parser function')

    with _restoring() as held:
        held.extend(_held_entries(ICMP, code, '__card_option__'))
        ICMP.register_card_option(code, meth)
        if schema is not None:
            Schema_ICMP_CARDOption.register(code, schema)
    logger.debug('registered CARD option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmp.protocol.ICMP.__cxtp_message__
def register_icmp_cxtp_message(code: 'ICMP_CXTPMessageType',
                               meth: 'str | tuple[ICMP_CXTPMessageParser, ICMP_CXTPMessageConstructor]', *,
                               schema: 'Optional[Type[Schema_ICMP_CXTPMessage]]' = None) -> 'None':
    """Register a CXTP message parser.

    The function will register the given message parser to the
    :data:`pcapkit.protocols.internet.icmp.protocol.ICMP.__cxtp_message__` registry,
    which ICMPv4 and ICMPv6 read.

    Args:
        code: Type of the message (:rfc:`4067#section-2.5`) as in
            :class:`~pcapkit.const.icmp.cxtp_message_type.CXTPMessageType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the message. A name names the
            ``_read_cxtp_*`` and ``_make_cxtp_*`` methods, and has to name
            an existing ``_read_cxtp_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the message.
            It should be a subclass of :class:`pcapkit.protocols.internet.icmp.schema.CXTPMessage`.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.icmp.cxtp_message_type.CXTPMessageType` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_cxtp_*`` method, or neither a name nor a pair of
            two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, ICMP_CXTPMessageType, ICMP)  # type: ignore[type-abstract]
    _check_meth(meth, ICMP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(ICMP, f'_read_cxtp_{meth}'):
        raise RegistryError('method must be a valid CXTP message parser function')

    with _restoring() as held:
        held.extend(_held_entries(ICMP, code, '__cxtp_message__'))
        ICMP.register_cxtp_message(code, meth)
        if schema is not None:
            Schema_ICMP_CXTPMessage.register(code, schema)
    logger.debug('registered CXTP message parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.icmp.protocol.ICMP.__fmipv4_option__
def register_icmp_fmipv4_option(code: 'ICMP_FMIPv4OptionType',
                                meth: 'str | tuple[ICMP_FMIPv4OptionParser, ICMP_FMIPv4OptionConstructor]', *,
                                schema: 'Optional[Type[Schema_ICMP_FMIPv4Option]]' = None) -> 'None':
    """Register an FMIPv4 option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.icmp.protocol.ICMP.__fmipv4_option__` registry,
    which ICMPv4 reads.

    Args:
        code: Type of the option (:rfc:`4988#section-6`) as in
            :class:`~pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_fmipv4_*`` and ``_make_fmipv4_*`` methods, and has to name
            an existing ``_read_fmipv4_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.icmp.schema.FMIPv4Option`.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_fmipv4_*`` method, or neither a name nor a pair of
            two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, ICMP_FMIPv4OptionType, ICMP)  # type: ignore[type-abstract]
    _check_meth(meth, ICMP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(ICMP, f'_read_fmipv4_{meth}'):
        raise RegistryError('method must be a valid FMIPv4 option parser function')

    with _restoring() as held:
        held.extend(_held_entries(ICMP, code, '__fmipv4_option__'))
        ICMP.register_fmipv4_option(code, meth)
        if schema is not None:
            Schema_ICMP_FMIPv4Option.register(code, schema)
    logger.debug('registered FMIPv4 option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.hip.protocol.HIP.__parameter__
def register_hip_parameter(code: 'HIP_Parameter', meth: 'str | tuple[HIP_ParameterParser, HIP_ParameterConstructor]', *,
                           schema: 'Optional[Type[Schema_HIP_Parameter]]' = None) -> 'None':
    """Register a parameter parser.

    The function will register the given parameter parser to the
    :data:`pcapkit.protocols.internet.hip.protocol.HIP.__parameter__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.hip.protocol.HIP` parameter code as
            in :class:`~pcapkit.const.hip.parameter.Parameter`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the parameter. A name names the
            ``_read_param_*`` and ``_make_param_*`` methods, and has to name
            an existing ``_read_param_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the parameter.
            It should be a subclass of :class:`pcapkit.protocols.internet.hip.schema.Parameter`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.hip.parameter.Parameter`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_param_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, HIP_Parameter, HIP)
    _check_meth(meth, HIP)
    if isinstance(meth, str) and not hasattr(HIP, f'_read_param_{meth}'):
        raise RegistryError('method must be a valid HIP parameter parser function')

    with _restoring() as held:
        held.extend(_held_entries(HIP, code, '__parameter__'))
        HIP.register_parameter(code, meth)
        if schema is not None:
            Schema_HIP_Parameter.register(code, schema)
    logger.debug('registered HIP parameter parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.hopopt.protocol.HOPOPT.__option__
def register_hopopt_option(code: 'IPv6_Option', meth: 'str | tuple[HOPOPT_OptionParser, HOPOPT_OptionConstructor]', *,
                           schema: 'Optional[Type[Schema_HOPOPT_Option]]' = None) -> 'None':
    """Register an option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.hopopt.protocol.HOPOPT.__option__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.hopopt.protocol.HOPOPT` option code as
            in :class:`~pcapkit.const.ipv6.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name
            an existing ``_read_opt_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.hopopt.schema.Option`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.ipv6.option.Option`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, IPv6_Option, HOPOPT)
    _check_meth(meth, HOPOPT)
    if isinstance(meth, str) and not hasattr(HOPOPT, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid HOPOPT option parser function')

    with _restoring() as held:
        held.extend(_held_entries(HOPOPT, code, '__option__'))
        HOPOPT.register_option(code, meth)
        if schema is not None:
            Schema_HOPOPT_Option.register(code, schema)
    logger.debug('registered HOPOPT option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts.__option__
def register_ipv6_opts_option(code: 'IPv6_Option', meth: 'str | tuple[IPv6_Opts_OptionParser, IPv6_Opts_OptionConstructor]', *,
                              schema: 'Optional[Type[Schema_IPv6_Opts_Option]]' = None) -> 'None':
    """Register an option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts.__option__` registry.

    Args:
        code: :class:`IPv6-Opts <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts>`
            option code as in :class:`~pcapkit.const.ipv6.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name
            an existing ``_read_opt_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.ipv6_opts.schema.Option`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.ipv6.option.Option`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, IPv6_Option, IPv6_Opts)
    _check_meth(meth, IPv6_Opts)
    if isinstance(meth, str) and not hasattr(IPv6_Opts, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid IPv6-Opts option parser function')

    with _restoring() as held:
        held.extend(_held_entries(IPv6_Opts, code, '__option__'))
        IPv6_Opts.register_option(code, meth)
        if schema is not None:
            Schema_IPv6_Opts_Option.register(code, schema)
    logger.debug('registered IPv6-Opts option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__routing__
def register_ipv6_route_routing(code: 'IPv6_Routing', meth: 'str | tuple[IPv6_Route_TypeParser, IPv6_Route_TypeConstructor]', *,
                                schema: 'Optional[Type[Schema_IPv6_Route_RoutingType]]' = None) -> 'None':
    """Register a routing data parser.

    The function will register the given routing data parser to the
    :data:`pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__routing__` registry.

    Args:
        code: :class:`IPv6-Route <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route>`
            data type code as in :class:`~pcapkit.const.ipv6.routing.Routing`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the data. A name names the
            ``_read_data_type_*`` and ``_make_data_type_*`` methods, and has to name
            an existing ``_read_data_type_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the routing data.
            It should be a subclass of :class:`pcapkit.protocols.internet.ipv6_route.schema.RoutingType`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.ipv6.routing.Routing`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_data_type_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, IPv6_Routing, IPv6_Route)
    _check_meth(meth, IPv6_Route)
    if isinstance(meth, str) and not hasattr(IPv6_Route, f'_read_data_type_{meth}'):
        raise RegistryError('method must be a valid IPv6-Route routing data parser function')

    with _restoring() as held:
        held.extend(_held_entries(IPv6_Route, code, '__routing__'))
        IPv6_Route.register_routing(code, meth)
        if schema is not None:
            Schema_IPv6_Route_RoutingType.register(code, schema)
    logger.debug('registered IPv6-Route routing data parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__srh_tlv__
def register_ipv6_route_srh_tlv(code: 'IPv6_SRHTLV', meth: 'str | tuple[IPv6_Route_TLVParser, IPv6_Route_TLVConstructor]', *,
                                schema: 'Optional[Type[Schema_IPv6_Route_TLV]]' = None) -> 'None':
    """Register a Segment Routing Header TLV parser.

    The function will register the given TLV parser to the
    :data:`pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__srh_tlv__` registry.

    Args:
        code: :class:`IPv6-Route <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route>`
            Segment Routing Header TLV type code as in
            :class:`~pcapkit.const.ipv6.srh_tlv.SRHTLV`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the TLV. A name names the
            ``_read_srh_tlv_*`` and ``_make_srh_tlv_*`` methods, and has to name
            an existing ``_read_srh_tlv_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the TLV.
            It should be a subclass of :class:`pcapkit.protocols.internet.ipv6_route.schema.TLV`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.ipv6.srh_tlv.SRHTLV`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_srh_tlv_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, IPv6_SRHTLV, IPv6_Route)
    _check_meth(meth, IPv6_Route)
    if isinstance(meth, str) and not hasattr(IPv6_Route, f'_read_srh_tlv_{meth}'):
        raise RegistryError('method must be a valid IPv6-Route Segment Routing Header TLV parser function')

    with _restoring() as held:
        held.extend(_held_entries(IPv6_Route, code, '__srh_tlv__'))
        IPv6_Route.register_srh_tlv(code, meth)
        if schema is not None:
            Schema_IPv6_Route_TLV.register(code, schema)
    logger.debug('registered IPv6-Route Segment Routing Header TLV parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.mh.protocol.MH.__message__
def register_mh_message(code: 'MH_Packet', meth: 'str | tuple[MH_PacketParser, MH_PacketConstructor]', *,
                        schema: 'Optional[Type[Schema_MH_Packet]]' = None) -> 'None':
    """Register an MH message type parser.

    The function will register the given message type parser to the
    :data:`pcapkit.protocols.internet.mh.protocol.MH.__message__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.mh.protocol.MH`
            message type code as in :class:`~pcapkit.const.mh.packet.Packet`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the data. A name names the
            ``_read_msg_*`` and ``_make_msg_*`` methods, and has to name
            an existing ``_read_msg_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the message type.
            It should be a subclass of :class:`pcapkit.protocols.internet.mh.schema.Packet`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.mh.packet.Packet`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_msg_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, MH_Packet, MH)
    _check_meth(meth, MH)
    if isinstance(meth, str) and not hasattr(MH, f'_read_msg_{meth}'):
        raise RegistryError('method must be a valid MH message type parser function')

    with _restoring() as held:
        held.extend(_held_entries(MH, code, '__message__'))
        MH.register_message(code, meth)
        if schema is not None:
            Schema_MH_Packet.register(code, schema)
    logger.debug('registered MH message type parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.mh.protocol.MH.__option__
def register_mh_option(code: 'MH_Option', meth: 'str | tuple[MH_OptionParser, MH_OptionConstructor]', *,
                       schema: 'Optional[Type[Schema_MH_Option]]' = None) -> 'None':
    """Register an MH option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.internet.mh.protocol.MH.__option__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.mh.protocol.MH`
            option code as in :class:`~pcapkit.const.mh.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the data. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name
            an existing ``_read_opt_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the option.
            It should be a subclass of :class:`pcapkit.protocols.internet.mh.schema.Option`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.mh.option.Option`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, MH_Option, MH)
    _check_meth(meth, MH)
    if isinstance(meth, str) and not hasattr(MH, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid MH option parser function')

    with _restoring() as held:
        held.extend(_held_entries(MH, code, '__option__'))
        MH.register_option(code, meth)
        if schema is not None:
            Schema_MH_Option.register(code, schema)
    logger.debug('registered MH option parser: %s', code.name)


# NOTE: pcapkit.protocols.internet.mh.protocol.MH.__extension__
def register_mh_extension(code: 'MH_CGAExtension', meth: 'str | tuple[MH_ExtensionParser, MH_ExtensionConstructor]', *,
                          schema: 'Optional[Type[Schema_MH_CGAExtension]]' = None) -> 'None':
    """Register a CGA extension parser.

    The function will register the given CGA extension parser to the
    :data:`pcapkit.protocols.internet.mh.protocol.MH.__extension__` registry.

    Args:
        code: :class:`~pcapkit.protocols.internet.mh.protocol.MH`
            CGA extension code as in :class:`~pcapkit.const.mh.cga_extension.CGAExtension`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the data. A name names the
            ``_read_ext_*`` and ``_make_ext_*`` methods, and has to name
            an existing ``_read_ext_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the CGA extension.
            It should be a subclass of :class:`pcapkit.corekit.cga.schema.CGAExtension`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.mh.cga_extension.CGAExtension`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_ext_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.5.0

       ``schema`` is keyword-only, as in the other ``register_*`` functions
       that take one (:issue:`516`).

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, MH_CGAExtension, MH)
    _check_meth(meth, MH)
    if isinstance(meth, str) and not hasattr(MH, f'_read_ext_{meth}'):
        raise RegistryError('method must be a valid MH CGA extension function')

    with _restoring() as held:
        held.extend(_held_entries(MH, code, '__extension__'))
        MH.register_extension(code, meth)
        if schema is not None:
            Schema_MH_CGAExtension.register(code, schema)
    logger.debug('registered MH CGA extension: %s', code.name)


# NOTE: pcapkit.protocols.internet.mh.protocol.MH.__selector__
def register_mh_selector(code: 'MH_TrafficSelector',
                         protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
    """Register the protocol class an MH traffic selector format is parsed as.

    The function will register the given protocol class to the
    :data:`pcapkit.protocols.internet.mh.protocol.MH.__selector__` registry,
    which the traffic selectors of the flow identification sub-option and the QoS
    attribute are parsed through.

    Args:
        code: Traffic selector format as in
            :class:`~pcapkit.const.mh.traffic_selector.TrafficSelector`.
        protocol: module descriptor or a
            :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.mh.traffic_selector.TrafficSelector` member, e.g. a
            member of another enum, or is the reserved format ``0``
            [:rfc:`6089#section-4.2.1.4`], or ``protocol`` is not a
            :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

    .. versionadded:: 1.9.0

    """
    _check_code(code, MH_TrafficSelector, MH)

    MH.register_selector(code, protocol)
    logger.debug('registered MH traffic selector format: %s', code.name)


# NOTE: pcapkit.protocols.internet.mh.protocol.MH.__multicast__
def register_mh_multicast(code: 'int', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]', *,
                          option: 'MH_Option') -> 'None':
    """Register the protocol class an MH multicast option's payload format is parsed as.

    The function will register the given protocol class to the
    :data:`pcapkit.protocols.internet.mh.protocol.MH.__multicast__` registry.

    Args:
        code: Octet of ``option`` naming its payload's format: ``protocol`` of the
            dynamic IP multicast selector option, ``igmp_type`` or ``mld_type`` of
            the active multicast subscription options, or ``code`` of the multicast
            mobility and acknowledgement options.
        protocol: module descriptor or a
            :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass
        option: Multicast option type as in :class:`~pcapkit.const.mh.option.Option`.

    Raises:
        RegistryError: If ``option`` is not a :class:`~pcapkit.const.mh.option.Option`
            member, ``code`` is not an :class:`int`, the option's RFC defines no
            such payload format [:rfc:`7028#section-5.1.2`,
            :rfc:`7161#section-4.1.2`, :rfc:`7411#section-5.3`], or ``protocol`` is
            not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

    .. versionadded:: 1.9.0

    """
    _check_code(option, MH_Option, MH, name='option')
    _check_code(code, None, MH)

    MH.register_multicast(code, protocol, option=option)
    logger.debug('registered MH multicast payload format: %s %s', option.name, code)
