# -*- coding: utf-8 -*-
"""Application Layer Protocol Registries
===========================================

.. module:: pcapkit.foundation.registry.protocols.application

This module provides the registries of the application layer protocols in
:mod:`pcapkit.protocols.application`.

.. versionadded:: 1.6.0

   Moved here from the single :file:`pcapkit/foundation/registry/protocols.py`
   module. The :mod:`pcapkit.foundation.registry.protocols` package exports
   this module's functions (:issue:`2578`).

"""
from typing import TYPE_CHECKING

from pcapkit.const.bgp.capability import Capability as BGP_Capability
from pcapkit.const.bgp.message_type import MessageType as BGP_MessageType
from pcapkit.const.bgp.path_attribute import PathAttribute as BGP_PathAttribute
from pcapkit.const.dhcp.option import Option as DHCP_Option
from pcapkit.const.dhcpv6.option import Option as DHCPv6_Option
from pcapkit.const.dns.option import Option as DNS_Option
from pcapkit.const.dns.rr_type import RRType as DNS_RRType
from pcapkit.const.http.frame import Frame as HTTP_Frame
from pcapkit.const.radius.attribute import Attribute as RADIUS_Attribute
from pcapkit.const.radius.extended_attribute import ExtendedAttribute as RADIUS_ExtendedAttribute
from pcapkit.const.rsvp.class_num import ClassNum as RSVP_ClassNum
from pcapkit.const.rsvp.message_type import MessageType as RSVP_MessageType
from pcapkit.const.tls.extension_type import ExtensionType as TLS_ExtensionType
from pcapkit.const.tls.handshake_type import HandshakeType as TLS_HandshakeType
from pcapkit.foundation.registry.protocols.protocol import (_check_code, _check_meth, _held_entries,
                                                            _restoring)
from pcapkit.protocols.application.bgpv4.protocol import BGPv4
from pcapkit.protocols.application.dhcp.protocol import DHCP
from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
from pcapkit.protocols.application.dns.protocol import DNS
from pcapkit.protocols.application.httpv2.protocol import HTTPv2
from pcapkit.protocols.application.httpv2.schema import FrameType as Schema_HTTP_FrameType
from pcapkit.protocols.application.radius.protocol import RADIUS
from pcapkit.protocols.application.rsvp.protocol import RSVP
from pcapkit.protocols.application.ssl.protocol import SSL
from pcapkit.protocols.application.ssl.schema import Extension as Schema_TLS_Extension
from pcapkit.utilities.exceptions import RegistryError
from pcapkit.utilities.logging import get_logger

if TYPE_CHECKING:
    from typing import Optional, Type

    from pcapkit.protocols.application.bgpv4.protocol import \
        AttributeConstructor as BGP_AttributeConstructor
    from pcapkit.protocols.application.bgpv4.protocol import AttributeParser as BGP_AttributeParser
    from pcapkit.protocols.application.bgpv4.protocol import \
        CapabilityConstructor as BGP_CapabilityConstructor
    from pcapkit.protocols.application.bgpv4.protocol import \
        CapabilityParser as BGP_CapabilityParser
    from pcapkit.protocols.application.bgpv4.protocol import \
        MessageConstructor as BGP_MessageConstructor
    from pcapkit.protocols.application.bgpv4.protocol import MessageParser as BGP_MessageParser
    from pcapkit.protocols.application.dhcp.protocol import \
        OptionConstructor as DHCP_OptionConstructor
    from pcapkit.protocols.application.dhcp.protocol import OptionParser as DHCP_OptionParser
    from pcapkit.protocols.application.dhcpv6.protocol import \
        OptionConstructor as DHCPv6_OptionConstructor
    from pcapkit.protocols.application.dhcpv6.protocol import OptionParser as DHCPv6_OptionParser
    from pcapkit.protocols.application.dns.protocol import \
        OptionConstructor as DNS_OptionConstructor
    from pcapkit.protocols.application.dns.protocol import OptionParser as DNS_OptionParser
    from pcapkit.protocols.application.dns.protocol import RDataConstructor as DNS_RDataConstructor
    from pcapkit.protocols.application.dns.protocol import RDataParser as DNS_RDataParser
    from pcapkit.protocols.application.httpv2.protocol import \
        FrameConstructor as HTTP_FrameConstructor
    from pcapkit.protocols.application.httpv2.protocol import FrameParser as HTTP_FrameParser
    from pcapkit.protocols.application.radius.protocol import \
        AttributeConstructor as RADIUS_AttributeConstructor
    from pcapkit.protocols.application.radius.protocol import \
        AttributeParser as RADIUS_AttributeParser
    from pcapkit.protocols.application.rsvp.protocol import \
        MessageConstructor as RSVP_MessageConstructor
    from pcapkit.protocols.application.rsvp.protocol import MessageParser as RSVP_MessageParser
    from pcapkit.protocols.application.rsvp.protocol import \
        ObjectConstructor as RSVP_ObjectConstructor
    from pcapkit.protocols.application.rsvp.protocol import ObjectParser as RSVP_ObjectParser
    from pcapkit.protocols.application.ssl.protocol import \
        ExtensionConstructor as TLS_ExtensionConstructor
    from pcapkit.protocols.application.ssl.protocol import ExtensionParser as TLS_ExtensionParser
    from pcapkit.protocols.application.ssl.protocol import \
        HandshakeConstructor as TLS_HandshakeConstructor
    from pcapkit.protocols.application.ssl.protocol import HandshakeParser as TLS_HandshakeParser

__all__ = [
    'register_bgp_message', 'register_bgp_capability', 'register_bgp_attribute',
    'register_dhcp_option',
    'register_dhcpv6_option',
    'register_dns_rdata', 'register_dns_option',
    'register_http_frame',
    'register_radius_attribute',
    'register_rsvp_message', 'register_rsvp_object',
    'register_tls_extension', 'register_tls_handshake',
]

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)


###############################################################################
# Application Layer Registries
###############################################################################


# NOTE: pcapkit.protocols.application.bgpv4.protocol.BGPv4.__message__
def register_bgp_message(code: 'BGP_MessageType',
                         meth: 'str | tuple[BGP_MessageParser, BGP_MessageConstructor]') -> 'None':
    """Register a message parser.

    The function will register the given message parser to the
    :data:`pcapkit.protocols.application.bgpv4.protocol.BGPv4.__message__` registry.

    Args:
        code: Message type as in :class:`~pcapkit.const.bgp.message_type.MessageType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the message past its header. A name names the
            ``_read_msg_*`` and ``_make_msg_*`` methods, and has to name an
            existing ``_read_msg_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.bgp.message_type.MessageType` member, e.g. a
            member of another enum, or ``meth`` is a name with no matching
            ``_read_msg_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, BGP_MessageType, BGPv4)
    _check_meth(meth, BGPv4)
    if isinstance(meth, str) and not hasattr(BGPv4, f'_read_msg_{meth}'):
        raise RegistryError('method must be a valid BGP message parser function')

    BGPv4.register_message(code, meth)
    logger.debug('registered BGP message parser: %s', code.name)


# NOTE: pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__
def register_bgp_capability(code: 'BGP_Capability',
                            meth: 'str | tuple[BGP_CapabilityParser, BGP_CapabilityConstructor]') -> 'None':
    """Register a capability value parser.

    The function will register the given capability value parser to the
    :data:`pcapkit.protocols.application.bgpv4.protocol.BGPv4.__capability__`
    registry.

    Args:
        code: Capability code as in :class:`~pcapkit.const.bgp.capability.Capability`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the capability's value. A name names the
            ``_read_cap_*`` and ``_make_cap_*`` methods, and has to name an
            existing ``_read_cap_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.bgp.capability.Capability` member, e.g. a
            member of another enum, or ``meth`` is a name with no matching
            ``_read_cap_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, BGP_Capability, BGPv4)
    _check_meth(meth, BGPv4)
    if isinstance(meth, str) and not hasattr(BGPv4, f'_read_cap_{meth}'):
        raise RegistryError('method must be a valid BGP capability parser function')

    BGPv4.register_capability(code, meth)
    logger.debug('registered BGP capability parser: %s', code.name)


# NOTE: pcapkit.protocols.application.bgpv4.protocol.BGPv4.__attribute__
def register_bgp_attribute(code: 'BGP_PathAttribute',
                           meth: 'str | tuple[BGP_AttributeParser, BGP_AttributeConstructor]') -> 'None':
    """Register a path attribute value parser.

    The function will register the given path attribute value parser to the
    :data:`pcapkit.protocols.application.bgpv4.protocol.BGPv4.__attribute__`
    registry.

    Args:
        code: Attribute type code as in
            :class:`~pcapkit.const.bgp.path_attribute.PathAttribute`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the attribute's value. A name names the
            ``_read_attr_*`` and ``_make_attr_*`` methods, and has to name an
            existing ``_read_attr_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.bgp.path_attribute.PathAttribute` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_attr_*`` method, or neither a name nor a pair of
            two callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, BGP_PathAttribute, BGPv4)
    _check_meth(meth, BGPv4)
    if isinstance(meth, str) and not hasattr(BGPv4, f'_read_attr_{meth}'):
        raise RegistryError('method must be a valid BGP path attribute parser function')

    BGPv4.register_attribute(code, meth)
    logger.debug('registered BGP path attribute parser: %s', code.name)


# NOTE: pcapkit.protocols.application.dhcp.protocol.DHCP.__option__
def register_dhcp_option(code: 'DHCP_Option', meth: 'str | tuple[DHCP_OptionParser, DHCP_OptionConstructor]') -> 'None':
    """Register an option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.application.dhcp.protocol.DHCP.__option__` registry,
    which :class:`~pcapkit.protocols.application.bootp.protocol.BOOTP` and
    :class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4` share.

    Args:
        code: Option code as in :class:`~pcapkit.const.dhcp.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option's data. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name an
            existing ``_read_opt_*`` one.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.dhcp.option.Option` member, e.g. a member of
            another enum, or ``meth`` is a name with no matching
            ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.10.0

    """
    _check_code(code, DHCP_Option, DHCP)  # type: ignore[type-abstract]
    _check_meth(meth, DHCP)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(DHCP, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid DHCP option parser function')

    DHCP.register_option(code, meth)
    logger.debug('registered DHCP option parser: %s', code.name)


# NOTE: pcapkit.protocols.application.dhcpv6.protocol.DHCPv6.__option__
def register_dhcpv6_option(code: 'DHCPv6_Option',
                           meth: 'str | tuple[DHCPv6_OptionParser, DHCPv6_OptionConstructor]') -> 'None':
    """Register an option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.application.dhcpv6.protocol.DHCPv6.__option__`
    registry.

    Args:
        code: Option code as in :class:`~pcapkit.const.dhcpv6.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the option's data. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name an
            existing ``_read_opt_*`` one of DHCPv6's, not a DHCPv4 one it
            inherits from :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.dhcpv6.option.Option` member, e.g. a member of
            another enum, or ``meth`` is a name with no matching
            ``_read_opt_*`` method of DHCPv6's, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.11.0

    """
    _check_code(code, DHCPv6_Option, DHCPv6)
    _check_meth(meth, DHCPv6)
    if isinstance(meth, str) and not hasattr(DHCPv6, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid DHCPv6 option parser function')

    DHCPv6.register_option(code, meth)
    logger.debug('registered DHCPv6 option parser: %s', code.name)


# NOTE: pcapkit.protocols.application.dns.protocol.DNS.__rdata__
def register_dns_rdata(code: 'DNS_RRType', meth: 'str | tuple[DNS_RDataParser, DNS_RDataConstructor]') -> 'None':
    """Register an RDATA parser.

    The function will register the given RDATA parser to the
    :data:`pcapkit.protocols.application.dns.protocol.DNS.__rdata__` registry.

    Args:
        code: :class:`DNS <pcapkit.protocols.application.dns.protocol.DNS>` RR type
            as in :class:`~pcapkit.const.dns.rr_type.RRType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the RDATA. A name names the ``_read_rdata_*``
            and ``_make_rdata_*`` methods, and has to name an existing
            ``_read_rdata_*`` one.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.dns.rr_type.RRType` member, e.g. a member
            of another enum, or ``meth`` is a name with no matching
            ``_read_rdata_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.7.0

    """
    _check_code(code, DNS_RRType, DNS)
    _check_meth(meth, DNS)
    if isinstance(meth, str) and not hasattr(DNS, f'_read_rdata_{meth}'):
        raise RegistryError('method must be a valid DNS RDATA parser function')

    DNS.register_rdata(code, meth)
    logger.debug('registered DNS RDATA parser: %s', code.name)


# NOTE: pcapkit.protocols.application.dns.protocol.DNS.__option__
def register_dns_option(code: 'DNS_Option', meth: 'str | tuple[DNS_OptionParser, DNS_OptionConstructor]') -> 'None':
    """Register an EDNS(0) option parser.

    The function will register the given option parser to the
    :data:`pcapkit.protocols.application.dns.protocol.DNS.__option__` registry.

    Args:
        code: :class:`DNS <pcapkit.protocols.application.dns.protocol.DNS>` EDNS(0)
            option code as in :class:`~pcapkit.const.dns.option.Option`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the OPTION-DATA. A name names the
            ``_read_opt_*`` and ``_make_opt_*`` methods, and has to name an
            existing ``_read_opt_*`` one.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.dns.option.Option` member, e.g. a member of
            another enum, or ``meth`` is a name with no matching
            ``_read_opt_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.7.0

    """
    _check_code(code, DNS_Option, DNS)
    _check_meth(meth, DNS)
    if isinstance(meth, str) and not hasattr(DNS, f'_read_opt_{meth}'):
        raise RegistryError('method must be a valid DNS option parser function')

    DNS.register_option(code, meth)
    logger.debug('registered DNS option parser: %s', code.name)


# NOTE: pcapkit.protocols.application.httpv2.protocol.HTTPv2.__frame__
def register_http_frame(code: 'HTTP_Frame', meth: 'str | tuple[HTTP_FrameParser, HTTP_FrameConstructor]', *,
                        schema: 'Optional[Type[Schema_HTTP_FrameType]]' = None) -> 'None':
    """Register a frame parser.

    The function will register the given frame parser to the
    :data:`pcapkit.protocols.application.httpv2.protocol.HTTPv2.__frame__` registry.

    Args:
        code: :class:`HTTP/2 <pcapkit.protocols.application.httpv2.protocol.HTTPv2>` frame type
            code as in :class:`~pcapkit.const.http.frame.Frame`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the frame. A name names the
            ``_read_http_*`` and ``_make_http_*`` methods, and has to name
            an existing ``_read_http_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the frame.
            It should be a subclass of :class:`pcapkit.protocols.application.httpv2.schema.FrameType`.

    Raises:
        RegistryError: If ``code`` is not a :class:`~pcapkit.const.http.frame.Frame`
            member, e.g. a member of another enum, or ``meth``
            is a name with no matching ``_read_http_*`` method, or neither a name
            nor a pair of two callables.

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, HTTP_Frame, HTTPv2)
    _check_meth(meth, HTTPv2)
    if isinstance(meth, str) and not hasattr(HTTPv2, f'_read_http_{meth}'):
        raise RegistryError('method must be a frame parser function')

    with _restoring() as held:
        held.extend(_held_entries(HTTPv2, code, '__frame__'))
        HTTPv2.register_frame(code, meth)
        if schema is not None:
            Schema_HTTP_FrameType.register(code, schema)
    logger.debug('registered HTTP/2 frame parser: %s', code.name)


# NOTE: pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__
def register_radius_attribute(code: 'RADIUS_Attribute | RADIUS_ExtendedAttribute',
                              meth: 'str | tuple[RADIUS_AttributeParser, RADIUS_AttributeConstructor]') -> 'None':
    """Register an attribute value parser.

    The function will register the given attribute value parser to the
    :data:`pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__`
    registry.

    Args:
        code: Attribute type as in :class:`~pcapkit.const.radius.attribute.Attribute`,
            or the ``Type.Extended-Type`` of an attribute in an extended space as
            in :class:`~pcapkit.const.radius.extended_attribute.ExtendedAttribute`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the attribute's value. A name names the
            ``_read_attr_*`` and ``_make_attr_*`` methods, and has to name an
            existing ``_read_attr_*`` one.

    Raises:
        RegistryError: If ``code`` is a member of neither enum, e.g. a member
            of another enum, or ``meth`` is a name with no matching
            ``_read_attr_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.12.0

    """
    _check_code(code, RADIUS_ExtendedAttribute if isinstance(code, RADIUS_ExtendedAttribute) else RADIUS_Attribute,
                RADIUS)
    _check_meth(meth, RADIUS)
    if isinstance(meth, str) and not hasattr(RADIUS, f'_read_attr_{meth}'):
        raise RegistryError('method must be a valid RADIUS attribute parser function')

    RADIUS.register_attribute(code, meth)
    logger.debug('registered RADIUS attribute parser: %s', code.name)


# NOTE: pcapkit.protocols.application.rsvp.protocol.RSVP.__message__
def register_rsvp_message(code: 'RSVP_MessageType',
                          meth: 'str | tuple[RSVP_MessageParser, RSVP_MessageConstructor]') -> 'None':
    """Register a message body parser.

    The function will register the given message body parser to the
    :data:`pcapkit.protocols.application.rsvp.protocol.RSVP.__message__` registry.

    Args:
        code: Message type as in :class:`~pcapkit.const.rsvp.message_type.MessageType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the message past its header. A name names the
            ``_read_msg_*`` and ``_make_msg_*`` methods, and has to name an
            existing ``_read_msg_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.rsvp.message_type.MessageType` member, e.g. a
            member of another enum, or ``meth`` is a name with no matching
            ``_read_msg_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, RSVP_MessageType, RSVP)
    _check_meth(meth, RSVP)
    if isinstance(meth, str) and not hasattr(RSVP, f'_read_msg_{meth}'):
        raise RegistryError('method must be a valid RSVP message parser function')

    RSVP.register_message(code, meth)
    logger.debug('registered RSVP message parser: %s', code.name)


# NOTE: pcapkit.protocols.application.rsvp.protocol.RSVP.__object__
def register_rsvp_object(code: 'RSVP_ClassNum',
                         meth: 'str | tuple[RSVP_ObjectParser, RSVP_ObjectConstructor]') -> 'None':
    """Register an object contents parser.

    The function will register the given object contents parser to the
    :data:`pcapkit.protocols.application.rsvp.protocol.RSVP.__object__` registry.

    Args:
        code: Class-Num as in :class:`~pcapkit.const.rsvp.class_num.ClassNum`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the object's contents. A name names the
            ``_read_obj_*`` and ``_make_obj_*`` methods, and has to name an
            existing ``_read_obj_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.rsvp.class_num.ClassNum` member, e.g. a member
            of another enum, or ``meth`` is a name with no matching
            ``_read_obj_*`` method, or neither a name nor a pair of two
            callables.

    .. versionadded:: 1.13.0

    """
    _check_code(code, RSVP_ClassNum, RSVP)
    _check_meth(meth, RSVP)
    if isinstance(meth, str) and not hasattr(RSVP, f'_read_obj_{meth}'):
        raise RegistryError('method must be a valid RSVP object parser function')

    RSVP.register_object(code, meth)
    logger.debug('registered RSVP object parser: %s', code.name)


# NOTE: pcapkit.protocols.application.ssl.protocol.SSL.__extension__
def register_tls_extension(code: 'TLS_ExtensionType',
                           meth: 'str | tuple[TLS_ExtensionParser, TLS_ExtensionConstructor]', *,
                           schema: 'Optional[Type[Schema_TLS_Extension]]' = None) -> 'None':
    """Register an extension parser.

    The function will register the given extension parser to the
    :data:`pcapkit.protocols.application.ssl.protocol.SSL.__extension__` registry, which
    :class:`~pcapkit.protocols.application.tls.protocol.TLS` and
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` share.

    Args:
        code: TLS/DTLS extension type as in
            :class:`~pcapkit.const.tls.extension_type.ExtensionType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the ``extension_data``. A name names the
            ``_read_ext_*`` and ``_make_ext_*`` methods, and has to name an
            existing ``_read_ext_*`` one.
        schema: :class:`~pcapkit.protocols.schema.Schema` class for the ``extension_data``.
            It should be a subclass of :class:`pcapkit.protocols.application.ssl.schema.Extension`.

    Raises:
        RegistryError: If ``code`` is not an
            :class:`~pcapkit.const.tls.extension_type.ExtensionType` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_ext_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.6.0

    .. versionchanged:: 1.7.0

       Takes ``schema``. The parser is handed the ``extension_data`` unpacked
       by that schema, and the constructor returns one, rather than octets
       (:issue:`2833`).

    .. versionchanged:: 1.13.0

       Leaves the registries it writes as it found them when a call raises
       (:issue:`3867`).

    """
    _check_code(code, TLS_ExtensionType, SSL)  # type: ignore[type-abstract]
    _check_meth(meth, SSL)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(SSL, f'_read_ext_{meth}'):
        raise RegistryError('method must be a valid TLS extension parser function')

    with _restoring() as held:
        held.extend(_held_entries(SSL, code, '__extension__'))
        SSL.register_extension(code, meth)
        if schema is not None:
            Schema_TLS_Extension.register(code, schema)
    logger.debug('registered TLS extension parser: %s', code.name)


# NOTE: pcapkit.protocols.application.ssl.protocol.SSL.__handshake__
def register_tls_handshake(code: 'TLS_HandshakeType',
                           meth: 'str | tuple[TLS_HandshakeParser, TLS_HandshakeConstructor]') -> 'None':
    """Register a handshake message parser.

    The function will register the given handshake message parser to the
    :data:`pcapkit.protocols.application.ssl.protocol.SSL.__handshake__` registry, which
    :class:`~pcapkit.protocols.application.tls.protocol.TLS` and
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` share. A message's body
    is read by hand rather than by a schema, as its structure may depend on the
    version it is read under, so the function takes no ``schema``.

    Args:
        code: TLS/DTLS handshake message type as in
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType`.
        meth: Method name, or a ``(parser, constructor)`` pair of callables, to
            parse and construct the message body. A name names the
            ``_read_hnd_*`` and ``_make_hnd_*`` methods, and has to name an
            existing ``_read_hnd_*`` one.

    Raises:
        RegistryError: If ``code`` is not a
            :class:`~pcapkit.const.tls.handshake_type.HandshakeType` member,
            e.g. a member of another enum, or ``meth`` is a name with no
            matching ``_read_hnd_*`` method, or neither a name
            nor a pair of two callables.

    .. versionadded:: 1.11.0

    """
    _check_code(code, TLS_HandshakeType, SSL)  # type: ignore[type-abstract]
    _check_meth(meth, SSL)  # type: ignore[type-abstract]
    if isinstance(meth, str) and not hasattr(SSL, f'_read_hnd_{meth}'):
        raise RegistryError('method must be a valid TLS handshake message parser function')

    SSL.register_handshake(code, meth)
    logger.debug('registered TLS handshake message parser: %s', code.name)
