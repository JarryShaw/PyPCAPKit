# -*- coding: utf-8 -*-
"""IPv6-Route - Routing Header for IPv6
==========================================

.. module:: pcapkit.protocols.internet.ipv6_route.protocol

:mod:`pcapkit.protocols.internet.ipv6_route.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`
only, which implements the extractor for Routing Header for IPv6
(IPv6-Route) [*]_, whose structure is described as below:

======= ========= ==================== ===============================
Octets      Bits        Name                    Description
======= ========= ==================== ===============================
  0           0   ``route.next``            Next Header
  1           8   ``route.length``          Header Extension Length
  2          16   ``route.type``            Routing Type
  3          24   ``route.seg_left``        Segments Left
  4          32   ``route.data``            Type-Specific Data
======= ========= ==================== ===============================

.. [*] https://en.wikipedia.org/wiki/IPv6_packet#Routing

"""
import collections
import functools
import math
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.ipv6.routing import Routing as Enum_Routing
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.schema.declared_length import check_declared, keep_declared, replay_declared
from pcapkit.corekit.schema.ext_len import octets_to_ext_len
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
from pcapkit.protocols.internet.ipv6_route.data import RPL as Data_RPL
from pcapkit.protocols.internet.ipv6_route.data import IPv6_Route as Data_IPv6_Route
from pcapkit.protocols.internet.ipv6_route.data import SourceRoute as Data_SourceRoute
from pcapkit.protocols.internet.ipv6_route.data import Type2 as Data_Type2
from pcapkit.protocols.internet.ipv6_route.data import UnknownType as Data_UnknownType
from pcapkit.protocols.internet.ipv6_route.schema import RPL as Schema_RPL
from pcapkit.protocols.internet.ipv6_route.schema import IPv6_Route as Schema_IPv6_Route
from pcapkit.protocols.internet.ipv6_route.schema import RoutingType as Schema_RoutingType
from pcapkit.protocols.internet.ipv6_route.schema import SourceRoute as Schema_SourceRoute
from pcapkit.protocols.internet.ipv6_route.schema import Type2 as Schema_Type2
from pcapkit.protocols.internet.ipv6_route.schema import UnknownType as Schema_UnknownType
from pcapkit.protocols.internet.ipv6_route.schema import (ipv6_route_data_length,
                                                          ipv6_route_header_length,
                                                          ipv6_route_scapy_tail)
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import IO, Any, Callable, DefaultDict, NoReturn, Optional

    from mypy_extensions import DefaultArg, KwArg, NamedArg
    from typing_extensions import Literal

    from pcapkit.corekit.protochain import ProtoChain
    from pcapkit.protocols.protocol import ProtocolBase

    TypeParser = Callable[[Schema_RoutingType, NamedArg(Schema_IPv6_Route, 'header')], Data_IPv6_Route]
    TypeConstructor = Callable[[Enum_Routing, DefaultArg(Optional[Data_IPv6_Route]),
                                NamedArg(Optional[IPv6Address], 'dst'), KwArg(Any)], Schema_RoutingType]

__all__ = ['IPv6_Route']


def _common_prefix(octets: 'list[bytes]') -> 'bytes':
    """The leading octets every item of ``octets`` shares.

    Args:
        octets: Packed addresses, at least one.

    Returns:
        The longest shared prefix, as :func:`os.path.commonprefix` gives it,
        which Python 3.15 deprecates (:issue:`3385`).

    """
    first, last = min(octets), max(octets)
    for index, (head, tail) in enumerate(zip(first, last)):
        if head != tail:
            return first[:index]
    return first


class IPv6_Route(IPv6_Ext[Data_IPv6_Route, Schema_IPv6_Route],
                 schema=Schema_IPv6_Route, data=Data_IPv6_Route):
    """This class implements Routing Header for IPv6.

    This class parses the following Routing Header for IPv6 routing data types,
    which are registered in the
    :attr:`self.__routing__ <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__routing__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Routing Code
         - Data Parser
         - Data Constructor
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.Source_Route`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_src`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_src`
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.Type_2_Routing_Header`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_2`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_2`
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.RPL_Source_Route_Header`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_rpl`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_rpl`

    .. versionchanged:: 1.3.4

       :attr:`length`, and the ``length`` field of the parsed data model, is
       the header's size in octets rather than the raw Hdr Ext Len value
       (:issue:`218`).

    .. versionchanged:: 1.5.0

       * Hdr Ext Len is in 8-octet units both on read and on build
         (:issue:`487`).
       * The RPL fixed area is sized at 4 octets, per :rfc:`6554`
         (:issue:`564`).
       * A :obj:`bool` given as an address raises
         :exc:`~pcapkit.utilities.exceptions.FieldValueError` (:issue:`540`).
       * :meth:`make` takes ``data`` as :obj:`bytes` for every routing type
         (:issue:`1236`), and an RPL source route rebuilds byte for byte, its
         address compression and a truncated address list included
         (:issue:`1456`, :issue:`1457`).
       * A rebuild keeps the reserved bits of an RPL source route
         (:issue:`1235`), and the reserved octets of a Source Route or Type 2
         header and the ``Pad`` octets of an RPL one as captured
         (:issue:`1223`).

    .. versionchanged:: 1.6.0

       * :meth:`make` and the RPL source route maker, given a value a
         fixed-width field cannot carry -- negative, too wide, or a
         :obj:`bool` for a field wider than one bit -- raise
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
         writing a different value or raising another exception
         (:issue:`2614`).
       * The Source Route and Type 2 makers raise it for ``reserved`` octets that
         are not four, rather than padding or cutting them (:issue:`2676`).
       * Each enumeration field of :meth:`make`, ``next`` and ``type``, takes
         a member or an :class:`int` code, resolved with the enumeration's
         ``get``; a name, a :obj:`bool`, or a code that does not fit in one
         octet raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`,
         rather than resolving against an enumeration inferred from the
         caller's frame or writing a different value (:issue:`2594`).

    .. versionremoved:: 1.6.0

       The ``next_default``, ``next_namespace``, ``next_reversed``,
       ``type_default``, ``type_namespace`` and ``type_reversed`` arguments of
       :meth:`make`; resolve a name with
       :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
       (:issue:`2594`).

    .. versionchanged:: 1.10.0

       * A Source Route header of an odd ``Hdr Ext Len``
         (:rfc:`2460#section-4.4`) is read on and warned of, where it raised a
         :exc:`~pcapkit.utilities.exceptions.FieldValueError` (:issue:`3238`),
         the octets past its addresses kept as ``padding``; a construction
         refuses it, and :envvar:`PCAPKIT_MIMIC` follows each engine, as
         :ref:`mimic-mode-ipv6-route` lists (:issue:`3380`).
       * A Type 2 header whose ``Hdr Ext Len`` is not ``2``
         (:rfc:`6275#section-6.4.1`), and an RPL one whose ``Hdr Ext Len``
         gives no whole number of addresses (:rfc:`6554#section-4.2`), are
         read on by it and warned of, where they were refused. A construction
         refuses the first, and warns of the second, which its RFC does not
         refuse; :envvar:`PCAPKIT_MIMIC` follows each engine, as
         :ref:`mimic-mode-ipv6-route` lists (:issue:`3270`).
       * A Type 2 header whose ``Segments Left`` is not ``1``
         (:rfc:`6275#section-6.4.1`) is warned of on a parse and refused on a
         construction, where it was read and built silently, as it still is
         under :envvar:`PCAPKIT_MIMIC` set to ``'dpkt'`` or ``'scapy'``
         (:issue:`3308`).
       * An RPL header whose ``Pad`` is not 0 where ``CmprI`` and ``CmprE``
         are both 0 (:rfc:`6554#section-3`) is warned of on a parse and
         refused on a construction, where it was read and built silently, as
         :envvar:`PCAPKIT_MIMIC` set to ``'dpkt'`` or ``'scapy'`` still reads
         its word (:issue:`3316`).
       * A Source Route or RPL header whose ``Segments Left`` exceeds ``n``,
         its address count (:rfc:`2460#section-4.4`,
         :rfc:`6554#section-4.2`), is warned of on a parse and refused on a
         construction, where it was read and built silently;
         :envvar:`PCAPKIT_MIMIC` follows each engine, as
         :ref:`mimic-mode-ipv6-route` lists (:issue:`3352`).
       * Under :envvar:`PCAPKIT_MIMIC` set to ``'scapy'``, a header of an odd
         ``Hdr Ext Len`` but a Segment Routing Header is read as Scapy 2.8.0
         reads it, its :attr:`length` short of its last eight octets, or of
         those past the whole addresses a capture cutting it holds, which the
         next layer reads, and one the capture cut before its first eight
         octets is refused, a Segment Routing Header too (:issue:`3355`,
         :issue:`3380`, :issue:`3405`, :issue:`3398`).
       * A Type 2 home address its ``Hdr Ext Len`` cuts is recorded in the info
         as the short read it is, so the IP pseudo-header takes no final
         destination from such a header with segments left, as
         :ref:`mimic-mode-ipv6-route` lists (:issue:`3429`), and so is the
         last address an odd ``Hdr Ext Len`` cuts of a Source Route header,
         for which it took the last whole address (:issue:`3439`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Type code to method mapping. A :obj:`str` value names the methods
    #: ``_read_data_type_${name}`` and ``_make_data_type_${name}``, falling back
    #: to ``_read_data_type_none`` / ``_make_data_type_none`` when they do not
    #: exist; any other value is a ``(parser, constructor)`` pair of callables.
    __routing__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_Routing.Source_Route: 'src',             # [RFC 5095] DEPRECATED
            Enum_Routing.Type_2_Routing_Header: '2',      # [RFC 6275]
            Enum_Routing.RPL_Source_Route_Header: 'rpl',  # [RFC 6554]
        },
    )  # type: DefaultDict[Enum_Routing | int, str | tuple[TypeParser, TypeConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Routing Header for IPv6"]':
        """Name of current protocol."""
        return 'Routing Header for IPv6'

    @property
    def alias(self) -> 'Literal["IPv6-Route"]':
        """Acronym of corresponding protocol."""
        return 'IPv6-Route'

    @property
    def length(self) -> 'int':
        """Header length of current protocol.

        The data model's ``length``, short of the octets
        :func:`~pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail`
        leaves the next layer.

        .. versionchanged:: 1.10.0

           Short of those octets under :envvar:`PCAPKIT_MIMIC` set to
           ``'scapy'`` (:issue:`3380`, :issue:`3405`, :issue:`3398`).

        """
        return self._info.length - getattr(self, '_tail', 0)

    @property
    def payload(self) -> 'ProtocolBase | NoReturn':
        """Payload of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'payload'")
        return self._next

    @property
    def protocol(self) -> 'Optional[str] | NoReturn':
        """Name of next layer protocol (if any).

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protocol'")
        return super().protocol

    @property
    def protochain(self) -> 'ProtoChain | NoReturn':
        """Protocol chain of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protochain'")
        return super().protochain

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, extension: 'bool' = False,  # pylint: disable=arguments-differ
             **kwargs: 'Any') -> 'Data_IPv6_Route':  # pylint: disable=unused-argument
        """Read Routing Header for IPv6.

        Structure of IPv6-Route header [:rfc:`8200`][:rfc:`5095`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  |  Routing Type | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                                                               .
           .                       type-specific data                      .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            extension: If the packet is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a parse, if
                :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'`` and the
                capture ends past an odd ``Hdr Ext Len`` but before the
                header's first eight octets, as :ref:`mimic-mode-ipv6-route`
                lists.

        Warns:
            ProtocolWarning: On a rebuild of such a header.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        name = self._lookup_registry(self.__routing__, schema.type)
        if isinstance(name, str):
            name = f'_read_data_type_{name.lower()}'
            meth = cast('TypeParser',
                            getattr(self, name, self._read_data_type_none))
        else:
            meth = name[0]
        ipv6_route = meth(schema.data, header=schema)

        # NOTE: Scapy 2.8.0 hands what an odd header but an SRH holds past its whole addresses to the next
        # layer, as the data selector does, unless a construction packed it as this header's (#3380, #3405, #3398).
        span = b''
        self._tail = ipv6_route_scapy_tail(schema.length, schema.type)
        if self._tail:
            span = schema.__buffer__.get('data', b'')
            self._tail = 0 if len(span) >= ipv6_route_data_length(schema.length) else ipv6_route_scapy_tail(
                schema.length, schema.type, held=len(self._data))

        # NOTE: The header's own short read names one of its fields; the one a rebuild is handed may be
        # its routing data's, which names a field of the routing type (#3429).
        record = schema.__dict__.get('__short_read__')
        if record is not None and record[0] not in schema.__fields__:
            record = None

        # NOTE: Where a parse's addresses end inside the routing type's fields, which would build more, its
        # rebuild writes the octets held, which make() marks as such (#3398).
        cut = config.MIMIC == 'scapy' and record is not None
        if self._tail > 8 and not cut:
            declared = schema.data.__dict__.get('__declared__')
            if declared is None and constructing.get() is None and '__short_read__' in schema.data.__dict__:
                declared = span
            keep_declared(ipv6_route, declared)

        # NOTE: Both IPv6ExtHdrRouting and IPv6ExtHdrSegmentRouting fail on the first 8 octets, so an odd
        # header cut there is refused, a Routing Type cut reading as 0 (#3355, #3398).
        if cut and schema.length % 2 and (self._tail or len(self._data) < 8):
            anomalous(f'{self.alias}: [TypeNo {schema.type}] invalid format: Hdr Ext Len {schema.length} is odd',
                      mimic='refuse')

        # NOTE: The info records the routing data's short read of a Type 2 home address or, but where Scapy reads whole
        # addresses alone, a Source Route's last one, unless the header's own or kept octets mark it (#3429, #3439).
        cuts = isinstance(schema.data, Schema_Type2) or (
            isinstance(schema.data, Schema_SourceRoute) and not ipv6_route_scapy_tail(schema.length, schema.type))
        nested = schema.data.__dict__.get('__short_read__') if cuts else None
        if nested is not None and record is None and ipv6_route.get('__declared__') is None:
            ipv6_route.__update__({'__short_read__': nested, '__short_width__': length})

        if extension:
            # NOTE: As an IPv6 extension header the upper layer belongs to the enclosing
            # IPv6 header, so hold NoPayload here so that membership does not raise (#2487).
            self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
            return ipv6_route
        return self._decode_next_layer(ipv6_route, schema.next, length - ipv6_route.length + self._tail)

    def make(self, *,
             dst: 'Optional[IPv6Address | str | int| bytes]' = None,
             next: 'Enum_TransType | int' = Enum_TransType.UDP,
             type: 'Enum_Routing | int' = Enum_Routing.Source_Route,
             seg_left: 'int' = 0,
             data: 'bytes | Data_IPv6_Route | Schema_RoutingType | dict[str, Any]' = b'\x00\x00\x00\x00',
             hdr_ext_len: 'Optional[int]' = None,
             payload: 'ProtocolBase | Schema | bytes' = b'',
             **kwargs: 'Any') -> 'Schema_IPv6_Route':
        """Make (construct) packet data.

        Args:
            dst: Destination address.
            next: Next header type.
            type: Routing type.
            seg_left: Segments left.
            data: Routing data.
            hdr_ext_len: ``Hdr Ext Len`` field value; computed from ``data``
                when omitted.
            payload: Payload of current instance.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            FieldValueError: If ``dst`` is a :obj:`bool` (see
                :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`)
                and ``data`` is a :obj:`dict` or a data model; ``dst`` is not
                read for any other ``data``.
            ProtocolError: If ``next`` or ``type`` is a name, a :obj:`bool`,
                or a member or code that does not fit in one octet; if
                ``data`` is :obj:`bytes` that do not parse as the routing data
                of ``type``, or is of none of the accepted types; or if
                ``seg_left``, or ``hdr_ext_len`` or the ``Hdr Ext Len``
                computed from ``data``, does not fit in one octet; or, on a
                construction, if the ``__declared__`` routing data of ``data``
                reads, in the header they make, as other fields than its own,
                through :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            UnexpectedKeyword: If ``data`` is a :obj:`dict` holding a key
                the builder of its routing type declares none of, the keys a
                parsed header's ``to_dict()`` holds aside (:issue:`3572`).

        .. versionchanged:: 1.5.0

           Takes ``hdr_ext_len`` ahead of ``payload`` (:issue:`1457`), which
           shifts a positional ``payload``.

        """
        next_val = self._make_index(next, Enum_TransType, bits=8, name='next header')
        type_val = self._make_index(type, Enum_Routing, bits=8, name='routing type')
        name = self._lookup_registry(self.__routing__, type_val)
        if isinstance(name, str):
            meth = cast('TypeConstructor', getattr(self, f'_make_data_type_{name.lower()}',
                                                   self._make_data_type_none))
        else:
            meth = name[1]

        # NOTE: The keys of a parsed header's ``to_dict()`` that its routing data does not hold: the
        # header's own fields and the octets it was read from (#3572).
        header_keys = ('next', 'length', 'type', 'seg_left', 'packet')
        routed = None  # type: Optional[dict[str, Any] | Data_IPv6_Route]
        if isinstance(data, bytes):
            # ``data`` here *is* the type-specific data (no per-type
            # constructor involved), so pad it to the next octet count
            # ``_make_hdr_ext_len`` can express exactly, then derive
            # ``Hdr Ext Len`` from the aligned length with that same helper.
            length = self._make_hdr_ext_len(len(data))
            data_raw = data.ljust(ipv6_route_data_length(length), b'\x00')

            # NOTE: Unpacked into the routing type's own schema, as :meth:`read` reads fields off it, and
            # ending with the octets, as a parsed one does (#3270).
            try:
                data_val = Schema_RoutingType.registry[type_val].unpack(  # pylint: disable=unsubscriptable-object
                    data_raw, len(data_raw), {'__data_end__': True})  # type: Schema_RoutingType
            except Exception as exc:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] routing data '
                                    f'{data_raw.hex()} does not parse as this type') from exc
        elif isinstance(data, (dict, Data_IPv6_Route)) and replay_declared(data) is not None:
            # NOTE: The octets read() kept, which the routing type's fields would build more of (#3398).
            declared = cast('bytes', replay_declared(data))
            data_val = Schema_RoutingType.registry[type_val].unpack(  # pylint: disable=unsubscriptable-object
                declared, len(declared), {'__data_end__': True})
            data_val.__dict__['__declared__'] = declared
            length = self._make_hdr_ext_len(len(data_val.pack()))
            routed = data
        elif isinstance(data, (dict, Data_IPv6_Route)):
            # NOTE: Not ``ipaddress.ip_address``, which silently takes a ``bool`` as an ``int``:
            # ``dst=True`` would become ``::1``.
            dst_val = cast('IPv6Address', parse_ip_address(
                dst, f'{self.alias}: invalid destination address', version=6)) if dst is not None else None
            if isinstance(data, dict):
                # NOTE: A parsed header's ``to_dict()`` given as ``data`` holds the header's keys and its
                # payload's, under ``__next_name__``, beside the routing data, and rebuilds as it did (#3572).
                payload_key = data.get('__next_name__')
                self._check_builder(meth, data, name=f'[TypeNo {type_val}]', extra=header_keys + (
                    (payload_key,) if isinstance(payload_key, str) else ()))
                data_val = meth(type_val, dst=dst_val, **data)
            else:
                data_val = meth(type_val, data, dst=dst_val)
            length = self._make_hdr_ext_len(len(data_val.pack()))
        elif isinstance(data, Schema):
            length = self._make_hdr_ext_len(len(data.pack()))
            data_val = data
        else:
            raise ProtocolError(f'{self.alias}: invalid routing data type: {data.__class__}')

        # NOTE: An explicit ``hdr_ext_len`` is written as given, so a ``from_data`` rebuild of a
        # cut header keeps the declared length, not the recorded one (#1457), as IPv6 does.
        if hdr_ext_len is not None:
            length = hdr_ext_len
        length = self._make_uint(length, bits=8, name='Hdr Ext Len')
        seg_left = self._make_uint(seg_left, bits=8, name='Segments Left')

        # NOTE: A construction reads the header the kept octets make again, its own fields aside (#3519).
        if routed is not None:
            check_declared(routed, f'{self.alias}: [TypeNo {type_val}]', functools.partial(
                self._reread_route, header=(next_val, length, type_val, seg_left)),
                lambda read: meth(type_val, read, dst=None).pack(),
                outside=header_keys)

        return Schema_IPv6_Route(
            next=next_val,
            length=length,
            type=type_val,
            seg_left=seg_left,
            data=data_val,
            payload=payload,
        )

    @classmethod
    def register_routing(cls, code: 'Enum_Routing', meth: 'str | tuple[TypeParser, TypeConstructor]') -> 'None':
        """Register a routing data parser.

        Args:
            code: IPv6-Route data type code.
            meth: Name ``X`` of the ``_read_data_type_X`` and
                ``_make_data_type_X`` methods, or a ``(parser, constructor)`` pair
                of callables, see :attr:`__routing__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. The entry
                ``code`` shipped with is accepted like any other, so an
                override can be undone (:issue:`1362`, :issue:`1363`).

        """
        incumbent = cls.__routing__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'routing {code} already registered, overwriting', RegistryWarning)
        cls.__routing__[code] = meth

    @classmethod
    def id(cls) -> 'tuple[Literal["IPv6_Route"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('IPv6_Route',)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.IPv6_Route  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    @overload
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., *,  # pylint: disable=arguments-differ
                      extension: 'bool' = ..., src_ip: 'Optional[IPv6Address]'= ...,
                      dst_ip: 'Optional[IPv6Address]'= ..., **kwargs: 'Any') -> 'None': ...

    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...  # pylint: disable=arguments-differ

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None, length: 'Optional[int]' = None, *,  # pylint: disable=arguments-differ
                      extension: 'bool' = False, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            extension: If the protocol is used as an IPv6 extension header.
            src_ip: source IP address
            dst_ip: destination IP address
            **kwargs: Arbitrary keyword arguments.

        Note:
            ``src_ip`` and ``dst_ip`` are declared only in the ``@overload``
            stub above, which types them as optional keyword parameters. The
            runtime accepts them through ``**kwargs`` without defaulting them.
            The discrepancy with the implementation signature is deliberate
            (:issue:`505`).

        See Also:
            For construction arguments, please refer to :meth:`self.make <IPv6_Route.make>`.

        """
        #: bool: If the protocol is used as an IPv6 extension header.
        self._extf = extension
        #: int: Octets the header declares that the next layer reads, as
        #: :attr:`length` has it.
        self._tail = 0

        # call super __post_init__
        super().__post_init__(file, length, extension=extension, **kwargs)  # type: ignore[arg-type]

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object.

        Eight octets: the four fixed ones and the type-specific data that
        :rfc:`8200#section-4.4` counts in the first 8-octet unit.

        """
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IPv6_Route') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'next': data.next,
            'type': data.type,
            'seg_left': data.seg_left,
            'data': data,
            # NOTE: The parsed header length, passed through as ``Hdr Ext Len`` rather than
            # recomputed, so a truncated capture rebuilds with the length on the wire (#1457).
            'hdr_ext_len': octets_to_ext_len(data.length),
            'payload': cls._make_payload(data),
        }

    @staticmethod
    def _make_hdr_ext_len(data_length: 'int') -> 'int':
        """Compute ``Hdr Ext Len`` for a type-specific data payload of ``data_length`` octets.

        Per :rfc:`8200#section-4.4`, ``Hdr Ext Len`` is the length of the
        Routing header in 8-octet units, not including the first 8 octets. The
        fixed part (``next``/``length``/``type``/``seg_left``) is 4 octets, so
        the on-the-wire header is ``4 + data_length`` octets; equating that to
        ``8 + 8 * hdr_ext_len`` gives ``hdr_ext_len = (data_length - 4) / 8``.
        :func:`~pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_data_length`
        is the inverse, used on the read side.

        This is the *only* place ``Hdr Ext Len`` is computed on the write side:
        separate per-branch copies in :meth:`make` drift apart, so keep one
        helper. Do NOT "simplify" the ``- 4`` / ``/ 8``
        away: the units either side differ (octets vs. 8-octet units), and
        dropping the offset silently reinterprets the field.

        Args:
            data_length: packed length, in octets, of the type-specific data
                (i.e. ``len(data_val.pack())`` for a
                :class:`~pcapkit.protocols.schema.Schema`-based payload, or the padded raw
                :obj:`bytes` length for the unknown/raw-bytes case).

        Returns:
            The ``Hdr Ext Len`` field value.

        """
        return math.ceil(max(0, data_length - 4) / 8)

    def _reread_route(self, octets: 'bytes', *, header: 'tuple[int, int, int, int]') -> 'Data_IPv6_Route':
        """Read routing data as the header it closes reads it.

        Args:
            octets: Octets of the routing data.
            header: The header's Next Header, Hdr Ext Len, Routing Type and
                Segments Left, which the octets follow.

        Returns:
            The header's data.

        .. versionadded:: 1.10.0

        """
        return type(self)(bytes(header) + octets, extension=True).info

    def _read_data_type_none(self, schema: 'Schema_UnknownType', *, header: 'Schema_IPv6_Route') -> 'Data_UnknownType':
        """Read IPv6-Route unknown type data.

        Structure of IPv6-Route unknown type data [:rfc:`8200`][:rfc:`5095`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  |  Routing Type | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                                                               .
           .                       type-specific data                      .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        """
        ipv6_route = Data_UnknownType(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            data=schema.data,
        )
        return ipv6_route

    def _read_data_type_src(self, schema: 'Schema_SourceRoute', *, header: 'Schema_IPv6_Route') -> 'Data_SourceRoute':
        """Read IPv6-Route Source Route data.

        Structure of IPv6-Route Source Route data [:rfc:`5095`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  | Routing Type=0| Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                           Address[1]                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                           Address[2]                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           .                               .                               .
           .                               .                               .
           .                               .                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                           Address[n]                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        Raises:
            ProtocolError: On a construction, if ``Hdr Ext Len`` is odd, or
                ``Segments Left`` exceeds ``n``, ``Hdr Ext Len`` over ``2``
                (:rfc:`2460#section-4.4`), unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts it, as :ref:`mimic-mode-ipv6-route` lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, ``Hdr Ext Len`` is
                odd, or ``Segments Left`` exceeds ``n``, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts it. The eight octets an odd ``Hdr Ext Len`` declares
                past the addresses are then ``padding``, a cut of one more
                address, which :meth:`read` records in the info as its short
                read, or the next layer's where
                :func:`~pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail`
                leaves them to it. ``Hdr Ext Len`` is not checked where the
                capture cut it or ``Routing Type``.

        .. versionchanged:: 1.10.0

           Such a ``Segments Left`` is warned of, where it was read silently
           (:issue:`3352`), and such a ``Hdr Ext Len`` read on and warned of,
           where it was refused (:issue:`3380`), its ``padding`` a short read
           (:issue:`3439`).

        """
        # ``header.length`` is Hdr Ext Len, in 8-octet units (RFC 8200 s4.4), not octets: each
        # 16-octet address costs 2, so an odd one leaves 8 octets past the addresses (#3380).
        record = header.__dict__.get('__short_read__')
        if header.length % 2 and (record is None or record[0] not in ('length', 'type')):
            # NOTE: Wireshark's ``dissect_routing6_rt0`` flags it and reads on, so it is as unset (#3316);
            # a Routing Type the capture cut reads as 0, so the rule is not checked there.
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Hdr Ext Len {header.length} is odd',
                          mimic=self._mimic(None))

        # NOTE: ``n`` is from Hdr Ext Len, as a cut capture holds fewer; Wireshark's
        # ``dissect_routing6_rt0`` flags such a Segments Left and reads on, so it is as unset (#3352).
        count = header.length // 2
        if header.seg_left > count:
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Segments Left {header.seg_left}, more than {count} address(es)',
                          mimic=self._mimic(None))

        ipv6_route = Data_SourceRoute(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            reserved=schema.reserved,
            ip=tuple(schema.ip),
        )
        if schema.padding:
            ipv6_route.__update__({
                'padding': schema.padding,
            })
        return ipv6_route

    def _read_data_type_2(self, schema: 'Schema_Type2', *, header: 'Schema_IPv6_Route') -> 'Data_Type2':
        """Read IPv6-Route Type 2 data.

        Structure of IPv6-Route Type 2 data [:rfc:`6275`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  | Hdr Ext Len=2 | Routing Type=2|Segments Left=1|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                            Reserved                           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                         Home Address                          +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        Raises:
            ProtocolError: On a construction, if ``Hdr Ext Len`` is not ``2``,
                or ``Segments Left`` not ``1`` (:rfc:`6275#section-6.4.1`),
                unless :data:`~pcapkit.utilities.config.MIMIC` names an engine
                that accepts it; on a parse too, under one that refuses it, as
                :ref:`mimic-mode-ipv6-route` lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, ``Hdr Ext Len`` is not
                ``2``, or a ``Segments Left`` the capture holds not ``1``, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts or refuses it. The header is then read by its
                ``Hdr Ext Len``: a home address it cuts is a short read, which
                :meth:`read` records in the info, and the octets it declares
                past one are ``padding``.

        .. versionchanged:: 1.10.0

           Such a ``Hdr Ext Len`` is read on and warned of, where it was
           refused (:issue:`3270`), and such a ``Segments Left`` warned of,
           where it was read silently (:issue:`3308`).

        """
        # A Type 2 Routing header is fixed at 24 octets (4 fixed + 4 reserved
        # + 16-octet home address), so its ``Hdr Ext Len``, in 8-octet units
        # rather than octets (:rfc:`8200#section-4.4`), is always ``2``; a
        # literal ``24`` could never match. Another is read on (#3270).
        if header.length != 2:
            # NOTE: Wireshark's ``dissect_routing6_mipv6`` flags it, and reads the home address past
            # a shorter header.
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Hdr Ext Len {header.length}, not 2',
                          mimic=self._mimic('refuse' if header.length < 2 else None))
        # NOTE: Wireshark's ``dissect_routing6_mipv6`` flags it and reads on, so it is as unset (#3316);
        # one the capture cut reads as 0, and is not checked (#3308).
        record = header.__dict__.get('__short_read__')
        if header.seg_left != 1 and (record is None or record[0] != 'seg_left'):
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Segments Left {header.seg_left}, not 1',
                          mimic='accept' if config.MIMIC in ('dpkt', 'scapy') else None)

        ipv6_route = Data_Type2(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            reserved=schema.reserved,
            ip=schema.ip,
        )
        if schema.padding:
            ipv6_route.__update__({
                'padding': schema.padding,
            })
        return ipv6_route

    def _read_data_type_rpl(self, schema: 'Schema_RPL', *, header: 'Schema_IPv6_Route') -> 'Data_RPL':
        """Read IPv6-Route RPL Source data.

        Structure of IPv6-Route RPL Source data [:rfc:`6554`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  | Routing Type  | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | CmprI | CmprE |  Pad  |               Reserved                |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           .                                                               .
           .                        Addresses[1..n]                        .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        Raises:
            ProtocolError: If ``Pad`` runs past ``Hdr Ext Len``; or if
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                refuses what the warning below reports, as :ref:`mimic-mode-ipv6-route`
                lists.

        Warns:
            ProtocolWarning: If ``Hdr Ext Len``, ``Pad``, ``CmprI`` and
                ``CmprE`` do not give a whole number of addresses, at least
                one (:rfc:`6554#section-4.2`), unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts or refuses it. The RFC refuses none, so a construction
                warns too. Octets past ``Addresses[n]`` are then the last item
                of ``ip``, as read. Or, on a parse or a rebuild, if ``Pad`` is
                not 0 where ``CmprI`` and ``CmprE`` are both 0
                (:rfc:`6554#section-3`), which a construction refuses, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts or refuses it. Or, on a parse or a rebuild, if
                ``Segments Left`` exceeds ``n`` (:rfc:`6554#section-4.2`),
                whole or not, which a construction refuses, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts or refuses it. Neither rule on ``n`` is checked if the
                capture cut ``CmprI``, ``CmprE`` or ``Pad``.

        .. versionchanged:: 1.10.0

           Such a header is read on and warned of, where it was refused, but
           for a ``Pad`` running past ``Hdr Ext Len`` (:issue:`3270`). A
           ``Pad`` other than 0 with ``CmprI`` and ``CmprE`` both 0 warns on a
           parse and is refused on a construction (:issue:`3316`), as does a
           ``Segments Left`` exceeding ``n`` (:issue:`3352`).

        """
        # NOTE: The check is that :rfc:`6554#section-4.2`'s count ``n`` divides out non-negative
        # and whole (``CmprI`` is four bits, so never by zero); the RFC names nothing stricter.
        cmpr_i = schema.cmpr['cmpr_i']
        cmpr_e = schema.cmpr['cmpr_e']
        pad_len = schema.pad['pad_len']

        # NOTE: A Pad past the header overruns it, which is structural (#3234), so it stays refused.
        if pad_len > header.length * 8:
            raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                                f'Pad {pad_len} runs past Hdr Ext Len {header.length}')

        # NOTE: Wireshark flags such a Pad as ei_ipv6_routing_rpl_cmpri_cmpre_pad; DPKT and Scapy
        # read the word it is in as reserved bits (#3316).
        if not cmpr_i and not cmpr_e and pad_len:
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Pad {pad_len} with CmprI and CmprE both 0',
                          mimic=self._mimic(None))

        # NOTE: ``n`` is unknown where the capture cut CmprI, CmprE or Pad, the first two octets of the
        # data, so neither rule on it is checked, and the cut is the short read's (#3363).
        record = header.__dict__.get('__short_read__')
        counted = record is None or (record[0] == 'data' and record[1] >= 2)

        remainder = header.length * 8 - pad_len - (16 - cmpr_e)
        if counted and (remainder < 0 or remainder % (16 - cmpr_i) != 0):
            # NOTE: Wireshark's ``dissect_routing6_rpl`` truncates the division, so it flags only an ``n``
            # below 0, and reads past the header where ``Addresses[n]`` alone outgrows it.
            if header.length and remainder <= -2 * (16 - cmpr_i):
                wireshark = None  # type: Optional[Literal["accept", "refuse"]]
            elif header.length and -(16 - cmpr_i) < remainder < -pad_len:
                wireshark = 'refuse'
            else:
                wireshark = 'accept'
            anomalous(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                      f'Hdr Ext Len {header.length} gives no whole number of addresses',
                      mimic=self._mimic(wireshark))

        # NOTE: RFC 6554 s4.2 compares a non-zero Segments Left with ``n``, whole or not, and an integer
        # exceeds a fraction where it exceeds its floor (#3352).
        count = max(remainder // (16 - cmpr_i) + 1, 0)
        if counted and header.seg_left > count:
            # NOTE: Wireshark's ``dissect_routing6_rpl`` flags it against the count it truncates toward
            # zero, 0 under a Hdr Ext Len of 0, and not against a count below 0.
            truncated = (abs(remainder) // (16 - cmpr_i) * (1 if remainder >= 0 else -1) + 1
                         if header.length else 0)
            flagged = 0 <= truncated < header.seg_left
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Segments Left {header.seg_left}, more than {count} address(es)',
                          mimic=self._mimic(None if flagged else 'accept'))

        ipv6_route = Data_RPL(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            cmpr_i=cmpr_i,
            cmpr_e=cmpr_e,
            pad=pad_len,
            reserved=schema.pad['reserved'],
            ip=tuple(schema.ip),
            padding=schema.padding,
        )
        return ipv6_route

    def _make_data_type_none(self, type: 'Enum_Routing', route: 'Optional[Data_UnknownType]' = None, /, *,
                             dst: 'Optional[IPv6Address]' = None,
                             data: 'bytes' = b'\x00\x00\x00\x00',
                             **kwargs: 'Any') -> 'Schema_UnknownType':
        """Make IPv6-Route unknown type data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            data: raw route data as :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if route is not None:
            data = route.data

        pad_len = pad_length(len(data) + 4, 8)
        if pad_len:
            data += bytes(pad_len)

        return Schema_UnknownType(
            data=data,
        )

    def _make_data_type_src(self, type: 'Enum_Routing', route: 'Optional[Data_SourceRoute]' = None, /, *,
                            dst: 'Optional[IPv6Address]' = None,
                            ip: 'Optional[list[IPv6Address | str | bytes | int]]' = None,
                            reserved: 'bytes' = b'\x00\x00\x00\x00',
                            padding: 'bytes' = b'',
                            **kwargs: 'Any') -> 'Schema_SourceRoute':
        """Make IPv6-Route Source Route data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            ip: list of IPv6 addresses
            reserved: the four reserved octets
            padding: octets past the addresses, which
                :rfc:`2460#section-4.4` fixes at none; empty, or the eight an
                odd ``Hdr Ext Len`` leaves, written as given and marked as the
                short read a parse of them records
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or ``padding`` is
                not :obj:`bytes`, or is neither empty nor eight octets, under
                any :data:`~pcapkit.utilities.config.MIMIC`, but for a rebuild
                of a header whose ``padding`` the capture cut.

        Note:
            An eight-octet ``padding`` is not refused here but by
            :meth:`_read_data_type_src`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses
            the odd ``Hdr Ext Len`` it gives, unless
            :data:`~pcapkit.utilities.config.MIMIC` accepts it, and a rebuild
            of a parse that read one round-trips.

        .. versionchanged:: 1.10.0

           Takes ``padding``, empty or eight octets (:issue:`3380`), marked as
           a short read (:issue:`3439`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if route is not None:
            ip = cast('list[IPv6Address | str | bytes | int]', route.ip)
            reserved = self._fill_short_read(getattr(route, 'reserved', b'\x00\x00\x00\x00'),
                                             size=4, model=route, field='data')
            padding = getattr(route, 'padding', b'')
        else:
            ip = [] if ip is None else ip
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid padding: must be bytes, not {padding!r}')
        # NOTE: A parse reads the eight octets an odd Hdr Ext Len leaves, or fewer where the capture cut
        # them, as the header's own short read records; another length declares a Hdr Ext Len the octets
        # do not fill, or reads back as an address.
        record = None if route is None else route.get('__short_read__')
        if len(padding) not in (0, 8) and (record is None or record[0] not in Schema_IPv6_Route.__fields__):
            raise ProtocolError(f'{self.alias}: invalid padding: must be empty or 8 octets, not {len(padding)}')

        schema = Schema_SourceRoute(
            reserved=self._make_octets(reserved, size=4, name='reserved octets'),
            ip=ip,
            padding=bytes(padding),
        )

        # NOTE: Octets past the addresses are part of one more, which Hdr Ext Len cuts, so they are the
        # short read a parse of them records (#3439).
        if padding:
            schema.__dict__['__short_read__'] = ('padding', len(padding))
        return schema

    def _make_data_type_2(self, type: 'Enum_Routing', route: 'Optional[Data_Type2]' = None, /, *,
                          dst: 'Optional[IPv6Address]' = None,
                          ip: 'IPv6Address | str | bytes | int' = '::',
                          reserved: 'bytes' = b'\x00\x00\x00\x00',
                          padding: 'bytes' = b'',
                          **kwargs: 'Any') -> 'Schema_Type2':
        """Make IPv6-Route Type 2 data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            ip: home address
            reserved: the four reserved octets
            padding: octets past the home address, which
                :rfc:`6275#section-6.4.1` fixes at none; written as given
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        Raises:
            ProtocolError: If ``reserved`` is not four octets, or ``padding`` is
                not :obj:`bytes`.

        Note:
            A ``padding`` is not refused here but by :meth:`read`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses
            it, unless :data:`~pcapkit.utilities.config.MIMIC` accepts it, and
            a rebuild of a parse that read one round-trips.

        .. versionchanged:: 1.10.0

           Takes ``padding``, and a rebuilt home address a ``Hdr Ext Len``
           cut is cut back to it (:issue:`3270`), as is one the octets
           :func:`~pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail`
           leaves the next layer cut (:issue:`3405`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if route is not None:
            ip = cast('IPv6Address | str | bytes | int', route.ip)
            reserved = self._fill_short_read(getattr(route, 'reserved', b'\x00\x00\x00\x00'),
                                             size=4, model=route, field='data')
            padding = getattr(route, 'padding', b'')
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid padding: must be bytes, not {padding!r}')

        schema = Schema_Type2(
            reserved=self._make_octets(reserved, size=4, name='reserved octets'),
            ip=ip,
            padding=bytes(padding),
        )

        # NOTE: A home address a Hdr Ext Len below 2 cut was read as a short read, so the rebuild is
        # cut back as one (#3270), as is one the octets Scapy 2.8.0 hands on cut (#3405).
        span = None if route is None else route.length - ipv6_route_scapy_tail(octets_to_ext_len(route.length), type)
        if span is not None and span < ipv6_route_header_length(2):
            schema.__dict__['__short_read__'] = ('ip', max(span - 8, 0))
        return schema

    def _make_data_type_rpl(self, type: 'Enum_Routing', route: 'Optional[Data_RPL]' = None, /, *,
                            dst: 'Optional[IPv6Address]' = None,
                            ip: 'Optional[list[IPv6Address | str | bytes | int]]' = None,
                            reserved: 'int' = 0,
                            padding: 'bytes' = b'',
                            **kwargs: 'Any') -> 'Schema_RPL':
        """Make IPv6-Route RPL Source data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            ip: list of IPv6 addresses
            reserved: reserved bits after ``Pad``
            padding: the ``Pad`` octets after the addresses, truncated or
                zero-filled to ``Pad`` octets, but for a rebuild of an odd
                ``Hdr Ext Len`` under :data:`~pcapkit.utilities.config.MIMIC`
                set to ``'scapy'``, which writes those held
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        Raises:
            FieldValueError: If an entry of ``ip`` is a :obj:`bool` (see
                :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`).
            ProtocolError: If ``ip`` is empty, or ``reserved`` does not fit in
                its twenty bits.

        .. versionchanged:: 1.10.0

           Under :envvar:`PCAPKIT_MIMIC` set to ``'scapy'``, a rebuild of an
           odd ``Hdr Ext Len`` writes the ``Pad`` octets held (:issue:`3405`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        """
        if route is not None:
            cmpr_i = route.cmpr_i
            cmpr_e = route.cmpr_e
            pad = route.pad
            reserved = route.reserved
            padding = getattr(route, 'padding', b'')

            # NOTE: Recompressed, ``Addresses[n]`` by ``CmprE`` and the rest by ``CmprI``; ``n`` is from
            # ``Hdr Ext Len``, as a cut capture holds fewer, and a cut-short or leftover item stays raw.
            area = route.length - 8 - pad
            last = max(area - (16 - cmpr_e), 0) // (16 - cmpr_i)
            ip_val = [
                addr if isinstance(addr, bytes) else addr.packed[cmpr_e if index == last else cmpr_i:]
                for index, addr in enumerate(route.ip)
            ]
        else:
            ip = [] if ip is None else ip

            # NOTE: ``parse_ip_address`` refuses a ``bool``, which would otherwise pack wrong and
            # corrupt ``cmpr_i``/``cmpr_e`` below.
            descr = f'{self.alias}: invalid RPL source address'

            # NOTE: :rfc:`6554#section-4.2` counts ``n`` as ``(...) + 1``, so a header always
            # carries ``Addresses[n]``; one with none would not parse back.
            if not ip:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] RPL source route needs at least one address')

            if dst is None:
                pad = 0
                cmpr_i = 0
                cmpr_e = 0
                ip_val = [
                    cast('IPv6Address', parse_ip_address(addr, descr, version=6)).packed for addr in ip
                ]
            else:
                test_list = [dst.packed]  # type: list[bytes]
                for item in ip[:-1]:
                    if isinstance(item, bytes):
                        test_list.append(item)
                    else:
                        test_list.append(cast('IPv6Address', parse_ip_address(item, descr, version=6)).packed)
                prefix_i = _common_prefix(test_list)

                # NOTE: ``CmprI``/``CmprE`` are 4-bit (:rfc:`6554#section-3`), so a whole
                # 16-octet prefix is elided as 15; with no ``Addresses[1..n-1]``, ``CmprI`` is 0.
                cmpr_i = min(len(prefix_i), 15) if len(ip) > 1 else 0

                test_list = [dst.packed]
                if isinstance(ip[-1], bytes):
                    test_list.append(ip[-1])
                else:
                    test_list.append(cast('IPv6Address', parse_ip_address(ip[-1], descr, version=6)).packed)
                prefix_e = _common_prefix(test_list)
                cmpr_e = min(len(prefix_e), 15)

                # NOTE: An aligned vector gets no padding, as :rfc:`6554#section-3`
                # requires a Pad of 0 when CmprI and CmprE are both 0.
                pad = pad_length((len(ip) - 1) * (16 - cmpr_i) + (16 - cmpr_e), 8)

                ip_val = []
                for item in ip[:-1]:
                    if isinstance(item, bytes):
                        ip_val.append(item[cmpr_i:])
                    else:
                        ip_val.append(cast('IPv6Address', parse_ip_address(item, descr, version=6)).packed[cmpr_i:])
                if isinstance(ip[-1], bytes):
                    ip_val.append(ip[-1][cmpr_e:])
                else:
                    ip_val.append(cast('IPv6Address', parse_ip_address(ip[-1], descr, version=6)).packed[cmpr_e:])

        schema = Schema_RPL(
            cmpr={
                'cmpr_i': cmpr_i,
                'cmpr_e': cmpr_e,
            },
            pad={
                'pad_len': pad,
                'reserved': self._make_uint(reserved, bits=20, name='RPL reserved bits'),
            },
            addresses=ip_val,
            padding=padding,
        )

        # NOTE: Where Scapy 2.8.0 hands the last octets on, a parse the capture did not cut holds fewer Pad
        # octets, and the rebuild is cut back to those held (#3405); elsewhere they are zero-filled.
        if (route is not None and ipv6_route_scapy_tail(octets_to_ext_len(route.length), type)
                and route.get('__short_read__') is None and len(padding) < pad):
            schema.__dict__['__short_read__'] = ('padding', len(padding))
        return schema

    @staticmethod
    def _mimic(wireshark: 'Optional[Literal["accept", "refuse"]]') -> 'Optional[Literal["accept", "refuse"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a header breaking a rule.

        Args:
            wireshark: What Wireshark's dissector in
                :file:`epan/dissectors/packet-ipv6.c` does with it, as the
                reader works out.

        Returns:
            ``wireshark`` under ``'wireshark'``; ``'accept'`` under ``'dpkt'``
            and ``'scapy'``, as ``IP6RoutingHeader.unpack`` in
            :file:`dpkt/ip6.py` and ``IPv6ExtHdrRouting`` in
            :file:`scapy/layers/inet6.py` check none of these rules;
            :obj:`None` unset. Scapy's refusal of an odd ``Hdr Ext Len`` the
            capture cut is :meth:`read`'s.

        """
        if config.MIMIC == 'wireshark':
            return wireshark
        if config.MIMIC in ('dpkt', 'scapy'):
            return 'accept'
        return None
