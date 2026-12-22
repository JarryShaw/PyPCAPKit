# -*- coding: utf-8 -*-
"""IPv6-Route - Routing Header for IPv6
==========================================

.. module:: pcapkit.protocols.internet.ipv6_route.protocol

:mod:`pcapkit.protocols.internet.ipv6_route.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route`,
which implements the extractor for Routing Header for IPv6
(IPv6-Route) [*]_, and the key, context and status types that
verify a Segment Routing Header's HMAC. Its structure is described
as below:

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
import collections.abc
import enum
import functools
import hmac
import itertools
import math
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.ipv6.routing import Routing as Enum_Routing
from pcapkit.const.ipv6.srh_tlv import SRHTLV as Enum_SRHTLV
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import (check_declared, declared_octets, keep_declared,
                                                    replay_declared)
from pcapkit.corekit.schema.ext_len import octets_to_ext_len
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.corekit.schema.short_read import carry_cut, cut_at, field_cut, keep_cut, record_cut
from pcapkit.protocols.data import Data
from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
from pcapkit.protocols.internet.ipv6_route.data import CRH as Data_CRH
from pcapkit.protocols.internet.ipv6_route.data import HMACTLV as Data_HMACTLV
from pcapkit.protocols.internet.ipv6_route.data import RPL as Data_RPL
from pcapkit.protocols.internet.ipv6_route.data import SRH as Data_SRH
from pcapkit.protocols.internet.ipv6_route.data import IPv6_Route as Data_IPv6_Route
from pcapkit.protocols.internet.ipv6_route.data import PadTLV as Data_PadTLV
from pcapkit.protocols.internet.ipv6_route.data import SourceRoute as Data_SourceRoute
from pcapkit.protocols.internet.ipv6_route.data import SRHFlags as Data_SRHFlags
from pcapkit.protocols.internet.ipv6_route.data import Type2 as Data_Type2
from pcapkit.protocols.internet.ipv6_route.data import UnknownTLV as Data_UnknownTLV
from pcapkit.protocols.internet.ipv6_route.data import UnknownType as Data_UnknownType
from pcapkit.protocols.internet.ipv6_route.schema import CRH16 as Schema_CRH16
from pcapkit.protocols.internet.ipv6_route.schema import CRH32 as Schema_CRH32
from pcapkit.protocols.internet.ipv6_route.schema import HMACTLV as Schema_HMACTLV
from pcapkit.protocols.internet.ipv6_route.schema import RPL as Schema_RPL
from pcapkit.protocols.internet.ipv6_route.schema import SRH as Schema_SRH
from pcapkit.protocols.internet.ipv6_route.schema import IPv6_Route as Schema_IPv6_Route
from pcapkit.protocols.internet.ipv6_route.schema import PadTLV as Schema_PadTLV
from pcapkit.protocols.internet.ipv6_route.schema import RoutingType as Schema_RoutingType
from pcapkit.protocols.internet.ipv6_route.schema import SourceRoute as Schema_SourceRoute
from pcapkit.protocols.internet.ipv6_route.schema import Type2 as Schema_Type2
from pcapkit.protocols.internet.ipv6_route.schema import UnknownTLV as Schema_UnknownTLV
from pcapkit.protocols.internet.ipv6_route.schema import UnknownType as Schema_UnknownType
from pcapkit.protocols.internet.ipv6_route.schema import (ipv6_route_data_length,
                                                          ipv6_route_header_length,
                                                          ipv6_route_scapy_tail, srh_tlv_length)
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _computes
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError, UnsupportedCall
from pcapkit.utilities.functools import keyword_aliases
from pcapkit.utilities.warnings import ProtocolWarning, RegistryWarning, warn

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import IO, Any, Callable, DefaultDict, NoReturn, Optional

    from mypy_extensions import DefaultArg, KwArg, NamedArg
    from typing_extensions import Literal

    from pcapkit.corekit.protochain import ProtoChain
    from pcapkit.protocols.internet.ipv6.protocol import IPv6
    from pcapkit.protocols.internet.ipv6_route.data import TLV as Data_TLV
    from pcapkit.protocols.internet.ipv6_route.schema import TLV as Schema_TLV
    from pcapkit.protocols.protocol import ProtocolBase

    TypeParser = Callable[[Schema_RoutingType, NamedArg(Schema_IPv6_Route, 'header')], Data_IPv6_Route]
    TypeConstructor = Callable[[Enum_Routing, DefaultArg(Optional[Data_IPv6_Route]),
                                NamedArg(Optional[IPv6Address], 'dst'), KwArg(Any)], Schema_RoutingType]

    TLVs = OrderedMultiDict[Enum_SRHTLV, Data_TLV]
    TLVParser = Callable[[Schema_TLV, NamedArg(TLVs, 'tlvs')], Data_TLV]
    TLVConstructor = Callable[[Enum_SRHTLV, DefaultArg(Optional[Data_TLV]), KwArg(Any)], Schema_TLV]

__all__ = ['IPv6_Route', 'SRHAuthStatus', 'SRHKey', 'SRHContext']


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


def _rpl_last(route: 'Data_RPL', pad: 'int', padding: 'bytes') -> 'Optional[int]':
    """The item of ``route``, held without ``length``, that is ``Addresses[n]``.

    Args:
        route: The parsed RPL Source Route data.
        pad: Its ``Pad``.
        padding: The ``Pad`` octets it holds.

    Returns:
        The index of the item; ``-1`` where no decoded one is; :data:`None`
        where the octets it holds place ``Addresses[n]`` in no one way.

    """
    ilen, elen = 16 - route.cmpr_i, 16 - route.cmpr_e
    decoded = [index for index, addr in enumerate(route.ip) if not isinstance(addr, bytes)]
    if not decoded or ilen == elen:
        return decoded[-1] if decoded else -1

    last = decoded[-1]
    rest = sum(len(addr) if isinstance(addr, bytes) else ilen for addr in route.ip) - ilen
    after = route.ip[last + 1] if last + 1 < len(route.ip) else None
    record = cut_at(route)

    fits = []  # type: list[int]
    for index, width in ((last, elen), (-1, ilen)):
        if record is not None:
            fit = 4 + rest + width + len(padding) == record.count
        else:
            # NOTE: Held whole, its Pad octets too, which Scapy hands on past an odd length (#3405), ``Addresses[n]``
            # is the last address decoded or, with ``CmprI`` 0 and no ``dst``, the raw item after it.
            fit = len(padding) == pad and (8 + rest + width + pad) % 8 == 0 and (index == last or (
                route.cmpr_i == 0 and isinstance(after, bytes) and len(after) == elen))
        if fit:
            fits.append(index)
    return fits[0] if len(fits) == 1 else None


##############################################################################
# HMAC verification.
##############################################################################


class SRHAuthStatus(EnumLookup, enum.IntEnum):
    """Outcome of verifying a Segment Routing Header's HMAC TLV, recorded as its ``hmac_status``.

    ``get`` / ``get_all`` come from :class:`~pcapkit.corekit.enum.EnumLookup`;
    the class defines no ``_missing_``, so an unknown value raises
    :exc:`ValueError`.

    .. versionadded:: 1.13.0

    """

    #: The Destination Address check and the HMAC verify.
    VERIFIED = 0
    #: The context holds no key for the TLV's HMAC Key ID. Expected, as in a
    #: key rollover (:rfc:`8754#section-2.1.2.2`), so **not** an error.
    NO_KEY = 1
    #: A key is held, but the HMAC is not the key's digest, truncated to 32
    #: octets or zero-filled to a multiple of 8 up to 32
    #: (:rfc:`8754#section-2.1.2.1`), which warns with a
    #: :exc:`~pcapkit.utilities.warnings.ProtocolWarning`.
    AUTH_FAILED = 2
    #: The TLV ends before its HMAC Key ID or HMAC does, cut short by the
    #: capture or by its ``Length``, so is not verified.
    TRUNCATED = 3
    #: The Destination Address check fails: the address is not the current
    #: segment, ``Segment List[Segments Left]``, nor do the ``D`` flag and a
    #: ``Segments Left`` past ``Last Entry`` disable the check. Warns as
    #: :attr:`AUTH_FAILED` does.
    DST_MISMATCH = 4
    #: No enclosing IPv6 layer gives the Source Address the HMAC covers and the
    #: Destination Address the check compares: the header was parsed on its own,
    #: or behind IPv4.
    NO_IP_HEADER = 5


class SRHKey:
    """A pre-shared key of Segment Routing Header HMACs, with the hash algorithm its HMAC Key ID names.

    Args:
        key_id: HMAC Key ID.
        key: Pre-shared key.
        algorithm: Hash algorithm, a name :func:`hmac.new` takes, which can
            vary by build; ``'sha256'``, which :rfc:`8754#section-2.1.2.2` has
            every implementation support, by default.

    Raises:
        ProtocolError: If ``key_id`` is a :obj:`bool` or does not fit in 4
            octets, ``key`` is not :obj:`bytes`, or :mod:`hmac` cannot apply
            ``algorithm``.

    Important:
        The key is held in a *private* attribute, exposed only through
        :attr:`key`, and never copied into the data model or
        :meth:`~object.__repr__`.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def key(self) -> 'bytes':
        """Pre-shared key."""
        return self.__key__

    ##########################################################################
    # Methods.
    ##########################################################################

    def compute_hmac(self, text: 'bytes') -> 'bytes':
        """Compute the HMAC of ``text`` (:rfc:`2104`), as :rfc:`8754#section-2.1.2.1` has it.

        Args:
            text: Octets the HMAC covers.

        Returns:
            The digest, truncated to 32 octets.

        """
        return hmac.new(self.__key__, text, self.algorithm).digest()[:32]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, key_id: 'int', key: 'bytes', *, algorithm: 'str' = 'sha256') -> 'None':
        if isinstance(key_id, bool) or not isinstance(key_id, int) or not 0 <= key_id <= 0xFFFFFFFF:
            raise ProtocolError(f'IPv6-Route: invalid HMAC Key ID: {key_id!r}')
        if not isinstance(key, (bytes, bytearray)):
            raise ProtocolError(f'IPv6-Route: invalid HMAC key: must be bytes, not {type(key).__name__}')
        if not isinstance(algorithm, str):
            raise ProtocolError(f'IPv6-Route: unsupported HMAC algorithm: {algorithm!r}')
        try:
            # NOTE: Python 3.8 makes an HMAC of a SHAKE, whose digest then needs a length.
            hmac.new(b'', b'', algorithm).digest()
        except (TypeError, ValueError) as error:
            raise ProtocolError(f'IPv6-Route: unsupported HMAC algorithm: {algorithm!r}') from error

        #: int: HMAC Key ID.
        self.key_id = key_id
        #: str: Hash algorithm.
        self.algorithm = algorithm
        self.__key__ = bytes(key)

    def __repr__(self) -> 'str':
        """Representation of the key, free of the key itself."""
        return f'<SRHKey key_id={self.key_id:#010x} algorithm={self.algorithm}>'


class SRHContext(ProtocolContext):
    """Caller supplied HMAC keys for :class:`IPv6_Route`, by the HMAC Key ID of a Segment Routing Header.

    Args:
        *keys: Keys to verify HMACs with.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def keys(self) -> 'tuple[SRHKey, ...]':
        """Registered keys."""
        return tuple(self.__keys__.values())

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["IPv6_Route"]]':
        """Index ID of the protocol this context applies to."""
        return ('IPv6_Route',)

    def register(self, key: 'SRHKey') -> 'None':
        """Add a key to the context.

        Args:
            key: Key to add.

        Raises:
            ProtocolError: If ``key`` is not an :class:`SRHKey`, or the context
                holds a key of its HMAC Key ID, which names one key
                (:rfc:`8754#section-2.1.2`).

        """
        if not isinstance(key, SRHKey):
            raise ProtocolError(f'IPv6-Route: not an HMAC key: {key!r}')
        if key.key_id in self.__keys__:
            raise ProtocolError(f'IPv6-Route: HMAC Key ID {key.key_id:#010x} already has a key')
        self.__keys__[key.key_id] = key

    def match(self, key_id: 'int') -> 'Optional[SRHKey]':
        """Find the key an HMAC Key ID names.

        Args:
            key_id: HMAC Key ID read from the packet.

        Returns:
            The key, or :data:`None` when the context holds none.

        """
        return self.__keys__.get(key_id)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *keys: 'SRHKey') -> 'None':
        self.__keys__ = {}  # type: dict[int, SRHKey]
        for key in keys:
            self.register(key)

    def __repr__(self) -> 'str':
        """Representation of the context, free of any key material."""
        return f'<SRHContext keys={len(self.__keys__)}>'


##############################################################################
# Protocol.
##############################################################################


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
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.Segment_Routing_Header`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_srh`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_srh`
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.CRH_16`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_crh`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_crh`
       * - :attr:`~pcapkit.const.ipv6.routing.Routing.CRH_32`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_data_type_crh`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data_type_crh`

    and the following Segment Routing Header TLVs, which are registered in the
    :attr:`self.__srh_tlv__ <pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.__srh_tlv__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - TLV Type
         - TLV Parser
         - TLV Constructor
       * - :attr:`~pcapkit.const.ipv6.srh_tlv.SRHTLV.Pad1_TLV`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_pad`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_srh_tlv_pad`
       * - :attr:`~pcapkit.const.ipv6.srh_tlv.SRHTLV.PadN_TLV`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_pad`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_srh_tlv_pad`
       * - :attr:`~pcapkit.const.ipv6.srh_tlv.SRHTLV.HMAC_TLV`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._read_srh_tlv_hmac`
         - :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_srh_tlv_hmac`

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

    .. versionchanged:: 1.13.0

       * A Segment Routing Header (:rfc:`8754`), its TLVs included, and a
         CRH-16 or CRH-32 header (:rfc:`9631`) are read and built by their
         fields, where their routing data was kept as octets, and their rules
         are checked as :ref:`mimic-mode-ipv6-route` lists (:issue:`2984`).
       * Given an :class:`SRHContext`, a Segment Routing Header's HMAC TLVs are
         verified, as :ref:`srh-hmac-verification` describes (:issue:`3748`).
       * An RPL header with no IPv6 Destination Address, as behind IPv4, takes
         its addresses as the octets it carries and reads on, warning behind
         IPv4 of an elided prefix, where it was kept as
         :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
         :ref:`mimic-mode-ipv6-route` lists (:issue:`3967`).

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
            Enum_Routing.Segment_Routing_Header: 'srh',   # [RFC 8754]
            Enum_Routing.CRH_16: 'crh',                   # [RFC 9631]
            Enum_Routing.CRH_32: 'crh',                   # [RFC 9631]
        },
    )  # type: DefaultDict[Enum_Routing | int, str | tuple[TypeParser, TypeConstructor]]

    #: Segment Routing Header TLV type code to method mapping. A :obj:`str`
    #: value names the methods ``_read_srh_tlv_${name}`` and
    #: ``_make_srh_tlv_${name}``, falling back to ``_read_srh_tlv_none`` /
    #: ``_make_srh_tlv_none`` when they do not exist; any other value is a
    #: ``(parser, constructor)`` pair of callables.
    #:
    #: .. versionadded:: 1.13.0
    __srh_tlv__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_SRHTLV.Pad1_TLV: 'pad',   # [RFC 8754]
            Enum_SRHTLV.PadN_TLV: 'pad',   # [RFC 8754]
            Enum_SRHTLV.HMAC_TLV: 'hmac',  # [RFC 8754]
        },
    )  # type: DefaultDict[Enum_SRHTLV | int, str | tuple[TLVParser, TLVConstructor]]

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
        record = cut_at(schema)
        if record is not None and record.field not in schema.__fields__:
            record = None

        # NOTE: Where a parse's addresses end inside the routing type's fields, which would build more, its
        # rebuild writes the octets held, which make() marks as such (#3398).
        cut = config.MIMIC == 'scapy' and record is not None
        if self._tail > 8 and not cut:
            declared = schema.data.__dict__.get('__declared__')
            if declared is None and constructing.get() is None and cut_at(schema.data) is not None:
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
        nested = cut_at(schema.data) if cuts else None
        if nested is not None and record is None and ipv6_route.get('__declared__') is None:
            # NOTE: Kept as ``keep_short_read`` keeps a header's own cut, the only one it reads (#3890).
            keep_cut(ipv6_route, nested, length)

        if extension:
            # NOTE: As an IPv6 extension header the upper layer belongs to the enclosing
            # IPv6 header, so hold NoPayload here so that membership does not raise (#2487).
            self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
            return ipv6_route
        # NOTE: The packet info goes on, so a UDP knows its IP layer by its ``src`` (#3947).
        return self._decode_next_layer(ipv6_route, schema.next, length - ipv6_route.length + self._tail,
                                       packet=kwargs.get('packet'))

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
                through :func:`~pcapkit.corekit.schema.declared_length.check_declared`;
                or if, under :data:`~pcapkit.utilities.config.MIMIC` set to
                ``'scapy'``, ``data`` is a data model without ``length`` and the
                ``Hdr Ext Len`` computed for it without ``hdr_ext_len`` is one
                Scapy reads short of the octets it holds.
            UnexpectedKeyword: If ``data`` is a :obj:`dict` holding a key
                the builder of its routing type declares none of, the keys a
                parsed header's ``to_dict()`` holds aside (:issue:`3572`).

        .. versionchanged:: 1.5.0

           Takes ``hdr_ext_len`` ahead of ``payload`` (:issue:`1457`), which
           shifts a positional ``payload``.

        .. versionchanged:: 1.13.0

           Under ``'scapy'``, a data model without ``hdr_ext_len`` whose
           computed ``Hdr Ext Len`` is odd is refused, as Scapy hands the
           octets past it to the next layer (:issue:`4078`).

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
                    data_raw, len(data_raw), carry_cut({}))  # type: Schema_RoutingType
            except Exception as exc:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] routing data '
                                    f'{data_raw.hex()} does not parse as this type') from exc
        elif isinstance(data, (dict, Data_IPv6_Route)) and replay_declared(data) is not None:
            # NOTE: The octets read() kept, which the routing type's fields would build more of (#3398).
            declared = cast('bytes', replay_declared(data))
            data_val = Schema_RoutingType.registry[type_val].unpack(  # pylint: disable=unsubscriptable-object
                declared, len(declared), carry_cut({}))
            data_val.__dict__['__declared__'] = declared
            length = self._make_hdr_ext_len(len(data_val.pack()))
            routed = data
        elif isinstance(data, (dict, Data_IPv6_Route)):
            # NOTE: Not ``ipaddress.ip_address``, which silently takes a ``bool`` as an ``int``:
            # ``dst=True`` would become ``::1``.
            dst_val = cast('IPv6Address', parse_ip_address(
                dst, f'{self.alias}: invalid destination address', version=6)) if dst is not None else None
            # NOTE: A parsed header's ``to_dict()`` given as ``data`` holds the header's keys beside the
            # routing data, and its payload's, which the check takes as it takes any next layer (#3600).
            self._check_builder(meth, data, name=f'[TypeNo {type_val}]', extra=header_keys)
            if isinstance(data, dict):
                data_val = meth(type_val, dst=dst_val, **data)
            else:
                data_val = meth(type_val, data, dst=dst_val)
            length = self._make_hdr_ext_len(len(data_val.pack()))
        elif isinstance(data, Schema):
            length = self._make_hdr_ext_len(len(data.pack()))
            data_val = data
        else:
            raise ProtocolError(f'{self.alias}: invalid routing data type: {data.__class__}')

        # NOTE: Under Scapy an odd ``Hdr Ext Len`` hands on what its octets hold past whole addresses (#3405), so a
        # rebuild without its length that computes one cannot give back those it holds there (#4078).
        if (hdr_ext_len is None and isinstance(data, Data_IPv6_Route) and getattr(data, 'length', None) is None
                and ipv6_route_scapy_tail(length, type_val)):
            total = ipv6_route_header_length(length)
            held = min(getattr(data, '__short_width__', None) or total, total)
            if held > 8 and (held - 8) % 16:
                raise ProtocolError(f'{self.alias}: [TypeNo {type_val}] routing header needs its length, as the '
                                    f'odd Hdr Ext Len {length} it computes hands octets to the next layer under Scapy')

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
    def register_srh_tlv(cls, code: 'Enum_SRHTLV', meth: 'str | tuple[TLVParser, TLVConstructor]') -> 'None':
        """Register a Segment Routing Header TLV parser.

        Args:
            code: Segment Routing Header TLV type code.
            meth: Name ``X`` of the ``_read_srh_tlv_X`` and ``_make_srh_tlv_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__srh_tlv__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. The entry
                ``code`` shipped with is accepted like any other, so an
                override can be undone (:issue:`1362`, :issue:`1363`).

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__srh_tlv__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'SRH TLV {code} already registered, overwriting', RegistryWarning)
        cls.__srh_tlv__[code] = meth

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

        .. versionchanged:: 1.13.0

           A ``data`` without ``length`` leaves ``Hdr Ext Len`` to :meth:`make`, which
           computes it, rather than raising :exc:`AttributeError` (:issue:`4078`).

        """
        return {
            'next': data.next,
            'type': data.type,
            'seg_left': data.seg_left,
            'data': data,
            # NOTE: The parsed header length, passed through as ``Hdr Ext Len`` rather than recomputed, so a cut
            # capture rebuilds with the length on the wire (#1457); without one, ``make`` computes it (#4078).
            'hdr_ext_len': None if getattr(data, 'length', None) is None else octets_to_ext_len(data.length),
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
        if header.length % 2 and not field_cut(header, 'type'):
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
        if header.seg_left != 1 and not field_cut(header, 'seg_left'):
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
        counted = not field_cut(header, 'data', 2)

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

    def _read_data_type_srh(self, schema: 'Schema_SRH', *, header: 'Schema_IPv6_Route') -> 'Data_SRH':
        """Read IPv6-Route Segment Routing Header data.

        Structure of IPv6-Route Segment Routing Header data [:rfc:`8754`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Next Header   |  Hdr Ext Len  | Routing Type  | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Last Entry   |     Flags     |              Tag              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |            Segment List[0] (128-bit IPv6 address)             |
           |                                                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           .                               .                               .
           .                               .                               .
           .                               .                               .
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |            Segment List[n] (128-bit IPv6 address)             |
           |                                                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           //                                                             //
           //         Optional Type Length Value objects (variable)       //
           //                                                             //
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        Raises:
            ProtocolError: If the Segment List ``Last Entry`` gives runs past
                ``Hdr Ext Len``, which the header then cannot hold, whatever
                ``Segments Left`` is, though :rfc:`8754#section-4.3.1.1` checks
                it only where ``Segments Left`` is not ``0``; or as
                :meth:`_read_srh_tlvs` refuses a TLV; or, on a construction,
                if ``Segments Left`` exceeds ``Last Entry`` plus one, or a flag
                the IANA registry leaves unassigned is set, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts it, as :ref:`mimic-mode-ipv6-route` lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, ``Segments Left``
                exceeds ``Last Entry`` plus one (:rfc:`8754#section-4.3.1.1`),
                or a flag the IANA registry leaves unassigned is set
                (:rfc:`8754#section-2`), unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts it. Neither ``Last Entry`` rule is checked where the
                capture cut ``Last Entry``.

        .. versionadded:: 1.13.0

        """
        # NOTE: ``Last Entry`` is the data's first octet, so where the capture cut it the rules on it are not
        # checked, and the cut is the short read's.
        if not field_cut(header, 'data', 1):
            # NOTE: A Segment List past Hdr Ext Len is structural (#3234) whatever Segments Left is;
            # RFC 8754 s4.3.1.1 refuses such a Last Entry only where Segments Left is not 0.
            if (schema.last_entry + 1) * 16 > header.length * 8:
                raise ProtocolError(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                                    f'Last Entry {schema.last_entry} runs past Hdr Ext Len {header.length}')

            # NOTE: Wireshark's ``dissect_routing6_srh`` flags it and reads on, so it is as unset (#3316).
            if header.seg_left > schema.last_entry + 1:
                nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                              f'Segments Left {header.seg_left}, more than {schema.last_entry + 1} segment(s)',
                              mimic=self._mimic(None))

        # NOTE: RFC 9259 s2 assigns the O-flag alone, and RFC 8754 s2 has the rest sent as 0; the dissectors
        # read the octet as a number.
        unassigned = (schema.flags['reserved1'] << 6) | schema.flags['reserved2']
        if unassigned:
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'unassigned Flags {unassigned:#04x} set',
                          mimic=self._mimic('accept'))

        ipv6_route = Data_SRH(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            last_entry=schema.last_entry,
            flags=Data_SRHFlags(
                oam=bool(schema.flags['oam']),
                unassigned=unassigned,
            ),
            tag=schema.tag,
            segments=tuple(schema.segments),
            tlvs=self._read_srh_tlvs(schema, header=header),
        )
        return ipv6_route

    def _read_data_type_crh(self, schema: 'Schema_CRH16 | Schema_CRH32', *,
                            header: 'Schema_IPv6_Route') -> 'Data_CRH':
        """Read IPv6-Route CRH-16 and CRH-32 data.

        Structure of IPv6-Route CRH-16 and CRH-32 data [:rfc:`9631`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  | Routing Type  | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |             SID[0]            |          SID[1]               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          .........
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  | Routing Type  | Segments Left |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           +                             SID[0]                            +
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           +                             SID[1]                            +
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                          .........
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Parsed route data.

        Raises:
            ProtocolError: On a construction, if ``Segments Left`` exceeds the
                SIDs ``Hdr Ext Len`` holds, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine that
                accepts it; on a parse too, under one that refuses it, or that
                refuses one equal to them, as :ref:`mimic-mode-ipv6-route` lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, ``Segments Left``
                exceeds the SIDs ``Hdr Ext Len`` holds, which
                :rfc:`9631#section-5` refuses as a minimum CRH length past
                ``Hdr Ext Len``, unless :data:`~pcapkit.utilities.config.MIMIC`
                names an engine that accepts or refuses it.

        Note:
            Every octet ``Hdr Ext Len`` declares past the fixed fields is read
            as SIDs, padding included, so padding other than ``0``
            (:rfc:`9631#section-3`) is not checked: the header counts no SIDs,
            and :rfc:`9631#section-9` gives a SID of ``0`` a representation, so
            a CRH-16 of 5 SIDs and its 2 octets of padding cannot be told from
            one of 6.

        .. versionadded:: 1.13.0

        """
        # NOTE: RFC 9631 s5.1's minimum length exceeds Hdr Ext Len where Segments Left exceeds the SIDs the
        # data holds; a field the capture cut reads as 0, which exceeds none.
        width = 2 if header.type == Enum_Routing.CRH_16 else 4
        count = ipv6_route_data_length(header.length) // width
        if header.seg_left > count:
            # NOTE: Wireshark's ``dissect_routing6_crh`` flags it, then throws reading SID[Segments Left].
            nonconforming(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                          f'Segments Left {header.seg_left}, more than {count} SID(s)',
                          mimic=self._mimic('refuse'))
        elif header.seg_left == count and config.MIMIC == 'wireshark':
            # NOTE: The RFC decrements Segments Left before it indexes the SIDs, so this one is valid, but
            # Wireshark reads SID[Segments Left] first and throws past the data.
            anomalous(f'{self.alias}: [TypeNo {header.type}] invalid format: '
                      f'Segments Left {header.seg_left} indexes past {count} SID(s)',
                      mimic='refuse')

        ipv6_route = Data_CRH(
            next=header.next,
            length=ipv6_route_header_length(header.length),
            type=header.type,
            seg_left=header.seg_left,
            sids=tuple(schema.sids),
        )
        return ipv6_route

    def _read_srh_tlv_none(self, schema: 'Schema_UnknownTLV', *,
                           tlvs: 'TLVs') -> 'Data_UnknownTLV':  # pylint: disable=unused-argument
        """Read IPv6-Route Segment Routing Header TLVs of no format of their own.

        Structure of IPv6-Route Segment Routing Header TLVs [:rfc:`8754`]:

        .. code-block:: text

            0                   1
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-----------------------
           |     Type      |    Length     | Variable-length data
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-----------------------

        Args:
            schema: parsed TLV schema
            tlvs: extracted TLVs

        Returns:
            Parsed TLV data.

        .. versionadded:: 1.13.0

        """
        tlv = Data_UnknownTLV(
            type=schema.type,
            change=bool(schema.type & 0x80),
            length=schema.len + 2,
            data=schema.data,
        )
        return tlv

    def _read_srh_tlv_pad(self, schema: 'Schema_PadTLV', *, tlvs: 'TLVs') -> 'Data_PadTLV':
        """Read IPv6-Route Segment Routing Header padding TLVs.

        Structure of IPv6-Route Segment Routing Header padding TLVs
        [:rfc:`8754`]:

        * ``Pad1`` TLV:

          .. code-block:: text

              0 1 2 3 4 5 6 7
             +-+-+-+-+-+-+-+-+
             |     Type      |
             +-+-+-+-+-+-+-+-+

        * ``PadN`` TLV:

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |     Type      |    Length     |      Padding (variable)       |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             //                    Padding (variable)                       //
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed TLV schema
            tlvs: extracted TLVs

        Returns:
            Parsed TLV data.

        Raises:
            ProtocolError: On a construction, as the warning below reports, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine, every one
                of which accepts it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a ``PadN`` TLV's
                ``Length`` is above ``5`` or its padding not zero
                (:rfc:`8754#section-2.1.1.2`), or a run of padding TLVs holds a
                ``Pad1`` TLV, as more than one octet of padding
                (:rfc:`8754#section-2.1.1.1`), once for the run, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine.

        .. versionadded:: 1.13.0

        """
        code = schema.type
        if code == Enum_SRHTLV.Pad1_TLV:
            length = 1
        else:
            length = schema.len + 2
            if schema.len > 5:
                nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: Length {schema.len}, more than 5',
                              mimic=self._mimic('accept'))
            if any(schema.padding):
                nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: padding {schema.padding.hex()} '
                              'is not zero', mimic=self._mimic('accept'))

        # NOTE: More than one octet of padding is a PadN's, never a Pad1's, so a run of padding TLVs
        # holding a Pad1 breaks the rule, once: it is warned of at the TLV that first breaks it.
        run = list(itertools.takewhile(lambda tlv: isinstance(tlv, Data_PadTLV),
                                       reversed([tlv for _, tlv in tlvs.items(multi=True)])))
        held = any(tlv.type == Enum_SRHTLV.Pad1_TLV for tlv in run)
        if run and (held or code == Enum_SRHTLV.Pad1_TLV) and not (len(run) > 1 and held):
            nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: Pad1 next to another padding TLV',
                          mimic=self._mimic('accept'))

        tlv = Data_PadTLV(
            type=code,
            change=bool(code & 0x80),
            length=length,
            padding=schema.padding,
        )
        return tlv

    def _read_srh_tlv_hmac(self, schema: 'Schema_HMACTLV', *,
                           tlvs: 'TLVs') -> 'Data_HMACTLV':  # pylint: disable=unused-argument
        """Read IPv6-Route Segment Routing Header HMAC TLVs.

        Structure of IPv6-Route Segment Routing Header HMAC TLVs
        [:rfc:`8754`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |      Type     |     Length    |D|        RESERVED             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                      HMAC Key ID (4 octets)                   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                              //
           |                      HMAC (variable)                         //
           |                                                              //
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed TLV schema
            tlvs: extracted TLVs

        Returns:
            Parsed TLV data.

        Raises:
            ProtocolError: On a construction, as the warning below reports, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine, every one
                of which accepts it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, ``RESERVED`` is not
                zero, or the HMAC a ``Length`` of at least ``6`` gives is not a
                multiple of 8 octets up to 32 (:rfc:`8754#section-2.1.2`), unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine.

        Notes:
            Under an :class:`SRHContext`, ``hmac_status`` is
            :attr:`~SRHAuthStatus.TRUNCATED` if the TLV is cut short,
            :attr:`~SRHAuthStatus.NO_KEY` if no key has its HMAC Key ID, and
            :attr:`~SRHAuthStatus.NO_IP_HEADER` otherwise, until the enclosing
            IPv6 layer verifies the HMAC once parsed, see :meth:`_verify_hmac`.

        .. versionadded:: 1.13.0

        """
        code = schema.type
        reserved = schema.flags['reserved']
        if reserved:
            nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: RESERVED {reserved:#06x}, not zero',
                          mimic=self._mimic('accept'))

        # NOTE: A Length below 6 ends inside the fixed fields, which the TLV list reports.
        size = schema.len - 6
        if size >= 0 and (size % 8 or size > 32):
            nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: HMAC of {size} octet(s), '
                          'not a multiple of 8 up to 32', mimic=self._mimic('accept'))

        tlv = Data_HMACTLV(
            type=code,
            change=bool(code & 0x80),
            length=schema.len + 2,
            dst_disabled=bool(schema.flags['dst_disabled']),
            reserved=reserved,
            key_id=schema.key_id,
            hmac=schema.hmac,
        )

        context = self._get_context(SRHContext)
        if context is not None:
            # NOTE: Provisional, as the HMAC covers the IPv6 Source Address, which the IPv6 layer
            # verifies it over once parsed (#3748).
            if field_cut(schema, 'hmac'):
                status = SRHAuthStatus.TRUNCATED
            elif context.match(tlv.key_id) is None:
                status = SRHAuthStatus.NO_KEY
            else:
                status = SRHAuthStatus.NO_IP_HEADER
            tlv.__update__(hmac_status=status)
        return tlv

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
        # NOTE: A parse reads the eight octets an odd Hdr Ext Len leaves, fewer where the capture cut them, as the
        # header's short read records; another length leaves the Hdr Ext Len unfilled, or reads back as an address.
        record = None if route is None else cut_at(route)
        if len(padding) not in (0, 8) and (record is None or record.field not in Schema_IPv6_Route.__fields__):
            raise ProtocolError(f'{self.alias}: invalid padding: must be empty or 8 octets, not {len(padding)}')

        schema = Schema_SourceRoute(
            reserved=self._make_octets(reserved, size=4, name='reserved octets'),
            ip=ip,
            padding=bytes(padding),
        )

        # NOTE: Octets past the addresses are part of one more, which Hdr Ext Len cuts, so they are the
        # short read a parse of them records (#3439).
        if padding:
            record_cut(schema, 'padding', len(padding))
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

        .. versionchanged:: 1.13.0

           A ``route`` without ``length`` rebuilds its home address whole rather than
           raising :exc:`AttributeError` (:issue:`4078`).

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
        span = (None if route is None or getattr(route, 'length', None) is None
                else route.length - ipv6_route_scapy_tail(octets_to_ext_len(route.length), type))
        if span is not None and span < ipv6_route_header_length(2):
            record_cut(schema, 'ip', max(span - 8, 0))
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
            ProtocolError: If ``ip`` is empty, ``reserved`` does not fit in its
                twenty bits, or ``route`` has no ``length`` and the octets it
                holds do not place ``Addresses[n]``, or, under ``'scapy'``,
                the ``Pad`` octets it holds are fewer than ``Pad`` where
                nothing cut them.

        .. versionchanged:: 1.10.0

           Under :envvar:`PCAPKIT_MIMIC` set to ``'scapy'``, a rebuild of an
           odd ``Hdr Ext Len`` writes the ``Pad`` octets held (:issue:`3405`).

        .. versionchanged:: 1.10.1

           ``type`` is positional-only, so the data model's own ``type`` among the
           fields of a rebuild no longer raises :exc:`TypeError` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           A ``route`` without ``length`` places ``Addresses[n]`` by the octets
           it holds rather than raising :exc:`AttributeError`, and is refused
           where, under ``'scapy'``, it holds fewer ``Pad`` octets than
           ``Pad`` and no cut, as those Scapy handed on would be written as
           zeros (:issue:`4078`).

        """
        if route is not None:
            cmpr_i = route.cmpr_i
            cmpr_e = route.cmpr_e
            pad = route.pad
            reserved = route.reserved
            padding = getattr(route, 'padding', b'')

            # NOTE: ``Addresses[n]`` takes ``CmprE`` and the rest ``CmprI``, with ``n`` from ``Hdr Ext Len``, as a cut
            # holds fewer, else from the octets held (#4078); a cut-short or leftover item stays raw.
            last = (_rpl_last(route, pad, padding) if getattr(route, 'length', None) is None
                    else max(route.length - 8 - pad - (16 - cmpr_e), 0) // (16 - cmpr_i))
            if last is None:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] RPL source route needs its length, as the '
                                    'octets it holds do not place Addresses[n]')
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
        if (route is not None and getattr(route, 'length', None) is not None
                and ipv6_route_scapy_tail(octets_to_ext_len(route.length), type)
                and cut_at(route) is None and len(padding) < pad):
            record_cut(schema, 'padding', len(padding))
        # NOTE: Without its length, the Pad octets Scapy handed on, which no cut cuts back, would be written as
        # zeros the capture never held (#4078).
        elif (route is not None and getattr(route, 'length', None) is None and config.MIMIC == 'scapy'
                and cut_at(self) is None and cut_at(route) is None and len(padding) < pad):
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] RPL source route needs its length, as it holds '
                                f'{len(padding)} of its {pad} Pad octets and Scapy handed the rest on')
        return schema

    @_computes('last_entry')
    @keyword_aliases({'flags': {'oam': 'oam', 'unassigned': 'unassigned'}})
    def _make_data_type_srh(self, type: 'Enum_Routing', route: 'Optional[Data_SRH]' = None, /, *,
                            dst: 'Optional[IPv6Address]' = None,
                            last_entry: 'Optional[int]' = None,
                            oam: 'bool' = False,
                            unassigned: 'int' = 0,
                            tag: 'int' = 0,
                            segments: 'Optional[list[IPv6Address | str | bytes | int]]' = None,
                            tlvs: 'Optional[list[Schema_TLV | tuple[Enum_SRHTLV | int, dict[str, Any]] | bytes] | TLVs]' = None,  # pylint: disable=line-too-long
                            **kwargs: 'Any') -> 'Schema_SRH':
        """Make IPv6-Route Segment Routing Header data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            last_entry: ``Last Entry``, the index of the last segment;
                :obj:`None`, the default, gives that of ``segments``
            oam: O-flag
            unassigned: the flag bits the IANA registry leaves unassigned, as an
                integer over the flags octet
            tag: ``Tag``
            segments: Segment List, ``Segment List[0]`` first
            tlvs: TLVs, as :meth:`_make_srh_tlvs` takes them
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        Raises:
            FieldValueError: If an entry of ``segments`` is a :obj:`bool` (see
                :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`).
            ProtocolError: If ``segments`` is empty, or ``last_entry`` is not
                the index of its last entry; if a value does not fit its field,
                or ``unassigned`` sets the O-flag's bit; or as
                :meth:`_make_srh_tlvs` refuses ``tlvs``.

        Note:
            A rebuild of ``route`` writes the segments it holds, which a capture
            cut short holds fewer of than ``Last Entry`` gives, and the rebuild
            is cut back to the octets captured.

        .. versionadded:: 1.13.0

        """
        if route is not None:
            last_entry = getattr(route, 'last_entry', None)
            oam = route.flags.oam
            unassigned = route.flags.unassigned
            tag = route.tag
            segments_val = list(route.segments)  # type: list[IPv6Address | str | int | bytes]
            tlvs = route.tlvs
        else:
            # NOTE: RFC 8754 s2 counts Last Entry as an index, so a header always carries Segment List[0]; one
            # carrying none is a one-segment SR Policy's reduced SRH, which erratum 7081 forbids with TLVs (#3764).
            if not segments:
                raise ProtocolError(f'{self.alias}: [TypeNo {type}] Segment Routing Header needs at least '
                                    'one segment')
            descr = f'{self.alias}: invalid Segment Routing Header segment'
            segments_val = [cast('IPv6Address', parse_ip_address(addr, descr, version=6)) for addr in segments]
        if last_entry is None:
            last_entry = len(segments_val) - 1

        last_entry = self._make_uint(last_entry, bits=8, name='Last Entry')
        if route is None and last_entry != len(segments_val) - 1:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid Last Entry: {last_entry}, not '
                                f'{len(segments_val) - 1}, the index of the last segment')
        unassigned = self._make_uint(unassigned, bits=8, name='Segment Routing Header unassigned flags')
        if unassigned & 0x20:
            raise ProtocolError(f'{self.alias}: [TypeNo {type}] invalid unassigned flags: {unassigned:#04x} '
                                'sets the O-flag')

        return Schema_SRH(
            last_entry=last_entry,
            flags={
                'reserved1': unassigned >> 6,
                'oam': self._make_uint(oam, bits=1, name='O-flag'),
                'reserved2': unassigned & 0x1F,
            },
            tag=self._make_uint(tag, bits=16, name='Tag'),
            segments=segments_val,
            tlvs=self._make_srh_tlvs([] if tlvs is None else tlvs)[0],
        )

    def _make_data_type_crh(self, type: 'Enum_Routing', route: 'Optional[Data_CRH]' = None, /, *,
                            dst: 'Optional[IPv6Address]' = None,
                            sids: 'Optional[list[int]]' = None,
                            **kwargs: 'Any') -> 'Schema_CRH16 | Schema_CRH32':
        """Make IPv6-Route CRH-16 and CRH-32 data.

        Args:
            type: routing type
            route: route data
            dst: destination IPv6 address
            sids: Segment Identifiers, ``SID[0]`` first, which zero ones pad to
                the 8-octet units of ``Hdr Ext Len`` [:rfc:`9631#section-3`]
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed route data schema.

        Raises:
            ProtocolError: If an entry of ``sids`` does not fit the 16 or 32 bits
                of a SID of ``type``.

        .. versionadded:: 1.13.0

        """
        if route is not None:
            sids = list(route.sids)
        width = 2 if type == Enum_Routing.CRH_16 else 4
        sids_val = [self._make_uint(sid, bits=width * 8, name='SID') for sid in ([] if sids is None else sids)]

        # NOTE: SID 0 is valid (RFC 9631 s9), so the zeros that pad the header read back as SIDs.
        while (4 + len(sids_val) * width) % 8:
            sids_val.append(0)

        if type == Enum_Routing.CRH_16:
            return Schema_CRH16(sids=sids_val)
        return Schema_CRH32(sids=sids_val)

    def _make_srh_tlv_none(self, code: 'Enum_SRHTLV', tlv: 'Optional[Data_UnknownTLV]' = None, *,
                           data: 'bytes' = b'',
                           **kwargs: 'Any') -> 'Schema_UnknownTLV':
        """Make IPv6-Route Segment Routing Header TLVs of no format of their own.

        Args:
            code: TLV type
            tlv: TLV data
            data: TLV data in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed TLV schema.

        Raises:
            ProtocolError: If ``data`` is not :obj:`bytes`, or is too long for
                the one-octet ``Length``.

        .. versionadded:: 1.13.0

        """
        if tlv is not None:
            data = tlv.data
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [TLVNo {code}] invalid data: must be bytes, not {data!r}')

        return Schema_UnknownTLV(
            type=code,
            len=self._make_uint(len(data), bits=8, name='TLV Length'),
            data=bytes(data),
        )

    def _make_srh_tlv_pad(self, code: 'Enum_SRHTLV', tlv: 'Optional[Data_PadTLV]' = None, *,
                          length: 'Optional[int]' = None,
                          padding: 'bytes' = b'',
                          **kwargs: 'Any') -> 'Schema_PadTLV':
        """Make IPv6-Route Segment Routing Header padding TLVs.

        Args:
            code: TLV type
            tlv: TLV data
            length: octets of the whole TLV, as its data model's ``length``
                counts them: ``1`` for a ``Pad1``, and the ``N`` of a ``PadN``
                of ``N`` octets, whose ``Length`` is ``N - 2``
                [:rfc:`8754#section-2.1.1`]; :obj:`None`, the default, sizes a
                ``PadN`` from ``padding``
            padding: the ``PadN`` padding, truncated or zero-filled to the
                ``length - 2`` octets after its type and ``Length``
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed TLV schema.

        Raises:
            ProtocolError: If ``padding`` is not :obj:`bytes`, or ``length`` is
                not a ``Pad1``'s ``1``, or not a ``PadN``'s ``2`` to the ``257``
                its one-octet ``Length`` carries.

        Note:
            A ``Length`` above ``5`` or a non-zero padding is not refused here but
            by :meth:`_read_srh_tlv_pad`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it,
            unless :data:`~pcapkit.utilities.config.MIMIC` accepts it, and a
            rebuild of a parse that read one round-trips.

        .. versionadded:: 1.13.0

        """
        if tlv is not None:
            code = tlv.type
            length = getattr(tlv, 'length', None)
            padding = tlv.padding
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [TLVNo {code}] invalid padding: must be bytes, not {padding!r}')
        if length is None:
            length = 1 if code == Enum_SRHTLV.Pad1_TLV else len(padding) + 2

        if code == Enum_SRHTLV.Pad1_TLV:
            # NOTE: A Pad1 TLV has no Length to carry another (RFC 8754 s2.1.1.1).
            if isinstance(length, bool) or length != 1:
                raise ProtocolError(f'{self.alias}: [TLVNo {code}] invalid length: must be 1 for a Pad1 TLV, '
                                    f'not {length!r}')
            return Schema_PadTLV(type=code, len=0, padding=b'')
        if isinstance(length, bool) or not isinstance(length, int) or not 2 <= length <= 257:
            raise ProtocolError(f'{self.alias}: [TLVNo {code}] invalid length: {length!r}')

        return Schema_PadTLV(
            type=code,
            len=length - 2,
            padding=bytes(padding),
        )

    def _make_srh_tlv_hmac(self, code: 'Enum_SRHTLV', tlv: 'Optional[Data_HMACTLV]' = None, *,
                           dst_disabled: 'bool' = False,
                           reserved: 'int' = 0,
                           key_id: 'int' = 0,
                           hmac: 'bytes' = b'',  # pylint: disable=redefined-outer-name
                           **kwargs: 'Any') -> 'Schema_HMACTLV':
        """Make IPv6-Route Segment Routing Header HMAC TLVs.

        Args:
            code: TLV type
            tlv: TLV data
            dst_disabled: ``D`` flag
            reserved: ``RESERVED`` bits
            key_id: HMAC Key ID
            hmac: HMAC
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed TLV schema.

        Raises:
            ProtocolError: If ``hmac`` is not :obj:`bytes`, or is too long for
                the one-octet ``Length``, or a value does not fit its field.

        Note:
            A non-zero ``reserved``, or an ``hmac`` other than a multiple of 8
            octets up to 32, is not refused here but by
            :meth:`_read_srh_tlv_hmac`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it,
            unless :data:`~pcapkit.utilities.config.MIMIC` accepts it, and a
            rebuild of a parse that read one round-trips.

        .. versionadded:: 1.13.0

        """
        if tlv is not None:
            dst_disabled = tlv.dst_disabled
            reserved = tlv.reserved
            key_id = tlv.key_id
            hmac = tlv.hmac
        if not isinstance(hmac, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [TLVNo {code}] invalid HMAC: must be bytes, not {hmac!r}')

        return Schema_HMACTLV(
            type=code,
            len=self._make_uint(len(hmac) + 6, bits=8, name='TLV Length'),
            flags={
                'dst_disabled': self._make_uint(dst_disabled, bits=1, name='HMAC D flag'),
                'reserved': self._make_uint(reserved, bits=15, name='HMAC RESERVED bits'),
            },
            key_id=self._make_uint(key_id, bits=32, name='HMAC Key ID'),
            hmac=bytes(hmac),
        )

    def _read_srh_tlvs(self, schema: 'Schema_SRH', *, header: 'Schema_IPv6_Route') -> 'TLVs':  # pylint: disable=unused-argument
        """Read IPv6-Route Segment Routing Header TLVs.

        Args:
            schema: parsed routing data schema
            header: parsed IPv6-Route header schema

        Returns:
            Extracted TLVs.

        Raises:
            ProtocolError: If the capture cut a TLV short and its parser refuses
                the zeros it lacks, or its maker does not write the octets
                captured back; or, on a construction, as the warning below
                reports, unless :data:`~pcapkit.utilities.config.MIMIC` names an
                engine, every one of which accepts it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, an HMAC TLV does not
                start a multiple of 8 octets from the start of the header, the
                alignment :rfc:`8754#section-2.1.2` gives it and source nodes
                keep (:rfc:`8754#section-2.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine.

        Note:
            A TLV whose ``Length`` disagrees with its fields, which the TLV list
            warns of, is read from its fields, and its data keeps the octets
            that ``Length`` declares for the rebuild to write, through
            :func:`~pcapkit.corekit.schema.declared_length.keep_declared`.

        .. versionadded:: 1.13.0

        """
        tlvs = OrderedMultiDict()  # type: TLVs
        # NOTE: The TLVs start after the 8 fixed octets and the 16-octet segments, so a TLV's offset among
        # them is aligned as its offset from the start of the header is; each ends where its Length says.
        offset = 0
        for tlv in schema.tlvs:
            code = tlv.type
            name = self._lookup_registry(self.__srh_tlv__, code)
            if isinstance(name, str):
                meth = cast('TLVParser', getattr(self, f'_read_srh_tlv_{name}', self._read_srh_tlv_none))
                maker = cast('TLVConstructor', getattr(self, f'_make_srh_tlv_{name}', self._make_srh_tlv_none))
            else:
                meth, maker = name

            # NOTE: RFC 8754 s2.1.2 aligns an HMAC TLV 8n, as source nodes build it (s2.1); no engine checks it.
            if code == Enum_SRHTLV.HMAC_TLV and offset % 8:
                nonconforming(f'{self.alias}: [TLVNo {code}] invalid format: offset '
                              f'{8 + (schema.last_entry + 1) * 16 + offset} from the start of the header, '
                              'not a multiple of 8', mimic=self._mimic('accept'))

            # NOTE: A capture-cut TLV reads its missing octets as zeros; it stands if its parser takes them
            # and its maker writes the captured ones back, as a HOPOPT option does (#2694).
            declared = declared_octets(tlv, srh_tlv_length)
            if cut_at(tlv) is not None and declared is None:
                try:
                    with CaughtByCaller(BaseError):
                        data = meth(tlv, tlvs=tlvs)
                        made = maker(code, data).pack()[:len(tlv)]
                except BaseError as error:
                    raise ProtocolError(f'{self.alias}: [TLVNo {code}] TLV cut short: {error}') from error
                if made != bytes(tlv):
                    raise ProtocolError(f'{self.alias}: [TLVNo {code}] TLV cut short does not rebuild as captured')
            else:
                data = meth(tlv, tlvs=tlvs)
            tlvs.add(code, keep_declared(data, declared))
            offset += srh_tlv_length(tlv)
        return tlvs

    def _make_srh_tlvs(self, tlvs: 'list[Schema_TLV | tuple[Enum_SRHTLV | int, dict[str, Any]] | bytes] | TLVs') -> 'tuple[list[Schema_TLV | bytes], int]':  # pylint: disable=line-too-long
        """Make IPv6-Route Segment Routing Header TLVs.

        Args:
            tlvs: TLVs

        Returns:
            Tuple of TLVs and total length of TLVs.

        Raises:
            ProtocolError: If the type of a TLV, given in a ``(type, kwargs)``
                pair or as the key of a container, is a name, a :obj:`bool` or a
                code its field cannot carry, or if a TLV given as raw octets is
                empty; or, on a construction, if a TLV's ``__declared__`` octets
                read as other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            UnexpectedKeyword: If a keyword given for a TLV is none its builder
                declares.

        Note:
            TLVs given as a :obj:`list` are fresh input: padding TLVs in it are
            dropped, and padding is inserted after each TLV to align the next
            to 8 octets, as an HMAC TLV is [:rfc:`8754#section-2.1.2`]. TLVs
            given as a mapping, such as the
            :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo` of parsed data,
            are emitted in order with their own padding TLVs kept, and padding
            is added only at the end if the header is not aligned. An item of
            the mapping that is no data model, as a plain :obj:`dict`, builds as
            the same fields given as a pair (:issue:`4196`).

        .. versionadded:: 1.13.0

        """
        total_length = 0
        tlvs_list = []  # type: list[Schema_TLV | bytes]
        if isinstance(tlvs, list):
            for item in tlvs:
                if isinstance(item, bytes):
                    if not item:
                        raise ProtocolError(f'{self.alias}: invalid TLV: {item!r} holds no type octet')
                    code = Enum_SRHTLV.get(item[0])
                    if code in (Enum_SRHTLV.Pad1_TLV, Enum_SRHTLV.PadN_TLV):  # ignore padding TLVs by default
                        continue

                    tlv = item  # type: bytes | Schema_TLV
                    tlv_len = len(item)
                elif isinstance(item, Schema):
                    code = item.type
                    if code in (Enum_SRHTLV.Pad1_TLV, Enum_SRHTLV.PadN_TLV):  # ignore padding TLVs by default
                        continue

                    tlv = item
                    tlv_len = len(item.pack())
                else:
                    kind, args = cast('tuple[Enum_SRHTLV | int, dict[str, Any]]', item)
                    code = self._make_index(kind, Enum_SRHTLV, bits=8, name='TLV type')

                    name = self._lookup_registry(self.__srh_tlv__, code)
                    if isinstance(name, str):
                        meth = cast('TLVConstructor', getattr(self, f'_make_srh_tlv_{name}', self._make_srh_tlv_none))
                    else:
                        meth = name[1]

                    self._check_builder(meth, args, name=f'[TLVNo {code}]')
                    # NOTE: Checked before it is skipped, so that it refuses a misspelt keyword too (#3572).
                    if code in (Enum_SRHTLV.Pad1_TLV, Enum_SRHTLV.PadN_TLV):  # ignore padding TLVs by default
                        continue

                    tlv = meth(code, **args)
                    tlv_len = len(tlv.pack())

                tlvs_list.append(tlv)
                total_length += tlv_len

                # NOTE: The area starts on the header's 8-octet units, so aligning it aligns the TLV after.
                pad_tlvs, pad_len = self._make_srh_pad_tlvs(total_length)
                tlvs_list.extend(pad_tlvs)
                total_length += pad_len
            return tlvs_list, total_length

        # NOTE: Parsed TLVs are emitted as they are, padding in place, so a parsed header rebuilds byte for
        # byte; only one short of alignment gets trailing padding.
        for key, value in tlvs.items(multi=True):
            code = self._make_index(key, Enum_SRHTLV, bits=8, name='TLV type')
            name = self._lookup_registry(self.__srh_tlv__, code)
            if isinstance(name, str):
                meth = cast('TLVConstructor', getattr(self, f'_make_srh_tlv_{name}', self._make_srh_tlv_none))
            else:
                meth = name[1]

            self._check_builder(meth, value, name=f'[TLVNo {code}]', whole=True)
            # NOTE: A generic mapping builds by its fields as keywords, as the list form's pair does (#4196).
            fields = value if isinstance(value, collections.abc.Mapping) and not isinstance(value, Data) else None
            value = self._fill_item(meth, value)
            # NOTE: One whose Length disagreed with its fields is the octets that Length declared, which a
            # construction reads again, its HMAC's verification outcome aside (#3519, #3748).
            declared = check_declared(value, f'{self.alias}: [TLVNo {code}]', self._reread_srh_tlv,
                                      lambda read, meth=meth, code=code: meth(code, read).pack(),
                                      outside=('hmac_status',))
            if declared is not None:
                tlvs_list.append(declared)
                total_length += len(declared)
                continue

            tlv = meth(code, value) if fields is None else meth(code, **fields)
            tlvs_list.append(tlv)
            total_length += len(tlv.pack())

        pad_tlvs, pad_len = self._make_srh_pad_tlvs(total_length)
        tlvs_list.extend(pad_tlvs)
        total_length += pad_len
        return tlvs_list, total_length

    def _make_srh_pad_tlvs(self, offset: 'int') -> 'tuple[list[Schema_PadTLV], int]':
        """Make the padding TLVs needed to align a Segment Routing Header to 8 octets.

        Args:
            offset: Octets of TLVs emitted so far.

        Returns:
            Tuple of the padding TLV schemas and the octets they occupy.

        Note:
            One octet is padded with a ``Pad1`` TLV, and more with one ``PadN``
            TLV, as a ``Pad1`` TLV is not used for more than one octet of
            padding [:rfc:`8754#section-2.1.1.1`].

        .. versionadded:: 1.13.0

        """
        pad_len = pad_length(offset, 8)
        if not pad_len:
            return [], 0
        if pad_len == 1:
            return [self._make_srh_tlv_pad(Enum_SRHTLV.Pad1_TLV)], pad_len  # type: ignore[arg-type]
        return [self._make_srh_tlv_pad(Enum_SRHTLV.PadN_TLV, length=pad_len)], pad_len  # type: ignore[arg-type]

    def _reread_srh_tlv(self, octets: 'bytes') -> 'Optional[Data_TLV]':
        """Read the octets of one TLV as a Segment Routing Header holding them alone reads them.

        Args:
            octets: Octets of the TLV.

        Returns:
            The first TLV they read as, or :data:`None` where they read as none.

        .. versionadded:: 1.13.0

        """
        # NOTE: Written out, as a fresh TLV list drops a padding TLV; the header holds one segment, and
        # its next header is No Next Header.
        area = octets + b''.join(pad.pack() for pad in self._make_srh_pad_tlvs(len(octets))[0])
        fixed = bytes([59, (16 + len(area)) // 8, Enum_Routing.Segment_Routing_Header, 0, 0, 0, 0, 0])
        header = type(self)(fixed + bytes(16) + area, extension=True)
        return next((tlv for _, tlv in cast('Data_SRH', header.info).tlvs.items(multi=True)), None)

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
            :file:`dpkt/ip6.py`, and ``IPv6ExtHdrRouting`` and
            ``IPv6ExtHdrSegmentRouting`` in :file:`scapy/layers/inet6.py`,
            check none of these rules;
            :obj:`None` unset. Scapy's refusal of an odd ``Hdr Ext Len`` the
            capture cut is :meth:`read`'s.

        """
        if config.MIMIC == 'wireshark':
            return wireshark
        if config.MIMIC in ('dpkt', 'scapy'):
            return 'accept'
        return None

    def _verify_hmac(self, ip: 'IPv6') -> 'None':
        """Verify the HMAC TLVs of a Segment Routing Header over the IPv6 layer ``ip`` that carries it.

        ``ip`` calls this once parsed, for each Routing header it carries. Each
        HMAC TLV :meth:`_read_srh_tlv_hmac` left
        :attr:`~SRHAuthStatus.NO_IP_HEADER` is checked as
        :rfc:`8754#section-2.1.2.1` has it, the Destination Address first, and
        its outcome replaces that one. Without an :class:`SRHContext`, nothing
        is verified.

        Args:
            ip: IPv6 layer carrying this header.

        Warns:
            ProtocolWarning: If an outcome is :attr:`~SRHAuthStatus.DST_MISMATCH`
                or :attr:`~SRHAuthStatus.AUTH_FAILED`.

        .. versionadded:: 1.13.0

        """
        context = self._get_context(SRHContext)
        route = self._info
        if context is None or not isinstance(route, Data_SRH):
            return
        dst, seg_left, last_entry = ip.info.dst, route.seg_left, route.last_entry
        # NOTE: The text is the Source Address, Last Entry, Flags, the TLV's 16 bits after Length, its Key ID
        # and every Segment List address, as the verifying node receives them (RFC 8754 s2.1.2.1).
        flags = route.flags.unassigned | route.flags.oam << 5
        head = ip.info.src.packed + bytes([last_entry, flags])
        segments = b''.join(segment.packed for segment in route.segments)
        for code, tlv in route.tlvs.items(multi=True):
            if not isinstance(tlv, Data_HMACTLV) or tlv.get('hmac_status') is not SRHAuthStatus.NO_IP_HEADER:
                continue
            if seg_left > last_entry and not tlv.dst_disabled:
                status, reason = SRHAuthStatus.DST_MISMATCH, (f'Segments Left {seg_left} is past Last Entry '
                                                              f'{last_entry}, with the D flag clear')
            elif seg_left <= last_entry and route.segments[seg_left] != dst:
                status, reason = SRHAuthStatus.DST_MISMATCH, (f'Destination Address {dst} is not Segment '
                                                              f'List[{seg_left}], {route.segments[seg_left]}')
            else:
                text = head + ((tlv.dst_disabled << 15) | tlv.reserved).to_bytes(2, 'big') \
                    + tlv.key_id.to_bytes(4, 'big') + segments
                digest, size = cast('SRHKey', context.match(tlv.key_id)).compute_hmac(text), len(tlv.hmac)
                # NOTE: A digest under 32 octets is zero-filled to a multiple of 8 (RFC 8754 s2.1.2.1), and
                # the field is at most 32 octets (s2.1.2), so no other length verifies.
                if size < len(digest) or size % 8 or size > 32:
                    status, reason = SRHAuthStatus.AUTH_FAILED, (f'HMAC of {size} octet(s) cannot be the '
                                                                 f'{len(digest)}-octet digest of Key ID '
                                                                 f'{tlv.key_id:#010x}, zero-filled to a '
                                                                 'multiple of 8 up to 32')
                elif not hmac.compare_digest(tlv.hmac, digest + bytes(size - len(digest))):
                    status, reason = SRHAuthStatus.AUTH_FAILED, f'HMAC does not verify for Key ID {tlv.key_id:#010x}'
                else:
                    status, reason = SRHAuthStatus.VERIFIED, None
            if reason is not None:
                warn(f'{self.alias}: [TLVNo {code}] {reason}', ProtocolWarning)
            tlv.__update__(hmac_status=status)
