# -*- coding: utf-8 -*-
"""IPv4 - Internet Protocol version 4
========================================

.. module:: pcapkit.protocols.internet.ipv4.protocol

:mod:`pcapkit.protocols.internet.ipv4.protocol` contains
:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` only,
which implements the extractor for Internet Protocol
version 4 (IPv4) [*]_, whose structure is described
as below:

======= ========= ======================= ============================================
Octets      Bits        Name                    Description
======= ========= ======================= ============================================
  0           0   ``ipv4.version``        Version (``4``)
  0           4   ``ipv4.hdr_len``        Internet Header Length (IHL)
  1           8   ``ipv4.tos.pre``        Precedence
  1          11   ``ipv4.tos.del``        Delay
  1          12   ``ipv4.tos.thr``        Throughput
  1          13   ``ipv4.tos.rel``        Reliability
  1          14   ``ipv4.tos.ecn``        Explicit Congestion Notification (ECN)
  2          16   ``ipv4.len``            Total Length
  4          32   ``ipv4.id``             Identification
  6          48   ``ipv4.flags.reserved`` Reserved Bit (must be ``0``)
  6          49   ``ipv4.flags.df``       Don't Fragment (DF)
  6          50   ``ipv4.flags.mf``       More Fragments (MF)
  6          51   ``ipv4.offset``         Fragment Offset
  8          64   ``ipv4.ttl``            Time To Live (TTL)
  9          72   ``ipv4.protocol``       Protocol (Transport Layer)
  10         80   ``ipv4.checksum``       Header Checksum
  12         96   ``ipv4.src``            Source IP Address
  16        128   ``ipv4.dst``            Destination IP Address
  20        160   ``ipv4.options``        IP Options (if IHL > ``5``)
======= ========= ======================= ============================================

.. [*] https://en.wikipedia.org/wiki/IPv4

"""
import collections
import collections.abc
import datetime
import ipaddress
import math
from typing import TYPE_CHECKING, cast

from pcapkit.const.ipv4.classification_level import ClassificationLevel as Enum_ClassificationLevel
from pcapkit.const.ipv4.option_class import OptionClass as Enum_OptionClass
from pcapkit.const.ipv4.option_number import OptionNumber as Enum_OptionNumber
from pcapkit.const.ipv4.protection_authority import ProtectionAuthority as Enum_ProtectionAuthority
from pcapkit.const.ipv4.qs_function import QSFunction as Enum_QSFunction
from pcapkit.const.ipv4.router_alert import RouterAlert as Enum_RouterAlert
from pcapkit.const.ipv4.tos_del import ToSDelay as Enum_ToSDelay
from pcapkit.const.ipv4.tos_ecn import ToSECN as Enum_ToSECN
from pcapkit.const.ipv4.tos_pre import ToSPrecedence as Enum_ToSPrecedence
from pcapkit.const.ipv4.tos_rel import ToSReliability as Enum_ToSReliability
from pcapkit.const.ipv4.tos_thr import ToSThroughput as Enum_ToSThroughput
from pcapkit.const.ipv4.ts_flag import TSFlag as Enum_TSFlag
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.spec import (Checksum, Context, Cover, Offload, compute_declared,
                                           verify_declared)
from pcapkit.corekit.const.ip_header import IPV4_HEADER_LEN
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import (check_declared, declared_octets, keep_declared,
                                                    replay_declared)
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.corekit.schema.short_read import (carry_framing, cut_at, cut_on_its_own,
                                               fill_short_options, framing_length)
from pcapkit.protocols.data import Data
from pcapkit.protocols.internet.ip.protocol import IP
from pcapkit.protocols.internet.ipv4.data import EOOLOption as Data_EOOLOption
from pcapkit.protocols.internet.ipv4.data import ESECOption as Data_ESECOption
from pcapkit.protocols.internet.ipv4.data import Flags as Data_Flags
from pcapkit.protocols.internet.ipv4.data import IPv4 as Data_IPv4
from pcapkit.protocols.internet.ipv4.data import LSROption as Data_LSROption
from pcapkit.protocols.internet.ipv4.data import MTUPOption as Data_MTUPOption
from pcapkit.protocols.internet.ipv4.data import MTUROption as Data_MTUROption
from pcapkit.protocols.internet.ipv4.data import NOPOption as Data_NOPOption
from pcapkit.protocols.internet.ipv4.data import Option as Data_Option
from pcapkit.protocols.internet.ipv4.data import OptionType as Data_OptionType
from pcapkit.protocols.internet.ipv4.data import QSOption as Data_QSOption
from pcapkit.protocols.internet.ipv4.data import \
    QuickStartReportOption as Data_QuickStartReportOption
from pcapkit.protocols.internet.ipv4.data import \
    QuickStartRequestOption as Data_QuickStartRequestOption
from pcapkit.protocols.internet.ipv4.data import RROption as Data_RROption
from pcapkit.protocols.internet.ipv4.data import RTRALTOption as Data_RTRALTOption
from pcapkit.protocols.internet.ipv4.data import SECOption as Data_SECOption
from pcapkit.protocols.internet.ipv4.data import SIDOption as Data_SIDOption
from pcapkit.protocols.internet.ipv4.data import SSROption as Data_SSROption
from pcapkit.protocols.internet.ipv4.data import ToSField as Data_ToSField
from pcapkit.protocols.internet.ipv4.data import TROption as Data_TROption
from pcapkit.protocols.internet.ipv4.data import TSOption as Data_TSOption
from pcapkit.protocols.internet.ipv4.data import UnassignedOption as Data_UnassignedOption
from pcapkit.protocols.internet.ipv4.mimic import MIMIC_RULES, _scapy_ah_options
from pcapkit.protocols.internet.ipv4.schema import EOOLOption as Schema_EOOLOption
from pcapkit.protocols.internet.ipv4.schema import ESECOption as Schema_ESECOption
from pcapkit.protocols.internet.ipv4.schema import IPv4 as Schema_IPv4
from pcapkit.protocols.internet.ipv4.schema import LSROption as Schema_LSROption
from pcapkit.protocols.internet.ipv4.schema import MTUPOption as Schema_MTUPOption
from pcapkit.protocols.internet.ipv4.schema import MTUROption as Schema_MTUROption
from pcapkit.protocols.internet.ipv4.schema import NOPOption as Schema_NOPOption
from pcapkit.protocols.internet.ipv4.schema import QSOption as Schema_QSOption
from pcapkit.protocols.internet.ipv4.schema import \
    QuickStartReportOption as Schema_QuickStartReportOption
from pcapkit.protocols.internet.ipv4.schema import \
    QuickStartRequestOption as Schema_QuickStartRequestOption
from pcapkit.protocols.internet.ipv4.schema import RROption as Schema_RROption
from pcapkit.protocols.internet.ipv4.schema import RTRALTOption as Schema_RTRALTOption
from pcapkit.protocols.internet.ipv4.schema import SECOption as Schema_SECOption
from pcapkit.protocols.internet.ipv4.schema import SIDOption as Schema_SIDOption
from pcapkit.protocols.internet.ipv4.schema import SSROption as Schema_SSROption
from pcapkit.protocols.internet.ipv4.schema import TROption as Schema_TROption
from pcapkit.protocols.internet.ipv4.schema import TSOption as Schema_TSOption
from pcapkit.protocols.internet.ipv4.schema import UnassignedOption as Schema_UnassignedOption
from pcapkit.protocols.internet.ipv4.schema import option_length, takes_rest
from pcapkit.protocols.protocol import _layout
from pcapkit.protocols.schema import Schema
from pcapkit.utilities import config
from pcapkit.utilities.conformance import Verdict, anomalous, engine_verdict, nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.functools import keyword_aliases
from pcapkit.utilities.warnings import ProtocolWarning, RegistryWarning, warn

if TYPE_CHECKING:
    from datetime import timedelta
    from ipaddress import IPv4Address
    from typing import (IO, Any, Callable, DefaultDict, Iterable, Literal, Mapping, Optional, Type,
                        overload)

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.protocols.internet.ah.protocol import AH
    from pcapkit.protocols.internet.ipv4.schema import Option as Schema_Option
    from pcapkit.protocols.protocol import Layer, ProtocolBase, ProtocolName

    Option = OrderedMultiDict[Enum_OptionNumber, Data_Option]
    OptionParser = Callable[[Schema_Option, NamedArg(Option, 'options')], Data_Option]
    OptionConstructor = Callable[[Enum_OptionNumber, DefaultArg(Optional[Data_Option]),
                                  KwArg(Any)], Schema_Option]

__all__ = ['IPv4']

#: What computes the upper layer's pending checksum in :meth:`IPv4.make`, and what
#: verifies it in :meth:`IPv4.__post_init__`, resolved there rather than
#: imported, so their first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_COMPUTE_UPPER: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.misc.checksum.ip_pseudo.protocol', 'compute_upper')
_VERIFY_UPPER: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.misc.checksum.ip_pseudo.protocol', 'verify_upper')


def _route_slots(length: 'int') -> 'int':
    """Count the address slots of a route option by its length.

    Args:
        length: Option length of an ``RR``, ``LSR`` or ``SSR`` option, as its data
            model holds it.

    Returns:
        The ``counts`` its builder takes: the option is three octets and four per
        slot [:rfc:`791#section-3.1`].

    """
    return (length - 3) // 4


def _read_cover(layer: 'IPv4', octets: 'bytes', schema: 'Schema_IPv4',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':
    """Give the octets a parse verifies the header checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Header schema, holding the checksum.
        context: What :meth:`IPv4.read` hands on, its header length.

    Returns:
        The header alone to that length, options and padding included
        (:rfc:`791#section-3.1`), which reads as
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
        where fewer octets were captured (:issue:`4177`).

    """
    return Cover(octets, {'length': context.length})


def _make_cover(layer: 'IPv4', octets: 'bytes', schema: 'Schema_IPv4',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':
    """Give the octets a construction computes the header checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the packet built.
        schema: Header schema, holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The header alone, to its IHL, options and padding included
        (:rfc:`791#section-3.1`).

    """
    return Cover(octets[:schema.vihl['ihl'] * 4])


class _TimestampLength(int):
    """Option length of a ``TS`` option, as its data model holds it, given for ``counts``.

    Its builder takes it as an alias of ``counts``, which counts four octets a slot,
    or eight for an address and its timestamp [:rfc:`791#section-3.1`], so the builder
    turns it into the slot count once it knows which ``timestamp`` holds.

    """


class IPv4(IP[Data_IPv4, Schema_IPv4],
           schema=Schema_IPv4, data=Data_IPv4):
    """This class implements Internet Protocol version 4.

    This class parses the following IPv4 options, which are registered in the
    :attr:`self.__option__ <pcapkit.protocols.internet.ipv4.protocol.IPv4.__option__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Option Code
         - Option Parser
         - Option Constructor
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.EOOL`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_eool`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_eool`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.NOP`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_nop`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_nop`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.SEC`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_sec`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_sec`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.LSR`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_lsr`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_lsr`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.TS`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_ts`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_ts`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.E_SEC`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_e_sec`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_e_sec`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.RR`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rr`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_rr`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.SID`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_sid`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_sid`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.SSR`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_ssr`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_ssr`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.MTUP`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_mtup`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_mtup`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.MTUR`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_mtur`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_mtur`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.TR`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_tr`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_tr`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.RTRALT`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_rtralt`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_rtralt`
       * - :attr:`~pcapkit.const.ipv4.option_number.OptionNumber.QS`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._read_opt_qs`
         - :meth:`~pcapkit.protocols.internet.ipv4.protocol.IPv4._make_opt_qs`

    .. versionchanged:: 1.5.0

       * Options dispatch through :attr:`__option__` rather than by method
         name (:issue:`429`).
       * A rebuild keeps the fragment offset in 8-octet units, and a header
         without options rebuilds (:issue:`494`).
       * A rebuild from
         :meth:`~pcapkit.protocols.internet.internet.Internet.from_data`
         keeps the Total Length a truncated capture declares (:issue:`1155`),
         and the octets past it as
         :attr:`~pcapkit.protocols.internet.ipv4.schema.IPv4.trailer`
         (:issue:`1209`).
       * A header length declared past the data raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError` on read
         (:issue:`1404`).
       * A rebuild reproduces the option area, the route and timestamp slots,
         the SEC and TS fields and the reserved bits byte for byte
         (:issue:`1316` to :issue:`1322`, :issue:`1326`, :issue:`1349`,
         :issue:`1391` to :issue:`1393`).
       * The TS option's maker takes an address as a string as well
         (:issue:`1402`).

    .. versionchanged:: 1.6.0

       * The header checksum is computed when :meth:`make` is given none, and
         verified on read under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
         (:issue:`2472`).
       * A Quick-Start rate the four-bit rate code cannot carry, or a TTL,
         nonce or reserved value outside its field, raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than a bare
         :exc:`ValueError`, an :exc:`OverflowError` or a
         :exc:`~pcapkit.utilities.exceptions.FieldValueError`, or a different
         value written in its place (:issue:`2617`).
       * :meth:`make` and the SID, MTU, Traceroute, timestamp, security,
         E-SEC, router alert, Quick-Start and route option makers, given a
         value a fixed-width field cannot carry -- negative, too wide, or a
         :obj:`bool` for a field wider than one bit -- raise
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
         writing a different value or raising another exception; so do the
         route and timestamp makers for a slot count that is a :obj:`bool`,
         and :meth:`make` for options too long for the IHL (:issue:`2614`).
       * Each enumeration field of :meth:`make` and of the security, router
         alert and Quick-Start option makers, and the type of each option
         given to :meth:`make`, takes a member or an :class:`int` code,
         resolved with the enumeration's ``get``; a name, a :obj:`bool` for a
         field wider than one bit, or a code the field cannot carry raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
         resolving against an enumeration inferred from the caller's frame,
         writing a different value or raising a bare
         :exc:`~pcapkit.utilities.exceptions.FieldValueError`
         (:issue:`2594`).
       * The timestamp option's maker raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError` for a slot count
         the option has no room for, rather than cutting it to nine or four,
         and :meth:`make` for a checksum that is not two octets, rather than
         padding or cutting it (:issue:`2676`).
       * An option given to :meth:`make` as empty raw octets, which hold no
         type octet, raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`
         rather than an :exc:`IndexError` (:issue:`2723`).

    .. versionremoved:: 1.6.0

       The ``<field>_default``, ``<field>_namespace`` and
       ``<field>_reversed`` arguments that went with each enumeration field
       of :meth:`make` (``tos_pre``, ``tos_del``, ``tos_thr``, ``tos_rel``,
       ``tos_ecn`` and ``protocol``) and of the security, router alert and
       Quick-Start option makers (``level``, ``alert`` and ``func``); resolve
       a name with :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index`
       first (:issue:`2594`).

    .. versionchanged:: 1.10.0

       * A Record Route, Loose or Strict Source Route pointer below 4, or a
         Timestamp pointer below 5 (:rfc:`791#section-3.1`), is warned of on a
         parse, rather than refused, and refused on a construction alone; under
         :data:`~pcapkit.utilities.config.MIMIC`, neither (:issue:`3267`), but
         for a route pointer under ``'wireshark'``, which flags it
         (:issue:`3316`).
       * A route pointer that misses an address boundary, or a Timestamp
         pointer that misses an entry boundary, which :rfc:`791#section-3.1` is
         silent on, is warned of on a parse, a rebuild and a construction;
         under :data:`~pcapkit.utilities.config.MIMIC`, only a route pointer,
         and under ``'wireshark'`` alone (:issue:`3280`).
       * A Total Length below the header length, which :rfc:`791#section-3.1`
         is silent on, is warned of on a parse, a rebuild and a construction:
         one of 0 unless :data:`~pcapkit.utilities.config.MIMIC` is set, and
         another unless it is ``'dpkt'`` or ``'scapy'``. Under ``'scapy'`` the
         rest of the data after such another is the payload, as after 0, rather
         than the trailer (:issue:`3361`).
       * Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, a Total Length longer than
         the octets on the wire warns on a parse and a rebuild, and a
         construction refuses it, where both were silent; inside another IP
         layer, those octets are no more than that layer had (:issue:`3537`),
         and behind one of Total Length 0, all it had (:issue:`3541`).

    .. versionchanged:: 1.13.0

       A parse's ``layer`` and ``protocol`` are typed as for :meth:`Protocol.__init__
       <pcapkit.protocols.protocol.Protocol.__init__>` (:issue:`4456`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the header declares, over itself alone (:rfc:`791#section-3.1`). A
    #: zero one is what header checksum offload leaves on the sending host.
    __checksum__ = Checksum(field='chksum', offload=(Offload.ZERO,), read=_read_cover, make=_make_cover)

    #: Option code to method mapping, see :meth:`_read_ipv4_options` and/or
    #: :meth:`_make_ipv4_options`. A :obj:`str` value names the methods
    #: ``_read_opt_${name}`` and ``_make_opt_${name}``, falling back to
    #: ``_read_opt_unassigned`` / ``_make_opt_unassigned`` when they do not
    #: exist; any other value is a ``(parser, constructor)`` pair of callables.
    __option__ = collections.defaultdict(
        lambda: 'unassigned',
        {
            Enum_OptionNumber.EOOL:   'eool',    # [RFC 791] 0
            Enum_OptionNumber.NOP:    'nop',     # [RFC 791] 1
            Enum_OptionNumber.RR:     'rr',      # [RFC 791] 7
            Enum_OptionNumber.MTUP:   'mtup',    # [RFC 1063][RFC 1191] 11
            Enum_OptionNumber.MTUR:   'mtur',    # [RFC 1063][RFC 1191] 12
            Enum_OptionNumber.QS:     'qs',      # [RFC 4782] 25
            Enum_OptionNumber.TS:     'ts',      # [RFC 791] 68
            Enum_OptionNumber.TR:     'tr',      # [RFC 1393][RFC 6814] 82
            Enum_OptionNumber.SEC:    'sec',     # [RFC 1108] 130
            Enum_OptionNumber.LSR:    'lsr',     # [RFC 791] 131
            Enum_OptionNumber.E_SEC:  'e_sec',   # [RFC 1108] 133
            Enum_OptionNumber.SID:    'sid',     # [RFC 791][RFC 6814] 136
            Enum_OptionNumber.SSR:    'ssr',     # [RFC 791] 137
            Enum_OptionNumber.RTRALT: 'rtralt',  # [RFC 2113] 148
        },
    )  # type: DefaultDict[Enum_OptionNumber | int, str | tuple[OptionParser, OptionConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Internet Protocol version 4"]':
        """Name of corresponding protocol."""
        return 'Internet Protocol version 4'

    @property
    def length(self) -> 'int':
        """Header length of corresponding protocol."""
        return self._info.hdr_len

    @property
    def protocol(self) -> 'Enum_TransType':
        """Name of next layer protocol."""
        return self._info.protocol

    # source IP address
    @property
    def src(self) -> 'IPv4Address':
        """Source IP address."""
        return self._info.src

    # destination IP address
    @property
    def dst(self) -> 'IPv4Address':
        """Destination IP address."""
        return self._info.dst

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *,  # pylint: disable=unused-argument,arguments-differ
             __packet__: 'Optional[dict[str, Any]]' = None, **kwargs: 'Any') -> 'Data_IPv4':
        """Read Internet Protocol version 4 (IPv4).

        Structure of IPv4 header [:rfc:`791`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |Version|  IHL  |Type of Service|          Total Length         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |         Identification        |Flags|      Fragment Offset    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Time to Live |    Protocol   |         Header Checksum       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Source Address                          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    Destination Address                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                    Options                    |    Padding    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            __packet__: Optional packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the version is not 4, if ``ihl`` declares
                more header than the data holds, or if an option is malformed;
                or, on a construction under
                :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, if the
                Total Length is longer than the packet. Parsed on its own, a
                version the cut left as zero and the end of the data inside the
                header are the short read's, whose rebuild cuts back to it
                (:issue:`2880`), inside an option too (:issue:`3830`). Or, on a
                construction, if Protocol 0 puts a Hop-by-Hop Options header
                behind it, which :rfc:`8200#section-4.1` allows only right after
                an IPv6 header (:issue:`3975`).

        Warns:
            ProtocolWarning: If the Total Length is below the header length, which
                :rfc:`791#section-3.1` is silent on, through
                :func:`~pcapkit.utilities.conformance.anomalous`: a Total Length of
                0, read as TCP segmentation offload leaves it, the rest of the data
                its payload, unless :data:`~pcapkit.utilities.config.MIMIC` is set;
                another unless it is ``'dpkt'`` or ``'scapy'``, the rest of the data
                then its trailer. Under ``'scapy'`` the rest of the data after such
                another is its payload, as after 0 (:issue:`3361`). Or if, on a
                parse or a rebuild under ``'wireshark'``, the Total Length is
                longer than the octets on the wire, those a capture cut off the
                frame counted, as its lengths give them or a rebuild's parse
                counted them (:issue:`4124`), or those an enclosing IP
                layer declares, no more than it had on the wire (:issue:`3537`), or
                all it had behind a Total Length of 0 (:issue:`3541`); see
                :func:`~pcapkit.corekit.schema.short_read.framing_length`. A
                packet parsed on its own is not checked, its data's end being a
                cut, nor its rebuild, but one parsed first in its frame is, as
                its parse was (:issue:`4133`). Or if, on a parse or a rebuild,
                Protocol 0 puts a Hop-by-Hop
                Options header behind it, read on (:issue:`3975`).

        .. versionchanged:: 1.12.1

           Parsed on its own, a header the data ends inside an option of reads
           short and rebuilds as captured, rather than being refused
           (:issue:`3830`).

        .. versionchanged:: 1.13.0

           A Hop-by-Hop Options header behind it warns, and is refused on
           construction (:issue:`3975`).

           Rebuilt from a frame the capture cut short, it counts the octets cut
           off on the wire as its parse did, so it warns of no Total Length its
           parse read within them (:issue:`4124`). Parsed first in its frame, it
           is rebuilt on its own warning of a Total Length past the wire as its
           parse did (:issue:`4133`).

           A header cut short of its IHL reads its checksum as
           :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`,
           with no warning, rather than as wrong or not computed
           (:issue:`4177`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: On its own, a version and IHL the cut left as zero are its short read's (#2880).
        if schema.vihl['version'] != 4 and not cut_on_its_own(schema, 'vihl'):
            raise ProtocolError(f"[IPv4] invalid version: {schema.vihl['version']}")

        ipv4 = Data_IPv4(
            version=schema.vihl['version'],  # type: ignore[arg-type]
            hdr_len=schema.vihl['ihl'] * 4,
            tos=Data_ToSField.from_dict({
                'pre': Enum_ToSPrecedence.get(schema.tos['pre']),
                'del': Enum_ToSDelay.get(schema.tos['del']),
                'thr': Enum_ToSThroughput.get(schema.tos['thr']),
                'rel': Enum_ToSReliability.get(schema.tos['rel']),
                'ecn': Enum_ToSECN.get(schema.tos['ecn']),
            }),
            len=schema.length,
            id=schema.id,
            flags=Data_Flags(
                reserved=schema.flags['reserved'],
                df=bool(schema.flags['df']),
                mf=bool(schema.flags['mf']),
            ),
            offset=int(schema.flags['offset']) * 8,
            ttl=datetime.timedelta(seconds=schema.ttl),
            protocol=schema.proto,
            checksum=schema.chksum,
            src=schema.src,
            dst=schema.dst,
        )

        # NOTE: An ``ihl`` past the captured header reads zeros that ``from_data`` would rebuild;
        # rejecting it keeps the octets as captured inside the parent (#1404).
        overrun = len(self) < ipv4.hdr_len
        error = f'{self.alias}: header length {ipv4.hdr_len} runs past the end of the data ({len(self)} octets)'
        if overrun and not cut_on_its_own(schema):
            raise ProtocolError(error)

        # NOTE: An IHL the cut left as zero declares no options.
        _optl = ipv4.hdr_len - IPV4_HEADER_LEN
        if _optl < 0 and cut_on_its_own(schema, 'vihl'):
            _optl = 0
        if _optl:
            options = self._read_ipv4_options(_optl)
            # NOTE: An option an engine framed by its fields took them, which ``__declared__`` holds (#3296).
            _used = sum(len(replay_declared(opt) or b'') or opt.length for _, opt in options.items(multi=True))
            ipv4.__update__([
                ('options', options),
                # octets after the End of Option List, as captured
                ('padding', self._data[IPV4_HEADER_LEN + _used:ipv4.hdr_len]),
            ])

        verify_declared(self, ipv4, Context(length=ipv4.hdr_len))

        # RFC 791 (section 3.1) is silent on a Total Length below the header length, so it
        # is read on, as below, and reported (#3361). Wireshark, by default, DPKT and
        # Scapy read 0 as TSO's silently; Wireshark flags another ``ei_ip_bogus_ip_length``,
        # which DPKT and Scapy read silently. One the cut left as zero is the short read's.
        if ipv4.len < ipv4.hdr_len and not cut_on_its_own(schema, 'length'):
            if ipv4.len:
                anomalous(f'{self.alias}: Total Length {ipv4.len} is below its header length {ipv4.hdr_len}, '
                          'so the rest of the data is its trailer', mimic=engine_verdict(MIMIC_RULES.trailer))
            else:
                anomalous(f"{self.alias}: Total Length 0 is read as TCP segmentation offload's, "
                          'so the rest of the data is its payload', mimic=engine_verdict(MIMIC_RULES.tso))

        # NOTE: Wireshark flags a Total Length, which counts the header (RFC 791 s3.1), past the octets on the wire,
        # counted as for IPv6's Payload Length, and bounds those of the layers inside by them (#3531, #3537).
        framing = framing_length(self, len(self), length) if engine_verdict(MIMIC_RULES.framing) == Verdict.FRAMED \
            else None
        if framing is not None and ipv4.len > framing:
            nonconforming(f'{self.alias}: Total Length {ipv4.len} exceeds the framing length of {framing} octets')

        # NOTE: Octets captured past the Total Length belong to this layer, as its own length
        # leaves them out of the payload, and the rebuild keeps them as captured (#1209).
        # NOTE: A Total Length below the header leaves its trailer to the #3361 anomaly, which
        # Mimic Mode may accept silently, so it does not warn here as well (#4323).
        if ipv4.len < ipv4.hdr_len and schema.trailer:
            ipv4.__update__([
                ('trailer', schema.trailer),
            ])
        else:
            keep_trailer(schema, ipv4, alias=self.alias, length='Total Length', padded_to=kwargs.get('padded_to'))

        # update packet info
        if __packet__ is None:
            __packet__ = {}
        __packet__.update({
            'src': ipv4.src,
            'dst': ipv4.dst,
        })

        # NOTE: A zero Total Length is TSO's, so the rest of the frame is payload; one under the header is
        # a "Bogus IP length", the rest trailer, or payload under Scapy (#3361). Both are written back (#1547).
        rest = takes_rest(ipv4.len, ipv4.hdr_len)
        # NOTE: A capture ending at or inside the header has no payload; a zero length
        # makes it a ``NoPayload`` rather than a default-filled header (#1167).
        if len(self) > ipv4.hdr_len:
            _plen = len(self) - ipv4.hdr_len if rest else max(ipv4.len - ipv4.hdr_len, 0)
        else:
            _plen = 0

        # NOTE: A later fragment has no upper-layer header (:rfc:`791#section-3.2`), so its octets
        # stay Raw and ``'UDP' in frame`` does not hold (#1553); reassembly takes them as captured.
        proto = None if ipv4.offset else ipv4.protocol
        # NOTE: Behind a Total Length declaring none, the payload keeps the frame's lengths, a cut's only record
        # (#2689, #3361), as an inner IP layer counts all the octets on the wire past this one's data as a cut (#3541).
        declared = not rest
        with carry_framing(framing, len(self), declared):
            if config.CHECKSUM_VERIFY:
                # NOTE: An upper layer checksummed alone, as ICMP is, is not verified
                # in a fragment; see pcapkit.corekit.checksum.internet (#2470).
                from pcapkit.corekit.checksum.internet import fragment_payload  # isort: skip # pylint: disable=import-outside-toplevel
                with fragment_payload(bool(ipv4.offset or ipv4.flags.mf)):
                    return self._decode_next_layer(ipv4, proto, _plen, packet=__packet__, declared=declared)
            return self._decode_next_layer(ipv4, proto, _plen, packet=__packet__, declared=declared)

    def make(self, *,
             tos_pre: 'Enum_ToSPrecedence | int' = Enum_ToSPrecedence.Routine,
             tos_del: 'Enum_ToSDelay | int' = Enum_ToSDelay.NORMAL,
             tos_thr: 'Enum_ToSThroughput | int' = Enum_ToSThroughput.NORMAL,
             tos_rel: 'Enum_ToSReliability | int' = Enum_ToSReliability.NORMAL,
             tos_ecn: 'Enum_ToSECN | int' = Enum_ToSECN.Not_ECT,
             id: 'int' = 0,
             reserved: 'int' = 0,
             df: 'bool' = False,
             mf: 'bool' = False,
             offset: 'int' = 0,
             ttl: 'timedelta | int' = 0,
             protocol: 'Enum_TransType | int' = Enum_TransType.UDP,
             checksum: 'Optional[bytes]' = None,
             src: 'IPv4Address | str | int | bytes' = '127.0.0.1',
             dst: 'IPv4Address | str | int | bytes' = '0.0.0.0',  # nosec: B104
             options: 'Optional[list[Schema_Option | tuple[Enum_OptionNumber | int, dict[str, Any]] | bytes] | Option]' = None,  # pylint: disable=line-too-long
             total_length: 'Optional[int]' = None,
             padding: 'Optional[bytes]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_IPv4':
        """Make (construct) packet data.

        An upper layer whose ``make()`` left its checksum pending, as the
        payload or behind the Authentication Headers it is constructed with,
        gets it computed under :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`
        unless the packet is a fragment, see
        :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.compute_upper`.

        Args:
            tos_pre: Precedence of the packet.
            tos_del: Delay of the packet.
            tos_thr: Throughput of the packet.
            tos_rel: Reliability of the packet.
            tos_ecn: ECN of the packet.
            id: Identification of the packet.
            reserved: Reserved flag bit, i.e. the high-order bit of the flags.
            df: Don't fragment flag.
            mf: More fragments flag.
            offset: Fragment offset, in the 8-octet units of the wire field;
                the parsed ``offset`` is in octets, see :meth:`_make_data`.
            ttl: Time to live of the packet.
            protocol: Payload protocol of the packet.
            checksum: Header checksum; computed over the header (:rfc:`791`)
                if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                if it is off.
            src: Source address of the packet.
            dst: Destination address of the packet.
            options: Options of the packet.
            total_length: Total length of the packet, header included; computed
                from the header and the payload when omitted.
            padding: Octets after the End of Option List, written as is when
                ``options`` is a container that carries an ``EOOL``, see
                :meth:`_make_ipv4_options`.
            payload: Payload of the packet.
            trailer: Octets after the packet, outside the Total Length, such as
                link-layer padding, and so any past it; written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``id``, ``reserved``, ``offset``, ``ttl`` or the
                total length does not fit its field; if ``checksum`` is not
                two octets; if a ToS field, ``protocol`` or the type of an
                option is a name, a :obj:`bool` for a field wider than one bit,
                or a member or code its field cannot carry; if the options
                make a header too long for its four-bit IHL; if, on a
                construction, the total length is shorter than the header and
                ``payload``, unless :meth:`read` takes the rest as the payload
                (a zero, or one below the header under
                :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``); or if,
                under ``'wireshark'``, the total length is
                longer than the header, ``payload`` and ``trailer`` together,
                which :meth:`read` checks. A rebuild from
                :meth:`~pcapkit.protocols.internet.internet.Internet.from_data`
                passes the first, as its parse kept the octets past the total
                length as ``trailer``, and warns of the second, as its parse
                did.

        .. versionchanged:: 1.5.0

           Takes ``reserved`` ahead of ``df`` (:issue:`1326`), and
           ``total_length`` (:issue:`1155`) and ``padding`` (:issue:`1317`)
           ahead of ``payload``, which shifts every later positional argument.

        .. versionchanged:: 1.7.0

           Computes the pending checksum of an upper layer behind an
           Authentication Header too (:issue:`2861`).

        .. versionchanged:: 1.10.0

           Under :envvar:`PCAPKIT_MIMIC` ``wireshark``, refuses a
           ``total_length`` longer than the header, ``payload`` and ``trailer``
           together (:issue:`3537`).

        .. versionchanged:: 1.12.1

           A Quick-Start option holding a field only the other layout has is
           refused (:issue:`3883`).

        .. versionchanged:: 1.13.0

           A construction refuses a total length shorter than the header and
           ``payload`` where it built octets its rebuild dropped; the octets
           past it go in ``trailer`` (:issue:`4138`).

        """
        tos_pre_val = self._make_index(tos_pre, Enum_ToSPrecedence, bits=3, name='precedence')
        tos_del_val = self._make_index(tos_del, Enum_ToSDelay, bits=1, name='delay')
        tos_thr_val = self._make_index(tos_thr, Enum_ToSThroughput, bits=1, name='throughput')
        tos_rel_val = self._make_index(tos_rel, Enum_ToSReliability, bits=1, name='reliability')
        tos_ecn_val = self._make_index(tos_ecn, Enum_ToSECN, bits=2, name='ECN')

        proto = self._make_index(protocol, Enum_TransType, bits=8, name='protocol')
        ttl_val = self._make_uint(ttl if isinstance(ttl, int) else math.ceil(ttl.total_seconds()),
                                  bits=8, name='TTL')
        id = self._make_uint(id, bits=16, name='identification')
        reserved = self._make_uint(reserved, bits=1, name='reserved flag')
        offset = self._make_uint(offset, bits=13, name='fragment offset')

        if options is not None:
            options_value, options_length = self._make_ipv4_options(options, padding)
        else:
            options_value, options_length = [], 0

        ihl = self._make_uint(5 + math.ceil(options_length / 4), bits=4, name='IHL')

        # NOTE: Written as given, so a truncated capture keeps its declared length (#1155);
        # otherwise computed from the octets at hand.
        if total_length is None:
            total_length = ihl * 4 + len(payload)
        total_length = self._make_uint(total_length, bits=16, name='total length')

        # NOTE: RFC 791 s3.1's Total Length counts the header and payload, so octets past it are the trailer (#4138),
        # unless ``read`` takes the rest as payload: after a zero, TSO's, or under Scapy one below the header (#3361).
        rest = takes_rest(total_length, ihl * 4)
        if not rest and len(payload) > max(total_length - ihl * 4, 0) and constructing.get() == 'fields':
            size = ihl * 4 + len(payload)
            raise ProtocolError(f'{self.alias}: Total Length {total_length} is shorter than the {size}-octet '
                                'header and payload; pass the octets past it as trailer')

        schema = Schema_IPv4(
            vihl={
                'version': 4,
                'ihl': ihl,
            },
            tos={
                'pre': tos_pre_val,
                'del': tos_del_val,
                'thr': tos_thr_val,
                'rel': tos_rel_val,
                'ecn': tos_ecn_val,
            },
            length=total_length,
            id=id,
            flags={
                'reserved': reserved,
                'df': df,
                'mf': mf,
                'offset': offset,
            },
            ttl=ttl_val,
            proto=proto,
            chksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            src=src,
            dst=dst,
            options=options_value,
            payload=payload,
            trailer=trailer,
        )

        compute_declared(self, schema, checksum)

        # NOTE: An upper layer that left its checksum out, here or behind an AH, gets it
        # over this header's pseudo-header, unless a fragment (#2471, #2861).
        if config.CHECKSUM_COMPUTE:
            computed = _COMPUTE_UPPER.klass(schema)
            if computed is not None:
                schema.payload = computed
        return schema

    def unpack(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_IPv4':
        """Unpack (parse) packet data.

        The Version field is checked before the header schema is parsed, so
        octets of another version are refused as such, rather than by whichever
        field of this header they break first, as an IPv6 header does with the IHL of ``0`` to ``4`` it reads (:issue:`2574`).

        The warnings of the header's options are held until it is kept, so
        that a header refused raises its
        :exc:`~pcapkit.utilities.exceptions.ProtocolError` alone (:issue:`3868`),
        and one kept reports them, or hands them to an enclosing
        :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version field is not ``4``.

        .. versionchanged:: 1.12.1

           A header refused reports none of its options' warnings (:issue:`3868`).

        """
        if cast('Optional[Schema_IPv4]', self.__header__) is None and self._data:
            version = self._data[0] >> 4
            if version != 4:
                raise ProtocolError(f'[IPv4] invalid version: {version}')
        return super().unpack(length, **kwargs)

    @classmethod
    def id(cls) -> 'tuple[Literal["IPv4"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('IPv4',)

    @classmethod
    def register_option(cls, code: 'Enum_OptionNumber', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register an option parser.

        Args:
            code: IPv4 option code.
            meth: Name ``X`` of the ``_read_opt_X`` and ``_make_opt_X``
                methods, or a ``(parser, constructor)`` pair of callables, see
                :attr:`__option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op. The entry
                ``code`` shipped with is accepted like any other, so an
                override can be undone (:issue:`1362`, :issue:`1363`).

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
        return Enum_TransType.IPv4  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: The fields of its data models a rebuild computes (:issue:`4409`).
    __rebuild_computed__ = {
        Data_IPv4: ('hdr_len', 'checksum_status'),
        # NOTE: An option's code is given apart from its fields, and its type is read off it.
        Data_Option: ('code', 'type', 'length'),
        Data_RROption: ('pointer',),
        Data_LSROption: ('pointer',),
        Data_SSROption: ('pointer',),
        Data_TSOption: ('pointer', 'flag'),
        Data_SECOption: ('termination',),
    }

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        'flags': {
            'reserved': 'reserved',
            'df': 'df',
            'mf': 'mf',
        },
        # NOTE: Passed through rather than recomputed by ``make``, so a truncated capture
        # rebuilds with the length that was on the wire (#1155).
        'len': 'total_length',
        # NOTE: ``make`` takes ``offset`` in 8-octet units but ``data.offset`` is in octets, so
        # scale it down for an exact round trip, as ``IPv6_Frag`` does.
        'offset': ('offset', lambda offset: offset // 8),
        'tos': {
            'pre': 'tos_pre',
            'del': 'tos_del',
            'thr': 'tos_thr',
            'rel': 'tos_rel',
            'ecn': 'tos_ecn',
        },
    }

    if TYPE_CHECKING:
        # NOTE: ``protocol`` stops a parse and is a field of a construction, so each
        # shape types it as such (#3081); the ``__init__`` called is the inherited one.
        @overload
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     version: 'Optional[Literal[4, 6]]' = ...,
                     layer: 'Layer | str | None' = ...,
                     protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload
        def __init__(self, *, version: 'Optional[Literal[4, 6]]' = ..., protocol: 'Enum_TransType | int' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...
        def __init__(self, *args: 'Any', **kwargs: 'Any') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument

    def __length_hint__(self) -> 'Literal[20]':
        """Return an estimated length for the object."""
        return IPV4_HEADER_LEN  # type: ignore[return-value]

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None,
                      length: 'Optional[int]' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Once parsed, the checksum of the upper layer is verified over this
        layer's pseudo-header if :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
        is on, see :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.verify_upper`,
        and the ICV of an Authentication Header it carries over this layer, see
        :meth:`_ah_input`.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            For construction arguments, please refer to :meth:`make`.

        .. versionchanged:: 1.11.0

           Verifies the ICV of an Authentication Header it carries (:issue:`2965`).

        """
        super().__post_init__(file, length, **kwargs)
        if config.CHECKSUM_VERIFY:
            _VERIFY_UPPER.klass(self)
        # NOTE: The ICV covers this header as the receiver sees it, so it is verified here (#2965).
        verify = getattr(self._next, '_verify_icv', None)
        if verify is not None:
            verify(self)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IPv4') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``options`` and ``padding``.

        .. versionchanged:: 1.13.0

           A ``len`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4084`). A cut capture's options given without ``length``
           count as the octets their makers write, so the rebuild gives the
           capture's octets back rather than raising :exc:`AttributeError`
           (:issue:`4078`).

           Derived from :attr:`__rebuild_aliases__` but for ``options`` and
           ``padding``, so a field absent from ``data`` is left out, for
           :meth:`make`'s default, and a key of ``data`` naming a keyword an entry
           already gives, such as ``df`` beside ``flags``, raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`4407`).

        """
        options, padding = getattr(data, 'options', None), getattr(data, 'padding', None)
        if cut_at(data) is not None:
            # NOTE: An IHL the data ended before rebuilds as parsed (#2880).
            kind = Data_OptionType.from_dict({'change': False, 'class': Enum_OptionClass.get(0), 'number': 0})
            eool = Data_EOOLOption(code=cast('Enum_OptionNumber', Enum_OptionNumber.EOOL), length=1, type=kind)
            # NOTE: An option without its length counts as the octets its maker writes (#4078).
            proto = cls()

            def width(code: 'Enum_OptionNumber', option: 'Data_Option') -> 'int':
                name = proto._lookup_registry(proto.__option__, code)
                meth = (cast('OptionConstructor', getattr(proto, f'_make_opt_{name}', proto._make_opt_unassigned))
                        if isinstance(name, str) else name[1])
                return len(meth(code, option).pack())

            options, padding = fill_short_options(data, options, data.hdr_len - IPV4_HEADER_LEN,
                                                  (Enum_OptionNumber.EOOL, eool), padding, width=width)
        # NOTE: ``options`` is on ``data`` only when ``hdr_len`` exceeds the fixed header (see
        # :meth:`read`), so it is read defensively, as ``padding``, the octets after End of Option
        # List, which no option records. The header length is not passed, so edited options recompute it.
        return {**super()._make_data(data), 'options': options, 'padding': padding}

    def _read_ipv4_options(self, length: 'int') -> 'Option':
        """Read IPv4 option list.

        Arguments:
            length: length of options

        Returns:
            Extracted IPv4 options.

        Raises:
            ProtocolError: If the parsed options total more than ``length`` octets,
                the Length of the one the data ends inside counted if read whole.

        .. versionchanged:: 1.10.0

           An option whose Length disagrees with its fields, which the option
           list warns of, is read from its fields, and its data keeps the octets
           that Length declares for the rebuild to write, through
           :func:`~pcapkit.corekit.schema.declared_length.keep_declared`
           (:issue:`3258`).

        .. versionchanged:: 1.12.1

           The data of the option the data ends inside keeps the octets captured
           for the rebuild to write, one cut before its Length included, which
           was refused (:issue:`3830`).

        """
        counter = 0                   # length of read option list
        options = OrderedMultiDict()  # type: Option

        for schema in self.__header__.options:
            kind = schema.type
            name = self._lookup_registry(self.__option__, kind)

            if isinstance(name, str):
                meth_name = f'_read_opt_{name}'
                meth = cast('OptionParser',
                            getattr(self, meth_name, self._read_opt_unassigned))
            else:
                meth = name[0]

            data = meth(schema, options=options)

            # record option data, by the octets it took where an engine framed it by its fields (#3296)
            declared = declared_octets(schema, option_length)
            # NOTE: The option the data ends inside rebuilds as the octets captured, not as its maker writes the zeros
            # past the cut (#3830); its Length, if read whole, counts against the area as a whole option's does.
            if declared is None and cut_at(schema) is not None:
                declared = bytes(schema) or None
                counter += len(schema) if cut_on_its_own(schema, 'length') else option_length(schema)
            else:
                counter += data.length if declared is None else len(declared)
            options.add(kind, keep_declared(data, declared))

            # break when End of Option List (EOOL) triggered
            if kind == Enum_OptionNumber.EOOL:
                break

        # check threshold
        if counter > length:
            raise ProtocolError(f'IPv4: invalid format')
        return options

    def _make_ipv4_options(self, options: 'list[Schema_Option | tuple[Enum_OptionNumber | int, dict[str, Any]] | bytes] | Option',  # pylint: disable=line-too-long
                           padding: 'Optional[bytes]' = None) -> 'tuple[list[Schema_Option | bytes], int]':
        """Make options for IPv4.

        A :obj:`list` is a fresh option list, so any ``NOP`` and ``EOOL`` in it
        are dropped and the padding is generated. A container is what
        :meth:`read` hands back, so its ``NOP`` and ``EOOL`` options are written
        in place, as parsed.

        Either way, the options are concatenated and then padded once, after the
        last one, to the 32-bit boundary: with ``NOP`` options and a closing
        ``EOOL``, or with zero octets if an ``EOOL`` has already ended the list.
        ``padding`` goes after that ``EOOL`` verbatim, before any alignment; it
        is dropped if no ``EOOL`` ends the list, since the reader would take its
        octets for options.

        Args:
            options: IPv4 options
            padding: octets after the End of Option List

        Returns:
            Tuple of options and total length of options.

        Raises:
            ProtocolError: If the type of an option, given in a ``(type,
                kwargs)`` pair or as the key of a container, is a name, a
                :obj:`bool` or a code its field cannot carry, or if an option
                given as raw octets is empty (:issue:`2723`); or, on a
                construction, if an option's ``__declared__`` octets read as
                other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`.
            UnexpectedKeyword: If a keyword given for an option is none its
                builder declares (:issue:`3572`), or one only the other layout
                of a Quick-Start option has (:issue:`3883`).
            TypeError: If ``options`` is neither a :obj:`list` nor a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

           Refuses ``options`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        self._check_collection(options, name='options')
        total_length = 0
        terminated = False
        options_list = []  # type: list[Schema_Option | bytes]
        if isinstance(options, list):
            for schema in options:
                if isinstance(schema, bytes):
                    if not schema:
                        raise ProtocolError(f'{self.alias}: invalid option: {schema!r} holds no type octet')
                    code = Enum_OptionNumber.get(schema[0])
                    if code in (Enum_OptionNumber.NOP, Enum_OptionNumber.EOOL):  # ignore padding options by default
                        continue

                    data = schema  # type: Schema_Option | bytes
                    data_len = len(data)
                elif isinstance(schema, Schema):
                    code = schema.type
                    if code in (Enum_OptionNumber.NOP, Enum_OptionNumber.EOOL):  # ignore padding options by default
                        continue

                    data = schema
                    data_len = len(schema.pack())
                else:
                    kind, args = cast('tuple[Enum_OptionNumber | int, dict[str, Any]]', schema)
                    code = self._make_index(kind, Enum_OptionNumber, bits=8, name='option type')

                    name = self._lookup_registry(self.__option__, code)
                    if isinstance(name, str):
                        meth_name = f'_make_opt_{name}'
                        meth = cast('OptionConstructor',
                                    getattr(self, meth_name, self._make_opt_unassigned))
                    else:
                        meth = name[1]

                    self._check_builder(meth, args, name=f'[OptNo {code}]')
                    # NOTE: Checked before it is skipped, so that it refuses a misspelt keyword too (#3572).
                    if code in (Enum_OptionNumber.NOP, Enum_OptionNumber.EOOL):  # ignore padding options by default
                        continue

                    data = meth(code, **args)
                    data_len = len(data.pack())

                options_list.append(data)
                total_length += data_len
        else:
            for key, option in options.items(multi=True):
                code = self._make_index(key, Enum_OptionNumber, bits=8, name='option type')
                name = self._lookup_registry(self.__option__, code)
                if isinstance(name, str):
                    meth_name = f'_make_opt_{name}'
                    meth = cast('OptionConstructor',
                                getattr(self, meth_name, self._make_opt_unassigned))
                else:
                    meth = name[1]

                self._check_builder(meth, option, name=f'[OptNo {code}]', whole=True)
                # NOTE: A generic mapping builds by its fields as keywords, as the list form's pair does (#4196).
                fields = (option if isinstance(option, collections.abc.Mapping) and not isinstance(option, Data)
                          else None)
                option = self._fill_item(meth, option)
                # NOTE: One whose Length disagreed with its fields is the octets that Length declared (#3258),
                # which a construction reads again (#3519).
                declared = check_declared(option, f'{self.alias}: [OptNo {code}]', self._reread_option,
                                          lambda read, meth=meth, code=code: meth(code, read).pack())
                if declared is not None:
                    options_list.append(declared)
                    total_length += len(declared)
                    continue

                data = meth(code, option) if fields is None else meth(code, **fields)
                data_len = len(data.pack())

                options_list.append(data)
                total_length += data_len
                if code == Enum_OptionNumber.EOOL:
                    terminated = True

            # NOTE: Raw octets are safe here only after the EOOL: the reader
            # stops there, and never looks at what follows as an option.
            if terminated and padding:
                options_list.append(bytes(padding))
                total_length += len(padding)

        # force alignment to 32-bit boundary
        #
        # NOTE: One EOOL after the last option, as one after each would end the list there;
        # a schema, since ``options`` takes only schemas and :obj:`bytes`.
        pad_len = pad_length(total_length, 4)
        if pad_len:
            total_length += pad_len

            # zero octets after an EOOL already in the list, as EOOL schemas
            if terminated:
                pad_opt = cast('Schema_Option', self._make_opt_eool(Enum_OptionNumber.EOOL))  # type: ignore[arg-type]
            else:
                pad_opt = cast('Schema_Option', self._make_opt_nop(Enum_OptionNumber.NOP))  # type: ignore[arg-type]
            end_opt = self._make_opt_eool(Enum_OptionNumber.EOOL)  # type: ignore[arg-type]

            for _ in range(pad_len - 1):
                options_list.append(pad_opt)
            options_list.append(end_opt)
        return options_list, total_length

    def _read_opt_unassigned(self, schema: 'Schema_UnassignedOption', *, options: 'Option') -> 'Data_UnassignedOption':  # pylint: disable=unused-argument
        """Read IPv4 unassigned options.

        Structure of IPv4 unassigned options [:rfc:`791`]:

        .. code-block:: text

             0                   1                   2                   3
             0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
            |     type      |    length     |         option data ...
            +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``length`` is **LESS THAN** ``2``, unless the cut
                left it as zero, parsed on its own.

        .. versionchanged:: 1.12.1

           A Length the cut left as zero is the short read's (:issue:`3830`).

        """
        # NOTE: A Length the cut left as zero declares nothing to check (#3830).
        if schema.length < 2 and not cut_on_its_own(schema, 'length'):
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid format')

        opt = Data_UnassignedOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            data=schema.data,
        )
        return opt

    def _read_opt_eool(self, schema: 'Schema_EOOLOption', *, options: 'Option') -> 'Data_EOOLOption':  # pylint: disable=unused-argument
        """Read IPv4 End of Option List (``EOOL``) option.

        Structure of IPv4 End of Option List (``EOOL``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+
           |00000000|
           +--------+
             Type=0

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_EOOLOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=1,
        )
        return opt

    def _read_opt_nop(self, schema: 'Schema_NOPOption', *, options: 'Option') -> 'Data_NOPOption':  # pylint: disable=unused-argument
        """Read IPv4 No Operation (``NOP``) option.

        Structure of IPv4 No Operation (``NOP``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+
           |00000001|
           +--------+
             Type=1

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_NOPOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=1,
        )
        return opt

    def _read_opt_rr(self, schema: 'Schema_RROption', *, options: 'Option') -> 'Data_RROption':  # pylint: disable=unused-argument
        """Read IPv4 Record Route (``RR``) option.

        Structure of IPv4 Record Route (``RR``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+--------+--------+---------//--------+
           |00000111| length | pointer|     route data    |
           +--------+--------+--------+---------//--------+
             Type=7

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the route is no whole number of addresses; or, on a
                construction, if the pointer is below 4, the smallest legal value
                (:rfc:`791#section-3.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``,
                which read one silently. A ``length`` ending before the pointer is
                the option list's to report (:issue:`3258`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the pointer is below 4,
                unless :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'``, which read one silently where Wireshark flags it
                (:issue:`3316`); the slots are then read as for a pointer of 4, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on. Or,
                on a construction too, if it misses an address boundary, which
                :rfc:`791#section-3.1` is silent on, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``;
                the slots before the address it points inside are then the route,
                as :func:`~pcapkit.utilities.conformance.anomalous` reads on.

        """
        if schema.length >= 3 and (schema.length - 3) % 4 != 0:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid format')
        # NOTE: DPKT and Scapy read such a pointer on silently, and Wireshark flags it (#3267, #3316); one
        # the cut left as zero is the short read's, as is one past a Length the option list reports (#3258).
        if schema.pointer < 4 and schema.length >= 3 and not cut_on_its_own(schema, 'pointer'):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid format: pointer too small: {schema.pointer}',
                          mimic=engine_verdict(MIMIC_RULES.route_pointer))
        elif schema.pointer >= 4 and (schema.pointer - 4) % 4:
            # RFC 791 is silent on a pointer inside an address. Wireshark flags it as
            # ei_ip_opt_ptr_middle_address, and DPKT and Scapy read it silently (#3280).
            anomalous(f'{self.alias}: [OptNo {schema.type}] pointer misses an address boundary: {schema.pointer}',
                      mimic=engine_verdict(MIMIC_RULES.route_boundary))
        recorded = max(schema.pointer - 4, 0) // 4

        opt = Data_RROption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            pointer=schema.pointer,
            route=tuple(schema.route[:recorded]),
            remaining=tuple(schema.route[recorded:]),
        )
        return opt

    def _read_opt_mtup(self, schema: 'Schema_MTUPOption', *, options: 'Option') -> 'Data_MTUPOption':  # pylint: disable=unused-argument
        """Read IPv4 MTU Probe (``MTUP``) option.

        Structure of IPv4 MTU Probe (``MTUP``) option [:rfc:`1063`][:rfc:`1191`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           |00001011|00000100|   2 octet value |
           +--------+--------+--------+--------+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_MTUPOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            mtu=schema.mtu,
        )
        return opt

    def _read_opt_mtur(self, schema: 'Schema_MTUROption', *, options: 'Option') -> 'Data_MTUROption':  # pylint: disable=unused-argument
        """Read IPv4 MTU Reply (``MTUR``) option.

        Structure of IPv4 MTU Reply (``MTUR``) option [:rfc:`1063`][:rfc:`1191`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           |00001100|00000100|   2 octet value |
           +--------+--------+--------+--------+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_MTUROption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            mtu=schema.mtu,
        )
        return opt

    def _read_opt_qs(self, schema: 'Schema_QSOption', *, options: 'Option') -> 'Data_QSOption':  # pylint: disable=unused-argument
        """Read IPv4 Quick Start (``QS``) option.

        Structure of IPv4 Quick Start (``QS``) option [:rfc:`4782`]:

        * A Quick-Start Request

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |   Option      |  Length=8     | Func. | Rate  |   QS TTL      |
             |               |               | 0000  |Request|               |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |                        QS Nonce                           | R |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        * Report of Approved Rate

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |   Option      |  Length=8     | Func. | Rate  |   Not Used    |
             |               |               | 1000  | Report|               |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |                        QS Nonce                           | R |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the option is malformed.

        Note:
            An option whose QS function is neither of the two above has no
            defined layout, so the schema keeps it as an unassigned option and
            it is parsed as one, see :meth:`_read_opt_unassigned`. That
            dispatch is by the schema's own class, decided from the octets a
            file read hands it; a
            :class:`~pcapkit.protocols.internet.ipv4.schema.QuickStartRequestOption`
            or :class:`~pcapkit.protocols.internet.ipv4.schema.QuickStartReportOption`
            built directly with an unassigned ``func`` reaches this method
            regardless, which is why it still raises below rather than
            returning early.

        """
        if isinstance(schema, Schema_UnassignedOption):
            return self._read_opt_unassigned(schema, options=options)  # type: ignore[return-value]

        func = Enum_QSFunction.get(schema.flags['func'])
        if func == Enum_QSFunction.Quick_Start_Request:
            schema_req = cast('Schema_QuickStartRequestOption', schema)

            opt = Data_QuickStartRequestOption(
                code=schema.type,
                type=self._read_ipv4_opt_type(schema.type),
                length=schema_req.length,
                func=func,
                rate=self._read_qs_rate(schema_req.flags['rate']),
                ttl=datetime.timedelta(seconds=schema_req.ttl),
                nonce=schema_req.nonce['nonce'],
                reserved=schema_req.nonce['reserved'],
            )  # type: Data_QSOption
        elif func == Enum_QSFunction.Report_of_Approved_Rate:
            schema_rep = cast('Schema_QuickStartReportOption', schema)

            opt = Data_QuickStartReportOption(
                code=schema.type,
                type=self._read_ipv4_opt_type(schema.type),
                length=schema_rep.length,
                func=func,
                rate=self._read_qs_rate(schema_rep.flags['rate']),
                unused=schema_rep.reserved,
                nonce=schema_rep.nonce['nonce'],
                reserved=schema_rep.nonce['reserved'],
            )
        else:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] unknown QS function: {func}')
        return opt

    def _read_opt_ts(self, schema: 'Schema_TSOption', *, options: 'Option') -> 'Data_TSOption':  # pylint: disable=unused-argument
        """Read IPv4 Time Stamp (``TS``) option.

        Structure of IPv4 Time Stamp (``TS``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           |01000100| length | pointer|oflw|flg|
           +--------+--------+--------+--------+
           |         internet address          |
           +--------+--------+--------+--------+
           |             timestamp             |
           +--------+--------+--------+--------+
           |                 .                 |
                             .
                             .

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: On a construction, if the pointer is below 5, the
                smallest legal value (:rfc:`791#section-3.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is set, as each engine it
                names reads one silently, Wireshark labelling it with no expert
                info. A ``length`` below 4 is the option list's to report
                (:issue:`3258`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the pointer is below 5,
                unless :data:`~pcapkit.utilities.config.MIMIC` is set; the slots
                are then read as for a pointer of 5, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on. Or,
                on a construction too, if it misses an entry boundary, which
                :rfc:`791#section-3.1` is silent on: a 32-bit slot's, or an
                address and timestamp pair's under flags 1 and 3, unless
                :data:`~pcapkit.utilities.config.MIMIC` is set, as each engine
                it names reads one silently; the option is read on through
                :func:`~pcapkit.utilities.conformance.anomalous`.

        """
        # NOTE: Wireshark, DPKT and Scapy all read such a pointer on silently (#3267, #3316); one the cut
        # left as zero is the short read's, as is one past a Length the option list reports (#3258).
        if schema.pointer < 5 and schema.length >= 3 and not cut_on_its_own(schema, 'pointer'):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid format: pointer too small: {schema.pointer}',
                          mimic=engine_verdict(MIMIC_RULES.ts_pointer))
        elif schema.pointer >= 5:
            # RFC 791 is silent on a pointer inside an entry: a 32-bit slot, or an address
            # and timestamp pair under flags 1 and 3. Wireshark only labels it, with no
            # expert info, and DPKT and Scapy read it silently (#3280).
            paired = (Enum_TSFlag.IP_with_Timestamp, Enum_TSFlag.Prespecified_IP_with_Timestamp)
            entry = 8 if schema.ts_flag in paired else 4
            if (schema.pointer - 5) % entry:
                anomalous(f'{self.alias}: [OptNo {schema.type}] pointer misses an entry boundary: {schema.pointer}',
                          mimic=engine_verdict(MIMIC_RULES.ts_boundary))

        opt = Data_TSOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            pointer=schema.pointer,
            overflow=schema.flags['oflw'],
            flag=schema.ts_flag,
            timestamp=schema.timestamp,
            remaining=schema.remaining,
            remainder=schema.remainder,
        )
        return opt

    def _read_opt_tr(self, schema: 'Schema_TROption', *, options: 'Option') -> 'Data_TROption':  # pylint: disable=unused-argument
        """Read IPv4 Traceroute (``TR``) option.

        Structure of IPv4 Traceroute (``TR``) option [:rfc:`1393`][:rfc:`6814`]:

        .. code-block:: text

            0               8              16              24
           +-+-+-+-+-+-+-+-+---------------+---------------+---------------+
           |F| C |  Number |    Length     |          ID Number            |
           +-+-+-+-+-+-+-+-+---------------+---------------+---------------+
           |      Outbound Hop Count       |       Return Hop Count        |
           +---------------+---------------+---------------+---------------+
           |                     Originator IP Address                     |
           +---------------+---------------+---------------+---------------+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_TROption.from_dict({
            'code': schema.type,
            'type': self._read_ipv4_opt_type(schema.type),
            'length': schema.length,
            'id': schema.id,
            'outbound': schema.out,
            'return': schema.ret,
            'originator': schema.origin,
        })
        return opt

    def _read_opt_sec(self, schema: 'Schema_SECOption', *, options: 'Option') -> 'Data_SECOption':  # pylint: disable=unused-argument
        """Read IPv4 Security (``SEC``) option.

        Structure of IPv4 Security (``SEC``) option [:rfc:`1108`]:

        .. code-block:: text

           +------------+------------+------------+-------------//----------+
           |  10000010  |  XXXXXXXX  |  SSSSSSSS  |  AAAAAAA[1]    AAAAAAA0 |
           |            |            |            |         [0]             |
           +------------+------------+------------+-------------//----------+
             TYPE = 130     LENGTH   CLASSIFICATION         PROTECTION
                                          LEVEL              AUTHORITY
                                                               FLAGS

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Notes:
            Per :rfc:`1108#section-2.4`, the low-order bit of each protection
            authority octet is the field termination indicator: ``0`` on the
            final octet, ``1`` when more octets follow.

        .. versionchanged:: 1.12.1

           Parsed on its own, an octet past the cut does not warn as ending
           the field early (:issue:`3830`).

        """
        if schema.length > 3:
            flags = []  # type: list[Enum_ProtectionAuthority]
            for base, byte in enumerate(schema.data):
                for bit in range(7):
                    authority = Enum_ProtectionAuthority.get(base * 8 + bit)
                    if byte & (0x80 >> bit):
                        if 'Unassigned' in authority.name:
                            warn(f'{self.alias}: [OptNo {schema.type}] invalid format: unknown protection authority: {authority}', ProtocolWarning)
                        flags.append(authority)

                # NOTE: An octet past the cut is a zero the cut left, which ends no field (#3830).
                if byte & 0x01 == 0 and base < schema.length - 4 and not cut_on_its_own(schema, 'data', base + 1):
                    warn(f'{self.alias}: [OptNo {schema.type}] invalid format: remaining data', ProtocolWarning)

            if schema.data[-1] & 0x01 == 1:
                warn(f'{self.alias}: [OptNo {schema.type}] invalid format: '
                     f'field termination indicator set on the final octet: {schema.data[-1]!r}', ProtocolWarning)
            termination = tuple(bool(byte & 0x01) for byte in schema.data)
        else:
            flags = []
            termination = ()

        opt = Data_SECOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            level=schema.level,
            flags=tuple(flags),
            termination=termination,
        )

        return opt

    def _read_opt_lsr(self, schema: 'Schema_LSROption', *, options: 'Option') -> 'Data_LSROption':  # pylint: disable=unused-argument
        """Read IPv4 Loose Source Route (``LSR``) option.

        Structure of IPv4 Loose Source Route (``LSR``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+--------+--------+---------//--------+
           |10000011| length | pointer|     route data    |
           +--------+--------+--------+---------//--------+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the route is no whole number of addresses; or, on a
                construction, if the pointer is below 4, the smallest legal value
                (:rfc:`791#section-3.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``,
                which read one silently. A ``length`` ending before the pointer is
                the option list's to report (:issue:`3258`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the pointer is below 4,
                unless :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'``, which read one silently where Wireshark flags it
                (:issue:`3316`); the slots are then read as for a pointer of 4, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on. Or,
                on a construction too, if it misses an address boundary, which
                :rfc:`791#section-3.1` is silent on, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``;
                the slots before the address it points inside are then the route,
                as :func:`~pcapkit.utilities.conformance.anomalous` reads on.

        """
        if schema.length >= 3 and (schema.length - 3) % 4 != 0:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid format')
        # NOTE: DPKT and Scapy read such a pointer on silently, and Wireshark flags it (#3267, #3316); one
        # the cut left as zero is the short read's, as is one past a Length the option list reports (#3258).
        if schema.pointer < 4 and schema.length >= 3 and not cut_on_its_own(schema, 'pointer'):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid format: pointer too small: {schema.pointer}',
                          mimic=engine_verdict(MIMIC_RULES.route_pointer))
        elif schema.pointer >= 4 and (schema.pointer - 4) % 4:
            # RFC 791 is silent on a pointer inside an address. Wireshark flags it as
            # ei_ip_opt_ptr_middle_address, and DPKT and Scapy read it silently (#3280).
            anomalous(f'{self.alias}: [OptNo {schema.type}] pointer misses an address boundary: {schema.pointer}',
                      mimic=engine_verdict(MIMIC_RULES.route_boundary))
        recorded = max(schema.pointer - 4, 0) // 4

        opt = Data_LSROption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            pointer=schema.pointer,
            route=tuple(schema.route[:recorded]),
            remaining=tuple(schema.route[recorded:]),
        )
        return opt

    def _read_opt_e_sec(self, schema: 'Schema_ESECOption', *, options: 'Option') -> 'Data_ESECOption':  # pylint: disable=unused-argument
        """Read IPv4 Extended Security (``E-SEC``) option.

        Structure of IPv4 Extended Security (``E-SEC``) option [:rfc:`1108`]:

        .. code-block:: text

           +------------+------------+------------+-------//-------+
           |  10000101  |  000LLLLL  |  AAAAAAAA  |  add sec info  |
           +------------+------------+------------+-------//-------+
            TYPE = 133      LENGTH     ADDITIONAL      ADDITIONAL
                                      SECURITY INFO     SECURITY
                                       FORMAT CODE        INFO

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_ESECOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            format=schema.format,
            info=schema.info,
        )
        return opt

    def _read_opt_sid(self, schema: 'Schema_SIDOption', *, options: 'Option') -> 'Data_SIDOption':  # pylint: disable=unused-argument
        """Read IPv4 Stream ID (``SID``) option.

        Structure of IPv4 Stream ID (``SID``) option [:rfc:`791`][:rfc:`6814`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           |10001000|00000010|    Stream ID    |
           +--------+--------+--------+--------+
            Type=136 Length=4

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_SIDOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            sid=schema.sid,
        )
        return opt

    def _read_opt_ssr(self, schema: 'Schema_SSROption', *, options: 'Option') -> 'Data_SSROption':  # pylint: disable=unused-argument
        """Read IPv4 Strict Source Route (``SSR``) option.

        Structure of IPv4 Strict Source Route (``SSR``) option [:rfc:`791`]:

        .. code-block:: text

           +--------+--------+--------+---------//--------+
           |10001001| length | pointer|     route data    |
           +--------+--------+--------+---------//--------+
            Type=137

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the route is no whole number of addresses; or, on a
                construction, if the pointer is below 4, the smallest legal value
                (:rfc:`791#section-3.1`), unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``,
                which read one silently. A ``length`` ending before the pointer is
                the option list's to report (:issue:`3258`).

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the pointer is below 4,
                unless :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or
                ``'scapy'``, which read one silently where Wireshark flags it
                (:issue:`3316`); the slots are then read as for a pointer of 4, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on. Or,
                on a construction too, if it misses an address boundary, which
                :rfc:`791#section-3.1` is silent on, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'dpkt'`` or ``'scapy'``;
                the slots before the address it points inside are then the route,
                as :func:`~pcapkit.utilities.conformance.anomalous` reads on.

        """
        if schema.length >= 3 and (schema.length - 3) % 4 != 0:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid format')
        # NOTE: DPKT and Scapy read such a pointer on silently, and Wireshark flags it (#3267, #3316); one
        # the cut left as zero is the short read's, as is one past a Length the option list reports (#3258).
        if schema.pointer < 4 and schema.length >= 3 and not cut_on_its_own(schema, 'pointer'):
            nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid format: pointer too small: {schema.pointer}',
                          mimic=engine_verdict(MIMIC_RULES.route_pointer))
        elif schema.pointer >= 4 and (schema.pointer - 4) % 4:
            # RFC 791 is silent on a pointer inside an address. Wireshark flags it as
            # ei_ip_opt_ptr_middle_address, and DPKT and Scapy read it silently (#3280).
            anomalous(f'{self.alias}: [OptNo {schema.type}] pointer misses an address boundary: {schema.pointer}',
                      mimic=engine_verdict(MIMIC_RULES.route_boundary))
        recorded = max(schema.pointer - 4, 0) // 4

        opt = Data_SSROption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            pointer=schema.pointer,
            route=tuple(schema.route[:recorded]),
            remaining=tuple(schema.route[recorded:]),
        )
        return opt

    def _read_opt_rtralt(self, schema: 'Schema_RTRALTOption', *, options: 'Option') -> 'Data_RTRALTOption':  # pylint: disable=unused-argument
        """Read IPv4 Router Alert (``RTRALT``) option.

        Structure of IPv4 Router Alert (``RTRALT``) option [:rfc:`2113`]:

        .. code:: text

           +--------+--------+--------+--------+
           |10010100|00000100|  2 octet value  |
           +--------+--------+--------+--------+

        Arguments:
            schema: parsed option schema
            options: extracted IPv4 options

        Returns:
            Parsed option data.

        """
        opt = Data_RTRALTOption(
            code=schema.type,
            type=self._read_ipv4_opt_type(schema.type),
            length=schema.length,
            alert=schema.alert,
        )
        return opt

    def _make_opt_unassigned(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_UnassignedOption]' = None, *,
                             data: 'bytes' = b'',
                             **kwargs: 'Any') -> 'Schema_Option':
        """Make IPv4 unassigned options.

        Args:
            kind: option type code
            option: option data
            data: option payload, i.e. the octets after the ``length`` octet
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        if option is not None:
            data = option.data

        return Schema_UnassignedOption(
            type=kind,
            length=len(data) + 2,
            data=data,
        )

    def _make_opt_eool(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_EOOLOption]' = None,
                       **kwargs: 'Any') -> 'Schema_EOOLOption':
        """Make IPv4 End of Option List (``EOOL``) option.

        Args:
            kind: option type code
            option: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_EOOLOption(
            type=kind,
            length=1,
        )

    def _make_opt_nop(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_NOPOption]' = None,
                      **kwargs: 'Any') -> 'Schema_NOPOption':
        """Make IPv4 No Operation (``NOP``) option.

        Args:
            kind: option type code
            option: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_NOPOption(
            type=kind,
            length=1,
        )

    @keyword_aliases({'length': ('counts', _route_slots)})
    def _make_opt_rr(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_RROption]' = None, *,
                     counts: 'int' = 10,  # reasonable default
                     route: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                     remaining: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                     **kwargs: 'Any') -> 'Schema_RROption':
        """Make IPv4 Record Route (``RR``) option.

        Args:
            kind: option type code
            option: option data
            counts: maximum number of addresses to record
            route: list of IPv4 addresses as recorded routes, i.e. the
                address slots before the pointer
            remaining: list of IPv4 addresses for the address slots at or beyond
                the pointer; the slots left over up to ``counts`` are zero
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``counts`` is not a number of slots the
                one-octet length can count.

        .. versionchanged:: 1.10.1

           ``counts`` is taken from ``length`` as well, the option length the data model
           holds, so a rebuild from its fields keeps every address slot; a value given
           under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes it from its address slots rather than
           raising :exc:`AttributeError` (:issue:`4078`).

        """
        if option is not None:
            slots = list(option.route or ())  # type: list[IPv4Address | str | bytes | int]
            slots += getattr(option, 'remaining', ())
            pointer = option.pointer
            # NOTE: A data model without its length takes its slots' (#4078).
            length = getattr(option, 'length', None)
            if length is None:
                length = 3 + len(slots) * 4
        else:
            route = [] if route is None else route
            # NOTE: 63 slots fill the one-octet length: 3 + 4 * 63 = 255.
            counts = self._make_uint(counts, bits=6, name='address count')
            length = 3 + counts * 4
            pointer = 4 + min(len(route), counts) * 4

            # NOTE: Every address slot of the option is written, the empty ones
            # as ``0.0.0.0``.
            slots = (list(route[:counts]) + list(remaining or ()))[:counts]
            slots += [0] * (counts - len(slots))

        return Schema_RROption(
            type=kind,
            length=length,
            pointer=pointer,
            route=slots,
        )

    def _make_opt_mtup(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_MTUPOption]' = None, *,
                       mtu: 'int' = 0,
                       **kwargs: 'Any') -> 'Schema_MTUPOption':
        """Make IPv4 MTU Probe (``MTUP``) option.

        Args:
            kind: option type code
            option: option data
            mtu: MTU value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``mtu`` does not fit in two octets.

        """
        if option is not None:
            mtu = option.mtu

        return Schema_MTUPOption(
            type=kind,
            length=4,
            mtu=self._make_uint(mtu, bits=16, name='MTU'),
        )

    def _make_opt_mtur(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_MTUROption]' = None, *,
                       mtu: 'int' = 0,
                       **kwargs: 'Any') -> 'Schema_MTUROption':
        """Make IPv4 MTU Reply (``MTUR``) option.

        Args:
            kind: option type code
            option: option data
            mtu: MTU value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``mtu`` does not fit in two octets.

        """
        if option is not None:
            mtu = option.mtu

        return Schema_MTUROption(
            type=kind,
            length=4,
            mtu=self._make_uint(mtu, bits=16, name='MTU'),
        )

    @_layout(lambda option: Data_QuickStartReportOption
             if option.get('func') == Enum_QSFunction.Report_of_Approved_Rate else Data_QuickStartRequestOption,
             unpicked=(Data_UnassignedOption,))
    def _make_opt_qs(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_QuickStartRequestOption | Data_QuickStartReportOption | Data_UnassignedOption]' = None, *,
                     func: 'Enum_QSFunction | int' = Enum_QSFunction.Quick_Start_Request,
                     rate: 'int' = 0,
                     ttl: 'timedelta | int' = 0,
                     unused: 'int' = 0,
                     nonce: 'int' = 0,
                     reserved: 'int' = 0,
                     **kwargs: 'Any') -> 'Schema_QSOption | Schema_UnassignedOption':
        """Make IPv4 Quick-Start (``QS``) option.

        Args:
            kind: option type code
            option: option data
            func: QS function type
            rate: rate (in kbps), rounded down to the nearest rate the
                four-bit rate code carries (:rfc:`4782#section-3.1`)
            ttl: time to live (in seconds)
            unused: the not-used fourth octet of a Report of Approved Rate
            nonce: nonce value
            reserved: reserved bits (``R``) after the nonce
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema. An unassigned option schema if ``option``
            is a Quick-Start option parsed as unassigned, see :meth:`_read_opt_qs`,
            or if ``func`` is neither of the assigned functions, in which case
            the option takes the eight-octet layout of a Quick-Start Request.

        Raises:
            ProtocolError: If ``func`` is a name, a :obj:`bool`, or a member
                or code that does not fit in four bits, the rate code cannot
                carry ``rate``, or ``ttl``, ``unused``, ``nonce`` or
                ``reserved`` does not fit its field.

        """
        if isinstance(option, Data_UnassignedOption):
            return cast('Schema_UnassignedOption', self._make_opt_unassigned(kind, option))
        if option is not None:
            func = option.func
            rate = option.rate
            ttl = getattr(option, 'ttl', 0)
            unused = getattr(option, 'unused', 0)
            nonce = option.nonce
            reserved = getattr(option, 'reserved', 0)
        func_enum = self._make_index(func, Enum_QSFunction, bits=4, name='QS function')
        rate_val = self._make_qs_rate(rate)
        ttl_value = ttl if isinstance(ttl, int) else math.floor(ttl.total_seconds())
        nonce = self._make_uint(nonce, bits=30, name='Quick-Start nonce')
        reserved = self._make_uint(reserved, bits=2, name='Quick-Start reserved')

        if func_enum == Enum_QSFunction.Quick_Start_Request:
            return Schema_QuickStartRequestOption(
                type=kind,
                length=8,
                flags={
                    'func': func_enum,
                    'rate': rate_val,
                },
                ttl=self._make_uint(ttl_value, bits=8, name='Quick-Start TTL'),
                nonce={
                    'nonce': nonce,
                    'reserved': reserved,
                },
            )
        if func_enum == Enum_QSFunction.Report_of_Approved_Rate:
            return Schema_QuickStartReportOption(
                type=kind,
                length=8,
                flags={
                    'func': func_enum,
                    'rate': rate_val,
                },
                reserved=self._make_uint(unused, bits=8, name='Quick-Start not-used octet'),
                nonce={
                    'nonce': nonce,
                    'reserved': reserved,
                },
            )
        func_val = int(func_enum)
        ttl_value = self._make_uint(ttl_value, bits=8, name='Quick-Start TTL')
        data = bytes([(func_val << 4) | rate_val, ttl_value]) + ((nonce << 2) | reserved).to_bytes(4, 'big')
        return cast('Schema_UnassignedOption', self._make_opt_unassigned(kind, data=data))

    @keyword_aliases({'length': ('counts', _TimestampLength)})
    def _make_opt_ts(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_TSOption]' = None, *,
                     counts: 'Optional[int]' = None,
                     overflow: 'int' = 0,
                     timestamp: 'Optional[list[int | timedelta] | dict[IPv4Address | str | int, int | timedelta]]' = None,
                     remaining: 'Optional[list[int]]' = None,
                     **kwargs: 'Any') -> 'Schema_TSOption':
        """Make IPv4 Timestamp (``TS``) option.

        Args:
            kind: option type code
            option: option data
            counts: maximum number of timestamps to record, at most nine for
                a :obj:`list` of timestamps and four for a :obj:`dict`, which
                fill the option's 40 octets (:rfc:`791#section-3.1`);
                :data:`None` is five, or four for a :obj:`dict`
            overflow: overflow count, i.e. the number of modules that could not
                register a timestamp (:rfc:`791#section-3.1`)
            timestamp: list of timestamps, i.e. the slots before the pointer, or
                a mapping of the addresses to their timestamps; an address may
                be anything :func:`~pcapkit.corekit.schema.ipaddress.parse_ip_address`
                accepts for IPv4; :data:`None` is an empty list
            remaining: raw 32-bit words for the slots at or beyond the pointer;
                the slots left over up to ``counts`` are zero
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``option`` is not given and ``timestamp`` is
                neither :data:`None`, a :obj:`list`, nor a :obj:`dict`, or
                ``counts`` is not a non-negative :obj:`int` the option has
                room for; or if ``overflow`` does not fit in four bits, or a
                timestamp or a word of ``remaining`` in 32 bits.
            FieldValueError: If an address is a :obj:`bool` or is not a valid
                IPv4 address.

        .. versionchanged:: 1.10.1

           ``timestamp`` takes a :obj:`tuple` as well, and an address repeated in a
           multidict once per timestamp, as the data model holds them, and ``counts``
           is taken from ``length``, the option length the model holds, so a rebuild
           from its fields keeps every slot; giving both ``counts`` and ``length``
           raises :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes it from its slots and its remainder
           rather than raising :exc:`AttributeError` (:issue:`4078`).

        """
        if option is not None:
            ts_list = []  # type: list[int]
            if isinstance(option.timestamp, tuple):
                for ts in option.timestamp:
                    # NOTE: An integer is the raw 32-bit field, written as
                    # is: a set high-order bit marks a non-standard time value.
                    if not isinstance(ts, int):
                        ts = ts // datetime.timedelta(milliseconds=1)
                        if ts.bit_length() > 31:
                            warn(f'{self.alias}: [OptNo {kind}] timestamp value is too large: {ts}', ProtocolWarning)
                            ts = ts | 0x80000000
                    ts_list.append(ts)
            else:
                for ip, ts in option.timestamp.items(True):
                    ts_list.append(int(parse_ip_address(ip, f'{self.alias}: [OptNo {kind}] timestamp address',
                                                        version=4)))
                    if not isinstance(ts, int):
                        ts = ts // datetime.timedelta(milliseconds=1)
                        if ts.bit_length() > 31:
                            warn(f'{self.alias}: [OptNo {kind}] timestamp value is too large: {ts}', ProtocolWarning)
                            ts = ts | 0x80000000
                    ts_list.append(ts)

            ts_list += getattr(option, 'remaining', ())
            remainder = getattr(option, 'remainder', b'')  # type: bytes
            # NOTE: A data model without its length takes its slots' and remainder's (#4078).
            length = getattr(option, 'length', None)
            if length is None:
                length = 4 + len(ts_list) * 4 + len(remainder)
            pointer = option.pointer
            overflow = option.overflow
            flag = option.flag
        else:
            ts_list = []
            remainder = b''
            if timestamp is None:
                timestamp = []
            # NOTE: A data model holds a tuple of timestamps, or a multidict of the
            # addresses and theirs, and the slot count by its ``length`` (#3602).
            if isinstance(cast('Any', timestamp), tuple):
                timestamp = list(cast('tuple[int | timedelta, ...]', timestamp))
            if isinstance(counts, _TimestampLength):
                counts = (counts - 4) // (8 if isinstance(timestamp, dict) else 4)
            # NOTE: The option is 40 octets at most (RFC 791): nine timestamps or
            # four address pairs. Not _make_uint, as that bound is no field width.
            room = 4 if isinstance(timestamp, dict) else 9
            if counts is None:
                counts = min(5, room)
            if isinstance(counts, bool) or not isinstance(counts, int) or not 0 <= counts <= room:
                raise ProtocolError(f'{self.alias}: invalid timestamp count: {counts!r}')
            if isinstance(timestamp, list):
                flag = Enum_TSFlag.Timestamp_Only  # type: ignore[assignment]
                length = 4 + counts * 4

                for index, ts in enumerate(timestamp):
                    if index >= counts:
                        warn(f'{self.alias}: [OptNo {kind}] too many timestamps: {len(timestamp)}', ProtocolWarning)
                        break

                    if not isinstance(ts, int):
                        ts = ts // datetime.timedelta(milliseconds=1)
                        if ts.bit_length() > 31:
                            warn(f'{self.alias}: [OptNo {kind}] timestamp value is too large: {ts}', ProtocolWarning)
                            ts = ts | 0x80000000
                    ts_list.append(ts)
            elif isinstance(timestamp, dict):
                flag = Enum_TSFlag.IP_with_Timestamp  # type: ignore[assignment]
                length = 4 + counts * 8

                pairs = timestamp.items(True) if isinstance(timestamp, OrderedMultiDict) else timestamp.items()
                for index, (addr, ts) in enumerate(pairs):
                    if index >= counts:
                        warn(f'{self.alias}: [OptNo {kind}] too many timestamps: {len(timestamp)}', ProtocolWarning)
                        break

                    ts_list.append(int(parse_ip_address(addr, f'{self.alias}: [OptNo {kind}] timestamp address',
                                                          version=4)))
                    if not isinstance(ts, int):
                        ts = ts // datetime.timedelta(milliseconds=1)
                        if ts.bit_length() > 31:
                            warn(f'{self.alias}: [OptNo {kind}] timestamp value is too large: {ts}', ProtocolWarning)
                            ts = ts | 0x80000000
                    if ts == 0:
                        flag = Enum_TSFlag.Prespecified_IP_with_Timestamp  # type: ignore[assignment]
                    ts_list.append(ts)
            else:
                raise ProtocolError(f'{self.alias}: [OptNo {kind}] invalid timestamp value: '
                                    f'must be a list or a dict, not {timestamp!r}')
            pointer = 5 + len(ts_list) * 4

            # NOTE: Every slot of the option is written, the empty ones as zero.
            slots = (length - 4) // 4
            ts_list = (ts_list + list(remaining or ()))[:slots]
            ts_list += [0] * (slots - len(ts_list))

        # NOTE: ``ts_data`` is the field; the derived ``data`` would draw only an
        # ``UnknownFieldWarning`` and drop every timestamp.
        return Schema_TSOption(
            type=kind,
            length=length,
            pointer=pointer,
            flags={
                'oflw': self._make_uint(overflow, bits=4, name='timestamp overflow count'),
                'flag': flag,
            },
            ts_data=[self._make_uint(word, bits=32, name='timestamp slot') for word in ts_list],
            remainder=remainder,
        )

    @keyword_aliases({'outbound': 'out', 'return': 'ret', 'originator': 'origin'})
    def _make_opt_tr(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_TROption]' = None, *,
                     id: 'int' = 0,
                     out: 'int' = 0,
                     ret: 'int' = 0,
                     origin: 'IPv4Address | str | bytes | int' = '127.0.0.1',
                     **kwargs: 'Any') -> 'Schema_TROption':
        """Make IPv4 Traceroute (``TR``) option.

        Args:
            kind: option type code
            option: option data
            id: ID number
            out: outbound hop count
            ret: return hop count
            origin: originator IP address
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``id``, ``out`` or ``ret`` does not fit in two
                octets.

        .. versionchanged:: 1.10.1

           ``out``, ``ret`` and ``origin`` are taken as ``outbound``, ``return`` and
           ``originator`` as well, the data model's names for them, so a rebuild from
           its fields keeps them; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if option is not None:
            id = option.id
            out = option.outbound
            ret = option['return']
            origin = option.originator

        return Schema_TROption(
            type=kind,
            length=12,
            id=self._make_uint(id, bits=16, name='traceroute ID number'),
            out=self._make_uint(out, bits=16, name='traceroute outbound hop count'),
            ret=self._make_uint(ret, bits=16, name='traceroute return hop count'),
            origin=origin,
        )

    @keyword_aliases({'flags': 'authorities'})
    def _make_opt_sec(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_SECOption]' = None, *,
                      level: 'Enum_ClassificationLevel | int' = Enum_ClassificationLevel.Unclassified,
                      authorities: 'Optional[list[Enum_ProtectionAuthority]]' = None,
                      **kwargs: 'Any') -> 'Schema_SECOption':
        """Make IPv4 Security (``SEC``) option.

        Args:
            kind: option type code
            option: option data
            level: classification level
            authorities: list of protection authority flags
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``level`` is a name, a :obj:`bool`, or a member
                or code that does not fit in one octet, or ``authorities``
                names a bit position that is not a protection authority -- a
                negative one, one that :rfc:`1108` reserves as a field
                termination indicator, or one past what the one-octet option
                length can count.

        Notes:
            :rfc:`1108#section-2.4` lays each protection authority octet out as
            seven authority bits followed by a *field termination indicator* in
            the low-order bit: ``1`` means another octet follows, ``0`` means
            this is the last. So the authority numbering skips every position that is a
            termination bit -- 7, 15, 23 -- which is what
            :meth:`_read_opt_sec` encodes by looping over ``range(7)`` per
            octet, and the reason ``Field_Termination_Indicator`` is rejected
            here rather than written: the enumeration names it as structure, and
            a value written there would be dropped on the way back in. See :issue:`537`.

            The indicators themselves are set from position, except that a
            parsed ``option`` whose ``termination`` covers every octet written
            gets back the bits it carried, so that a non-conforming indicator
            rebuilds as read.

        .. versionchanged:: 1.10.1

           ``authorities`` is taken as ``flags`` as well, the data model's name for it,
           so a rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes its width from its authorities rather
           than raising :exc:`AttributeError` (:issue:`4078`).

        """
        termination = ()  # type: tuple[bool, ...]
        if option is not None:
            level = option.level
            authorities = cast('list[Enum_ProtectionAuthority]', option.flags)
            termination = tuple(getattr(option, 'termination', ()))
        else:
            authorities = [] if authorities is None else authorities
        level_val = self._make_index(level, Enum_ClassificationLevel, bits=8,
                                     name='classification level')

        if authorities:
            for auth in authorities:
                # NOTE: 11 bits keeps the bitmap below 256 octets; the option
                # length below draws the exact line.
                self._make_uint(auth, bits=11, name='protection authority')
                if auth % 8 == 7:
                    # ``.name`` where there is one, rather than
                    # ``Enum_ProtectionAuthority.get(auth)``: that call runs
                    # ``_missing_`` for an unnamed index, which extends the
                    # enumeration as a side effect. An error path is the last
                    # place that should mutate a registry.
                    raise ProtocolError(f'{self.alias}: [OptNo {kind}] invalid protection '
                                        f'authority: {getattr(auth, "name", auth)} is a field '
                                        f'termination indicator, not an authority')

            # ``max_auth`` is the highest bit *index*, so the octet count comes
            # from the bit *count* one past it. Sizing from the index would put
            # a single ``GENSER`` (index 0) in a zero-octet bitmap and raise
            # ``IndexError``, and under-size by an octet at every exact
            # multiple of eight.
            max_auth = max(authorities)
            int_len = math.ceil((max_auth + 1) / 8)
        else:
            int_len = 0

        # A parsed option keeps its own width, so that octets which carry no
        # authority are not dropped on rebuild; one without its length takes its authorities' (#4078).
        if option is not None and getattr(option, 'length', None) is not None:
            int_len = max(int_len, option.length - 3)

        if int_len:
            data_list = [b'0' for _ in range(int_len * 8)]
            for auth in authorities:
                data_list[auth] = b'1'

            # The low-order bit of every octet but the last is ``1``, meaning
            # "another octet follows"; the last keeps its ``0``, which ends the
            # field. A parsed option instead writes back the indicators it
            # carried on the wire, conforming or not, so long as they still
            # cover every octet written.
            if len(termination) == int_len:
                for index, bit in enumerate(termination):
                    data_list[index * 8 + 7] = b'1' if bit else b'0'
            else:
                for index in range(int_len - 1):
                    data_list[index * 8 + 7] = b'1'

            data = int(b''.join(data_list), base=2).to_bytes(int_len, 'big', signed=False)
        else:
            data = b''

        return Schema_SECOption(
            type=kind,
            length=self._make_uint(3 + len(data), bits=8, name='option length'),
            level=level_val,
            data=data,
        )

    @keyword_aliases({'length': ('counts', _route_slots)})
    def _make_opt_lsr(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_LSROption]' = None, *,
                      counts: 'int' = 10,  # reasonable default
                      route: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                      remaining: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                      **kwargs: 'Any') -> 'Schema_LSROption':
        """Make IPv4 Loose Source and Record Route (``LSR``) option.

        Args:
            kind: option type code
            option: option data
            counts: maximum number of addresses to record
            route: list of IPv4 addresses as recorded routes, i.e. the
                address slots before the pointer
            remaining: list of IPv4 addresses for the address slots at or beyond
                the pointer; the slots left over up to ``counts`` are zero
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``counts`` is not a number of slots the
                one-octet length can count.

        .. versionchanged:: 1.10.1

           ``counts`` is taken from ``length`` as well, the option length the data model
           holds, so a rebuild from its fields keeps every address slot; a value given
           under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes it from its address slots rather than
           raising :exc:`AttributeError` (:issue:`4078`).

        """
        if option is not None:
            slots = list(option.route or ())  # type: list[IPv4Address | str | bytes | int]
            slots += getattr(option, 'remaining', ())
            pointer = option.pointer
            # NOTE: A data model without its length takes its slots' (#4078).
            length = getattr(option, 'length', None)
            if length is None:
                length = 3 + len(slots) * 4
        else:
            route = [] if route is None else route
            # NOTE: 63 slots fill the one-octet length: 3 + 4 * 63 = 255.
            counts = self._make_uint(counts, bits=6, name='address count')
            length = 3 + counts * 4
            pointer = 4 + min(len(route), counts) * 4

            # NOTE: Every address slot of the option is written, the empty ones
            # as ``0.0.0.0``.
            slots = (list(route[:counts]) + list(remaining or ()))[:counts]
            slots += [0] * (counts - len(slots))

        return Schema_LSROption(
            type=kind,
            length=length,
            pointer=pointer,
            route=slots,
        )

    def _make_opt_e_sec(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_ESECOption]' = None, *,
                       format: 'int' = 0,
                       info: 'Optional[bytes]' = None,
                       **kwargs: 'Any') -> 'Schema_ESECOption':
        """Make IPv4 Extended Security (``E-SEC``) option.

        Args:
            kind: option type code
            option: option data
            format: additional security information format code
            info: additional security information
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``format`` does not fit in one octet.

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes it from its ``info`` rather than
           raising :exc:`AttributeError` (:issue:`4078`).

        """
        length = None  # type: Optional[int]
        if option is not None:
            length = getattr(option, 'length', None)
            format = option.format
            info = option.info
        # NOTE: A data model without its length takes its information's (#4078).
        if length is None:
            length = (3 + len(info)) if info is not None else 3

        return Schema_ESECOption(
            type=kind,
            length=length,
            format=self._make_uint(format, bits=8, name='E-SEC format code'),
            info=info,
        )

    def _make_opt_sid(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_SIDOption]' = None, *,
                      sid: 'int' = 0,
                      **kwargs: 'Any') -> 'Schema_SIDOption':
        """Make IPv4 Stream ID (``SID``) option.

        Args:
            kind: option type code
            option: option data
            sid: stream ID
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``sid`` does not fit in two octets.

        """
        if option is not None:
            sid = option.sid

        return Schema_SIDOption(
            type=kind,
            length=4,
            sid=self._make_uint(sid, bits=16, name='stream ID'),
        )

    @keyword_aliases({'length': ('counts', _route_slots)})
    def _make_opt_ssr(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_SSROption]' = None, *,
                      counts: 'int' = 10,  # reasonable default
                      route: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                      remaining: 'Optional[list[IPv4Address | str | bytes | int]]' = None,
                      **kwargs: 'Any') -> 'Schema_SSROption':
        """Make IPv4 Strict Source Route (``SSR``) option.

        Args:
            kind: option type code
            option: option data
            counts: maximum number of addresses to record
            route: list of IPv4 addresses as recorded routes, i.e. the
                address slots before the pointer
            remaining: list of IPv4 addresses for the address slots at or beyond
                the pointer; the slots left over up to ``counts`` are zero
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``counts`` is not a number of slots the
                one-octet length can count.

        .. versionchanged:: 1.10.1

           ``counts`` is taken from ``length`` as well, the option length the data model
           holds, so a rebuild from its fields keeps every address slot; a value given
           under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.13.0

           An ``option`` without ``length`` takes it from its address slots rather than
           raising :exc:`AttributeError` (:issue:`4078`).

        """
        if option is not None:
            slots = list(option.route or ())  # type: list[IPv4Address | str | bytes | int]
            slots += getattr(option, 'remaining', ())
            pointer = option.pointer
            # NOTE: A data model without its length takes its slots' (#4078).
            length = getattr(option, 'length', None)
            if length is None:
                length = 3 + len(slots) * 4
        else:
            route = [] if route is None else route
            # NOTE: 63 slots fill the one-octet length: 3 + 4 * 63 = 255.
            counts = self._make_uint(counts, bits=6, name='address count')
            length = 3 + counts * 4
            pointer = 4 + min(len(route), counts) * 4

            # NOTE: Every address slot of the option is written, the empty ones
            # as ``0.0.0.0``.
            slots = (list(route[:counts]) + list(remaining or ()))[:counts]
            slots += [0] * (counts - len(slots))

        return Schema_SSROption(
            type=kind,
            length=length,
            pointer=pointer,
            route=slots,
        )

    def _make_opt_rtralt(self, kind: 'Enum_OptionNumber', option: 'Optional[Data_RTRALTOption]' = None, *,
                         alert: 'Enum_RouterAlert | int' = Enum_RouterAlert.Aggregated_Reservation_Nesting_Level_0,
                         **kwargs: 'Any') -> 'Schema_RTRALTOption':
        """Make IPv4 Router Alert (``RTRALT``) option.

        Args:
            kind: option type code
            option: option data
            alert: router alert type
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the router alert value is a name, a
                :obj:`bool`, or a member or code that does not fit in two
                octets.

        """
        alert_val = self._make_index(alert if option is None else option.alert, Enum_RouterAlert,
                                     bits=16, name='router alert value')
        return Schema_RTRALTOption(
            type=kind,
            length=4,
            alert=alert_val,
        )

    def _read_ipv4_addr(self) -> 'IPv4Address':
        """Read IP address.

        Returns:
            Parsed IP address.

        """
        _byte = self._read_fileng(4)
        # _addr = '.'.join([str(_) for _ in _byte])
        # return _addr
        return ipaddress.ip_address(_byte)  # type: ignore[return-value]

    def _read_ipv4_opt_type(self, code: 'int') -> 'Data_OptionType':
        """Read option type field.

        Arguments:
            code: option kind value

        Returns:
            Extracted IPv4 option type, as an object of the option flag (copied
            flag), option class, and option number.

        """
        oflg = bool(code >> 7)
        ocls = Enum_OptionClass.get((code >> 5) & 0b11)
        onum = code & 0b11111

        return Data_OptionType.from_dict({
            'change': oflg,
            'class': ocls,
            'number': onum,
        })

    def _reread_option(self, octets: 'bytes') -> 'Optional[Data_Option]':
        """Read the octets of one option as a header holding them alone reads them.

        Args:
            octets: Octets of the option.

        Returns:
            The first option they read as, or :data:`None` where they
            read as none.

        .. versionadded:: 1.10.0

        """
        # NOTE: Written out, as a fresh option list drops a NOP or an EOOL; the protocol is Reserved.
        area = octets + bytes(pad_length(len(octets), 4))
        size = IPV4_HEADER_LEN + len(area)
        header = type(self)(bytes([0x40 | size // 4, 0]) + size.to_bytes(2, 'big') + bytes(4) + bytes([64, 255])
                            + bytes(10) + area)
        options = header.info.get('options', OrderedMultiDict())
        return next((option for _, option in options.items(multi=True)), None)

    def _ah_input(self, ah: 'AH') -> 'tuple[bytes, Optional[bytes], IPv4Address]':
        """Give what the ICV of the Authentication Header this layer carries covers of it.

        That is this header as :rfc:`4302#section-3.3.3.1.1` has the receiver
        see it: DSCP and ECN, the flags and fragment offset, TTL and the
        checksum zeroed, and the destination that of a source route's last
        address while it has any left. Each option is zeroed whole unless
        Appendix A1 has it immutable, by type: End of Option List, No
        Operation, Security, Extended Security, Commercial Security, Router
        Alert and Sender Directed Multi-Destination Delivery. Any octets after
        an End of Option List are kept. See :meth:`AH._verify_icv
        <pcapkit.protocols.internet.ah.protocol.AH._verify_icv>`.

        With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, it is
        what ``zero_mutable_fields`` in Scapy's :file:`scapy/layers/ipsec.py`
        gives on receipt (:ref:`mimic-mode-ah`): a fragment is not refused,
        the destination is as captured, and each option is zeroed whole unless
        its number, the low five bits of its type, is that of one Appendix A1
        has immutable, the options read by number through the whole field, End
        of Option List and No Operation in one octet and any other by its
        Length. The octets after the datagram are covered too.

        Args:
            ah: The Authentication Header this layer carries as its payload.

        Returns:
            This header as the receiver sees it; the octets from ``ah`` to the
            end of the datagram, or :data:`None` where fewer were captured;
            and the final destination.

        Raises:
            ProtocolError: Quietly, if this layer is a fragment, which
                :rfc:`4302#section-3.4.1` has reassembled first, or Total
                Length ends inside ``ah``.

        .. versionadded:: 1.11.0

        """
        info = self._info
        scapy = engine_verdict(MIMIC_RULES.ah_input) == Verdict.ZERO_MUTABLE_FIELDS
        if (info.offset or info.flags.mf) and not scapy:
            raise ProtocolError(f'{self.alias}: fragment; the ICV covers the reassembled '
                                f'datagram (RFC 4302 s3.4.1)', quiet=True)
        hdr_len, total = info.hdr_len, info.len
        if total < hdr_len + ah.length:
            raise ProtocolError(f'{self.alias}: Total Length {total} ends inside the '
                                f'Authentication Header', quiet=True)

        header = bytearray(self._data[:hdr_len])
        dst = info.dst.packed
        immutable = (Enum_OptionNumber.EOOL, Enum_OptionNumber.NOP, Enum_OptionNumber.SEC,
                     Enum_OptionNumber.E_SEC, Enum_OptionNumber.CIPSO, Enum_OptionNumber.RTRALT,
                     Enum_OptionNumber.SDB)
        if scapy:
            _scapy_ah_options(header, {kind & 0b11111 for kind in immutable})
        else:
            offset = IPV4_HEADER_LEN
            for kind, option in info.get('options', OrderedMultiDict()).items(multi=True):
                if kind == Enum_OptionNumber.EOOL:
                    break
                route = cast('Data_LSROption', option)  # or SSR, which has the same fields
                if kind in (Enum_OptionNumber.LSR, Enum_OptionNumber.SSR) and route.remaining:
                    dst = route.remaining[-1].packed
                if kind not in immutable:
                    header[offset:offset + option.length] = bytes(option.length)
                offset += option.length

        header[1] = 0
        # NOTE: Scapy keeps the Fragment Offset, but one read here is 0: a later fragment stays Raw.
        header[6:9] = bytes(3)
        header[10:12] = bytes(2)
        header[IPV4_HEADER_LEN - 4:IPV4_HEADER_LEN] = dst  # the Destination Address ends the fixed header
        data = self._data
        rest = (data[hdr_len:] if scapy else data[hdr_len:total]) if len(data) >= total else None
        return bytes(header), rest, cast('IPv4Address', ipaddress.ip_address(dst))
