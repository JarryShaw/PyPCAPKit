# -*- coding: utf-8 -*-
"""IPv6-Opts - Destination Options for IPv6
==============================================

.. module:: pcapkit.protocols.internet.ipv6_opts.protocol

:mod:`pcapkit.protocols.internet.ipv6_opts.protocol` contains
:class:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts`
only, which implements the extractor for Destination Options
for IPv6 (IPv6-Opts) [*]_, whose structure is described
as below:

======= ========= =================== =================================
Octets      Bits        Name                    Description
======= ========= =================== =================================
  0           0   ``opts.next``             Next Header
  1           8   ``opts.length``           Header Extension Length
  2          16   ``opts.options``          Options
======= ========= =================== =================================

.. [*] https://en.wikipedia.org/wiki/IPv6_packet#Hop-by-hop_options_and_destination_options

"""
import collections
import collections.abc
import datetime
import ipaddress
import math
from typing import TYPE_CHECKING, cast, overload

from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ipv6.option_action import OptionAction as Enum_OptionAction
from pcapkit.const.ipv6.qs_function import QSFunction as Enum_QSFunction
from pcapkit.const.ipv6.router_alert import RouterAlert as Enum_RouterAlert
from pcapkit.const.ipv6.seed_id import SeedID as Enum_SeedID
from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode as Enum_SMFDPDMode
from pcapkit.const.ipv6.tagger_id import TaggerID as Enum_TaggerID
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.crc import calipso_checksum, verify_calipso
from pcapkit.corekit.checksum.spec import (Algorithm, Checksum, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import check_declared, declared_octets, keep_declared
from pcapkit.corekit.schema.ext_len import ext_len_to_octets, octets_to_ext_len
from pcapkit.corekit.schema.padding import check_padding, make_pad_options, pad_option_length
from pcapkit.corekit.schema.short_read import cut_at, field_cut
from pcapkit.corekit.sentinels import NO_VALUE
from pcapkit.protocols.data import Data
from pcapkit.protocols.internet.ipv6_ext.mimic import MIMIC_RULES
from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
from pcapkit.protocols.internet.ipv6_ext.schema import option_length
from pcapkit.protocols.internet.ipv6_opts.data import CALIPSOOption as Data_CALIPSOOption
from pcapkit.protocols.internet.ipv6_opts.data import DFFFlags as Data_DFFFlags
from pcapkit.protocols.internet.ipv6_opts.data import HomeAddressOption as Data_HomeAddressOption
from pcapkit.protocols.internet.ipv6_opts.data import ILNPOption as Data_ILNPOption
from pcapkit.protocols.internet.ipv6_opts.data import IPDFFOption as Data_IPDFFOption
from pcapkit.protocols.internet.ipv6_opts.data import IPv6_Opts as Data_IPv6_Opts
from pcapkit.protocols.internet.ipv6_opts.data import JumboPayloadOption as Data_JumboPayloadOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    LineIdentificationOption as Data_LineIdentificationOption
from pcapkit.protocols.internet.ipv6_opts.data import MPLFlags as Data_MPLFlags
from pcapkit.protocols.internet.ipv6_opts.data import MPLOption as Data_MPLOption
from pcapkit.protocols.internet.ipv6_opts.data import Option as Data_Option
from pcapkit.protocols.internet.ipv6_opts.data import PadOption as Data_PadOption
from pcapkit.protocols.internet.ipv6_opts.data import PDMOption as Data_PDMOption
from pcapkit.protocols.internet.ipv6_opts.data import QuickStartOption as Data_QuickStartOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    QuickStartReportOption as Data_QuickStartReportOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    QuickStartRequestOption as Data_QuickStartRequestOption
from pcapkit.protocols.internet.ipv6_opts.data import RouterAlertOption as Data_RouterAlertOption
from pcapkit.protocols.internet.ipv6_opts.data import RPLFlags as Data_RPLFlags
from pcapkit.protocols.internet.ipv6_opts.data import RPLOption as Data_RPLOption
from pcapkit.protocols.internet.ipv6_opts.data import SMFDPDOption as Data_SMFDPDOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    SMFHashBasedDPDOption as Data_SMFHashBasedDPDOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    SMFIdentificationBasedDPDOption as Data_SMFIdentificationBasedDPDOption
from pcapkit.protocols.internet.ipv6_opts.data import \
    TunnelEncapsulationLimitOption as Data_TunnelEncapsulationLimitOption
from pcapkit.protocols.internet.ipv6_opts.data import UnassignedOption as Data_UnassignedOption
from pcapkit.protocols.internet.ipv6_opts.schema import CALIPSOOption as Schema_CALIPSOOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    HomeAddressOption as Schema_HomeAddressOption
from pcapkit.protocols.internet.ipv6_opts.schema import ILNPOption as Schema_ILNPOption
from pcapkit.protocols.internet.ipv6_opts.schema import IPDFFOption as Schema_IPDFFOption
from pcapkit.protocols.internet.ipv6_opts.schema import IPv6_Opts as Schema_IPv6_Opts
from pcapkit.protocols.internet.ipv6_opts.schema import \
    JumboPayloadOption as Schema_JumboPayloadOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    LineIdentificationOption as Schema_LineIdentificationOption
from pcapkit.protocols.internet.ipv6_opts.schema import MPLOption as Schema_MPLOption
from pcapkit.protocols.internet.ipv6_opts.schema import PadOption as Schema_PadOption
from pcapkit.protocols.internet.ipv6_opts.schema import PDMOption as Schema_PDMOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    QuickStartReportOption as Schema_QuickStartReportOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    QuickStartRequestOption as Schema_QuickStartRequestOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    RouterAlertOption as Schema_RouterAlertOption
from pcapkit.protocols.internet.ipv6_opts.schema import RPLOption as Schema_RPLOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    SMFHashBasedDPDOption as Schema_SMFHashBasedDPDOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    SMFIdentificationBasedDPDOption as Schema_SMFIdentificationBasedDPDOption
from pcapkit.protocols.internet.ipv6_opts.schema import \
    TunnelEncapsulationLimitOption as Schema_TunnelEncapsulationLimitOption
from pcapkit.protocols.internet.ipv6_opts.schema import UnassignedOption as Schema_UnassignedOption
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _layout
from pcapkit.protocols.schema import Schema
from pcapkit.utilities.conformance import engine_verdict, nonconforming
from pcapkit.utilities.contextvars import constructing
from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError, UnsupportedCall
from pcapkit.utilities.functools import keyword_aliases
from pcapkit.utilities.warnings import ProtocolWarning, RegistryWarning, warn

if TYPE_CHECKING:
    from datetime import timedelta
    from ipaddress import IPv4Address, IPv6Address
    from typing import IO, Any, Callable, DefaultDict, Literal, NoReturn, Optional

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.checksum.spec import Context
    from pcapkit.corekit.protochain import ProtoChain
    from pcapkit.protocols.internet.ipv6_opts.schema import Option as Schema_Option
    from pcapkit.protocols.internet.ipv6_opts.schema import \
        QuickStartOption as Schema_QuickStartOption
    from pcapkit.protocols.internet.ipv6_opts.schema import SMFDPDOption as Schema_SMFDPDOption
    from pcapkit.protocols.protocol import ProtocolBase

    Option = OrderedMultiDict[Enum_Option, Data_Option]
    OptionParser = Callable[[Schema_Option, NamedArg(Option, 'options')], Data_Option]
    OptionConstructor = Callable[[Enum_Option,
                                  DefaultArg(Optional[Data_Option]), KwArg(Any)], Schema_Option]

__all__ = ['IPv6_Opts']


def _verify_calipso(alias: 'str', data: 'bytes', field: 'bytes') -> 'ChecksumStatus':  # pylint: disable=unused-argument
    """Verify the Checksum of a CALIPSO option.

    Args:
        alias: Protocol alias, to name in the warning.
        data: Octets of the option as captured, from its Option Type on.
        field: The Checksum field, which ``data`` holds too.

    Returns:
        What :func:`~pcapkit.corekit.checksum.crc.verify_calipso` gives.

    """
    return verify_calipso(alias, data)


def _calipso_cover(layer: 'IPv6_Opts', octets: 'bytes', schema: 'Schema_CALIPSOOption', context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets a parse verifies the checksum of a CALIPSO option over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema of the option.
        context: What the enclosing layer handed the layer.

    Returns:
        The option as its schema packs it back, which holds only what was
        captured of it.

    """
    return Cover(bytes(schema))


#: Checksum of a CALIPSO option, a structure inside the header, which
#: :meth:`IPv6_Opts._read_opt_calipso` verifies and
#: :meth:`IPv6_Opts._make_opt_calipso` computes: the CRC-16 of
#: :rfc:`5570#section-5.1.7`.
_CALIPSO_CHECKSUM = Checksum(field='checksum', algorithm=Algorithm(verify=_verify_calipso, compute=calipso_checksum),
                             read=_calipso_cover)


class IPv6_Opts(IPv6_Ext[Data_IPv6_Opts, Schema_IPv6_Opts],
                schema=Schema_IPv6_Opts, data=Data_IPv6_Opts):
    """This class implements Destination Options for IPv6.

    This class parses the following IPv6 destination options, which are
    registered in the
    :attr:`self.__option__ <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts.__option__>`
    attribute:

    .. list-table::
       :header-rows: 1

       * - Option Code
         - Option Parser
         - Option Constructor
       * - :attr:`~pcapkit.const.ipv6.option.Option.Pad1`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_pad`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_pad`
       * - :attr:`~pcapkit.const.ipv6.option.Option.PadN`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_pad`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_pad`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Tunnel_Encapsulation_Limit`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_tun`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_tun`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Router_Alert`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_ra`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_ra`
       * - :attr:`~pcapkit.const.ipv6.option.Option.CALIPSO`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_calipso`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_calipso`
       * - :attr:`~pcapkit.const.ipv6.option.Option.SMF_DPD`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_smf_dpd`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_smf_dpd`
       * - :attr:`~pcapkit.const.ipv6.option.Option.PDM`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_pdm`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_pdm`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Quick_Start`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_qs`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_qs`
       * - :attr:`~pcapkit.const.ipv6.option.Option.RPL_Option_0x23`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_rpl`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_rpl`
       * - :attr:`~pcapkit.const.ipv6.option.Option.RPL_Option_0x63`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_rpl`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_rpl`
       * - :attr:`~pcapkit.const.ipv6.option.Option.MPL_Option`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_mpl`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_mpl`
       * - :attr:`~pcapkit.const.ipv6.option.Option.ILNP_Nonce`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_ilnp`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_ilnp`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Line_Identification_Option`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_lio`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_lio`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Jumbo_Payload`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_jumbo`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_jumbo`
       * - :attr:`~pcapkit.const.ipv6.option.Option.Home_Address`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_home`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_home`
       * - :attr:`~pcapkit.const.ipv6.option.Option.IP_DFF`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_ip_dff`
         - :meth:`~pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._make_opt_ip_dff`

    .. versionchanged:: 1.5.0

       * The ILNP nonce is sized with a ceiling rather than a floor
         (:issue:`601`).
       * The RPL option keeps its reserved flag bits on rebuild and accepts
         :rfc:`6553` sub-TLVs (:issue:`1199`).
       * A rebuild reproduces the option area byte for byte: its padding, a
         PadN with no data, the SMF_DPD, CALIPSO, PDM and ILNP Nonce options,
         and unassigned Quick-Start function codes (:issue:`1200`,
         :issue:`1228`, :issue:`1229`, :issue:`1232` to :issue:`1234`,
         :issue:`1237`); a CALIPSO option keeps its trailing pad and its
         length (:issue:`1403`).
       * The MPL, ``IP_DFF`` and Quick-Start options keep their reserved bits
         on rebuild, and ``IP_DFF`` takes the ``Opt Data Len`` of ``3`` that
         :rfc:`6971` Errata ID 3937 gives, where it took ``2`` (:issue:`1235`).
       * A PadN option's data and the "Not Used" octet of a Quick-Start report
         are kept as captured rather than zeroed (:issue:`1223`).

    .. versionchanged:: 1.6.0

       * A Quick-Start rate the four-bit rate code cannot carry, or a TTL,
         nonce or reserved value outside its field, raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than a bare
         :exc:`ValueError`, an :exc:`OverflowError` or a
         :exc:`~pcapkit.utilities.exceptions.FieldValueError`, or a different
         value written in its place (:issue:`2617`).
       * The Quick-Start maker builds an unassigned function code as an
         unassigned option, the form the reader keeps one in (:issue:`2617`).
       * An option maker given a value its fixed-width field cannot carry --
         negative, too wide, or a :obj:`bool` for a field wider than one bit
         -- raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather
         than writing a different value or raising another exception; so
         does :meth:`make` for options too long for the ``Hdr Ext Len``
         (:issue:`2614`).
       * A PDM scale, given or derived from its delta, that does not fit its
         octet raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`,
         where it warned and was written wrapped (:issue:`2614`).
       * Each enumeration field of :meth:`make` and of the option makers,
         including the type of each option given to :meth:`make`, takes a
         member or an :class:`int` code, resolved with the enumeration's
         ``get``; a name, a :obj:`bool` for a field wider than one bit, or a
         code the field cannot carry raises
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than
         resolving against an enumeration inferred from the caller's frame,
         writing a different value or raising another exception
         (:issue:`2594`).
       * The CALIPSO option's checksum and the "Not Used" octet of a
         Quick-Start report, given the wrong number of octets, raise
         :exc:`~pcapkit.utilities.exceptions.ProtocolError`, rather than being
         padded or cut to their field (:issue:`2676`).
       * An option given to :meth:`make` as empty raw octets, which hold no
         type octet, raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`
         rather than an :exc:`IndexError` (:issue:`2723`).

    .. versionremoved:: 1.6.0

       The ``*_default``, ``*_namespace`` and ``*_reversed`` arguments that
       went with each enumeration field of :meth:`make` and of the option
       makers -- ``next``, ``alert``, ``mode``, ``tid_type``, ``func`` and
       ``seed_type``; resolve a name with
       :meth:`~pcapkit.protocols.protocol.Protocol.resolve_index` first
       (:issue:`2594`).

    .. versionchanged:: 1.12.1

       A header refused reports none of its options' warnings (:issue:`3884`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Option code to method mapping, see :meth:`_read_ipv6_opts` and/or
    #: :meth:`_make_ipv6_opts`. A :obj:`str` value names the methods
    #: ``_read_opt_${name}`` and ``_make_opt_${name}``, falling back to
    #: ``_read_opt_none`` / ``_make_opt_none`` when they do not exist; any other
    #: value is a ``(parser, constructor)`` pair of callables.
    __option__ = collections.defaultdict(
        lambda: 'none',
        {
            Enum_Option.Pad1:                       'pad',      # [RFC 8200] 0
            Enum_Option.PadN:                       'pad',      # [RFC 8200]
            Enum_Option.Tunnel_Encapsulation_Limit: 'tun',      # [RFC 2473] 1
            Enum_Option.Router_Alert:               'ra',       # [RFC 2711] 2
            Enum_Option.CALIPSO:                    'calipso',  # [RFC 5570]
            Enum_Option.SMF_DPD:                    'smf_dpd',  # [RFC 6621]
            Enum_Option.PDM:                        'pdm',      # [RFC 8250] 10
            Enum_Option.RPL_Option_0x23:            'rpl',      # [RFC 9008]
            Enum_Option.Quick_Start:                'qs',       # [RFC 4782][RFC Errata 2034] 6
            Enum_Option.RPL_Option_0x63:            'rpl',      # [RFC 6553]
            Enum_Option.MPL_Option:                 'mpl',      # [RFC 7731]
            Enum_Option.ILNP_Nonce:                 'ilnp',     # [RFC 6744]
            Enum_Option.Line_Identification_Option: 'lio',      # [RFC 6788]
            Enum_Option.Jumbo_Payload:              'jumbo',    # [RFC 2675]
            Enum_Option.Home_Address:               'home',     # [RFC 6275]
            Enum_Option.IP_DFF:                     'ip_dff',   # [RFC 6971]
        },
    )  # type: DefaultDict[Enum_Option | int, str | tuple[OptionParser, OptionConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Destination Options for IPv6"]':
        """Name of current protocol."""
        return 'Destination Options for IPv6'

    @property
    def alias(self) -> 'Literal["IPv6-Opts"]':
        """Acronym of corresponding protocol."""
        return 'IPv6-Opts'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.length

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
             **kwargs: 'Any') -> 'Data_IPv6_Opts':  # pylint: disable=unused-argument
        """Read Destination Options for IPv6.

        Structure of IPv6-Opts header [:rfc:`8200`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
           |                                                               |
           .                                                               .
           .                            Options                            .
           .                                                               .
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            extension: If the packet is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        ipv6_opts = Data_IPv6_Opts(
            next=schema.next,
            length=ext_len_to_octets(schema.len),
            options=self._read_ipv6_opts(schema.len * 8 + 6),
        )

        if extension:
            # NOTE: As an IPv6 extension header the upper layer belongs to the enclosing
            # IPv6 header, so hold NoPayload here so that membership does not raise (#2487).
            self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
            return ipv6_opts
        # NOTE: The packet info goes on, so a UDP knows its IP layer by its ``src`` (#3947).
        return self._decode_next_layer(ipv6_opts, schema.next, length - ipv6_opts.length,
                                       packet=kwargs.get('packet'))

    def make(self, *,
             next: 'Enum_TransType | int' = Enum_TransType.UDP,
             options: 'Optional[list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option]' = None,  # pylint: disable=line-too-long
             payload: 'bytes | ProtocolBase | Schema' = b'',
             len: 'Optional[int]' = None,  # pylint: disable=redefined-builtin
             **kwargs: 'Any') -> 'Schema_IPv6_Opts':
        """Make (construct) packet data.

        Args:
            next: Next header type.
            options: Destination Options.
            payload: Payload of current protocol.
            len: ``Hdr Ext Len`` to declare, rather than the one the options
                fill. A header the capture cut short declares one its parsed
                options do not fill, which :meth:`from_data` passes on, so that
                the rebuild declares it too (:issue:`2694`). Options that fill
                less than it declares are not padded out to it, so the header
                then declares more octets than it packs, as a cut one does.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``next``, or the type of an option, is a name, a
                :obj:`bool`, or a member or code that does not fit in one
                octet; or if the options make a header too long for its
                one-octet ``Hdr Ext Len``, or longer than ``len`` declares.

        .. versionchanged:: 1.6.0

           Takes ``len``, the ``Hdr Ext Len`` of a header the capture cut short
           (:issue:`2694`).

        .. versionchanged:: 1.12.1

           A Quick-Start or SMF DPD option holding a field only the other layout
           has is refused (:issue:`3883`).

        """
        next_value = self._make_index(next, Enum_TransType, bits=8, name='next header')

        # NOTE: No options still means six octets of padding options; returning ``[], 0``
        # would emit the fixed two octets alone under a ``Hdr Ext Len`` of ``-1``.
        options_value, total_length = self._make_ipv6_opts(
            options if options is not None else [])

        # NOTE: ``_make_ipv6_opts`` has aligned the header, so this division is
        # exact and rounding up is unnecessary.
        length = self._make_uint((total_length - 6) // 8, bits=8, name='Hdr Ext Len')
        if len is not None:
            length = self._make_uint(len, bits=8, name='Hdr Ext Len')
            if length * 8 + 6 < total_length:
                raise ProtocolError(f'{self.alias}: Hdr Ext Len {length} declares fewer octets '
                                    f'than the options take ({total_length})')

        return Schema_IPv6_Opts(
            next=next_value,
            len=length,
            options=options_value,
            payload=payload,
        )

    @classmethod
    def register_option(cls, code: 'Enum_Option', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register an option parser.

        Args:
            code: IPv6-Opts option code.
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
    def id(cls) -> 'tuple[Literal["IPv6_Opts"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('IPv6_Opts',)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.IPv6_Opts  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: The fields of its data models a rebuild computes (:issue:`4409`).
    __rebuild_computed__ = {
        Data_IPv6_Opts: ('length',),
        # NOTE: An option's type is its code, given apart from its fields, and its action and change are read off it.
        Data_Option: ('type', 'action', 'change', 'length'),
        Data_CALIPSOOption: ('cmpt_len', 'checksum_status'),
        Data_LineIdentificationOption: ('line_id_len',),
        Data_SMFIdentificationBasedDPDOption: ('tid_len',),
    }

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    @overload
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., *,  # pylint: disable=arguments-differ
                      extension: 'bool' = ..., **kwargs: 'Any') -> 'None': ...

    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...  # pylint: disable=arguments-differ

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None, length: 'Optional[int]' = None, *,  # pylint: disable=arguments-differ
                      extension: 'bool' = False, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            extension: If the protocol is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            For construction arguments, please refer to :meth:`self.make <IPv6_Opts.make>`.

        """
        #: bool: If the protocol is used as an IPv6 extension header.
        self._extf = extension

        # call super __post_init__
        super().__post_init__(file, length, extension=extension, **kwargs)  # type: ignore[arg-type]

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object.

        Eight octets: the two fixed ones and the options that
        :rfc:`8200#section-4.6` counts in the first 8-octet unit.

        """
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IPv6_Opts') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``len``.

        .. versionchanged:: 1.13.0

           Derived from :attr:`__rebuild_aliases__` but for ``len``, so a ``next`` or
           ``options`` absent from ``data`` is left out, for :meth:`make`'s default
           (:issue:`4407`).

        """
        # NOTE: A header the capture cut short declares an area its parsed options
        # do not fill, and is rebuilt with the Hdr Ext Len it declared (#2694).
        return {**super()._make_data(data), 'len': octets_to_ext_len(data.length) if cut_at(data) is not None else None}

    def _read_ipv6_opts(self, length: 'int') -> 'Option':
        """Read IPv6-Opts options.

        Args:
            length: Length of the options area, in octets.

        Returns:
            Extracted IPv6-Opts options

        Raises:
            ProtocolError: If the parsed options do not total exactly ``length``
                octets, unless the capture cut the header short, as its short
                read records. Or if the capture cut an option short and its
                parser refuses the zeros it lacks, or its maker does not write
                the octets captured back.

        .. versionchanged:: 1.6.0

           A header the capture cut short reads as the short read it is, and an
           option it cuts as its parser reads the zeros it lacks, rather than
           being refused (:issue:`2694`).

        .. versionchanged:: 1.10.0

           An option whose ``Opt Data Len`` disagrees with its fields, which the
           option list warns of, is read from its fields, and its data keeps
           the octets that length declares for the rebuild to write, through
           :func:`~pcapkit.corekit.schema.declared_length.keep_declared`
           (:issue:`3258`).

        """
        counter = 0                   # length of read options
        options = OrderedMultiDict()  # type: Option

        for schema in self.__header__.options:
            dscp = schema.type
            name = self._lookup_registry(self.__option__, dscp)

            if isinstance(name, str):
                meth_name = f'_read_opt_{name}'
                meth = cast('OptionParser',
                            getattr(self, meth_name, self._read_opt_none))
                maker = cast('OptionConstructor',
                             getattr(self, f'_make_opt_{name}', self._make_opt_none))
            else:
                meth, maker = name

            # NOTE: A capture-cut option reads its missing octets as zeros; it stands if its parser
            # takes them and its maker writes the captured ones back (#2694), or is refused (#1325).
            declared = declared_octets(schema, option_length)
            if cut_at(schema) is not None and declared is None:
                try:
                    with CaughtByCaller(BaseError):
                        data = meth(schema, options=options)
                        made = maker(dscp, data).pack()[:len(schema)]
                except BaseError as error:
                    raise ProtocolError(f'{self.alias}: [OptNo {dscp}] option cut short: {error}') from error
                if made != bytes(schema):
                    raise ProtocolError(f'{self.alias}: [OptNo {dscp}] option cut short does not '
                                        'rebuild as captured')
            else:
                data = meth(schema, options=options)

            # record option data
            options.add(dscp, keep_declared(data, declared))
            counter += len(schema) if declared is None else len(declared)

        # check threshold, which a header the capture cut short falls short of (#2694)
        if counter != length and cut_at(self.__header__) is None:
            raise ProtocolError('IPv6-Opts: invalid format')
        return options

    def _make_ipv6_opts(self, options: 'list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option') -> 'tuple[list[Schema_Option | bytes], int]':  # pylint: disable=line-too-long
        """Make options for IPv6-Opts.

        Args:
            options: IPv6-Opts options

        Returns:
            Tuple of options and total length of options.

        Raises:
            ProtocolError: If the type of an option, given in a ``(type,
                kwargs)`` pair or as the key of a container, is a name, a
                :obj:`bool` or a code its field cannot carry, or if an option
                given as raw octets is empty (:issue:`2723`); or, on a
                construction, if an option's ``__declared__`` octets read as
                other fields than its own, through
                :func:`~pcapkit.corekit.schema.declared_length.check_declared`, or
                if a listed ``PadN``, as a pair, its ``opt`` included, raw octets
                or a schema, has a ``pad`` that is not zeros, through
                :func:`~pcapkit.corekit.schema.padding.check_padding`.
            UnexpectedKeyword: If a keyword given for an option is none its
                builder declares (:issue:`3572`), or one only the other layout
                of a Quick-Start or SMF DPD option has (:issue:`3883`).
            TypeError: If ``options`` is neither a :obj:`list` nor a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        Note:
            Options given as a :obj:`list` are fresh input: padding options in
            it are dropped, and padding is inserted after each option to align
            the header. Options given as a
            :class:`~pcapkit.corekit.multidict.MultiDict`, such as the
            :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo` of parsed
            data, are emitted in order with their own padding options kept, and
            padding is added only at the end if the header is not aligned.

            The returned length is that of the options area alone, the value
            :meth:`make` derives the ``Hdr Ext Len`` field from. Since the two
            octets of the fixed header precede it, an options area is well
            formed only when it is 2 octets short of a multiple of 8 --
            including when it holds no real options at all, in which case it is
            6 octets of pure padding rather than empty.

        .. versionchanged:: 1.13.0

           Builds a parsed collection's item given as a mapping, as a plain
           :class:`~pcapkit.corekit.infoclass.Info` or as a data model short of a field
           as the same fields given as a pair, a missing one at its keyword's default
           (:issue:`4074`).

           Refuses a data model item's key that no field of its data models, nor a
           keyword, names, as its mapping does (:issue:`4079`).

           Refuses, on a construction, a listed ``PadN`` whose ``pad`` is not zeros,
           in any form, though the list drops it, as :ref:`rfc-conformance` has
           padding its RFC calls zero (:issue:`3945`).

           Refuses ``options`` given as another type, such as a :obj:`dict`, with a
           :exc:`TypeError` naming it, rather than one from its ``items``
           (:issue:`4212`).

        """
        self._check_collection(options, name='options')
        total_length = 0
        if isinstance(options, list):
            options_list = []  # type: list[Schema_Option | bytes]
            for schema in options:
                if isinstance(schema, bytes):
                    if not schema:
                        raise ProtocolError(f'{self.alias}: invalid option: {schema!r} holds no type octet')
                    code = Enum_Option.get(schema[0])
                    if code in (Enum_Option.Pad1, Enum_Option.PadN):  # ignore padding options by default
                        if code == Enum_Option.PadN:  # yet report a pad that is not zeros (#3945)
                            check_padding(schema[2:], name=f'{self.alias}: [OptNo {code}]',
                                          verdict=engine_verdict(MIMIC_RULES.options))
                        continue

                    opt = schema  # type: bytes | Schema_Option
                    opt_len = len(schema)
                elif isinstance(schema, Schema):
                    code = schema.type
                    if code in (Enum_Option.Pad1, Enum_Option.PadN):  # ignore padding options by default
                        pad = getattr(schema, 'pad', None)
                        # NOTE: Yet report a pad that is not zeros (#3945). A schema built
                        # without a pad holds its field, not octets, so it is silent.
                        if code == Enum_Option.PadN and isinstance(pad, bytes):
                            check_padding(pad, name=f'{self.alias}: [OptNo {code}]',
                                          verdict=engine_verdict(MIMIC_RULES.options))
                        continue

                    opt = schema
                    opt_len = len(schema.pack())
                else:
                    kind, args = cast('tuple[Enum_Option | int, dict[str, Any]]', schema)
                    code = self._make_index(kind, Enum_Option, bits=8, name='option type')

                    name = self._lookup_registry(self.__option__, code)
                    if isinstance(name, str):
                        meth_name = f'_make_opt_{name}'
                        meth = cast('OptionConstructor',
                                    getattr(self, meth_name, self._make_opt_none))
                    else:
                        meth = name[1]

                    self._check_builder(meth, args, name=f'[OptNo {code}]')
                    # NOTE: Checked before it is skipped, so that it refuses a misspelt keyword too (#3572).
                    if code in (Enum_Option.Pad1, Enum_Option.PadN):  # ignore padding options by default
                        if code == Enum_Option.PadN:  # yet report a pad that is not zeros (#3945)
                            check_padding(args.get('pad', b''), name=f'{self.alias}: [OptNo {code}]',
                                          verdict=engine_verdict(MIMIC_RULES.options))
                            model = getattr(args.get('opt'), 'pad', None)  # the data model's, which it builds
                            if isinstance(model, bytes):
                                check_padding(model, name=f'{self.alias}: [OptNo {code}]',
                                              verdict=engine_verdict(MIMIC_RULES.options))
                        continue

                    opt = meth(code, **args)
                    opt_len = len(opt.pack())

                options_list.append(opt)
                total_length += opt_len

                # force alignment of the header (fixed part included) to 8 octets
                pad_opts, pad_len = self._make_pad_options(total_length + 2)
                options_list.extend(pad_opts)
                total_length += pad_len

            # an options area holding nothing at all is still 6 octets long
            pad_opts, pad_len = self._make_pad_options(total_length + 2)
            options_list.extend(pad_opts)
            total_length += pad_len
            return options_list, total_length

        # NOTE: Parsed options are emitted as they are, padding in place, so a parsed header
        # rebuilds byte for byte; only a header short of alignment gets trailing padding.
        options_list = []
        for key, option in options.items(multi=True):
            code = self._make_index(key, Enum_Option, bits=8, name='option type')
            name = self._lookup_registry(self.__option__, code)
            if isinstance(name, str):
                meth_name = f'_make_opt_{name}'
                meth = cast('OptionConstructor',
                            getattr(self, meth_name, self._make_opt_none))
            else:
                meth = name[1]

            self._check_builder(meth, option, name=f'[OptNo {code}]', whole=True)
            # NOTE: A generic mapping builds by its fields as keywords, as the list form's pair does (#4196).
            fields = option if isinstance(option, collections.abc.Mapping) and not isinstance(option, Data) else None
            option = self._fill_item(meth, option)
            # one whose length disagreed with its fields is the octets that length declared (#3258),
            # which a construction reads again (#3519)
            declared = check_declared(option, f'{self.alias}: [OptNo {code}]', self._reread_option,
                                      lambda read, meth=meth, code=code: meth(code, read).pack())
            if declared is not None:
                options_list.append(declared)
                total_length += len(declared)
                continue

            opt = meth(code, option) if fields is None else meth(code, **fields)
            opt_len = len(opt.pack())

            options_list.append(opt)
            total_length += opt_len

        # an options area holding nothing at all is still 6 octets long
        pad_opts, pad_len = self._make_pad_options(total_length + 2)
        options_list.extend(pad_opts)
        total_length += pad_len
        return options_list, total_length

    def _read_opt_none(self, schema: 'Schema_UnassignedOption', *, options: 'Option') -> 'Data_UnassignedOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts unassigned options.

        Structure of IPv6-Opts unassigned options [:rfc:`8200`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+- - - - - - - - -
           |  Option Type  |  Opt Data Len |  Option Data
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+- - - - - - - - -

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_UnassignedOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            data=schema.data,
        )
        return opt

    def _read_opt_pad(self, schema: 'Schema_PadOption', *, options: 'Option') -> 'Data_PadOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts padding options.

        Structure of IPv6-Opts padding options [:rfc:`8200`]:

        * ``Pad1`` option:

          .. code-block:: text

             +-+-+-+-+-+-+-+-+
             |       0       |
             +-+-+-+-+-+-+-+-+

        * ``PadN`` option:

          .. code-block:: text

             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+- - - - - - - - -
             |       1       |  Opt Data Len |  Option Data
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+- - - - - - - - -

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If ``code`` is **NOT** ``0`` or ``1``, or on a
                construction, as :func:`~pcapkit.corekit.schema.padding.check_padding`
                refuses a ``PadN`` whose padding is not zeros.

        Warns:
            ProtocolWarning: On a parse or a rebuild, which keep them, as
                :func:`~pcapkit.corekit.schema.padding.check_padding` reports the
                octets of a ``PadN`` that are not zeros [:rfc:`8200#section-4.2`]. A
                ``Pad1`` is a lone type octet and carries none.

        Note:
            A ``Pad1`` option occupies a single octet and carries no
            ``Opt Data Len`` field, so its
            :attr:`~pcapkit.protocols.internet.ipv6_opts.data.Option.length` is
            ``1`` rather than ``len + 2``. That one-octet wire shape is enforced
            by :class:`~pcapkit.protocols.internet.ipv6_opts.schema.PadOption`
            itself, which sizes both the length octet and the padding data from
            the option type; ``clen`` is therefore always ``0`` here for a
            parsed ``Pad1``, and the length check this method makes only guards
            a schema built by hand. A ``PadN`` whose ``Opt Data Len`` is ``0``
            is a valid two-octet padding option [:rfc:`8200#section-4.2`].

        .. versionchanged:: 1.13.0

           A ``PadN`` whose padding is not zeros is reported, as
           :ref:`rfc-conformance` has padding its RFC calls zero (:issue:`3945`).

        """
        code, clen = schema.type, schema.len

        if code not in (Enum_Option.Pad1, Enum_Option.PadN):
            raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid format')
        if code == Enum_Option.Pad1 and clen != 0:
            raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid format')

        if code == Enum_Option.Pad1:
            _size = 1
        else:
            _size = self._ipv6_opts_option_length(schema.len)
            # NOTE: A schema built without its padding holds the field, not octets, so is silent.
            if isinstance(schema.pad, bytes):
                check_padding(schema.pad, name=f'{self.alias}: [OptNo {code}]',
                              verdict=engine_verdict(MIMIC_RULES.options))

        opt = Data_PadOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=_size,
            pad=schema.pad,
        )
        return opt

    def _read_opt_tun(self, schema: 'Schema_TunnelEncapsulationLimitOption', *, options: 'Option') -> 'Data_TunnelEncapsulationLimitOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Tunnel Encapsulation Limit option.

        Structure of IPv6-Opts Tunnel Encapsulation Limit option [:rfc:`2473`]:

        .. code-block:: text

              Option Type     Opt Data Len   Opt Data Len
            0 1 2 3 4 5 6 7
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |0 0 0 0 0 1 0 0|       1       | Tun Encap Lim |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_TunnelEncapsulationLimitOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            limit=schema.limit,
        )
        return opt

    def _read_opt_ra(self, schema: 'Schema_RouterAlertOption', *, options: 'Option') -> 'Data_RouterAlertOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Router Alert option.

        Structure of IPv6-Opts Router Alert option [:rfc:`2711`]:

        .. code-block:: text

           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |0 0 0|0 0 1 0 1|0 0 0 0 0 0 1 0|        Value (2 octets)       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_RouterAlertOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            value=schema.alert,
        )
        return opt

    def _read_opt_calipso(self, schema: 'Schema_CALIPSOOption', *, options: 'Option') -> 'Data_CALIPSOOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Common Architecture Label IPv6 Security Option (CALIPSO) option.

        Structure of IPv6-Opts CALIPSO option [:rfc:`5570`]:

        .. code-block:: text

           ------------------------------------------------------------
           | Next Header | Hdr Ext Len   | Option Type | Option Length|
           +-------------+---------------+-------------+--------------+
           |             CALIPSO Domain of Interpretation             |
           +-------------+---------------+-------------+--------------+
           | Cmpt Length |  Sens Level   |     Checksum (CRC-16)      |
           +-------------+---------------+-------------+--------------+
           |      Compartment Bitmap (Optional; variable length)      |
           +-------------+---------------+-------------+--------------+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        Warns:
            ChecksumWarning: If the checksum is wrong, as
                :func:`~pcapkit.corekit.checksum.crc.verify_calipso` has it.

        Note:
            ``Cmpt Length`` counts 32-bit words and may be odd
            [:rfc:`5570#section-5.2`]; it only has to fit inside ``Opt Data
            Len``, which
            :class:`~pcapkit.corekit.fields.collections.OptionField` has
            already compared with the fields while the option was unpacked.

        .. versionchanged:: 1.11.0

           The checksum, the CRC-16 of :rfc:`5570#section-5.1.7`, is verified
           under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, and the
           outcome recorded as ``checksum_status`` (:issue:`2970`).

        .. versionchanged:: 1.12.1

           An option whose ``Opt Data Len`` is too short for its fields is read
           as :class:`~pcapkit.corekit.fields.collections.OptionField` frames
           it, where the header was refused (:issue:`3911`).

        """
        opt = Data_CALIPSOOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            domain=schema.domain,
            cmpt_len=schema.cmpt_len * 4,
            level=schema.level,
            checksum=schema.checksum,
            pad=schema.pad,
        )

        if schema.cmpt_len > 0:
            opt.__update__([
                ('cmpt_bitmap', tuple(schema.bitmap)),
            ])
        verify_declared(self, opt, spec=_CALIPSO_CHECKSUM, schema=schema)
        return opt

    def _read_opt_smf_dpd(self, schema: 'Schema_SMFDPDOption', *, options: 'Option') -> 'Data_SMFDPDOption':  # pylint: disable=unused-argument,line-too-long
        """Read IPv6-Opts Simplified Multicast Forwarding Duplicate Packet Detection (``SMF_DPD``) option.

        Structure of IPv6-Opts ``SMF_DPD`` option [:rfc:`6621`]:

        * IPv6 ``SMF_DPD`` option header in **I-DPD** (Identification-Based DPD) mode

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                            ...              |0|0|0|  01000  | Opt. Data Len |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |0|TidTy| TidLen|             TaggerID (optional) ...           |
             +-+-+-+-+-+-+-+-+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |                               |            Identifier  ...
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        * IPv6 ``SMF_DPD`` option header in **H-DPD** (Hash-Based) mode

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                            ...              |0|0|0| OptType | Opt. Data Len |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |1|    Hash Assist Value (HAV) ...
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the option is malformed; or, on a construction,
                if a ``NULL``, ``IPv4`` or ``IPv6`` TaggerID's ``TidLen`` is not
                the ``0``, ``3`` or ``15`` :rfc:`6621#section-6.1.1` fixes,
                unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, such a ``TidLen`` is
                another; the TaggerID is then its ``TidLen + 1`` octets, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on.
                Under :data:`~pcapkit.utilities.config.MIMIC` at
                ``'wireshark'``, whose ``dissect_opt_smf_dpd`` reads them so,
                nothing is warned of.

        .. versionchanged:: 1.10.0

           Such a ``TidLen`` is refused on a construction alone, where a parse
           raised :exc:`~pcapkit.utilities.exceptions.FieldValueError` or, for
           ``NULL``, read it silently (:issue:`3238`).

        """
        mode = schema.mode
        if mode == Enum_SMFDPDMode.I_DPD:  # I-DPD mode
            if TYPE_CHECKING:
                schema = cast('Schema_SMFIdentificationBasedDPDOption', schema)

            # NOTE: An unresolvable *string* key raises KeyError and an unassigned *wire* value
            # mints via _missing_, so only a hand-constructed schema reaches this guard.
            tid_key = None
            try:
                tid_key = schema.info['type']
                tid_type = Enum_TaggerID.get(tid_key)
            except KeyError:
                raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] '
                                    f'unknown tagger-id type: {tid_key!r}') from None
            tid_len = schema.info['len']
            # NOTE: RFC 6621 fixes these types' TidLen, past which the TaggerID is read as octets, as
            # Wireshark's ``dissect_opt_smf_dpd`` reads it (#3238).
            if (tid_type == Enum_TaggerID.NULL and tid_len) \
                    or (tid_type == Enum_TaggerID.IPv4 and tid_len != 3) \
                    or (tid_type == Enum_TaggerID.IPv6 and tid_len != 15):
                nonconforming(f'{self.alias}: [OptNo {schema.type}] invalid TaggerID length: '
                              f'{tid_len} for type {tid_type.name}',
                              mimic=engine_verdict(MIMIC_RULES.tid_len))

            opt = Data_SMFIdentificationBasedDPDOption(
                type=schema.type,
                action=Enum_OptionAction.get(schema.type >> 6),
                change=bool(schema.type & 0b00100000),
                length=self._ipv6_opts_option_length(schema.len),
                dpd_type=mode,
                tid_type=tid_type,
                tid_len=tid_len,
                tid=schema.tid,
                id=schema.id,
            )  # type: Data_SMFDPDOption
        elif mode == Enum_SMFDPDMode.H_DPD:  # H-DPD mode
            if TYPE_CHECKING:
                schema = cast('Schema_SMFHashBasedDPDOption', schema)

            opt = Data_SMFHashBasedDPDOption(
                type=schema.type,
                action=Enum_OptionAction.get(schema.type >> 6),
                change=bool(schema.type & 0b00100000),
                length=self._ipv6_opts_option_length(schema.len),
                dpd_type=mode,
                hav=schema.hav,
            )
        else:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid DPD mode: {mode}')
        return opt

    def _read_opt_pdm(self, schema: 'Schema_PDMOption', *, options: 'Option') -> 'Data_PDMOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Performance and Diagnostic Metrics (PDM) option.

        Structure of IPv6-Opts PDM option [:rfc:`8250`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Option Type  | Option Length |    ScaleDTLR  |     ScaleDTLS |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   PSN This Packet             |  PSN Last Received            |
           |-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Delta Time Last Received    |  Delta Time Last Sent         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_PDMOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            scaledtlr=schema.scaledtlr,
            scaledtls=schema.scaledtls,
            psntp=schema.psntp,
            psnlr=schema.psnlr,
            deltatlr=schema.deltatlr << schema.scaledtlr,
            deltatls=schema.deltatls << schema.scaledtls,
        )
        return opt

    def _read_opt_rpl(self, schema: 'Schema_RPLOption', *, options: 'Option') -> 'Data_RPLOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Routing Protocol for Low-Power and Lossy Networks (RPL) option.

        Structure of IPv6-Opts RPL option [:rfc:`6553`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
                                           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                           |  Option Type  |  Opt Data Len |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |O|R|F|0|0|0|0|0| RPLInstanceID |          SenderRank           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         (sub-TLVs)                            |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        The sub-TLVs, which :rfc:`6553#section-3` says MUST be skipped when
        unrecognised, are kept as raw octets in ``sub_tlvs``.

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_RPLOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            flags=Data_RPLFlags(
                down=bool(schema.flags['down']),
                rank_err=bool(schema.flags['rank_err']),
                fwd_err=bool(schema.flags['fwd_err']),
                reserved=schema.flags['reserved'],
            ),
            id=schema.id,
            rank=schema.rank,
            sub_tlvs=schema.sub_tlvs,
        )
        return opt

    def _read_opt_qs(self, schema: 'Schema_QuickStartOption', *, options: 'Option') -> 'Data_QuickStartOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Quick Start option.

        Structure of IPv6-Opts Quick-Start option [:rfc:`4782`]:

        * A Quick-Start Request:

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |   Option      |  Length=6     | Func. | Rate  |   QS TTL      |
             |               |               | 0000  |Request|               |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |                        QS Nonce                           | R |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        * Report of Approved Rate:

          .. code-block:: text

              0                   1                   2                   3
              0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |   Option      |  Length=6     | Func. | Rate  |   Not Used    |
             |               |               | 1000  | Report|               |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
             |                        QS Nonce                           | R |
             +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the option is malformed.

        Note:
            An option whose QS function is neither of the two above has no
            defined layout, so the schema keeps it as an unassigned option and
            it is parsed as one, see :meth:`_read_opt_none`. That dispatch is
            by the schema's own class, decided from the octets a file read
            hands it; a :class:`~pcapkit.protocols.internet.ipv6_opts.schema.QuickStartRequestOption`
            or :class:`~pcapkit.protocols.internet.ipv6_opts.schema.QuickStartReportOption`
            built directly with an unassigned ``func`` reaches this method
            regardless, which is why it still raises below rather than
            returning early.

        """
        if isinstance(schema, Schema_UnassignedOption):
            return self._read_opt_none(schema, options=options)  # type: ignore[return-value]

        func = Enum_QSFunction.get(schema.flags['func'])
        if func == Enum_QSFunction.Quick_Start_Request:
            schema_req = cast('Schema_QuickStartRequestOption', schema)

            opt = Data_QuickStartRequestOption(
                type=schema.type,
                action=Enum_OptionAction.get(schema.type >> 6),
                change=bool(schema.type & 0b00100000),
                length=self._ipv6_opts_option_length(schema_req.len),
                func=func,
                rate=self._read_qs_rate(schema_req.flags['rate']),
                ttl=datetime.timedelta(seconds=schema_req.ttl),
                nonce=schema_req.nonce['nonce'],
                reserved=schema_req.nonce['reserved'],
            )  # type: Data_QuickStartOption
        elif func == Enum_QSFunction.Report_of_Approved_Rate:
            schema_rep = cast('Schema_QuickStartReportOption', schema)

            opt = Data_QuickStartReportOption(
                type=schema.type,
                action=Enum_OptionAction.get(schema.type >> 6),
                change=bool(schema.type & 0b00100000),
                length=self._ipv6_opts_option_length(schema_rep.len),
                func=func,
                rate=self._read_qs_rate(schema_rep.flags['rate']),
                nonce=schema_rep.nonce['nonce'],
                reserved=schema_rep.nonce['reserved'],
                unused=schema_rep.reserved,
            )
        else:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] unknown QS function: {func}')
        return opt

    def _read_opt_mpl(self, schema: 'Schema_MPLOption', *, options: 'Option') -> 'Data_MPLOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Multicast Protocol for Low-Power and Lossy Networks (MPL) option.

        Structure of IPv6-Opts MPL option [:rfc:`7731`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
                                           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                           |  Option Type  |  Opt Data Len |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | S |M|V|  rsv  |   sequence    |      seed-id (optional)       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        Raises:
            ProtocolError: If the option is malformed, its ``Opt Data Len``
                longer than the ``S`` field read from the data gives it.

        .. versionchanged:: 1.12.1

           An option the data ends before the ``S`` field of reads as the short
           read, where the zeros the cut left there were refused (:issue:`3836`).
           One whose ``Opt Data Len`` is too short for its fields is read as
           :class:`~pcapkit.corekit.fields.collections.OptionField` frames it,
           not refused (:issue:`3911`).

        """
        # NOTE: An unresolvable *string* key raises KeyError and an unassigned *wire* value
        # mints via _missing_, so only a hand-constructed schema reaches this guard.
        seed_key = None
        try:
            seed_key = schema.flags['type']
            kind = Enum_SeedID.get(seed_key)
        except KeyError:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] '
                                f'unknown seed-id type: {seed_key!r}') from None
        clen = schema.len

        # NOTE: A length or S field the data ends before is the cut's zero, the short read's (#2727, #3836); a rebuild
        # from a cut data model reads as the parse did (#3433), and ``OptionField`` compares a short length (#3911).
        if cut_at(self) is not None or field_cut(schema, 'flags'):
            pass
        elif kind == kind.IPV6_SOURCE_ADDRESS:
            if clen > 2:
                raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid seed-id length: {clen - 2}')
        elif kind == kind.SEEDID_16_BIT_UNSIGNED_INTEGER:
            if clen > 4:
                raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid seed-id length: {clen - 2}')
        elif kind == kind.SEEDID_64_BIT_UNSIGNED_INTEGER:
            if clen > 10:
                raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid seed-id length: {clen - 2}')
        elif kind == kind.SEEDID_128_BIT_UNSIGNED_INTEGER:
            if clen > 18:
                raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid seed-id length: {clen - 2}')
        else:
            raise ProtocolError(f'{self.alias}: [OptNo {schema.type}] invalid seed-id type: {kind}')

        opt = Data_MPLOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            seed_type=kind,
            flags=Data_MPLFlags(
                max=bool(schema.flags['max']),
                drop=bool(schema.flags['drop']),
                reserved=schema.flags['reserved'],
            ),
            seq=schema.seq,
            seed_id=schema.seed if schema.seed is not NO_VALUE else None,  # type: ignore[comparison-overlap]
        )
        return opt

    def _read_opt_ilnp(self, schema: 'Schema_ILNPOption', *, options: 'Option') -> 'Data_ILNPOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Identifier-Locator Network Protocol (ILNP) Nonce option.

        Structure of IPv6-Opts ILNP Nonce option [:rfc:`6744`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | Next Header   | Hdr Ext Len   |  Option Type  | Option Length |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           /                         Nonce Value                           /
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_ILNPOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            nonce=schema.nonce,
        )
        return opt

    def _read_opt_lio(self, schema: 'Schema_LineIdentificationOption', *, options: 'Option') -> 'Data_LineIdentificationOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Line-Identification option.

        Structure of IPv6-Opts Line-Identification option [:rfc:`6788`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
                                           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                           |  Option Type  | Option Length |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           | LineIDLen     |     Line ID...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_LineIdentificationOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            line_id_len=schema.id_len,
            line_id=schema.id,
        )
        return opt

    def _read_opt_jumbo(self, schema: 'Schema_JumboPayloadOption', *, options: 'Option') -> 'Data_JumboPayloadOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Jumbo Payload option.

        Structure of IPv6-Opts Jumbo Payload option [:rfc:`2675`]:

        .. code-block:: text

                                           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                           |  Option Type  |  Opt Data Len |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                     Jumbo Payload Length                      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_JumboPayloadOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            jumbo_len=schema.jumbo_len,
        )
        return opt

    def _read_opt_home(self, schema: 'Schema_HomeAddressOption', *, options: 'Option') -> 'Data_HomeAddressOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Home Address option.

        Structure of IPv6-Opts Home Address option [:rfc:`6275`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
                                           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                                           |  Option Type  | Option Length |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                          Home Address                         +
           |                                                               |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_HomeAddressOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            address=schema.addr,
        )
        return opt

    def _read_opt_ip_dff(self, schema: 'Schema_IPDFFOption', *, options: 'Option') -> 'Data_IPDFFOption':  # pylint: disable=unused-argument
        """Read IPv6-Opts Depth-First Forwarding (``IP_DFF``) option.

        Structure of IPv6-Opts ``IP_DFF`` option [:rfc:`6971`]:

        .. code-block:: text

                                1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  |  OptTypeDFF   | OptDataLenDFF |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |VER|D|R|0|0|0|0|        Sequence Number        |      Pad1     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        ``OptDataLenDFF`` is ``3``, the flags octet and the sequence number,
        as corrected by :rfc:`6971` Errata ID 3937; the RFC text says ``2``.

        Args:
            schema: parsed parameter schema
            options: extracted IPv6-Opts options

        Returns:
            Parsed option data.

        """
        opt = Data_IPDFFOption(
            type=schema.type,
            action=Enum_OptionAction.get(schema.type >> 6),
            change=bool(schema.type & 0b00100000),
            length=self._ipv6_opts_option_length(schema.len),
            version=schema.flags['ver'],
            flags=Data_DFFFlags(
                dup=bool(schema.flags['dup']),
                ret=bool(schema.flags['ret']),
                reserved=schema.flags['reserved'],
            ),
            seq=schema.seq,
        )
        return opt

    def _make_opt_none(self, code: 'Enum_Option', opt: 'Optional[Data_UnassignedOption]' = None, *,
                       data: 'bytes' = b'',
                       **kwargs: 'Any') -> 'Schema_UnassignedOption':
        """Make IPv6-Opts unassigned option.

        Args:
            code: option type value
            opt: option data
            data: option payload in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``data`` is too long for the one-octet
                ``Opt Data Len``.

        """
        if opt is not None:
            data = opt.data

        return Schema_UnassignedOption(
            type=code,
            len=self._make_uint(len(data), bits=8, name='Opt Data Len'),
            data=data,
        )

    def _make_opt_pad(self, code: 'Enum_Option', opt: 'Optional[Data_PadOption]' = None, *,
                      length: 'Optional[int]' = None,
                      pad: 'bytes' = b'',
                      **kwargs: 'Any') -> 'Schema_PadOption':
        """Make IPv6-Opts pad option.

        Args:
            code: option type value
            opt: option data
            length: octets of the whole option, as its data model's ``length``
                counts them: ``1`` for a ``Pad1``, and the ``N`` of a ``PadN``
                of ``N`` octets, whose ``Opt Data Len`` is ``N - 2``
                [:rfc:`8200#section-4.2`]; :obj:`None`, the default, sizes a
                ``PadN`` from ``pad``
            pad: the ``PadN`` option data, truncated or zero-filled to the
                ``length - 2`` octets after the option's type and length
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``length`` is neither a ``Pad1``'s ``1`` nor a
                ``PadN``'s ``2`` to the ``257`` its one-octet ``Opt Data Len``
                carries.

        Warns:
            ProtocolWarning: If a ``Pad1``'s ``length`` is not ``1`` but one a
                ``PadN`` can have: a ``Pad1`` has no ``Opt Data Len`` field to
                carry it, so the option is made as a ``PadN`` instead.

        Note:
            :attr:`Schema_PadOption.len
            <pcapkit.protocols.internet.ipv6_opts.schema.Option.len>` is the
            ``Opt Data Len`` field: two octets fewer than ``length``, and absent
            altogether for a ``Pad1``. ``opt`` is honoured so that re-making a
            parsed padding option keeps its type and size. A ``PadN`` of
            ``length`` ``2`` is a valid two-octet option
            [:rfc:`8200#section-4.2`] and is kept as one.

        .. versionchanged:: 1.11.0

           ``length`` counts the whole option, as the data model's ``length`` does,
           rather than being the ``Opt Data Len``, and defaults to the size of
           ``pad``, so a rebuild from the model's fields, or its ``to_dict()``,
           gives the octets parsed, as MH's does (:issue:`3608`). A ``length`` that
           forms no pad option, such as ``0``, or ``1`` for a ``PadN``, raises
           :exc:`~pcapkit.utilities.exceptions.ProtocolError`; a ``Pad1`` warns of
           being made a ``PadN`` only for a ``length`` a ``PadN`` can have.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is sized from ``pad``, as one made without
           ``length`` is, rather than raising :exc:`AttributeError` (:issue:`4078`).

        """
        if opt is not None:
            code = opt.type
            length = 1 if opt.type == Enum_Option.Pad1 else getattr(opt, 'length', None)
            pad = getattr(opt, 'pad', b'')
        length = pad_option_length(code, length, pad, pad1=Enum_Option.Pad1, name=self.alias, field='Opt Data Len')
        if length == 1:
            return Schema_PadOption(type=code, len=0, pad=b'')
        return Schema_PadOption(
            type=Enum_Option.PadN if code == Enum_Option.Pad1 else code,  # type: ignore[arg-type]
            len=length - 2,
            pad=pad,
        )

    def _make_opt_tun(self, code: 'Enum_Option', opt: 'Optional[Data_TunnelEncapsulationLimitOption]' = None, *,
                      limit: 'int' = 0,
                      **kwargs: 'Any') -> 'Schema_TunnelEncapsulationLimitOption':
        """Make IPv6-Opts tunnel encapsulation limit option.

        Args:
            code: option type value
            opt: option data
            limit: tunnel encapsulation limit
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``limit`` does not fit in one octet.

        """
        if opt is not None:
            limit = opt.limit

        return Schema_TunnelEncapsulationLimitOption(
            type=code,
            len=1,
            limit=self._make_uint(limit, bits=8, name='tunnel encapsulation limit'),
        )

    @keyword_aliases({'value': 'alert'})
    def _make_opt_ra(self, code: 'Enum_Option', opt: 'Optional[Data_RouterAlertOption]' = None, *,
                     alert: 'Enum_RouterAlert | int' = Enum_RouterAlert.Datagram_contains_a_Multicast_Listener_Discovery_message,  # pylint: disable=line-too-long
                     **kwargs: 'Any') -> 'Schema_RouterAlertOption':
        """Make IPv6-Opts router alert option.

        Args:
            code: option type value
            opt: option data
            alert: router alert value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the router alert value is a name, a :obj:`bool`,
                or a member or code that does not fit in two octets.

        .. versionchanged:: 1.10.1

           ``alert`` is taken as ``value`` as well, the data model's name for it, so a
           rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        value = self._make_index(opt.value if opt is not None else alert, Enum_RouterAlert,
                                 bits=16, name='router alert value')
        return Schema_RouterAlertOption(
            type=code,
            len=2,
            alert=value,
        )

    @keyword_aliases({'cmpt_bitmap': 'bitmap'})
    def _make_opt_calipso(self, code: 'Enum_Option', opt: 'Optional[Data_CALIPSOOption]' = None, *,
                          domain: 'int' = 0,
                          level: 'int' = 0,
                          checksum: 'Optional[bytes]' = None,
                          bitmap: 'Optional[bytes | tuple[int, ...]]' = None,
                          pad: 'bytes' = b'',
                          **kwargs: 'Any') -> 'Schema_CALIPSOOption':
        """Make IPv6-Opts calipso option.

        Args:
            code: option type value
            opt: option data
            domain: CALIPSO domain of interpretation
            level: sensitivity level
            checksum: checksum of the option; if :data:`None`, the CRC-16
                over the option (:rfc:`5570#section-5.1.7`) when
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, zero
                when it is off
            bitmap: compartment bitmap, as a bytes-like object or as an
                iterable of octets, such as the :obj:`tuple` the reader stores;
                its length must be a multiple of 4 octets
            pad: octets after the compartment bitmap, counted in ``Opt Data Len``
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``domain`` or ``level`` does not fit its field,
                if a ``checksum`` given is not two octets, if the bitmap is not
                bytes-like or an iterable of octets, or is
                not a whole number of 32-bit words, if ``pad`` is not
                :obj:`bytes`, or if the option data would exceed the 255 octets
                ``Opt Data Len`` can count.

        Note:
            ``Cmpt Length`` on the wire counts 32-bit words [:rfc:`5570#section-5.1`],
            whereas the bitmap here is sized in octets.

        .. versionchanged:: 1.10.1

           ``bitmap`` is taken as ``cmpt_bitmap`` as well, the data model's name for it,
           so a rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.11.0

           A checksum left out is computed, through
           :func:`~pcapkit.corekit.checksum.crc.calipso_checksum`, where it
           was zero (:issue:`2970`).

        """
        if opt is not None:
            domain = opt.domain
            level = opt.level
            checksum = opt.checksum
            bitmap = opt.cmpt_bitmap if hasattr(opt, 'cmpt_bitmap') else None
            pad = opt.pad
        domain = self._make_uint(domain, bits=32, name='CALIPSO domain of interpretation')
        level = self._make_uint(level, bits=8, name='CALIPSO sensitivity level')
        if bitmap is None:
            bitmap_bytes = b''
        elif isinstance(bitmap, (int, str)):
            raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid CALIPSO bitmap type: '
                                f'{type(bitmap).__name__}')
        else:
            try:  # bytes-like object
                # NOTE: The block releases the view: PyPy frees a dropped one only on collection,
                # and a live one keeps a caller's bytearray from resizing.
                with memoryview(bitmap) as view:
                    bitmap_bytes = bytes(view)
            except TypeError:  # iterable of octets
                try:
                    octets = tuple(bitmap)
                except TypeError as exc:
                    raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid CALIPSO bitmap type: '
                                        f'{type(bitmap).__name__}') from exc
                bitmap_bytes = bytes(self._make_uint(octet, bits=8, name='CALIPSO bitmap octet')
                                     for octet in octets)
        if len(bitmap_bytes) % 4 != 0:
            raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid CALIPSO bitmap length: '
                                f'{len(bitmap_bytes)}')
        if not isinstance(pad, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid CALIPSO pad type: '
                                f'{type(pad).__name__}')
        if 8 + len(bitmap_bytes) + len(pad) > 255:
            raise ProtocolError(f'{self.alias}: [OptNo {code}] too long CALIPSO option data: '
                                f'{8 + len(bitmap_bytes) + len(pad)}')

        schema = Schema_CALIPSOOption(
            type=code,
            len=8 + len(bitmap_bytes) + len(pad),
            domain=domain,
            cmpt_len=len(bitmap_bytes) // 4,
            level=level,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2,
                                                                          name='CALIPSO checksum'),
            bitmap=bitmap_bytes if bitmap_bytes else None,
            pad=pad,
        )
        compute_declared(self, schema, checksum, spec=_CALIPSO_CHECKSUM)
        return schema

    @_layout(lambda opt: Data_SMFHashBasedDPDOption if opt.get('mode', opt.get('dpd_type')) == Enum_SMFDPDMode.H_DPD
             else Data_SMFIdentificationBasedDPDOption)
    @keyword_aliases({'dpd_type': 'mode'})
    def _make_opt_smf_dpd(self, code: 'Enum_Option', opt: 'Optional[Data_SMFIdentificationBasedDPDOption | Data_SMFHashBasedDPDOption]' = None, *,
                          mode: 'Enum_SMFDPDMode | int' = Enum_SMFDPDMode.I_DPD,
                          tid_type: 'Optional[Enum_TaggerID | int]' = None,
                          tid: 'Optional[bytes | IPv4Address | IPv6Address]' = None,
                          id: 'bytes' = b'',
                          hav: 'bytes' = b'',
                          **kwargs: 'Any') -> 'Schema_SMFDPDOption':
        """Make IPv6-Opts SMF DPD option.

        Args:
            code: option type value
            opt: option data
            mode: DPD mode
            tid_type: TaggerID type (``TidTy`` field); inferred from the
                length of ``tid`` if not given
            tid: Tagger ID
            id: identifier
            hav: hash assist value (HAV)
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the DPD mode is a name, or a member or code
                that does not fit in one bit; if the TaggerID type is a name,
                a :obj:`bool`, or a member or code that does not fit in three
                bits; if a Tagger ID is given for the ``NULL`` type, or one of
                another type is not 1 to 16 octets; if the H-DPD Hash Assist
                Value is empty, or the option data is too long for its
                one-octet ``Opt Data Len``.

        Note:
            An ``IPv4`` or ``IPv6`` Tagger ID of another length is not refused
            here but by :meth:`read`, so
            :meth:`~pcapkit.protocols.protocol.Protocol.from_fields` refuses it,
            unless :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``,
            while a direct call makes it, and a rebuild of a parse that read
            one round-trips. The ``TidLen`` of a ``NULL`` type is ``opt``'s.

        .. versionchanged:: 1.10.0

           Such a Tagger ID is refused on a construction alone, and a ``NULL``
           type's ``TidLen`` is kept (:issue:`3238`).

        .. versionchanged:: 1.10.1

           ``mode`` is taken as ``dpd_type`` as well, the data model's name for it, so a
           rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            mode = opt.dpd_type
            tid_type = getattr(opt, 'tid_type', None)
            tid = getattr(opt, 'tid', None)
            id = getattr(opt, 'id', b'')
            hav = getattr(opt, 'hav', b'')

        dpd_type = self._make_index(mode, Enum_SMFDPDMode, bits=1, name='DPD mode')

        if dpd_type == Enum_SMFDPDMode.I_DPD:
            if tid is None:
                tid_bytes = b''
            elif isinstance(tid, bytes):
                tid_bytes = tid
            elif tid.version in (4, 6):
                tid_bytes = tid.packed
            else:
                raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid TaggerID version: {tid.version}')
            tid_len = len(tid_bytes)

            if tid_type is not None:
                tid_kind = self._make_index(tid_type, Enum_TaggerID, bits=3,
                                            name='TaggerID type')  # type: Enum_TaggerID | int
            elif tid_len == 0:
                tid_kind = Enum_TaggerID.NULL
            elif tid_len == 4:
                tid_kind = Enum_TaggerID.IPv4
            elif tid_len == 16:
                tid_kind = Enum_TaggerID.IPv6
            else:
                tid_kind = Enum_TaggerID.DEFAULT

            if tid_kind == Enum_TaggerID.NULL:
                tid_ok = tid_len == 0
            else:
                # NOTE: TidLen is 4 bits and holds the length minus one; one an IPv4 or IPv6
                # TaggerID does not take is refused by ``read`` (#3238).
                tid_ok = 1 <= tid_len <= 16
            if not tid_ok:
                raise ProtocolError(f'{self.alias}: [OptNo {code}] invalid TaggerID length {tid_len} '
                                    f'for type {tid_kind}')
            if tid_len:
                tid_info = tid_len - 1
            else:
                # NOTE: A NULL TaggerID's TidLen rebuilds as parsed (#3238).
                tid_info = self._make_uint(getattr(opt, 'tid_len', 0), bits=4, name='TidLen')

            schema = Schema_SMFIdentificationBasedDPDOption(
                type=code,
                len=self._make_uint(1 + tid_len + len(id), bits=8, name='Opt Data Len'),
                info={
                    'mode': 0,
                    'type': tid_kind,
                    'len': tid_info,
                },
                tid=tid_bytes if tid_len else None,
                id=id,
            )  # type: Schema_SMFDPDOption
        else:
            # H-DPD, the other value of the one-bit mode. The first octet of
            # the HAV carries the H-DPD mode bit.
            if not hav:
                raise ProtocolError(f'{self.alias}: [OptNo {code}] empty Hash Assist Value (HAV)')
            hav_ba = bytearray(hav)
            hav_ba[0] = hav[0] | 0x80

            schema = Schema_SMFHashBasedDPDOption(
                type=code,
                len=self._make_uint(len(hav), bits=8, name='Opt Data Len'),
                hav=bytes(hav_ba),
            )
        return schema

    def _make_opt_pdm(self, code: 'Enum_Option', opt: 'Optional[Data_PDMOption]' = None, *,
                      psntp: 'int' = 0,
                      psnlr: 'int' = 0,
                      deltatlr: 'int' = 0,
                      deltatls: 'int' = 0,
                      scaledtlr: 'Optional[int]' = None,
                      scaledtls: 'Optional[int]' = None,
                      **kwargs: 'Any') -> 'Schema_PDMOption':
        """Make IPv6-Opts PDM option.

        Args:
            code: option type value
            opt: option data
            psntp: packet sequence number (PSN) this packet
            psnlr: packet sequence number (PSN) last received
            deltatlr: delta time last received (in attoseconds)
            deltatls: delta time last sent (in attoseconds)
            scaledtlr: scale of delta time last received; derived from
                ``deltatlr`` if not given
            scaledtls: scale of delta time last sent; derived from
                ``deltatls`` if not given
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``psntp`` or ``psnlr`` does not fit in two octets,
                a scale does not fit in one octet, or a delta is negative or,
                at the scale given for it, does not fit two octets.

        """
        if opt is not None:
            psntp = opt.psntp
            psnlr = opt.psnlr
            deltatlr = opt.deltatlr
            deltatls = opt.deltatls
            # NOTE: The parsed scales are kept so long as they still describe
            # the deltas, which they always do for a parsed option.
            if (deltatlr >> opt.scaledtlr).bit_length() <= 16:
                scaledtlr = opt.scaledtlr
            if (deltatls >> opt.scaledtls).bit_length() <= 16:
                scaledtls = opt.scaledtls

        # NOTE: A delta fits two octets at the widest scale, 255, or at none.
        deltatlr = self._make_uint(deltatlr, bits=16 + 0xFF, name='PDM delta time last received')
        deltatls = self._make_uint(deltatls, bits=16 + 0xFF, name='PDM delta time last sent')
        if scaledtlr is None:
            scaledtlr = max(0, deltatlr.bit_length() - 16)
        if scaledtls is None:
            scaledtls = max(0, deltatls.bit_length() - 16)
        scale_dtlr = self._make_uint(scaledtlr, bits=8, name='PDM scale of delta time last received')
        scale_dtls = self._make_uint(scaledtls, bits=8, name='PDM scale of delta time last sent')

        return Schema_PDMOption(
            type=code,
            len=10,
            scaledtlr=scale_dtlr,
            scaledtls=scale_dtls,
            psntp=self._make_uint(psntp, bits=16, name='PDM PSN this packet'),
            psnlr=self._make_uint(psnlr, bits=16, name='PDM PSN last received'),
            deltatlr=self._make_uint(deltatlr >> scale_dtlr, bits=16,
                                     name='PDM delta time last received'),
            deltatls=self._make_uint(deltatls >> scale_dtls, bits=16,
                                     name='PDM delta time last sent'),
        )

    @keyword_aliases({'flags': {'down': 'down', 'rank_err': 'rank_err', 'fwd_err': 'fwd_err',
                                'reserved': 'reserved'}})
    def _make_opt_rpl(self, code: 'Enum_Option', opt: 'Optional[Data_RPLOption]' = None, *,
                      down: 'bool' = False,
                      rank_err: 'bool' = False,
                      fwd_err: 'bool' = False,
                      id: 'int' = 0,
                      rank: 'int' = 0,
                      reserved: 'int' = 0,
                      sub_tlvs: 'bytes' = b'',
                      **kwargs: 'Any') -> 'Schema_RPLOption':
        """Make IPv6-Opts RPL option.

        Args:
            code: option type value
            opt: option data
            down: down flag
            rank_err: rank error flag
            fwd_err: forwarding error flag
            id: RPL instance ID
            rank: sender rank
            reserved: reserved flag bits, i.e. the low five bits of the flags octet
            sub_tlvs: sub-TLVs, as raw octets
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``reserved``, ``id`` or ``rank`` does not fit its
                field, or ``sub_tlvs`` does not fit in the option.

        .. versionchanged:: 1.10.1

           ``down``, ``rank_err``, ``fwd_err`` and ``reserved`` are taken from a
           ``flags`` mapping as well, as the data model nests them, so a rebuild from
           its fields keeps them; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            down = opt.flags.down
            rank_err = opt.flags.rank_err
            fwd_err = opt.flags.fwd_err
            reserved = opt.flags.reserved
            id = opt.id
            rank = opt.rank
            sub_tlvs = opt.sub_tlvs

        reserved = self._make_uint(reserved, bits=5, name='RPL reserved flags')
        id = self._make_uint(id, bits=8, name='RPL instance ID')
        rank = self._make_uint(rank, bits=16, name='RPL sender rank')
        if len(sub_tlvs) > 251:
            raise ProtocolError(f'{self.alias}: [OptNo {code}] too long RPL sub-TLVs: {len(sub_tlvs)}')

        return Schema_RPLOption(
            type=code,
            len=4 + len(sub_tlvs),
            flags={
                'down': down,
                'rank_err': rank_err,
                'fwd_err': fwd_err,
                'reserved': reserved,
            },
            id=id,
            rank=rank,
            sub_tlvs=sub_tlvs,
        )

    @_layout(lambda opt: Data_QuickStartReportOption if opt.get('func') == Enum_QSFunction.Report_of_Approved_Rate
             else Data_QuickStartRequestOption, unpicked=(Data_UnassignedOption,))
    def _make_opt_qs(self, code: 'Enum_Option', opt: 'Optional[Data_QuickStartRequestOption | Data_QuickStartReportOption | Data_UnassignedOption]' = None, *,  # pylint: disable=line-too-long
                     func: 'Enum_QSFunction | int' = Enum_QSFunction.Quick_Start_Request,
                     rate: 'int' = 0,
                     ttl: 'timedelta | int' = 0,
                     nonce: 'int' = 0,
                     reserved: 'int' = 0,
                     unused: 'bytes' = b'\x00',
                     **kwargs: 'Any') -> 'Schema_QuickStartOption | Schema_UnassignedOption':
        """Make IPv6-Opts QS option.

        Args:
            code: option type value
            opt: option data
            func: QS function type
            rate: rate (in kbps), rounded down to the nearest rate the
                four-bit rate code carries (:rfc:`4782#section-3.1`)
            ttl: time to live (in seconds)
            nonce: nonce value
            reserved: reserved bits (``R``) after the nonce
            unused: the "Not Used" octet of a report of approved rate
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema. An unassigned option schema if ``opt``
            is a Quick-Start option parsed as unassigned, see :meth:`_read_opt_qs`,
            or if ``func`` is neither of the assigned functions, in which case
            the option data takes the layout of a Quick-Start Request.

        Raises:
            ProtocolError: If ``func`` is a name, a :obj:`bool`, or a member or
                code that does not fit in four bits, the rate code cannot carry
                ``rate``, ``ttl``, ``nonce`` or ``reserved`` does not fit its
                field, or ``unused`` is not one octet.

        """
        if isinstance(opt, Data_UnassignedOption):
            return self._make_opt_none(code, opt)
        if opt is not None:
            func_enum = opt.func
            rate = opt.rate
            ttl = getattr(opt, 'ttl', 0)
            nonce = getattr(opt, 'nonce', 0)
            reserved = getattr(opt, 'reserved', 0)
            unused = getattr(opt, 'unused', b'\x00')
        else:
            func_enum = self._make_index(func, Enum_QSFunction, bits=4, name='QS function')
        rate_val = self._make_qs_rate(rate)
        ttl_value = ttl if isinstance(ttl, int) else math.floor(ttl.total_seconds())
        nonce = self._make_uint(nonce, bits=30, name='Quick-Start nonce')
        reserved = self._make_uint(reserved, bits=2, name='Quick-Start reserved')

        if func_enum == Enum_QSFunction.Quick_Start_Request:
            return Schema_QuickStartRequestOption(
                type=code,
                len=6,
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
                type=code,
                len=6,
                flags={
                    'func': func_enum,
                    'rate': rate_val,
                },
                reserved=self._make_octets(unused, size=1, name='Quick-Start not-used octet'),
                nonce={
                    'nonce': nonce,
                    'reserved': reserved,
                },
            )
        func_val = self._make_uint(func_enum, bits=4, name='QS function')
        ttl_value = self._make_uint(ttl_value, bits=8, name='Quick-Start TTL')
        data = bytes([(func_val << 4) | rate_val, ttl_value]) + ((nonce << 2) | reserved).to_bytes(4, 'big')
        return self._make_opt_none(code, data=data)

    @keyword_aliases({'flags': {'max': 'max', 'drop': 'drop', 'reserved': 'reserved'}, 'seed_id': 'seed'})
    def _make_opt_mpl(self, code: 'Enum_Option', opt: 'Optional[Data_MPLOption]' = None, *,
                      seed_type: 'Optional[Enum_SeedID | int]' = None,
                      max: 'bool' = False,
                      drop: 'bool' = False,
                      reserved: 'int' = 0,
                      seq: 'int' = 0,
                      seed: 'Optional[int | IPv6Address]' = None,
                      **kwargs: 'Any') -> 'Schema_MPLOption':
        """Make IPv6-Opts MPL option.

        Args:
            code: option type value
            opt: option data
            seed_type: seed-id type (``S`` field); inferred from ``seed`` if not given
            max: maximum sequence number flag
            drop: drop packet flag
            reserved: reserved bits (``rsv``), i.e. the low four bits of the
                flags octet
            seq: MPL sequence number
            seed: MPL seed ID, ignored when the seed-id type is
                :attr:`~pcapkit.const.ipv6.seed_id.SeedID.IPV6_SOURCE_ADDRESS`,
                as the seed is then the IPv6 source address
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If the seed-id type is a name, a :obj:`bool`, or a
                member or code that does not fit in two bits; if the seed ID is
                missing or does not fit the seed-id type, or ``reserved`` or
                ``seq`` does not fit its field.

        .. versionchanged:: 1.10.1

           ``max``, ``drop`` and ``reserved`` are taken from a ``flags`` mapping, and
           ``seed`` as ``seed_id``, as well, as the data model holds them, so a rebuild
           from its fields keeps them; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        .. versionchanged:: 1.12.1

           A rebuild of a cut data model writes the ``Opt Data Len`` its
           ``length`` holds past the seed-id type's, as an option the data ends
           before the ``S`` field of reads, the octets past the seed ID as
           padding (:issue:`3836`).

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` takes the length its seed-id type gives rather
           than raising :exc:`AttributeError` (:issue:`4078`).

        """
        if opt is not None:
            seed_type = opt.seed_type
            max = opt.flags.max
            drop = opt.flags.drop
            reserved = opt.flags.reserved
            seq = opt.seq
            seed = opt.seed_id

        reserved = self._make_uint(reserved, bits=4, name='MPL reserved bits')
        seq = self._make_uint(seq, bits=8, name='MPL sequence number')

        if seed_type is not None:
            kind = self._make_index(seed_type, Enum_SeedID, bits=2,
                                    name='MPL seed-id type')  # type: Enum_SeedID | int
        elif seed is None or isinstance(seed, ipaddress.IPv6Address):
            kind = Enum_SeedID.IPV6_SOURCE_ADDRESS
        else:
            seed_bl = seed.bit_length()
            if seed_bl <= 16:
                kind = Enum_SeedID.SEEDID_16_BIT_UNSIGNED_INTEGER
            elif seed_bl <= 64:
                kind = Enum_SeedID.SEEDID_64_BIT_UNSIGNED_INTEGER
            else:
                kind = Enum_SeedID.SEEDID_128_BIT_UNSIGNED_INTEGER

        if kind == Enum_SeedID.IPV6_SOURCE_ADDRESS:
            # The seed is the IPv6 source address, which is not on the wire.
            seed_id = None  # type: Optional[int]
            clen = 2
        else:
            if kind == Enum_SeedID.SEEDID_16_BIT_UNSIGNED_INTEGER:
                clen = 4
            elif kind == Enum_SeedID.SEEDID_64_BIT_UNSIGNED_INTEGER:
                clen = 10
            else:  # the 128-bit seed, the last value of the two-bit type
                clen = 18

            if seed is None:
                raise ProtocolError(f'{self.alias}: [OptNo {code}] missing MPL seed ID for type {kind}')
            seed_id = self._make_uint(int(seed) if isinstance(seed, ipaddress.IPv6Address) else seed,
                                      bits=(clen - 2) * 8, name='MPL seed ID')

        # NOTE: A cut before the S field leaves the length parsed past the seed-id type's, which a parse
        # checks the option by and a rebuild of the cut writes, the padding taking the rest (#3836).
        if (opt is not None and getattr(opt, 'length', 0) - 2 > clen
                and (constructing.get() is None or cut_at(self) is not None)):
            clen = opt.length - 2

        return Schema_MPLOption(
            type=code,
            len=clen,
            flags={
                'type': kind,
                'max': max,
                'drop': drop,
                'reserved': reserved,
            },
            seq=seq,
            seed=seed_id,
        )

    def _make_opt_ilnp(self, code: 'Enum_Option', opt: 'Optional[Data_ILNPOption]' = None, *,
                       nonce: 'int' = 0,
                       **kwargs: 'Any') -> 'Schema_ILNPOption':
        """Make IPv6-Opts ILNP option.

        Args:
            code: option type value
            opt: option data
            nonce: ILNP nonce value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``nonce`` is negative, or needs more octets than
                ``Opt Data Len`` can count.

        .. versionchanged:: 1.13.0

           An ``opt`` without ``length`` is sized from its nonce, as one made from
           ``nonce`` is, rather than raising :exc:`AttributeError` (:issue:`4078`).

        """
        # NOTE: A parsed nonce keeps the width it had on the wire, leading zero octets and a
        # zero-octet nonce included; one without its length is sized as a fresh one (#4078).
        if opt is not None and getattr(opt, 'length', None) is not None:
            return Schema_ILNPOption(
                type=code,
                len=opt.length - 2,
                nonce=opt.nonce,
            )
        if opt is not None:
            nonce = opt.nonce

        # NOTE: At least one octet, as RFC 6744 gives the option a Nonce Value
        # field that a nonce of 0 still fills.
        nonce = self._make_uint(nonce, bits=0xFF * 8, name='ILNP nonce')
        return Schema_ILNPOption(
            type=code,
            len=self._uint_size(nonce, minimum=1),
            nonce=nonce,
        )

    @keyword_aliases({'line_id': 'id'})
    def _make_opt_lio(self, code: 'Enum_Option', opt: 'Optional[Data_LineIdentificationOption]' = None, *,
                      id: 'bytes' = b'',
                      **kwargs: 'Any') -> 'Schema_LineIdentificationOption':
        """Make IPv6-Opts LIO option.

        Args:
            code: option type value
            opt: option data
            id: line ID value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``id`` is too long for the one-octet
                ``Opt Data Len``.

        .. versionchanged:: 1.10.1

           ``id`` is taken as ``line_id`` as well, the data model's name for it, so a
           rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            id = opt.line_id

        return Schema_LineIdentificationOption(
            type=code,
            len=self._make_uint(len(id) + 1, bits=8, name='Opt Data Len'),
            id_len=len(id),
            id=id,
        )

    @keyword_aliases({'jumbo_len': 'len'})
    def _make_opt_jumbo(self, code: 'Enum_Option', opt: 'Optional[Data_JumboPayloadOption]' = None, *,
                        len: 'int' = 0,
                        **kwargs: 'Any') -> 'Schema_JumboPayloadOption':
        """Make IPv6-Opts Jumbo Payload option.

        Args:
            code: option type value
            opt: option data
            len: jumbo payload length
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``len`` does not fit in four octets.

        .. versionchanged:: 1.10.1

           ``len`` is taken as ``jumbo_len`` as well, the data model's name for it, so a
           rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            len = opt.jumbo_len

        return Schema_JumboPayloadOption(
            type=code,
            len=4,
            jumbo_len=self._make_uint(len, bits=32, name='jumbo payload length'),
        )

    @keyword_aliases({'address': 'addr'})
    def _make_opt_home(self, code: 'Enum_Option', opt: 'Optional[Data_HomeAddressOption]' = None, *,
                       addr: 'IPv6Address | str | bytes | int' = '::',
                       **kwargs: 'Any') -> 'Schema_HomeAddressOption':
        """Make IPv6-Opts Home Address option.

        Args:
            code: option type value
            opt: option data
            addr: home address value
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        .. versionchanged:: 1.10.1

           ``addr`` is taken as ``address`` as well, the data model's name for it, so a
           rebuild from its fields keeps it; a value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            addr = opt.address

        return Schema_HomeAddressOption(
            type=code,
            len=16,
            addr=addr,
        )

    @keyword_aliases({'flags': {'dup': 'dup', 'ret': 'ret', 'reserved': 'reserved'}})
    def _make_opt_ip_dff(self, code: 'Enum_Option', opt: 'Optional[Data_IPDFFOption]' = None, *,
                         version: 'int' = 0,
                         dup: 'bool' = False,
                         ret: 'bool' = False,
                         reserved: 'int' = 0,
                         seq: 'int' = 0,
                         **kwargs: 'Any') -> 'Schema_IPDFFOption':
        """Make IPv6-Opts IP DFF option.

        Args:
            code: option type value
            opt: option data
            version: DFF version
            dup: duplicate packet flag
            ret: return packet flag
            reserved: reserved bits, i.e. the low four bits of the flags octet
            seq: DFF sequence number
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``version``, ``reserved`` or ``seq`` does not fit
                its field.

        .. versionchanged:: 1.10.1

           ``dup``, ``ret`` and ``reserved`` are taken from a ``flags`` mapping as well,
           as the data model nests them, so a rebuild from its fields keeps them; a
           value given under both names raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` (:issue:`3602`).

        """
        if opt is not None:
            version = opt.version
            dup = opt.flags.dup
            ret = opt.flags.ret
            reserved = opt.flags.reserved
            seq = opt.seq

        # ``OptDataLenDFF`` is 3 per RFC 6971 Errata ID 3937, see _read_opt_ip_dff.
        return Schema_IPDFFOption(
            type=code,
            len=3,
            flags={
                'ver': self._make_uint(version, bits=2, name='DFF version'),
                'dup': dup,
                'ret': ret,
                'reserved': self._make_uint(reserved, bits=4, name='DFF reserved bits'),
            },
            seq=self._make_uint(seq, bits=16, name='DFF sequence number'),
        )

    def _read_opt_type(self, kind: 'int') -> 'tuple[int, bool]':
        """Read option type field.

        Arguments:
            kind (int): option kind value

        Returns:
            Extracted IPv6-Opts option type field information (unknown option
            action and change flag), see [:rfc:`8200#section-4.2`].

        """
        bin_ = bin(kind)[2:].zfill(8)
        return int(bin_[:2], base=2), bool(int(bin_[2], base=2))

    @staticmethod
    def _ipv6_opts_option_length(schema_len: 'int') -> 'int':
        """Compute an IPv6-Opts option's whole-option length from its on-the-wire ``Opt Data Len``.

        Per :rfc:`8200#section-4.2`, ``Opt Data Len`` (each ``Schema_*Option.len``)
        counts *"the length of the Option Data field of this option, in octets"*,
        so the whole option, which each ``_read_opt_*`` reports as ``.length``,
        is two octets more. Do NOT drop the ``+ 2``.

        Section 4.2 is cited because the Destination Options header of
        :rfc:`8200#section-4.6` carries those options without defining their length.

        Only the read side's stored lengths go through it; most ``_make_opt_*``
        methods recompute ``Opt Data Len`` from the value instead.

        Args:
            schema_len: raw ``Opt Data Len`` field value, as read off the wire.

        Returns:
            Whole-option length, in octets, including the Type and Opt Data Len fields.

        """
        return schema_len + 2

    def _make_pad_options(self, offset: 'int') -> 'tuple[list[Schema_PadOption], int]':
        """Make the padding options that align the header to 8 octets.

        Args:
            offset: Octets emitted so far, **counting the two octets of the fixed
                header** (``Next Header`` and ``Hdr Ext Len``) as well as every
                option already in the list, since it is the whole header that is
                a multiple of 8 octets [:rfc:`8200#section-4.3`].

        Returns:
            The padding options, as
            :func:`~pcapkit.corekit.schema.padding.make_pad_options` makes them,
            and the octets they occupy.

        """
        return make_pad_options(offset, 8, lambda: self._make_opt_pad(Enum_Option.Pad1),  # type: ignore[arg-type]
                                lambda n: self._make_opt_pad(Enum_Option.PadN, length=n))  # type: ignore[arg-type]

    def _reread_option(self, octets: 'bytes') -> 'Optional[Data_Option]':
        """Read the octets of one option as a header holding them alone reads them.

        Args:
            octets: Octets of the option.

        Returns:
            The first option they read as, or :data:`None` where they
            read as none.

        .. versionadded:: 1.10.0

        """
        # NOTE: Written out, as a fresh option list drops a Pad1 or a PadN; the next header is No Next Header.
        area = octets + b''.join(pad.pack() for pad in self._make_pad_options(len(octets) + 2)[0])
        header = type(self)(bytes([59, octets_to_ext_len(len(area) + 2)]) + area, extension=True)
        return next((option for _, option in header.info.options.items(multi=True)), None)
