# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""UDP - User Datagram Protocol
==================================

.. module:: pcapkit.protocols.transport.udp.protocol

:mod:`pcapkit.protocols.transport.udp.protocol` holds
:class:`~pcapkit.protocols.transport.udp.protocol.UDP`, the extractor for the
User Datagram Protocol (UDP) [*]_, whose header is:

======= ========= ===================== ===============================
Octets      Bits        Name                    Description
======= ========= ===================== ===============================
  0           0   ``udp.srcport``             Source Port
  2          16   ``udp.dstport``             Destination Port
  4          32   ``udp.len``                 Length (header included)
  6          48   ``udp.checksum``            Checksum
======= ========= ===================== ===============================

.. [*] https://en.wikipedia.org/wiki/User_Datagram_Protocol

"""
import collections
import contextvars
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.apptype import AppType as Enum_AppType
from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.udp.exid import ExID as Enum_ExID
from pcapkit.const.udp.option import Option as Enum_Option
from pcapkit.corekit.checksum.crc import crc32c
from pcapkit.corekit.checksum.internet import ChecksumStatus, compute_checksum, internet_checksum
from pcapkit.corekit.checksum.spec import Checksum, Context, Cover, Offload, compute_declared
from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.extent import keep_trailer
from pcapkit.corekit.schema.padding import check_padding
from pcapkit.corekit.schema.short_read import cut_at, cut_on_its_own
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.schema import Schema
from pcapkit.protocols.transport.transport import Transport
from pcapkit.protocols.transport.udp.const import (EXID_KINDS, EXTENDED_LENGTH, MUST_SUPPORT,
                                                   NOP_RUN_MAX, OPTION_LENGTHS, REPEATABLE,
                                                   UNSAFE_KIND_MIN)
from pcapkit.protocols.transport.udp.data import UDP as Data_UDP
from pcapkit.protocols.transport.udp.data import \
    AdditionalPayloadChecksum as Data_AdditionalPayloadChecksum
from pcapkit.protocols.transport.udp.data import Authentication as Data_Authentication
from pcapkit.protocols.transport.udp.data import Compression as Data_Compression
from pcapkit.protocols.transport.udp.data import Echo as Data_Echo
from pcapkit.protocols.transport.udp.data import Encryption as Data_Encryption
from pcapkit.protocols.transport.udp.data import EndOfOptionList as Data_EndOfOptionList
from pcapkit.protocols.transport.udp.data import Experimental as Data_Experimental
from pcapkit.protocols.transport.udp.data import Fragmentation as Data_Fragmentation
from pcapkit.protocols.transport.udp.data import MaximumDatagramSize as Data_MaximumDatagramSize
from pcapkit.protocols.transport.udp.data import \
    MaximumReassembledDatagramSize as Data_MaximumReassembledDatagramSize
from pcapkit.protocols.transport.udp.data import NoOperation as Data_NoOperation
from pcapkit.protocols.transport.udp.data import Timestamp as Data_Timestamp
from pcapkit.protocols.transport.udp.data import UnassignedOption as Data_UnassignedOption
from pcapkit.protocols.transport.udp.mimic import MIMIC_RULES, _wireshark_port
from pcapkit.protocols.transport.udp.schema import UDP as Schema_UDP
from pcapkit.protocols.transport.udp.schema import \
    AdditionalPayloadChecksum as Schema_AdditionalPayloadChecksum
from pcapkit.protocols.transport.udp.schema import Authentication as Schema_Authentication
from pcapkit.protocols.transport.udp.schema import Compression as Schema_Compression
from pcapkit.protocols.transport.udp.schema import Echo as Schema_Echo
from pcapkit.protocols.transport.udp.schema import Encryption as Schema_Encryption
from pcapkit.protocols.transport.udp.schema import EndOfOptionList as Schema_EndOfOptionList
from pcapkit.protocols.transport.udp.schema import Experimental as Schema_Experimental
from pcapkit.protocols.transport.udp.schema import Fragmentation as Schema_Fragmentation
from pcapkit.protocols.transport.udp.schema import MaximumDatagramSize as Schema_MaximumDatagramSize
from pcapkit.protocols.transport.udp.schema import \
    MaximumReassembledDatagramSize as Schema_MaximumReassembledDatagramSize
from pcapkit.protocols.transport.udp.schema import NoOperation as Schema_NoOperation
from pcapkit.protocols.transport.udp.schema import Option as Schema_Option
from pcapkit.protocols.transport.udp.schema import Timestamp as Schema_Timestamp
from pcapkit.protocols.transport.udp.schema import UnassignedOption as Schema_UnassignedOption
from pcapkit.utilities import config
from pcapkit.utilities.compat import scoped_set
from pcapkit.utilities.conformance import Verdict, engine_verdict, report
from pcapkit.utilities.contextvars import rebuilding
from pcapkit.utilities.exceptions import ProtocolError, RegistryError, stacklevel
from pcapkit.utilities.warnings import ChecksumWarning, RegistryWarning, warn

if TYPE_CHECKING:
    from typing import (Any, Callable, ClassVar, DefaultDict, Iterable, Literal, Mapping, Optional,
                        Type)

    from mypy_extensions import DefaultArg, KwArg, NamedArg

    from pcapkit.corekit.context import ContextRegistry, ProtocolContext
    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
    from pcapkit.protocols.protocol import Layer, ProtocolName
    from pcapkit.protocols.transport.udp.data import Option as Data_Option

    Option = OrderedMultiDict[Enum_Option, Data_Option]
    OptionParser = Callable[[Schema_Option, NamedArg(Option, 'options')], Data_Option]
    OptionConstructor = Callable[[Enum_Option, DefaultArg(Optional[Data_Option]),
                                  KwArg(Any)], Schema_Option]

__all__ = ['UDP']

#: contextvars.ContextVar[bool]: Whether the UDP layer being read is a datagram
#: :meth:`UDP.analyze_datagram` reassembled, whose options carry no FRAG; the
#: layer's read clears it, so a datagram its payload carries is read as any other.
_reassembled = contextvars.ContextVar('_reassembled', default=False)


def _make_cover(layer: 'UDP', octets: 'bytes', schema: 'Schema_UDP',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the header built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The datagram the Length field gives, or all but the trailer for a
        jumbogram's zero Length (:rfc:`2675#section-4`), behind the
        pseudo-header carrying that length, even past the octets built.

    """
    length = schema.len or len(octets) - len(schema.trailer)
    return Cover(octets[:length], {'prefix': context.prefix(length)})


class UDP(Transport[Data_UDP, Schema_UDP],
          schema=Schema_UDP, data=Data_UDP):
    """This class implements User Datagram Protocol.

    The :attr:`self.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
    registry binds these ports:

    .. list-table::
       :header-rows: 1

       * - Port Number
         - Protocol
       * - 53
         - :class:`pcapkit.protocols.application.dns.protocol.DNS`
       * - 67, 68
         - :class:`pcapkit.protocols.application.dhcp.protocol.DHCP`
       * - 80
         - :class:`pcapkit.protocols.application.http.protocol.HTTP`
       * - 123
         - :class:`pcapkit.protocols.application.ntp.protocol.NTP`
       * - 161, 162
         - :class:`pcapkit.protocols.application.snmp.protocol.SNMP`
       * - 520
         - :class:`pcapkit.protocols.application.rip.protocol.RIP`
       * - 521
         - :class:`pcapkit.protocols.application.ripng.protocol.RIPng`
       * - 546, 547
         - :class:`pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`
       * - 1701
         - :class:`pcapkit.protocols.link.l2tp.protocol.L2TP`
       * - 1812, 1813, 3799
         - :class:`pcapkit.protocols.application.radius.protocol.RADIUS`
       * - 5684
         - :class:`pcapkit.protocols.application.dtls.protocol.DTLS`
       * - 8080
         - :class:`pcapkit.protocols.application.http.protocol.HTTP`

    The :attr:`self.__dstport__ <pcapkit.protocols.transport.udp.protocol.UDP.__dstport__>`
    registry binds destination port 6635 to
    :class:`pcapkit.protocols.link.mpls.protocol.MPLS`, whatever the source port.

    Note:
        :class:`~pcapkit.protocols.application.http.protocol.HTTP`, bound as in
        :attr:`TCP.__proto__ <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`,
        picks :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1` or
        :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` from the
        payload through
        :meth:`~pcapkit.protocols.application.http.protocol.HTTP._dispatch_version`.
        :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` picks
        :class:`~pcapkit.protocols.link.l2f.protocol.L2F`,
        :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` or
        :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` by its version nibble,
        :class:`~pcapkit.protocols.application.snmp.protocol.SNMP` picks
        :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`,
        :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` or
        :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` by the
        message's version, and :class:`~pcapkit.protocols.application.rip.protocol.RIP`
        picks :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` or
        :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2` by its Version
        octet.

    .. versionchanged:: 1.5.0

       :meth:`make` takes ``total_length``, which a
       :meth:`~pcapkit.protocols.protocol.Protocol.from_data` rebuild
       passes so that a truncated capture keeps its declared Length
       (:issue:`1155`), and ``trailer``, so that the octets past the Length
       field rebuild as captured (:issue:`1461`).

    .. versionchanged:: 1.6.0

       * Port 5684 binds
         :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`
         (:issue:`2437`).
       * The checksum is computed when :meth:`make` is given none, over the
         ``pseudo`` it is given or by the enclosing IP layer, and verified by
         that layer under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
         (:issue:`2474`).
       * :meth:`make` raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`
         for a Length past 16 bits, given or computed, and a checksum that is
         not two octets, where it wrote the Length's low 16 bits and padded or
         cut the checksum (:issue:`2614`).

    .. versionchanged:: 1.7.0

       Port 53 binds
       :class:`~pcapkit.protocols.application.dns.protocol.DNS`
       (:issue:`2816`).

    .. versionchanged:: 1.10.0

       Ports 67 and 68 bind
       :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
       (:issue:`2959`).

    .. versionchanged:: 1.11.0

       * Port 123 binds
         :class:`~pcapkit.protocols.application.ntp.protocol.NTP`
         (:issue:`2968`).
       * Ports 546 and 547 bind
         :class:`~pcapkit.protocols.application.dhcpv6.protocol.DHCPv6`
         (:issue:`2973`).

    .. versionchanged:: 1.12.0

       * Port 1701 binds
         :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, which picks
         :class:`~pcapkit.protocols.link.l2f.protocol.L2F`,
         :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` or
         :class:`~pcapkit.protocols.link.l2tpv3.protocol.L2TPv3` (:issue:`2976`,
         :issue:`3011`).
       * Ports 161 and 162 bind
         :class:`~pcapkit.protocols.application.snmp.protocol.SNMP`, which picks
         :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`,
         :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` or
         :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3`
         (:issue:`2979`, :issue:`3688`).
       * Ports 1812, 1813 and 3799 bind
         :class:`~pcapkit.protocols.application.radius.protocol.RADIUS`
         (:issue:`3123`).

    .. versionchanged:: 1.13.0

       * Port 520 binds :class:`~pcapkit.protocols.application.rip.protocol.RIP`,
         which picks :class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1` or
         :class:`~pcapkit.protocols.application.ripv2.protocol.RIPv2`, and port 521
         :class:`~pcapkit.protocols.application.ripng.protocol.RIPng`
         (:issue:`2982`).
       * Destination port 6635 binds
         :class:`~pcapkit.protocols.link.mpls.protocol.MPLS`, in :attr:`__dstport__`,
         which :meth:`register_dstport` writes (:issue:`3742`, :issue:`3763`).
       * The surplus area past the Length reads as UDP options (:rfc:`9868`), by
         :attr:`__option__`, which :meth:`register_option` writes, and :meth:`make`
         builds them (:issue:`4332`); APC, MRDS, REQ, RES, TIME, AUTH and EXP read
         at their layouts, APC's CRC32c verified, and EXP's ExID by
         :class:`~pcapkit.const.udp.exid.ExID` (:issue:`4437`), and FRAG, its
         fragment data from its Frag. Start, UCMP, UENC and UEXP too, an UNSAFE
         one only beside a FRAG (:issue:`4438`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the datagram declares, over the IP pseudo-header (:rfc:`768`). A
    #: zero one means none over IPv4 alone, as IPv6 makes it mandatory
    #: (:rfc:`8200#section-8.1`), and the pseudo-header's sum alone is what
    #: checksum offload leaves on the sending host.
    __checksum__ = Checksum(field='checksum', pseudo=True, absent=True, offload=(Offload.PARTIAL,),
                            make=_make_cover)

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.transport.transport.Transport._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            # Ports are IANA service-name registry assignments, quoting that
            # registry's own service name and description:
            #
            #   53    domain     Domain Name Server
            #   67    bootps     Bootstrap Protocol Server
            #   68    bootpc     Bootstrap Protocol Client
            #   80    http       World Wide Web HTTP
            #   123   ntp        Network Time Protocol
            #   161   snmp       SNMP
            #   162   snmptrap   SNMPTRAP
            #   520   router     local routing process (on site); uses variant of
            #                    Xerox NS routing information protocol - RIP
            #   521   ripng      ripng
            #   546   dhcpv6-client  DHCPv6 Client
            #   547   dhcpv6-server  DHCPv6 Server
            #   1701  l2tp       l2tp
            #   1812  radius     RADIUS
            #   1813  radius-acct  RADIUS Accounting
            #   3799  radius-dynauth  RADIUS Dynamic Authorization
            #   5684  coaps      CoAP over DTLS
            #   8080  http-alt   HTTP Alternate (see port 80)
            #
            # The HTTP entries bind the version-dispatching HTTP base, as TCP's
            # table does, and 67 and 68 the DHCP base, which picks BOOTP or DHCP.
            53: ModuleDescriptor('pcapkit.protocols.application.dns.protocol', 'DNS'),
            67: ModuleDescriptor('pcapkit.protocols.application.dhcp.protocol', 'DHCP'),
            68: ModuleDescriptor('pcapkit.protocols.application.dhcp.protocol', 'DHCP'),
            80: ModuleDescriptor('pcapkit.protocols.application.http.protocol', 'HTTP'),
            123: ModuleDescriptor('pcapkit.protocols.application.ntp.protocol', 'NTP'),

            # The SNMP base, which picks SNMPv1 (RFC 1157), SNMPv2c (RFC 1901) or SNMPv3
            # (RFC 3412) by the message's version; agents listen on 161 and managers take
            # traps on 162 (RFC 1157 section 4). See
            # pcapkit.protocols.application.snmp.protocol.
            161: ModuleDescriptor('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
            162: ModuleDescriptor('pcapkit.protocols.application.snmp.protocol', 'SNMP'),

            # The RIP base, which picks RIPv1 (RFC 1058) or RIPv2 (RFC 2453) by the
            # Version octet; RIPng (RFC 2080), whose version 1 is RIPv1's, has 521 to
            # itself. See pcapkit.protocols.application.rip.protocol.
            520: ModuleDescriptor('pcapkit.protocols.application.rip.protocol', 'RIP'),
            521: ModuleDescriptor('pcapkit.protocols.application.ripng.protocol', 'RIPng'),

            546: ModuleDescriptor('pcapkit.protocols.application.dhcpv6.protocol', 'DHCPv6'),
            547: ModuleDescriptor('pcapkit.protocols.application.dhcpv6.protocol', 'DHCPv6'),

            # The L2TP base, which picks L2F (RFC 2341), L2TPv2 (RFC 2661) or L2TPv3
            # (RFC 3931) by the version nibble they share. See
            # pcapkit.protocols.link.l2tp.protocol.
            1701: ModuleDescriptor('pcapkit.protocols.link.l2tp.protocol', 'L2TP'),

            # RADIUS (RFC 2865), its Accounting (RFC 2866) and Dynamic Authorization (RFC 5176);
            # IANA gives 1645, 1646 and 1700, its ports before RFC 2865, RFC 2866 and RFC 3576,
            # to sightline, sa-msg-port and mps-raft, so they stay unbound (#3123).
            1812: ModuleDescriptor('pcapkit.protocols.application.radius.protocol', 'RADIUS'),
            1813: ModuleDescriptor('pcapkit.protocols.application.radius.protocol', 'RADIUS'),
            3799: ModuleDescriptor('pcapkit.protocols.application.radius.protocol', 'RADIUS'),

            # CoAP over DTLS (RFC 7252). IANA registers DTLS-borne protocols at
            # other ports too, such as 853 (domain-s) and 6514 (syslog-tls),
            # and DTLS often runs on a dynamic port. See
            # pcapkit.protocols.application.dtls.protocol.
            5684: ModuleDescriptor('pcapkit.protocols.application.dtls.protocol', 'DTLS'),

            8080: ModuleDescriptor('pcapkit.protocols.application.http.protocol', 'HTTP'),
        },
    )

    #: Width in bits of the ports a bare :class:`int` key of :attr:`__proto__` is
    #: read from (:rfc:`768`), against which a registrar checks one (:issue:`3777`).
    __proto_bits__: 'ClassVar[int]' = 16

    #: What :attr:`__proto__` is keyed by -- the enum a key must be a member of,
    #: and whether a bare :class:`int` is valid too. Read by
    #: :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`
    #: to check a ``code=`` key as
    #: :func:`~pcapkit.foundation.registry.protocols.transport.register_udp` checks
    #: its own; a bare :class:`int` is a port number, which an
    #: :class:`~pcapkit.const.reg.apptype.apptype.AppType` member carries
    #: (:issue:`2268`).
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_AppType, True)

    #: Protocol index mapping for decoding next layer by destination port, for a
    #: protocol whose RFC assigns it that port alone. A datagram to a port held
    #: here is parsed as its protocol, whatever its source port, before
    #: :attr:`__proto__` is looked up by either port; under
    #: :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, a port held here is
    #: looked up by either port too, as :attr:`__proto__`'s are (:issue:`3763`).
    __dstport__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            # IANA's mpls-udp: MPLS-in-UDP, sent to this port from "a 16-bit entropy
            # value" (RFC 7510 s3).
            6635: ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
        },
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: Option kind to method mapping, see :meth:`_read_surplus` and
    #: :meth:`_make_surplus`. A :class:`str` value names the methods
    #: ``_read_opt_${name}`` and ``_make_opt_${name}``, falling back to
    #: :meth:`_read_opt_unassigned` and :meth:`_make_opt_unassigned` when the
    #: class has no such method; any other value is a ``(parser, constructor)``
    #: pair of callables.
    __option__ = collections.defaultdict(
        lambda: 'unassigned',
        {
            Enum_Option.End_of_Options_List: 'eol',                 # [RFC 9868] EOL
            Enum_Option.No_Operation: 'nop',                        # [RFC 9868] NOP
            Enum_Option.Additional_Payload_Checksum: 'apc',         # [RFC 9868] APC
            Enum_Option.Fragmentation: 'frag',                      # [RFC 9868] FRAG
            Enum_Option.Maximum_Datagram_Size: 'mds',               # [RFC 9868] MDS
            Enum_Option.Maximum_Reassembled_Datagram_Size: 'mrds',  # [RFC 9868] MRDS
            Enum_Option.Request: 'echo',                            # [RFC 9868] REQ
            Enum_Option.Response: 'echo',                           # [RFC 9868] RES
            Enum_Option.Timestamp: 'time',                          # [RFC 9868] TIME
            Enum_Option.RESERVED_for_Authentication: 'auth',        # [RFC 9868] AUTH
            Enum_Option.RFC_3692_style_experiments: 'exp',          # [RFC 9868] EXP
            Enum_Option.Reserved_for_UNSAFE_Compression: 'ucmp',    # [RFC 9868] UCMP
            Enum_Option.Reserved_for_UNSAFE_Encryption: 'uenc',     # [RFC 9868] UENC
            Enum_Option.RFC_3692_style_UNSAFE_experiments: 'exp',   # [RFC 9868] UEXP
        },
    )  # type: DefaultDict[int, str | tuple[OptionParser, OptionConstructor]]

    #: Whether :meth:`make` left the checksum for the enclosing IP layer to
    #: compute, see :mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol`.
    _checksum_pending = False

    #: The user data :meth:`make` writes, which an APC it computes covers
    #: (:rfc:`9868#section-11.3`).
    _user_data = b''

    #: Each FRAG :meth:`make` writes, its fragment data, and whether its Frag.
    #: Start is to be computed, as :meth:`_make_surplus` places them
    #: (:rfc:`9868#section-11.4`).
    _fragments: 'tuple[tuple[Schema_Fragmentation, bytes, bool], ...]' = ()

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["User Datagram Protocol"]':
        """Name of current protocol."""
        return 'User Datagram Protocol'

    @property
    def length(self) -> 'Literal[8]':
        """Header length of current protocol."""
        return 8

    @property
    def src(self) -> 'Enum_AppType':
        """Source port."""
        return self._info.srcport

    @property
    def dst(self) -> 'Enum_AppType':
        """Destination port."""
        return self._info.dstport

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_UDP':
        """Read User Datagram Protocol (UDP).

        Structure of UDP header [:rfc:`768`]:

        .. code-block:: text

            0      7 8     15 16    23 24    31
           +--------+--------+--------+--------+
           |     Source      |   Destination   |
           |      Port       |      Port       |
           +--------+--------+--------+--------+
           |                 |                 |
           |     Length      |    Checksum     |
           +--------+--------+--------+--------+
           |
           |          data octets ...
           +---------------- ...

        A Length below the 8 octets of the header breaks :rfc:`768`, which
        counts the header in it. It is read on and warned of, and refused on
        construction (:func:`~pcapkit.utilities.conformance.nonconforming`):
        the rest of the datagram is the payload, kept as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, since no Length
        bounds it. A Length of 0 is a jumbogram's (:rfc:`2675#section-4`), and
        is read silently, on a datagram over 65,535 octets in an IPv6 packet,
        which only a Jumbo Payload option sizes so, or in no IP layer, as on
        construction. Its size is the ``length`` the IP layer declares rather
        than the octets captured.

        The surplus area past the Length reads as UDP options where
        :rfc:`9868` has a receiver process them, through :meth:`_read_surplus`,
        a FRAG holding its fragment data, and is otherwise kept whole as the
        trailer. Under
        :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, an APC records
        whether its CRC32c holds over the user data, a longer APC than its
        layout failing (:rfc:`9868#section-11.3`).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If, on a construction, the Length is below 8, unless
                :data:`~pcapkit.utilities.config.MIMIC` reads it silently, or the
                options break a rule :meth:`_read_surplus` reports.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Length is below 8,
                unless :data:`~pcapkit.utilities.config.MIMIC` reads it silently,
                or the options break a rule :meth:`_read_surplus` reports.

        .. versionchanged:: 1.13.0

           * A Length below 8 warns, and is refused on construction
             (:issue:`3947`).
           * The surplus area reads as UDP options, and the trailer holds the
             zeros after their EOL alone (:issue:`4332`), at the layouts of
             :rfc:`9868#section-11` (:issue:`4437`) and :rfc:`9868#section-12`,
             a FRAG's fragment data its own (:issue:`4438`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        udp = Data_UDP(
            srcport=schema.srcport,
            dstport=schema.dstport,
            len=schema.len,
            checksum=schema.checksum,
        )

        # NOTE: Octets captured past the Length field belong to this layer,
        # which leaves them out of the payload; rebuilt as captured (#1461),
        # but where they read as UDP options, as the zeros after EOL (#4332).
        surplus = self._read_surplus(schema, reassembled=_reassembled.get())
        _reassembled.set(False)
        if surplus is None:
            keep_trailer(schema, udp, alias=self.alias, length='Length', padded_to=kwargs.get('padded_to'))
        else:
            ocs, options, rest = surplus
            udp.__update__([
                ('ocs', ocs),
                ('options', options),
            ])
            if rest:
                udp.__update__([
                    ('trailer', rest),
                ])

        # NOTE: A jumbogram is IPv6's, as tshark tests ``AT_IPv6``, sized as its IP layer declares (#3947); one in
        # no IP layer, whose ``src`` the packet info lacks, is sized alone, as ``make`` cannot know its carrier.
        src = kwargs.get('__packet__', {}).get('src')
        jumbogram = not udp.len and length > IP_MAX_LENGTH and (src is None or isinstance(src, IPv6Address))
        # NOTE: Wireshark flags such a Length as ``ei_udp_length_bad`` and dissects no payload,
        # and DPKT and Scapy read it silently (#3947). One the cut left as zero is the short read's.
        if udp.len < 8 and not jumbogram and not cut_on_its_own(schema, 'len'):
            report(f'{self.alias}: Length {udp.len} is below its header length 8, so the rest of the data '
                   'is its payload, kept raw as no Length bounds it', verdict=engine_verdict(MIMIC_RULES.length))

        return self._decode_next_layer(udp, (udp.srcport.port, udp.dstport.port), udp.len - 8)

    def make(self, *,
             srcport: 'Enum_AppType | int' = 0,
             dstport: 'Enum_AppType | int' = 0,
             checksum: 'Optional[bytes]' = None,
             total_length: 'Optional[int]' = None,
             payload: 'bytes | Schema | ProtocolBase' = b'',
             options: 'list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option | None' = None,
             ocs: 'bytes | None' = None,
             trailer: 'bytes' = b'',
             pseudo: 'Optional[IP_Pseudo]' = None,
             **kwargs: 'Any') -> 'Schema_UDP':
        """Make (construct) packet data.

        Args:
            srcport: Source port.
            dstport: Destination port.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on,
                computed over ``pseudo`` (:rfc:`768`), or left to an IP layer
                this datagram is the payload of; zero, i.e. none, otherwise.
            total_length: Length of the datagram, header included; computed from
                the header and the payload when omitted. A jumbogram's is
                given as zero (:rfc:`2675#section-4`).
            payload: Payload data.
            options: UDP options, written in the surplus area after the Length
                and the Option Checksum aligned to two octets (:rfc:`9868#section-8`),
                each an option schema, its octets, a ``(kind, keywords)`` pair or
                a parsed collection's item; :data:`None` writes no options. A
                FRAG's ``data`` is written after them and ``trailer``, where its
                Frag. Start points, computed where not given and refused where
                given elsewhere (:rfc:`9868#section-11.4`).
            ocs: Option Checksum with ``options``; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, computed
                over the surplus area and its length (:rfc:`9868#section-9`), and
                zero, i.e. none, otherwise.
            trailer: Octets after the datagram, outside the Length field;
                written as is and not counted in a computed ``total_length``.
                With ``options``, the zeros after their EOL.
            pseudo: Pseudo-header of the enclosing IP layer; its length is
                replaced by ``total_length``, as the Length field gives it.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``srcport`` or ``dstport`` is a :obj:`bool`
                (:issue:`2287`), ``total_length``, given or computed, does not
                fit 16 bits, or ``checksum`` is not two octets; with
                ``options``, if ``total_length`` does not end at the payload, or
                the OCS is zero beside a UDP checksum, given, computed, or left
                to the IP layer, as a receiver then ignores them
                (:rfc:`9868#section-14`), which ``checksum=b'\x00\x00'``
                builds; or as :meth:`_make_surplus` raises. Each holds under
                any :data:`~pcapkit.utilities.config.MIMIC`, but the sender
                rules :meth:`_read_surplus` reports are refused only with it
                unset, as an engine that leaves the area unread reads none back.

        .. versionchanged:: 1.5.0

           An out-of-range ``srcport`` or ``dstport`` raises
           :exc:`ValueError` rather than being accepted (:issue:`758`).
           ``total_length`` sits before ``payload`` (:issue:`1155`), so a
           caller passing ``payload`` positionally sets ``total_length``
           instead.

        .. versionchanged:: 1.13.0

           Takes ``options`` and ``ocs`` (:issue:`4332`), and computes an APC
           given no ``checksum`` over the payload, with
           :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` on (:issue:`4437`).

           A ``len`` absent from the data model given to :meth:`from_data` is
           computed here (:issue:`4084`), and the options and their checksum it
           holds are passed on (:issue:`4332`).

           A ``total_length`` or ``pseudo`` added to the data model given to
           :meth:`from_data` takes effect, and a ``total_length`` beside a ``len``
           raises :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`; its
           ``options`` build without an ``ocs``, as with ``ocs=None`` (:issue:`4407`).

        """
        # NOTE: An explicit ``total_length`` is written as given, so a
        # snaplen-truncated capture rebuilds with its declared length (#1155).
        if total_length is None:
            total_length = 8 + len(payload)
        total_length = self._make_uint(total_length, bits=16, name='length')
        if options is not None:
            # NOTE: The options follow the Length, so one that does not end at the payload misplaces them (#4332).
            if total_length != 8 + len(payload):
                raise ProtocolError(f'{self.alias}: Length {total_length} does not end at the payload, '
                                    'which the options must follow')
            self._user_data, self._fragments = bytes(payload), ()
            trailer = self._make_surplus(options, ocs, trailer, total_length)

        schema = Schema_UDP(
            srcport=self._make_port(srcport, Enum_TransportProtocol.udp),
            dstport=self._make_port(dstport, Enum_TransportProtocol.udp),
            len=total_length,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            payload=payload,
            trailer=trailer,
        )
        compute_declared(self, schema, checksum, Context(pseudo=pseudo))
        # NOTE: A zero OCS beside a UDP checksum, written or left to the IP layer, has the options ignored (#4332).
        if (options is not None and trailer[total_length % 2:total_length % 2 + 2] == bytes(2)
                and (schema.checksum != bytes(2) or self._checksum_pending)):
            where = 'given' if checksum is not None else 'computed or left to the IP layer'
            raise ProtocolError(f'{self.alias}: a zero OCS beside a UDP checksum, {where}, has the options '
                                "ignored; checksum=b'\\x00\\x00' builds it")
        return schema

    @classmethod
    def register_dstport(cls, code: 'int', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
        """Register a new protocol class for a destination port, see :attr:`__dstport__`.

        Arguments:
            code: destination port number
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If a different entry is
                already registered for ``code``; it is overwritten. Handing back the
                entry already stored, or one equal to it, is a silent no-op.

        .. versionadded:: 1.13.0

        """
        klass = protocol.klass if isinstance(protocol, ModuleDescriptor) else protocol
        if not (isinstance(klass, type) and issubclass(klass, ProtocolBase)):
            raise RegistryError(f'{cls.__name__}: protocol must be a Protocol subclass, not {protocol!r}')
        incumbent = cls.__dstport__.get(code)
        if incumbent is protocol or incumbent == protocol:
            return
        if incumbent is not None:
            warn(f'destination port {code} already registered, overwriting {incumbent!r} with {protocol!r}',
                 RegistryWarning)
        cls.__dstport__[code] = protocol

    @classmethod
    def register_option(cls, code: 'Enum_Option', meth: 'str | tuple[OptionParser, OptionConstructor]') -> 'None':
        """Register an option parser.

        Args:
            code: UDP option kind.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct the option; see
                :attr:`__option__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        Note:
            A FRAG ends the options area at its Frag. Start whatever its entry
            (:rfc:`9868#section-11.4`), so an entry for FRAG reads and builds
            its fields alone.

        .. versionadded:: 1.13.0

        """
        incumbent = cls.__option__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'option {code} already registered, overwriting', RegistryWarning)
        cls.__option__[code] = meth

    @classmethod
    def analyze_datagram(cls, datagram: 'bytes', /, *,
                         layer: 'Layer | str | None' = None,
                         protocol: 'ProtocolName | str | ProtocolBase | Type[ProtocolBase] | None' = None,
                         context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = None,  # pylint: disable=line-too-long
                         ) -> 'UDP':
        """Parse a datagram reassembled from FRAG fragments.

        The octets are the original datagram (:rfc:`9868#section-11.4`), its
        header first, parsed as a datagram on its own but for its options,
        which carry no FRAG: an UNSAFE option among them is read, as
        :rfc:`9868#section-12` has one used after reassembly, rather than its
        area kept whole.

        Args:
            datagram: The original datagram, its header and payload.
            layer: Parse the payload until such layer, as for :meth:`__init__`.
            protocol: Parse the payload until such protocol, as for
                :meth:`__init__`.
            context: Caller supplied parsing context, as for :meth:`__init__`.

        Returns:
            The parsed datagram.

        .. versionadded:: 1.13.0

        """
        options = (('layer', layer), ('protocol', protocol), ('context', context))
        kwargs = {name: value for (name, value) in options if value is not None}  # type: dict[str, Any]
        with scoped_set(_reassembled, True):
            return cls(datagram, **kwargs)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.UDP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        # NOTE: Passed through so a truncated capture rebuilds with the length on the wire (#1155).
        'len': 'total_length',
    }

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object."""
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_surplus(self, schema: 'Schema_UDP', *,
                      reassembled: 'bool' = False) -> 'Optional[tuple[bytes, Option, bytes]]':
        """Read the surplus area as UDP options, where :rfc:`9868` has a receiver process them.

        The area is left unread, for the trailer to keep whole, where it holds
        no octets, the data ends before it, the engine
        :data:`~pcapkit.utilities.config.MIMIC` names reads none
        (:ref:`UDP's Mimic Mode table <mimic-mode-udp>`), or :rfc:`9868` has
        all options ignored: alignment octets not zero
        (:rfc:`9868#section-8`), an OCS that fails, or a zero one on a
        datagram with a UDP checksum (:rfc:`9868#section-14`), octets after
        EOL not zero (:rfc:`9868#section-11.1`), or as :meth:`_split_options`
        has a receiver discard them. So is one breaking a rule of
        :rfc:`9868#section-11.4` or :rfc:`9868#section-12`, which warns: a FRAG
        beside user data, or an UNSAFE option with no FRAG to hide it from a
        legacy receiver, outside a ``reassembled`` datagram.

        A SAFE option of a Length its kind is not given in
        :data:`~pcapkit.protocols.transport.udp.const.OPTION_LENGTHS` is
        malformed, and read by :meth:`_read_opt_unassigned`, as is each instance
        after the first of a kind not in
        :data:`~pcapkit.protocols.transport.udp.const.REPEATABLE`, which a
        receiver does not interpret (:rfc:`9868#section-10`). A malformed APC
        fails all the same, as :meth:`_read_opt_apc` gives.

        Args:
            schema: The header just parsed.
            reassembled: Whether the datagram is one :meth:`analyze_datagram`
                reassembled from FRAG fragments (:issue:`4438`).

        Returns:
            The OCS, the options and the zeros after their EOL; or
            :data:`None` where the area is left unread.

        Raises:
            ProtocolError: On a construction, if the octets after EOL are not
                zero, a FRAG stands beside user data or an UNSAFE option without
                a FRAG, or as :meth:`_check_options` does.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if the octets after EOL
                are not zero, which a sender must write (:rfc:`9868#section-11.1`),
                a FRAG stands beside user data, which must be empty
                (:rfc:`9868#section-11.4`), or an UNSAFE option without a FRAG
                (:rfc:`9868#section-12`), or as :meth:`_check_options` does.

        .. versionadded:: 1.13.0

        """
        surplus = schema.trailer
        if (not surplus or schema.len < 8 or cut_at(schema) is not None
                or engine_verdict(MIMIC_RULES.options) == Verdict.UNREAD):
            return None
        # NOTE: The IP layers start the UDP header on an even offset, so the OCS aligns to the Length's parity.
        pad = schema.len % 2
        if len(surplus) < pad + 2 or any(surplus[:pad]):
            return None
        ocs = surplus[pad:pad + 2]
        if not self._ocs_passes(ocs, surplus[pad:], len(surplus), schema.checksum):
            return None
        split = self._split_options(surplus[pad + 2:], schema.len + pad + 2)
        if isinstance(split, str):
            return None
        items, rest, start = split
        # NOTE: RFC 9868 has a receiver that checks the octets after EOL discard the options where any is not zero.
        if any(rest):
            check_padding(rest, name=self.alias, message='{name}: octets after EOL are not zero: {padding!r}')
            return None
        # NOTE: A FRAG hides its data and the UNSAFE options from a legacy receiver behind empty user data (#4438).
        unsafe = next((octets[0] for octets in items if octets[0] >= UNSAFE_KIND_MIN), None)
        if start is not None and schema.len > 8:
            count = schema.len - 8
            report(f'{self.alias}: [Opt {Enum_Option.Fragmentation}] FRAG beside {count} '
                   f'octet{"" if count == 1 else "s"} of user data, which must be empty, '
                   'so a receiver ignores the options')
            return None
        # NOTE: RFC 9868 has an UNSAFE option used after reassembly too, where no FRAG is left to hide it (#4438).
        if unsafe is not None and start is None and not reassembled:
            report(f'{self.alias}: [Opt {unsafe}] UNSAFE option outside a FRAG, so a receiver drops the options')
            return None

        options = OrderedMultiDict()  # type: Option
        for octets in items:
            kind = Enum_Option.get(octets[0])
            allowed = OPTION_LENGTHS.get(kind)
            malformed = allowed is not None and octets[1] not in allowed
            # NOTE: Of a kind that does not repeat, a receiver interprets the first instance alone (#4437).
            if malformed or (kind in options and kind not in REPEATABLE):
                option = self._read_opt_unassigned(Schema_UnassignedOption.unpack(octets), options=options)
                # NOTE: RFC 9868 has an APC of a Length it does not give treated as one whose CRC32c fails (#4437).
                if malformed and kind == Enum_Option.Additional_Payload_Checksum and kind not in options:
                    self._verify_apc(option, None)
            else:
                name = self._lookup_registry(self.__option__, kind)
                if isinstance(name, str):
                    meth = cast('OptionParser', getattr(self, f'_read_opt_{name}', self._read_opt_unassigned))
                else:
                    meth = name[0]
                option = meth(Schema_Option.registry[kind].unpack(octets), options=options)
            options.add(kind, option)

        self._check_options(options)
        return ocs, options, rest

    def _make_surplus(self, options: 'list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option',
                      ocs: 'Optional[bytes]', trailer: 'bytes', total_length: 'int') -> 'bytes':
        """Make the surplus area holding UDP options.

        Args:
            options: UDP options, as :meth:`make` takes them.
            ocs: Option Checksum, computed where :data:`None`, see :meth:`make`.
            trailer: Octets after the EOL the options end on.
            total_length: Length of the datagram, which the alignment
                octets before the OCS follow (:rfc:`9868#section-8`).

        Returns:
            The alignment octets, the OCS, the options, ``trailer``, and a
            FRAG's fragment data, at its Frag. Start, computed where not given
            (:rfc:`9868#section-11.4`).

        Raises:
            ProtocolError: If ``trailer`` holds octets but the options do not
                end on an EOL (:rfc:`9868#section-11.1`), an EOL is not the
                last option, a FRAG's Frag. Start given is not where its
                fragment data is written, the options hold anything
                :meth:`_split_options` has a receiver discard them for, ``ocs`` is not two
                octets, or is nonzero and fails (:rfc:`9868#section-14`), or as
                :meth:`_make_udp_options` raises; under any
                :data:`~pcapkit.utilities.config.MIMIC`.

        .. versionadded:: 1.13.0

        """
        schemas = self._make_udp_options(options)
        items = [item if isinstance(item, bytes) else item.pack() for item in schemas]
        eol = [index for index, item in enumerate(items) if item == b'\x00']
        if eol and eol[0] != len(items) - 1:
            raise ProtocolError(f'{self.alias}: an EOL ends the options, so it must be the last')
        if trailer and not eol:
            raise ProtocolError(f'{self.alias}: a trailer follows the EOL the options end on, and they end on none')
        pad = bytes(total_length % 2)
        # NOTE: The fragment data follows the options area, so a Frag. Start not given points past it, and one
        # given elsewhere would read the options after it as fragment data, or the data as options (#4438).
        start = total_length + len(pad) + 2 + sum(map(len, items)) + len(trailer)
        for frag, _, unset in self._fragments:
            if unset:
                frag.start = start
                items[next(index for index, item in enumerate(schemas) if item is frag)] = frag.pack()
            elif frag.start != start:
                raise ProtocolError(f'{self.alias}: [Opt {Enum_Option.Fragmentation}] Frag. Start {frag.start} is '
                                    f'not {start}, where the fragment data follows the options')
        area = b''.join(items) + trailer + (self._fragments[0][1] if self._fragments else b'')
        # NOTE: An area the reader discards rebuilds without the options it was given (#4332).
        split = self._split_options(area, total_length + len(pad) + 2)
        if isinstance(split, str):
            raise ProtocolError(f'{self.alias}: {split}')
        size = ((len(pad) + 2 + len(area)) & 0xFFFF).to_bytes(2, 'big')
        if ocs is not None:
            ocs = self._make_octets(ocs, size=2, name='ocs')
            if ocs != bytes(2) and internet_checksum(size + ocs + area):
                raise ProtocolError(f'{self.alias}: OCS {ocs!r} fails over the options, which RFC 9868 has ignored')
        elif config.CHECKSUM_COMPUTE:
            ocs = compute_checksum(bytes(2) + area, prefix=size, nonzero=True)
        else:
            ocs = bytes(2)
        return pad + ocs + area

    def _read_opt_unassigned(self, schema: 'Schema_UnassignedOption', *,
                             options: 'Option') -> 'Data_UnassignedOption':  # pylint: disable=unused-argument
        """Read UDP unassigned option, of a kind no layout reads or malformed.

        Structure of UDP option [:rfc:`9868#section-10`], in the default and
        the extended format:

        .. code-block:: text

           +--------+--------+-------------------
           |  Kind  | Length | (remainder of option...)
           +--------+--------+-------------------

           +--------+--------+--------+--------+
           |  Kind  |  255   | Extended Length |
           +--------+--------+--------+--------+
           | (remainder of option...)          |
           +--------+--------+--------+--------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding ``ext_length`` in the extended format.

        """
        option = Data_UnassignedOption(
            kind=schema.kind,
            length=schema.length,
            data=schema.data,
        )
        if schema.length == EXTENDED_LENGTH:
            option.__update__([
                ('ext_length', schema.ext_length),
            ])
        return option

    def _read_opt_eol(self, schema: 'Schema_EndOfOptionList', *,
                      options: 'Option') -> 'Data_EndOfOptionList':  # pylint: disable=unused-argument
        """Read UDP End of Options List (EOL) option.

        Structure of UDP EOL option [:rfc:`9868#section-11.1`]:

        .. code-block:: text

           +--------+
           |  Kind=0|
           +--------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        """
        return Data_EndOfOptionList(
            kind=schema.kind,
            length=1,
        )

    def _read_opt_nop(self, schema: 'Schema_NoOperation', *,
                      options: 'Option') -> 'Data_NoOperation':  # pylint: disable=unused-argument
        """Read UDP No Operation (NOP) option.

        Structure of UDP NOP option [:rfc:`9868#section-11.2`]:

        .. code-block:: text

           +--------+
           |  Kind=1|
           +--------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        """
        return Data_NoOperation(
            kind=schema.kind,
            length=1,
        )

    def _read_opt_apc(self, schema: 'Schema_AdditionalPayloadChecksum', *,
                      options: 'Option') -> 'Data_AdditionalPayloadChecksum':  # pylint: disable=unused-argument
        """Read UDP Additional Payload Checksum (APC) option.

        Structure of UDP APC option [:rfc:`9868#section-11.3`]:

        .. code-block:: text

           +--------+--------+--------+--------+
           | Kind=2 | Len=6  |    CRC32c...    |
           +--------+--------+--------+--------+
           |  CRC32c (cont.) |
           +--------+--------+

        An APC too short for this layout has a receiver discard the options
        (:rfc:`9868#section-10`). A longer one is malformed and read as
        unassigned, but :rfc:`9868#section-11.3` has it treated as one whose
        CRC32c fails, so under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
        it holds ``checksum_status`` too, and warns.

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding ``checksum_status`` under
            :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`: whether the
            CRC32c holds over the user data, in network byte order.

        Warns:
            ChecksumWarning: If, under
                :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`, the CRC32c
                fails, unless a payload is being rebuilt.

        .. versionadded:: 1.13.0

        """
        option = Data_AdditionalPayloadChecksum(
            kind=schema.kind,
            length=schema.length,
            checksum=schema.checksum,
        )
        self._verify_apc(option, schema.checksum)
        return option

    def _read_opt_frag(self, schema: 'Schema_Fragmentation', *,
                       options: 'Option') -> 'Data_Fragmentation':  # pylint: disable=unused-argument
        """Read UDP Fragmentation (FRAG) option.

        Structure of UDP FRAG option [:rfc:`9868#section-11.4`], of Length 10,
        or 12 in a terminal fragment, with the RDOS:

        .. code-block:: text

           +--------+--------+--------+--------+
           | Kind=3 | Len=10 |   Frag. Start   |
           +--------+--------+--------+--------+
           |           Identification          |
           +--------+--------+--------+--------+
           |  Frag. Offset   |Reass DgOpt Start|
           +--------+--------+--------+--------+

        The options area ends at the Frag. Start, which :meth:`_split_options`
        checks, and the fragment data runs from there to the end of the
        datagram.

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding the fragment data, and ``rdos`` at
            Length 12.

        .. versionadded:: 1.13.0

        """
        header = self.__header__
        option = Data_Fragmentation(
            kind=schema.kind,
            length=schema.length,
            start=schema.start,
            id=schema.id,
            offset=schema.offset,
            data=header.trailer[schema.start - header.len:],
        )
        if schema.length == max(OPTION_LENGTHS[Enum_Option.Fragmentation]):
            option.__update__([
                ('rdos', schema.rdos),
            ])
        return option

    def _read_opt_mds(self, schema: 'Schema_MaximumDatagramSize', *,
                      options: 'Option') -> 'Data_MaximumDatagramSize':  # pylint: disable=unused-argument
        """Read UDP Maximum Datagram Size (MDS) option.

        Structure of UDP MDS option [:rfc:`9868#section-11.5`]:

        .. code-block:: text

           +--------+--------+-----------------+
           | Kind=4 | Len=4  |    MDS size     |
           +--------+--------+-----------------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        """
        return Data_MaximumDatagramSize(
            kind=schema.kind,
            length=schema.length,
            size=schema.size,
        )

    def _read_opt_mrds(self, schema: 'Schema_MaximumReassembledDatagramSize', *,
                       options: 'Option') -> 'Data_MaximumReassembledDatagramSize':  # pylint: disable=unused-argument
        """Read UDP Maximum Reassembled Datagram Size (MRDS) option.

        Structure of UDP MRDS option [:rfc:`9868#section-11.6`]:

        .. code-block:: text

           +--------+--------+--------+--------+---------+
           | Kind=5 | Len=5  |    MRDS size    |MRDS segs|
           +--------+--------+--------+--------+---------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_MaximumReassembledDatagramSize(
            kind=schema.kind,
            length=schema.length,
            size=schema.size,
            segs=schema.segs,
        )

    def _read_opt_echo(self, schema: 'Schema_Echo', *,
                       options: 'Option') -> 'Data_Echo':  # pylint: disable=unused-argument
        """Read UDP Request (REQ) and Response (RES) options.

        Structure of UDP REQ and RES options [:rfc:`9868#section-11.7`]:

        .. code-block:: text

           +--------+--------+-----------------+
           |  Kind  | Len=6  |      token      |
           +--------+--------+-----------------+
             1 byte   1 byte       4 bytes

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_Echo(
            kind=schema.kind,
            length=schema.length,
            token=schema.token,
        )

    def _read_opt_time(self, schema: 'Schema_Timestamp', *,
                       options: 'Option') -> 'Data_Timestamp':  # pylint: disable=unused-argument
        """Read UDP Timestamp (TIME) option.

        Structure of UDP TIME option [:rfc:`9868#section-11.8`]:

        .. code-block:: text

           +--------+--------+------------------+------------------+
           | Kind=8 | Len=10 |      TSval       |      TSecr       |
           +--------+--------+------------------+------------------+
             1 byte   1 byte       4 bytes            4 bytes

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data.

        .. versionadded:: 1.13.0

        """
        return Data_Timestamp(
            kind=schema.kind,
            length=schema.length,
            tsval=schema.tsval,
            tsecr=schema.tsecr,
        )

    def _read_opt_auth(self, schema: 'Schema_Authentication', *,
                       options: 'Option') -> 'Data_Authentication':  # pylint: disable=unused-argument
        """Read UDP Authentication (AUTH) option.

        :rfc:`9868#section-11.9` reserves the kind for every authentication
        mechanism but defines no format, so its contents are kept as octets,
        in the default or the extended format.

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding ``ext_length`` in the extended format.

        .. versionadded:: 1.13.0

        """
        option = Data_Authentication(
            kind=schema.kind,
            length=schema.length,
            data=schema.data,
        )
        if schema.length == EXTENDED_LENGTH:
            option.__update__([
                ('ext_length', schema.ext_length),
            ])
        return option

    def _read_opt_exp(self, schema: 'Schema_Experimental', *,
                      options: 'Option') -> 'Data_Experimental':  # pylint: disable=unused-argument
        """Read UDP Experimental (EXP) and UNSAFE Experimental (UEXP) options.

        Structure of UDP EXP option [:rfc:`9868#section-11.10`], in the default
        and the extended format, which UEXP shares with its Kind 254
        (:rfc:`9868#section-12.3`):

        .. code-block:: text

           +----------+----------+----------+----------+
           | Kind=127 |   Len    |      UDP ExID       |
           +----------+----------+----------+----------+
           |  (option contents, as defined)...         |
           +----------+----------+----------+----------+

           +----------+----------+----------+----------+
           | Kind=127 |   255    |   Extended Length   |
           +----------+----------+----------+----------+
           |      UDP ExID       |(option contents...) |
           +----------+----------+----------+----------+

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, its ExID a member of
            :class:`~pcapkit.const.udp.exid.ExID` or the code where it records
            none, holding ``ext_length`` in the extended format.

        .. versionadded:: 1.13.0

        """
        option = Data_Experimental(
            kind=schema.kind,
            length=schema.length,
            exid=Enum_ExID._value2member_map_.get(schema.exid, schema.exid),  # pylint: disable=protected-access
            data=schema.data,
        )
        if schema.length == EXTENDED_LENGTH:
            option.__update__([
                ('ext_length', schema.ext_length),
            ])
        return option

    def _read_opt_ucmp(self, schema: 'Schema_Compression', *,
                       options: 'Option') -> 'Data_Compression':  # pylint: disable=unused-argument
        """Read UDP UNSAFE Compression (UCMP) option.

        :rfc:`9868#section-12.1` reserves the kind for every compression
        mechanism but defines no format, so its contents are kept as octets,
        in the default or the extended format.

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding ``ext_length`` in the extended format.

        .. versionadded:: 1.13.0

        """
        option = Data_Compression(
            kind=schema.kind,
            length=schema.length,
            data=schema.data,
        )
        if schema.length == EXTENDED_LENGTH:
            option.__update__([
                ('ext_length', schema.ext_length),
            ])
        return option

    def _read_opt_uenc(self, schema: 'Schema_Encryption', *,
                       options: 'Option') -> 'Data_Encryption':  # pylint: disable=unused-argument
        """Read UDP UNSAFE Encryption (UENC) option.

        :rfc:`9868#section-12.2` reserves the kind for every encryption
        mechanism but defines no format, so its contents are kept as octets,
        in the default or the extended format.

        Args:
            schema: parsed option schema
            options: extracted UDP options

        Returns:
            Parsed option data, holding ``ext_length`` in the extended format.

        .. versionadded:: 1.13.0

        """
        option = Data_Encryption(
            kind=schema.kind,
            length=schema.length,
            data=schema.data,
        )
        if schema.length == EXTENDED_LENGTH:
            option.__update__([
                ('ext_length', schema.ext_length),
            ])
        return option

    def _make_opt_unassigned(self, code: 'Enum_Option', opt: 'Optional[Data_UnassignedOption]' = None, *,
                             data: 'bytes' = b'',
                             **kwargs: 'Any') -> 'Schema_UnassignedOption':
        """Make UDP unassigned option.

        Args:
            code: option kind
            opt: option data
            data: option data in :obj:`bytes`
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema, in the extended format where its length
            passes 254, or ``opt`` was read in it.

        Raises:
            ProtocolError: As :meth:`_option_length` does.

        """
        extended = False
        if opt is not None:
            data, extended = opt.data, opt.length == EXTENDED_LENGTH
        length, ext_length = self._option_length(code, len(data) + 2, extended)
        return Schema_UnassignedOption(
            kind=code,
            length=length,
            ext_length=ext_length,
            data=data,
        )

    def _make_opt_eol(self, code: 'Enum_Option', opt: 'Optional[Data_EndOfOptionList]' = None,
                      **kwargs: 'Any') -> 'Schema_EndOfOptionList':
        """Make UDP End of Options List (EOL) option.

        Args:
            code: option kind
            opt: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_EndOfOptionList(
            kind=code,
            length=1,
        )

    def _make_opt_nop(self, code: 'Enum_Option', opt: 'Optional[Data_NoOperation]' = None,
                      **kwargs: 'Any') -> 'Schema_NoOperation':
        """Make UDP No Operation (NOP) option.

        Args:
            code: option kind
            opt: option data
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        """
        return Schema_NoOperation(
            kind=code,
            length=1,
        )

    def _make_opt_apc(self, code: 'Enum_Option', opt: 'Optional[Data_AdditionalPayloadChecksum]' = None, *,
                      checksum: 'Optional[bytes]' = None,
                      **kwargs: 'Any') -> 'Schema_AdditionalPayloadChecksum':
        """Make UDP Additional Payload Checksum (APC) option.

        Args:
            code: option kind
            opt: option data
            checksum: CRC32c of the user data; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on,
                computed over the payload :meth:`make` writes, in network byte
                order (:rfc:`9868#section-11.3`), and zero otherwise
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``checksum`` is not four octets.

        .. versionadded:: 1.13.0

        """
        if opt is not None:
            checksum = opt.checksum
        if checksum is None:
            checksum = crc32c(self._user_data).to_bytes(4, 'big') if config.CHECKSUM_COMPUTE else bytes(4)
        return Schema_AdditionalPayloadChecksum(
            kind=code,
            length=6,
            checksum=self._make_octets(checksum, size=4, name=f'[Opt {code}] checksum'),
        )

    def _make_opt_frag(self, code: 'Enum_Option', opt: 'Optional[Data_Fragmentation]' = None, *,
                       start: 'Optional[int]' = None,
                       id: 'int' = 0,  # pylint: disable=redefined-builtin
                       offset: 'int' = 0,
                       rdos: 'Optional[int]' = None,
                       data: 'bytes' = b'',
                       **kwargs: 'Any') -> 'Schema_Fragmentation':
        """Make UDP Fragmentation (FRAG) option.

        Args:
            code: option kind
            opt: option data
            start: Frag. Start, from the start of the UDP header, which must be
                where :meth:`_make_surplus` writes ``data``, after the options
                and the trailer; computed there if :data:`None`
            id: Identification
            offset: Frag. Offset
            rdos: RDOS, given only in a terminal fragment, whose Length it
                makes 12
            data: fragment data, written at the end of the surplus area
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If a field does not fit its width, or ``data`` is
                not :obj:`bytes`.

        .. versionadded:: 1.13.0

        """
        if opt is not None:
            start, id, offset, rdos, data = opt.start, opt.id, opt.offset, opt.get('rdos'), opt.data
        name = f'[Opt {code}]'
        schema = Schema_Fragmentation(
            kind=code,
            length=(min if rdos is None else max)(OPTION_LENGTHS[Enum_Option.Fragmentation]),
            start=0 if start is None else self._make_uint(start, bits=16, name=f'{name} start'),
            id=self._make_uint(id, bits=32, name=f'{name} id'),
            offset=self._make_uint(offset, bits=16, name=f'{name} offset'),
            rdos=None if rdos is None else self._make_uint(rdos, bits=16, name=f'{name} rdos'),
        )
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid {name} data: must be octets, not {data!r}')
        self._fragments += ((schema, bytes(data), start is None),)
        return schema

    def _make_opt_mds(self, code: 'Enum_Option', opt: 'Optional[Data_MaximumDatagramSize]' = None, *,
                      size: 'int' = 0,
                      **kwargs: 'Any') -> 'Schema_MaximumDatagramSize':
        """Make UDP Maximum Datagram Size (MDS) option.

        Args:
            code: option kind
            opt: option data
            size: MDS size
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``size`` does not fit two octets.

        """
        if opt is not None:
            size = opt.size
        return Schema_MaximumDatagramSize(
            kind=code,
            length=4,
            size=self._make_uint(size, bits=16, name=f'[Opt {code}] size'),
        )

    def _make_opt_mrds(self, code: 'Enum_Option',
                       opt: 'Optional[Data_MaximumReassembledDatagramSize]' = None, *,
                       size: 'int' = 0,
                       segs: 'int' = 0,
                       **kwargs: 'Any') -> 'Schema_MaximumReassembledDatagramSize':
        """Make UDP Maximum Reassembled Datagram Size (MRDS) option.

        Args:
            code: option kind
            opt: option data
            size: MRDS size
            segs: MRDS segs
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``size`` does not fit two octets, or ``segs`` one.

        .. versionadded:: 1.13.0

        """
        if opt is not None:
            size, segs = opt.size, opt.segs
        return Schema_MaximumReassembledDatagramSize(
            kind=code,
            length=5,
            size=self._make_uint(size, bits=16, name=f'[Opt {code}] size'),
            segs=self._make_uint(segs, bits=8, name=f'[Opt {code}] segs'),
        )

    def _make_opt_echo(self, code: 'Enum_Option', opt: 'Optional[Data_Echo]' = None, *,
                       token: 'bytes' = bytes(4),
                       **kwargs: 'Any') -> 'Schema_Echo':
        """Make UDP Request (REQ) and Response (RES) options.

        Args:
            code: option kind
            opt: option data
            token: token
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``token`` is not four octets.

        .. versionadded:: 1.13.0

        """
        if opt is not None:
            token = opt.token
        return Schema_Echo(
            kind=code,
            length=6,
            token=self._make_octets(token, size=4, name=f'[Opt {code}] token'),
        )

    def _make_opt_time(self, code: 'Enum_Option', opt: 'Optional[Data_Timestamp]' = None, *,
                       tsval: 'int' = 0,
                       tsecr: 'int' = 0,
                       **kwargs: 'Any') -> 'Schema_Timestamp':
        """Make UDP Timestamp (TIME) option.

        Args:
            code: option kind
            opt: option data
            tsval: TS Value
            tsecr: TS Echo Reply, zero where no TSval is echoed
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema.

        Raises:
            ProtocolError: If ``tsval`` or ``tsecr`` does not fit four octets.

        .. versionadded:: 1.13.0

        """
        if opt is not None:
            tsval, tsecr = opt.tsval, opt.tsecr
        return Schema_Timestamp(
            kind=code,
            length=10,
            tsval=self._make_uint(tsval, bits=32, name=f'[Opt {code}] tsval'),
            tsecr=self._make_uint(tsecr, bits=32, name=f'[Opt {code}] tsecr'),
        )

    def _make_opt_auth(self, code: 'Enum_Option', opt: 'Optional[Data_Authentication]' = None, *,
                       data: 'bytes' = b'',
                       **kwargs: 'Any') -> 'Schema_Authentication':
        """Make UDP Authentication (AUTH) option.

        Args:
            code: option kind
            opt: option data
            data: option contents, of no defined format
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema, in the extended format where its length
            passes 254, or ``opt`` was read in it.

        Raises:
            ProtocolError: As :meth:`_option_length` does.

        .. versionadded:: 1.13.0

        """
        extended = False
        if opt is not None:
            data, extended = opt.data, opt.length == EXTENDED_LENGTH
        length, ext_length = self._option_length(code, len(data) + 2, extended)
        return Schema_Authentication(
            kind=code,
            length=length,
            ext_length=ext_length,
            data=data,
        )

    def _make_opt_exp(self, code: 'Enum_Option', opt: 'Optional[Data_Experimental]' = None, *,
                      exid: 'Enum_ExID | int' = 0,
                      data: 'bytes' = b'',
                      **kwargs: 'Any') -> 'Schema_Experimental':
        """Make UDP Experimental (EXP) and UNSAFE Experimental (UEXP) options.

        Args:
            code: option kind
            opt: option data
            exid: UDP ExID, a member of :class:`~pcapkit.const.udp.exid.ExID`
                or a 16-bit code (:rfc:`9868#section-11.10`)
            data: option contents, after the ExID
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema, in the extended format where its length
            passes 254, or ``opt`` was read in it.

        Raises:
            ProtocolError: If ``exid`` is no 16-bit code, or as
                :meth:`_option_length` does.

        .. versionadded:: 1.13.0

        """
        extended = False
        if opt is not None:
            exid, data, extended = opt.exid, opt.data, opt.length == EXTENDED_LENGTH
        length, ext_length = self._option_length(code, len(data) + 4, extended)
        return Schema_Experimental(
            kind=code,
            length=length,
            ext_length=ext_length,
            exid=self._make_index(exid, Enum_ExID, bits=16, name=f'[Opt {code}] ExID'),
            data=data,
        )

    def _make_opt_ucmp(self, code: 'Enum_Option', opt: 'Optional[Data_Compression]' = None, *,
                       data: 'bytes' = b'',
                       **kwargs: 'Any') -> 'Schema_Compression':
        """Make UDP UNSAFE Compression (UCMP) option.

        Args:
            code: option kind
            opt: option data
            data: option contents, of no defined format
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema, in the extended format where its length
            passes 254, or ``opt`` was read in it.

        Raises:
            ProtocolError: As :meth:`_option_length` does.

        .. versionadded:: 1.13.0

        """
        extended = False
        if opt is not None:
            data, extended = opt.data, opt.length == EXTENDED_LENGTH
        length, ext_length = self._option_length(code, len(data) + 2, extended)
        return Schema_Compression(
            kind=code,
            length=length,
            ext_length=ext_length,
            data=data,
        )

    def _make_opt_uenc(self, code: 'Enum_Option', opt: 'Optional[Data_Encryption]' = None, *,
                       data: 'bytes' = b'',
                       **kwargs: 'Any') -> 'Schema_Encryption':
        """Make UDP UNSAFE Encryption (UENC) option.

        Args:
            code: option kind
            opt: option data
            data: option contents, of no defined format
            **kwargs: arbitrary keyword arguments

        Returns:
            Constructed option schema, in the extended format where its length
            passes 254, or ``opt`` was read in it.

        Raises:
            ProtocolError: As :meth:`_option_length` does.

        .. versionadded:: 1.13.0

        """
        extended = False
        if opt is not None:
            data, extended = opt.data, opt.length == EXTENDED_LENGTH
        length, ext_length = self._option_length(code, len(data) + 2, extended)
        return Schema_Encryption(
            kind=code,
            length=length,
            ext_length=ext_length,
            data=data,
        )

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index, the port :meth:`_next_layer_port` picks
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of next layer, looked up by ``proto`` in the registry
            :meth:`_next_layer_registry` names for this datagram's ports.

        """
        file_ = self._get_payload()
        if length is None:
            length = len(file_)

        if TYPE_CHECKING:
            protocol: 'Type[ProtocolBase]'
        empty = self._empty_next_layer(file_, length)
        if empty is not None:
            protocol = empty
        elif self._sigterm:
            from pcapkit.protocols.misc.raw.protocol import Raw as protocol  # isort: skip # pylint: disable=import-outside-toplevel
        else:
            header = self.__header__
            protocol = self._lookup_next_layer(self._next_layer_registry(proto, (header.srcport, header.dstport)),
                                               proto)

        return self._parse_next_layer(protocol, file_, length, alias=proto, packet=packet,
                                      layer=self._exlayer, protocol=self._exproto,
                                      context=self._exctx)

    @classmethod
    def _next_layer_port(cls, ports: 'tuple[int, int]') -> 'int':
        """The port a next layer is looked up by.

        Arguments:
            ports: source & destination ports, as port numbers or as
                :class:`~pcapkit.const.reg.apptype.apptype.AppType` members

        Returns:
            The destination port if :attr:`__dstport__` holds it, and otherwise the
            port :meth:`Transport._next_layer_port
            <pcapkit.protocols.transport.transport.Transport._next_layer_port>`
            picks, for a frame's next layer and :meth:`analyze` alike. Under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``, the lower
            port, unless only the higher one is in either registry, as
            ``decode_udp_ports`` tries the lower port, then the higher.

        """
        if engine_verdict(MIMIC_RULES.next_port) == Verdict.LOWER:
            return _wireshark_port(ports, cls.__proto__.keys() | cls.__dstport__.keys())
        return ports[1] if ports[1] in cls.__dstport__ else super()._next_layer_port(ports)

    @classmethod
    def _next_layer_registry(cls, port: 'int', ports: 'tuple[Any, Any]'
                             ) -> 'DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]':
        """The registry a next layer is looked up in.

        Arguments:
            port: the port it is looked up by
            ports: source & destination ports

        Returns:
            :attr:`__dstport__` if it holds ``port`` and ``port`` is the
            destination port, or either port under
            :data:`~pcapkit.utilities.config.MIMIC` ``'wireshark'``; otherwise
            :attr:`__proto__`.

        """
        if port in cls.__dstport__ \
            and (engine_verdict(MIMIC_RULES.next_registry) == Verdict.EITHER or port == ports[1]):
            return cls.__dstport__
        return cls.__proto__

    def _ocs_passes(self, ocs: 'bytes', area: 'bytes', size: 'int', checksum: 'bytes') -> 'bool':
        """Whether :rfc:`9868#section-14` has the options processed, as the OCS and the UDP checksum give.

        Args:
            ocs: The Option Checksum read.
            area: The surplus area from the OCS on.
            size: Octets of the whole surplus area, alignment included.
            checksum: The UDP checksum read.

        Returns:
            Whether a nonzero OCS passes over the area and its length
            (:rfc:`9868#section-9`), or a zero one stands beside a zero UDP
            checksum.

        .. versionadded:: 1.13.0

        """
        if ocs == bytes(2):
            return checksum == bytes(2)
        return not internet_checksum((size & 0xFFFF).to_bytes(2, 'big') + area)

    def _verify_apc(self, option: 'Data_AdditionalPayloadChecksum | Data_UnassignedOption',
                    checksum: 'Optional[bytes]') -> 'None':
        """Record whether an APC's CRC32c holds over the user data, if verifying checksums.

        Only under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.

        Args:
            option: The APC read, which takes ``checksum_status``.
            checksum: Its CRC32c, in network byte order; :data:`None` for an APC
                longer than :rfc:`9868#section-11.3` gives, which fails.

        Warns:
            ChecksumWarning: If the CRC32c fails, unless a payload is being
                rebuilt.

        .. versionadded:: 1.13.0

        """
        if not config.CHECKSUM_VERIFY:
            return
        expected = crc32c(bytes(self.__header__.payload)).to_bytes(4, 'big')
        status = ChecksumStatus.VALID if checksum == expected else ChecksumStatus.INVALID
        if status is ChecksumStatus.INVALID and not rebuilding.get():
            what = (f'APC {checksum.hex()} is wrong' if checksum is not None
                    else f'APC of {option.get("ext_length", option.length)} octets is malformed, so fails')
            warn(f'{self.alias}: [Opt {option.kind}] {what}; {expected.hex()} expected',
                 ChecksumWarning, stacklevel=stacklevel())
        option.__update__([
            ('checksum_status', status),
        ])

    def _split_options(self, body: 'bytes', base: 'int') -> 'tuple[list[bytes], bytes, Optional[int]] | str':
        """Split the surplus area after the OCS into the octets of each option.

        A FRAG ends the options area at its Frag. Start, its fragment data
        running from there to the end of the datagram (:rfc:`9868#section-11.4`).

        Args:
            body: The octets after the OCS.
            base: Where ``body`` begins, from the start of the UDP header.

        Returns:
            The octets of each option, up to and including an EOL, the octets
            after that EOL in the options area, and where in ``body`` a FRAG's
            fragment data begins, :data:`None` without one; or why a receiver
            discards the options: a Length that under- or overruns the area, or
            is below its kind's (:rfc:`9868#section-10`), an UNSAFE kind
            :attr:`__option__` holds no entry for (:rfc:`9868#section-12`), or a
            FRAG of a Length but 10 or 12, taken as an unsupported UNSAFE option
            (:rfc:`9868#section-10`), a second FRAG (:rfc:`9868#section-10`), or
            one whose Frag. Start is before its end or past the area, which
            pcapkit discards as well, no fragment data beginning there
            (:rfc:`9868#section-11.4`).

        .. versionadded:: 1.13.0

        """
        items = []  # type: list[bytes]
        offset, end, start = 0, len(body), None  # type: int, int, Optional[int]
        while offset < end:
            kind = body[offset]
            if kind <= Enum_Option.No_Operation:
                items.append(body[offset:offset + 1])
                offset += 1
                if kind == Enum_Option.End_of_Options_List:
                    break
                continue
            if kind >= UNSAFE_KIND_MIN and kind not in self.__option__:
                return f'[Opt {kind}] UNSAFE option is not supported, so a receiver discards the options'

            head = 2
            length = body[offset + 1] if offset + 1 < end else 0
            if length == EXTENDED_LENGTH:
                head = 4
                length = int.from_bytes(body[offset + 2:offset + 4], 'big') if offset + 4 <= end else 0
            if kind in OPTION_LENGTHS:
                head += min(OPTION_LENGTHS[kind]) - 2
            elif kind in EXID_KINDS:
                head += 2
            if length < head or offset + length > end:
                return (f'[Opt {kind}] Length {length} is below its kind\'s or overruns the area, '
                        'so a receiver discards the options')
            if kind == Enum_Option.Fragmentation:
                if body[offset + 1] not in OPTION_LENGTHS[kind]:
                    return f'[Opt {kind}] FRAG of Length {length} is malformed, so a receiver discards the options'
                if start is not None:
                    return f'[Opt {kind}] FRAG repeats, so a receiver discards the options'
                start = int.from_bytes(body[offset + 2:offset + 4], 'big') - base
                if not offset + length <= start <= len(body):
                    return (f'[Opt {kind}] Frag. Start {start + base} is not between the FRAG\'s end and the '
                            "area's, so a receiver discards the options")
                end = start
            items.append(body[offset:offset + length])
            offset += length
        return items, body[offset:end], start

    def _check_options(self, options: 'Option') -> 'None':
        """Report options their sender breaks :rfc:`9868` in writing.

        Args:
            options: The options read.

        Raises:
            ProtocolError: On a construction, as
                :func:`~pcapkit.utilities.conformance.report` raises.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if an option in the
                extended format is 254 octets or fewer (:rfc:`9868#section-10`),
                a must-support option follows another SAFE option, or a UENC
                stands beside an AUTH (:rfc:`9868#section-10`); and, with
                :data:`~pcapkit.utilities.config.MIMIC` unset, on a construction
                too, if a kind
                not in :data:`~pcapkit.protocols.transport.udp.const.REPEATABLE`
                or an EXP's ExID repeats (:rfc:`9868#section-10`), or more than
                :data:`~pcapkit.protocols.transport.udp.const.NOP_RUN_MAX` NOPs
                run on (:rfc:`9868#section-11.2`), once per run.

        .. versionadded:: 1.13.0

        """
        after = None
        seen, run = set(), 0  # type: set[Enum_Option | tuple[Enum_Option, int]], int
        for kind, option in options.items(multi=True):
            # NOTE: RFC 9868 has a sender write each kind once and an EXP's ExID once, and align with seven NOPs.
            key = (kind, int(option.exid)) if isinstance(option, Data_Experimental) else kind
            if key in seen and (isinstance(key, tuple) or kind not in REPEATABLE):
                what = f'ExID {key[1]:#06x}' if isinstance(key, tuple) else 'kind'
                report(f'{self.alias}: [Opt {kind}] {what} repeats, so a receiver interprets its first instance alone',
                       refused=False)
            seen.add(key)
            run = run + 1 if kind == Enum_Option.No_Operation else 0
            if run == NOP_RUN_MAX + 1:
                report(f'{self.alias}: more than {NOP_RUN_MAX} consecutive NOPs, which a sender aligns with at most',
                       refused=False)
            if option.get('ext_length', EXTENDED_LENGTH) < EXTENDED_LENGTH:
                report(f'{self.alias}: [Opt {kind}] Extended Length {option.ext_length} is below 255, '
                       'which the default format carries')
            if kind in MUST_SUPPORT and after is not None:
                report(f'{self.alias}: [Opt {kind}] must-support option follows {after}, which it must precede')
            elif kind not in MUST_SUPPORT and Enum_Option.No_Operation < kind < UNSAFE_KIND_MIN and after is None:
                after = kind
        # NOTE: UENC serves AUTH's purposes too, so RFC 9868 has the two never used together (#4438).
        if Enum_Option.RESERVED_for_Authentication in options and Enum_Option.Reserved_for_UNSAFE_Encryption in options:
            report(f'{self.alias}: [Opt {Enum_Option.Reserved_for_UNSAFE_Encryption}] UENC beside an AUTH, '
                   'which it must not be used with')

    def _make_udp_options(
            self, options: 'list[Schema_Option | tuple[Enum_Option | int, dict[str, Any]] | bytes] | Option',
    ) -> 'list[Schema_Option | bytes]':
        """Make UDP options.

        Args:
            options: UDP options, as :meth:`make` takes them.

        Returns:
            The options, in the given order.

        Raises:
            ProtocolError: If the kind of an option is a name, a :obj:`bool` or
                a code its octet cannot carry, or an option given as raw
                octets is empty.
            UnexpectedKeyword: If a keyword given for an option is none its
                builder declares.
            TypeError: If ``options`` is neither a :obj:`list` nor a
                :class:`~pcapkit.corekit.multidict.MultiDict`.

        Note:
            A parsed option read by :meth:`_read_opt_unassigned` is built by
            :meth:`_make_opt_unassigned`, whatever its kind, so a malformed one
            rebuilds as read.

        .. versionadded:: 1.13.0

        """
        self._check_collection(options, name='options')
        items = []  # type: list[Schema_Option | bytes]
        if isinstance(options, list):
            for item in options:
                if isinstance(item, bytes) and not item:
                    raise ProtocolError(f'{self.alias}: invalid option: {item!r} holds no kind octet')
                if isinstance(item, (bytes, Schema)):
                    items.append(item)
                    continue
                kind, args = cast('tuple[Enum_Option | int, dict[str, Any]]', item)
                code = self._make_index(kind, Enum_Option, bits=8, name='option kind')
                maker = self._option_maker(code)
                self._check_builder(maker, args, name=f'[Opt {code}]')
                items.append(maker(code, **args))
            return items

        for key, option in options.items(multi=True):
            code = self._make_index(key, Enum_Option, bits=8, name='option kind')
            if isinstance(option, Data_UnassignedOption):
                maker = cast('OptionConstructor', self._make_opt_unassigned)
            else:
                maker = self._option_maker(code)
            self._check_builder(maker, option, name=f'[Opt {code}]', whole=True)
            items.append(maker(code, self._fill_item(maker, option)))
        return items

    def _option_maker(self, code: 'Enum_Option') -> 'OptionConstructor':
        """The constructor :attr:`__option__` holds for ``code``.

        Args:
            code: option kind

        Returns:
            The ``_make_opt_*`` method named, or the callable registered.

        .. versionadded:: 1.13.0

        """
        name = self._lookup_registry(self.__option__, code)
        if isinstance(name, str):
            return cast('OptionConstructor', getattr(self, f'_make_opt_{name}', self._make_opt_unassigned))
        return name[1]

    def _option_length(self, code: 'Enum_Option', length: 'int', extended: 'bool') -> 'tuple[int, Optional[int]]':
        """The Length and the Extended Length of an option.

        Args:
            code: option kind
            length: the option's length in the default format
            extended: whether to write the extended format all the same

        Returns:
            ``length`` and :data:`None`; or 255 and the extended format's
            length, where ``extended`` or ``length`` passes 254
            (:rfc:`9868#section-10`).

        Raises:
            ProtocolError: If the extended format's length does not fit 16 bits.

        .. versionadded:: 1.13.0

        """
        if not extended and length < EXTENDED_LENGTH:
            return length, None
        if length + 2 > 0xFFFF:
            raise ProtocolError(f'{self.alias}: [Opt {code}] option length {length + 2} exceeds 65535')
        return EXTENDED_LENGTH, length + 2
