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
from ipaddress import IPv6Address
from typing import TYPE_CHECKING

from pcapkit.const.reg.apptype import AppType as Enum_AppType
from pcapkit.const.reg.apptype import TransportProtocol as Enum_TransportProtocol
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.const.ip_header import IP_MAX_LENGTH
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.transport.transport import Transport
from pcapkit.protocols.transport.udp.data import UDP as Data_UDP
from pcapkit.protocols.transport.udp.schema import UDP as Schema_UDP
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import RegistryError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, ClassVar, DefaultDict, Optional, Type

    from typing_extensions import Literal

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
    from pcapkit.protocols.schema import Schema

__all__ = ['UDP']

#: The pseudo-header a payload's checksum is computed over in :meth:`UDP.make`,
#: resolved there rather than imported, so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_PSEUDO_HEADER: 'ModuleDescriptor[Any]' = \
    ModuleDescriptor('pcapkit.protocols.misc.checksum.ip_pseudo.protocol', 'pseudo_header')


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

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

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

    #: Whether :meth:`make` left the checksum for the enclosing IP layer to
    #: compute, see :mod:`pcapkit.protocols.misc.checksum.ip_pseudo.protocol`.
    _checksum_pending = False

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

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If, on a construction, the Length is below 8, unless
                :data:`~pcapkit.utilities.config.MIMIC` reads it silently.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the Length is below 8,
                unless :data:`~pcapkit.utilities.config.MIMIC` reads it silently.

        .. versionchanged:: 1.13.0

           A Length below 8 warns, and is refused on construction
           (:issue:`3947`).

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
        # which leaves them out of the payload; rebuilt as captured (#1461).
        if schema.trailer:
            udp.__update__([
                ('trailer', schema.trailer),
            ])

        # NOTE: A jumbogram is IPv6's, as tshark tests ``AT_IPv6``, sized as its IP layer declares (#3947); one in
        # no IP layer, whose ``src`` the packet info lacks, is sized alone, as ``make`` cannot know its carrier.
        src = kwargs.get('__packet__', {}).get('src')
        jumbogram = not udp.len and length > IP_MAX_LENGTH and (src is None or isinstance(src, IPv6Address))
        # NOTE: Wireshark flags such a Length as ``ei_udp_length_bad`` and dissects no payload,
        # and DPKT and Scapy read it silently (#3947). One the cut left as zero is the short read's.
        if udp.len < 8 and not jumbogram and not cut_on_its_own(schema, 'len'):
            nonconforming(f'{self.alias}: Length {udp.len} is below its header length 8, so the rest of the data '
                          'is its payload, kept raw as no Length bounds it',
                          mimic='accept' if config.MIMIC in ('dpkt', 'scapy') else None)

        return self._decode_next_layer(udp, (udp.srcport.port, udp.dstport.port), udp.len - 8)

    def make(self, *,
             srcport: 'Enum_AppType | int' = 0,
             dstport: 'Enum_AppType | int' = 0,
             checksum: 'Optional[bytes]' = None,
             total_length: 'Optional[int]' = None,
             payload: 'bytes | Schema | ProtocolBase' = b'',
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
            trailer: Octets after the datagram, outside the Length field;
                written as is and not counted in a computed ``total_length``.
            pseudo: Pseudo-header of the enclosing IP layer; its length is
                replaced by ``total_length``, as the Length field gives it.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``srcport`` or ``dstport`` is a :obj:`bool`
                (:issue:`2287`), ``total_length``, given or computed, does not
                fit 16 bits, or ``checksum`` is not two octets.

        .. versionchanged:: 1.5.0

           An out-of-range ``srcport`` or ``dstport`` raises
           :exc:`ValueError` rather than being accepted (:issue:`758`).
           ``total_length`` sits before ``payload`` (:issue:`1155`), so a
           caller passing ``payload`` positionally sets ``total_length``
           instead.

        """
        # NOTE: An explicit ``total_length`` is written as given, so a
        # snaplen-truncated capture rebuilds with its declared length (#1155).
        if total_length is None:
            total_length = 8 + len(payload)
        total_length = self._make_uint(total_length, bits=16, name='length')

        schema = Schema_UDP(
            srcport=self._make_port(srcport, Enum_TransportProtocol.udp),
            dstport=self._make_port(dstport, Enum_TransportProtocol.udp),
            len=total_length,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            payload=payload,
            trailer=trailer,
        )

        self._checksum_pending = False
        if checksum is None and config.CHECKSUM_COMPUTE:
            if pseudo is None:
                self._checksum_pending = True
            else:
                from pcapkit.corekit.checksum.internet import compute_checksum  # isort: skip # pylint: disable=import-outside-toplevel
                pseudo_header = _PSEUDO_HEADER.klass

                # NOTE: Over the datagram the Length field gives, or all but the trailer
                # for a jumbogram's zero one (RFC 2675); a computed zero is all ones.
                octets = schema.pack()
                length = total_length or len(octets) - len(trailer)
                schema.checksum = compute_checksum(octets[:length], nonzero=True,
                                                   prefix=pseudo_header(pseudo, length))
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

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object."""
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_UDP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        .. versionchanged:: 1.13.0

           A ``len`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4084`).

        """
        return {
            'srcport': data.srcport,
            'dstport': data.dstport,
            'checksum': data.checksum,
            # NOTE: Passed through so a truncated capture rebuilds with the
            # length on the wire (#1155).
            'total_length': data.get('len'),
            'payload': cls._make_payload(data),
            # NOTE: And the octets captured past the Length field (#1461).
            'trailer': data.get('trailer', b''),
        }

    def _verify_pseudo_checksum(self, pseudo: 'Optional[IP_Pseudo]') -> 'None':
        """Verify the checksum over the pseudo-header of the enclosing IP layer.

        That layer calls this once parsed, see
        :func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.verify_upper`. A zero
        checksum over IPv4, which means none (:rfc:`768`), and the
        pseudo-header's sum alone, which checksum offload leaves on the sending
        host, are
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.NOT_COMPUTED`.
        A zero one over IPv6 is wrong, as one is mandatory there
        (:rfc:`8200#section-8.1`).

        Args:
            pseudo: Pseudo-header, or :data:`None` if the IP layer gives none.

        """
        from pcapkit.corekit.checksum.internet import (  # isort: skip # pylint: disable=import-outside-toplevel
            ChecksumStatus, partial_checksum, verify_checksum)

        if pseudo is None:
            status = ChecksumStatus.NO_PSEUDO_HEADER
        else:
            status = verify_checksum(self.alias, self._data, self._info.checksum, length=pseudo.info.len,
                                     prefix=pseudo.data, absent=b'\x00\x00' if pseudo.version == 4 else None,
                                     offload=(partial_checksum(pseudo.data),))
        self._info.__update__(checksum_status=status)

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
        if config.MIMIC != 'wireshark':
            return ports[1] if ports[1] in cls.__dstport__ else super()._next_layer_port(ports)
        bound = cls.__proto__.keys() | cls.__dstport__.keys()
        low, high = sorted(ports)
        return high if low not in bound and high in bound else low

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
        if port in cls.__dstport__ and (config.MIMIC == 'wireshark' or port == ports[1]):
            return cls.__dstport__
        return cls.__proto__
