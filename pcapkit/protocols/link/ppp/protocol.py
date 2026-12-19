# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""PPP - Point-to-Point Protocol
===================================

.. module:: pcapkit.protocols.link.ppp.protocol

:mod:`pcapkit.protocols.link.ppp.protocol` contains
:class:`~pcapkit.protocols.link.ppp.protocol.PPP`,
which implements the extractor for the Point-to-Point Protocol
(PPP) [*]_ frame of :rfc:`1661`, in the HDLC-like framing of
:rfc:`1662`, and :class:`~pcapkit.protocols.link.ppp.protocol.PPPContext`,
which names the Multilink header format of :rfc:`1990`. The frame's structure
is described as below:

.. table::

   ====== ===== ================ =========================================
   Octets Bits  Name             Description
   ====== ===== ================ =========================================
   0          0 ``ppp.address``  Address (``0xFF``, optional)
   ------ ----- ---------------- -----------------------------------------
   1          8 ``ppp.control``  Control (``0x03``, optional)
   ------ ----- ---------------- -----------------------------------------
   2         16 ``ppp.protocol`` Protocol (one octet when compressed)
   ====== ===== ================ =========================================

.. [*] https://en.wikipedia.org/wiki/Point-to-Point_Protocol

"""
import collections
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING

from pcapkit.const.ppp.atcp_option import ATCPOption as Enum_ATCPOption
from pcapkit.const.ppp.bacp_option import BACPOption as Enum_BACPOption
from pcapkit.const.ppp.bap_option import BAPOption as Enum_BAPOption
from pcapkit.const.ppp.bap_response_code import BAPResponseCode as Enum_BAPResponseCode
from pcapkit.const.ppp.bap_type import BAPType as Enum_BAPType
from pcapkit.const.ppp.bcp_option import BCPOption as Enum_BCPOption
from pcapkit.const.ppp.bvcp_option import BVCPOption as Enum_BVCPOption
from pcapkit.const.ppp.cbcp_code import CBCPCode as Enum_CBCPCode
from pcapkit.const.ppp.cbcp_option import CBCPOption as Enum_CBCPOption
from pcapkit.const.ppp.ccp_option import CCPOption as Enum_CCPOption
from pcapkit.const.ppp.code import Code as Enum_Code
from pcapkit.const.ppp.ecp_option import ECPOption as Enum_ECPOption
from pcapkit.const.ppp.ipxcp_option import IPXCPOption as Enum_IPXCPOption
from pcapkit.const.ppp.nbfcp_option import NBFCPOption as Enum_NBFCPOption
from pcapkit.const.ppp.osinlcp_option import OSINLCPOption as Enum_OSINLCPOption
from pcapkit.const.ppp.pppmuxcp_option import PPPMuxCPOption as Enum_PPPMuxCPOption
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.const.ppp.sdcp_option import SDCPOption as Enum_SDCPOption
from pcapkit.const.ppp.tncp_option import TNCPOption as Enum_TNCPOption
from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.option_length import check_length
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.link.ppp.const import (_MIMIC_CBCP_ADDRESS, _MIMIC_CBCP_CALLBACK_ADDRESS,
                                              _MIMIC_OPTION_LENGTH, _OPTION_LENGTH,
                                              _SILENT_SHORT_LENGTH, PPP_BAP_RESPONSES,
                                              PPP_CBCP_CODES, PPP_CONFIGURE_CODES,
                                              PPP_VSNCP_FIXED_LENGTH)
from pcapkit.protocols.link.ppp.data import PPP as Data_PPP
from pcapkit.protocols.link.ppp.data import BAPPacket as Data_BAPPacket
from pcapkit.protocols.link.ppp.data import CBCPPacket as Data_CBCPPacket
from pcapkit.protocols.link.ppp.data import ControlPacket as Data_ControlPacket
from pcapkit.protocols.link.ppp.data import LCPFormatPacket as Data_LCPFormatPacket
from pcapkit.protocols.link.ppp.data import LinkQualityReport as Data_LinkQualityReport
from pcapkit.protocols.link.ppp.data import MultilinkHeader as Data_MultilinkHeader
from pcapkit.protocols.link.ppp.data import Option as Data_Option
from pcapkit.protocols.link.ppp.data import VSNCPPacket as Data_VSNCPPacket
from pcapkit.protocols.link.ppp.schema import PPP as Schema_PPP
from pcapkit.protocols.link.ppp.schema import BAPPacket as Schema_BAPPacket
from pcapkit.protocols.link.ppp.schema import CBCPPacket as Schema_CBCPPacket
from pcapkit.protocols.link.ppp.schema import ControlPacket as Schema_ControlPacket
from pcapkit.protocols.link.ppp.schema import LCPFormatPacket as Schema_LCPFormatPacket
from pcapkit.protocols.link.ppp.schema import LinkQualityReport as Schema_LinkQualityReport
from pcapkit.protocols.link.ppp.schema import Option as Schema_Option
from pcapkit.protocols.link.ppp.schema import VSNCPPacket as Schema_VSNCPPacket
from pcapkit.utilities import config
from pcapkit.utilities.conformance import engine_verdict, nonconforming, report
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import IO, Any, Callable, ClassVar, DefaultDict, Optional, Type, Union, overload

    from typing_extensions import Literal

    from pcapkit.corekit.context import ContextRegistry
    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.link.ppp.data import OptionType
    from pcapkit.protocols.link.ppp.schema import ControlHeader as Schema_ControlHeader
    from pcapkit.protocols.link.ppp.schema import ControlTest, MultilinkFields
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    #: Parser of a control packet registered as a callable -- the protocol
    #: number and the packet in its layout, to the data model.
    ControlParser = Callable[[Enum_Protocol, Schema_ControlPacket], Any]
    #: Constructor of a control packet registered as a callable -- the protocol
    #: number and a data model or a mapping of its fields, to the layout.
    ControlConstructor = Callable[[Enum_Protocol, Union[Data_ControlPacket, 'Mapping[str, Any]']],
                                  Schema_ControlPacket]
    #: Option as :meth:`PPP.make` takes it, a ``(type, data)`` pair, or a data
    #: model or mapping of its ``type``, ``data`` and optionally ``length``.
    OptionArg = Union[Data_Option, 'Mapping[str, Any]', 'tuple[OptionType, bytes]']
    #: Enumeration of a control protocol's option types.
    OptionNamespace = Type[Union[Enum_OSINLCPOption, Enum_ATCPOption, Enum_IPXCPOption, Enum_BCPOption,
                                 Enum_BVCPOption, Enum_NBFCPOption, Enum_SDCPOption, Enum_PPPMuxCPOption,
                                 Enum_TNCPOption, Enum_CCPOption, Enum_ECPOption, Enum_CBCPOption,
                                 Enum_BACPOption, Enum_BAPOption]]

__all__ = ['PPP', 'PPPContext']


class PPPContext(ProtocolContext):
    """The Multilink header format of the bundles of a parse, which a fragment does not name.

    A Multilink fragment's header is in the long sequence number format, or in
    the short one where LCP's Short Sequence Number Header Format option
    negotiated it (:rfc:`1990#section-3`, :rfc:`1990#section-5.1.2`), and the
    fragment does not say which. One context covers every bundle of a parse or
    an extraction, so the format is the caller's to give; without one, a header
    is read in the long format. A construction takes it as the default of the
    header's ``short_sequence``.

    Args:
        short_sequence: Whether the Multilink headers are in the short sequence
            number format.

    Raises:
        ProtocolError: If ``short_sequence`` is not a :obj:`bool`.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def short_sequence(self) -> 'bool':
        """Whether the Multilink headers are in the short sequence number format."""
        return self.__short_sequence__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["PPP"]]':
        """Index ID of the protocol this context applies to."""
        return ('PPP',)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, short_sequence: 'bool' = False) -> 'None':
        if not isinstance(short_sequence, bool):
            raise ProtocolError(f'PPP: invalid short sequence flag: {short_sequence!r}')
        self.__short_sequence__ = short_sequence

    def __repr__(self) -> 'str':
        """Representation of the context, naming its format."""
        return f'{type(self).__name__}(short_sequence={self.__short_sequence__!r})'


class PPP(Link[Data_PPP, Schema_PPP],
          schema=Schema_PPP, data=Data_PPP):
    """This class implements Point-to-Point Protocol.

    The frame is dispatched from :attr:`Frame.__proto__
    <pcapkit.protocols.misc.pcap.frame.protocol.Frame.__proto__>` and
    :attr:`PCAPNG.__proto__ <pcapkit.protocols.misc.pcapng.protocol.PCAPNG.__proto__>`
    at ``LINKTYPE_PPP`` and ``LINKTYPE_PPP_HDLC``, from :attr:`Link.__proto__
    <pcapkit.protocols.link.link.Link.__proto__>` at EtherType ``0x880B``, and
    as the payload of a PPPoE session and an L2TPv2 data message.

    The Address and Control fields are read where the frame opens with
    ``0xFF 0x03``, and the Protocol field is one octet where its first octet is
    odd, as Address-and-Control-Field-Compression and
    Protocol-Field-Compression leave them (:rfc:`1661#section-6`). Under
    ``LINKTYPE_PPP_HDLC`` a frame not opening with ``0xFF 0x03`` is Cisco HDLC
    (:rfc:`1547#section-4.3.1`), which is refused.

    A protocol number the
    :class:`~pcapkit.protocols.link.ppp.schema.ControlPacket` registry holds a
    layout for is read as a control packet, and the rest of the frame is the
    next layer as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`:

    * LCP, IPCP, IPv6CP, PAP, VSAP (:rfc:`3772#section-4.2`) and CHAP at
      header level, their Code, Identifier and Length;
    * OSINLCP (:rfc:`1377#section-2`), XNSCP (:rfc:`1764#section-2`), DNCP
      (:rfc:`1762#section-3`), ATCP (:rfc:`1378#section-2`), IPXCP
      (:rfc:`1552#section-2`), BCP (:rfc:`3518#section-4`), BVCP
      (:rfc:`1763#section-2`), NBFCP (:rfc:`2097#section-2`), SDCP
      (:rfc:`1963#section-3`), SNACP over LLC 802.2 and without it
      (:rfc:`2043#section-2`), ECP and its individual-link form
      (:rfc:`1968#section-2`), PPPMuxCP (:rfc:`3153#section-2`), TNCP
      (:rfc:`6361#section-2.1`), CCP and its individual-link form
      (:rfc:`1962#section-2`), MPLSCP (:rfc:`3032#section-4.2`) and BACP
      (:rfc:`2125#section-3`) in LCP's packet format (:rfc:`1661#section-5`), a
      Configure packet's Configuration Options typed by the protocol's own
      option registry, and those of XNSCP, DNCP, SNACP and MPLSCP, which have
      none, kept as numbers;
    * VSNCP packets in that format after the vendor's OUI
      (:rfc:`3772#section-2.1`), their options kept as numbers;
    * CBCP packets ([MS-CBCP] section 2.2.4), with their Callback
      Configuration Options;
    * BAP datagrams, with their Response Code and BAP Datagram Options
      (:rfc:`2125#section-5.5`);
    * Link-Quality-Reports (:rfc:`1989#section-2.6`).

    The data of an option is kept as octets. An option Length below the Type
    and Length fields it counts, options overrunning their packet's Length, a
    BAP datagram Type :rfc:`2125` does not define, a Response datagram short of
    its Response Code and a VSNCP packet short of its OUI are refused, as
    nothing more can be read. An option Length its specification does not
    allow warns on a parse and is refused on a construction, but in a
    Configure-Reject, which echoes the options it rejects unmodified
    (:rfc:`1661#section-5.4`), and as :ref:`mimic-mode-ppp` has it. A CBCP
    Code other than those [MS-CBCP] defines keeps its data as octets, and
    warns on a parse and is refused on a construction, as
    :ref:`rfc-conformance` and :ref:`mimic-mode-ppp` have it.

    A Multilink fragment's header is read in the format a :class:`PPPContext`
    names (:rfc:`1990#section-3`). A fragment both beginning and ending a
    packet holds the whole of it, which is the next layer, PPP without the
    Address and Control fields; any other fragment is
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as is one opening with
    ``0xFF 0x03``, which a packet in a fragment never does. Reserved bits other
    than zero warn on a parse and are refused on a construction, as
    :ref:`rfc-conformance` and :ref:`mimic-mode-ppp` have it.

    Any other protocol number dispatches the next layer, through the protocols
    registered in the :attr:`self.__proto__
    <pcapkit.protocols.link.ppp.protocol.PPP.__proto__>` attribute:

    .. list-table::
       :header-rows: 1

       * - Index
         - Protocol
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Internet_Protocol_version_4`
         - :class:`pcapkit.protocols.internet.ipv4.protocol.IPv4`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Novell_IPX`
         - :class:`pcapkit.protocols.internet.ipx.protocol.IPX`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Multi_Link`
         - :class:`pcapkit.protocols.link.ppp.protocol.PPP`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Internet_Protocol_version_6`
         - :class:`pcapkit.protocols.internet.ipv6.protocol.IPv6`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.NTCITS_IPI`
         - :class:`pcapkit.protocols.transport.t2.protocol.T2`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Cisco_Discovery_Protocol`
         - :class:`pcapkit.protocols.application.cdp.protocol.CDP`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.MPLS_Unicast`
         - :class:`pcapkit.protocols.link.mpls.protocol.MPLS`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.MPLS_Multicast`
         - :class:`pcapkit.protocols.link.mpls.protocol.MPLS`
       * - :attr:`~pcapkit.const.ppp.protocol.Protocol.Extensible_Authentication_Protocol`
         - :class:`pcapkit.protocols.link.eap.protocol.EAP`

    .. versionadded:: 1.7.0

    .. versionchanged:: 1.12.0

       ECP, CCP, MPLSCP, BACP, BAP and Link-Quality-Report packets, Multilink
       fragments, IPX and EAP are read (:issue:`2978`).

    .. versionchanged:: 1.13.0

       OSINLCP, XNSCP, DNCP, ATCP, IPXCP, BCP, BVCP, NBFCP, SDCP, SNACP,
       PPPMuxCP, VSNCP, TNCP, VSAP, CBCP and CDP packets, and the T2 PDUs
       of NTCITS IPI, are read (:issue:`3546`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.protocol.Protocol._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by PPP
    #: protocol number rather than by EtherType, so this class keeps a registry
    #: of its own instead of sharing :attr:`Link.__proto__
    #: <pcapkit.protocols.link.link.Link.__proto__>`; an entry is registered with
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_ppp`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            Enum_Protocol.Internet_Protocol_version_4: ModuleDescriptor('pcapkit.protocols.internet.ipv4.protocol', 'IPv4'),
            Enum_Protocol.Novell_IPX: ModuleDescriptor('pcapkit.protocols.internet.ipx.protocol', 'IPX'),
            Enum_Protocol.Multi_Link: ModuleDescriptor('pcapkit.protocols.link.ppp.protocol', 'PPP'),
            Enum_Protocol.Internet_Protocol_version_6: ModuleDescriptor('pcapkit.protocols.internet.ipv6.protocol', 'IPv6'),
            Enum_Protocol.NTCITS_IPI: ModuleDescriptor('pcapkit.protocols.transport.t2.protocol', 'T2'),
            Enum_Protocol.Cisco_Discovery_Protocol: ModuleDescriptor(
                'pcapkit.protocols.application.cdp.protocol', 'CDP'),
            Enum_Protocol.MPLS_Unicast: ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
            Enum_Protocol.MPLS_Multicast: ModuleDescriptor('pcapkit.protocols.link.mpls.protocol', 'MPLS'),
            Enum_Protocol.Extensible_Authentication_Protocol: ModuleDescriptor('pcapkit.protocols.link.eap.protocol', 'EAP'),
        },
    )  # type: DefaultDict[int | Enum_Protocol, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: The enum the protocol map is keyed by, and that a bare int is no key,
    #: as :attr:`Link.__proto_key__ <pcapkit.protocols.link.link.Link.__proto_key__>`
    #: describes.
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_Protocol, False)

    #: Protocol number to control packet method mapping, see :meth:`read` and
    #: :meth:`make`. A :obj:`str` value names the methods ``_read_control_${name}``
    #: and ``_make_control_${name}``, any other value is a ``(parser,
    #: constructor)`` pair; either works on the layout the
    #: :class:`~pcapkit.protocols.link.ppp.schema.ControlPacket` registry holds
    #: for the protocol number, and one with no layout there is carried as the
    #: next layer instead. An entry is registered with :meth:`register_control`
    #: and :func:`~pcapkit.foundation.registry.protocols.link.register_ppp_control`.
    __control__ = collections.defaultdict(
        lambda: 'header',
        {
            Enum_Protocol.Internet_Protocol_Control_Protocol: 'header',
            Enum_Protocol.OSI_Network_Layer_Control_Protocol: 'osinlcp',
            Enum_Protocol.Xerox_NS_IDP_Control_Protocol: 'xnscp',
            Enum_Protocol.DECnet_Phase_IV_Control_Protocol: 'dncp',
            Enum_Protocol.Appletalk_Control_Protocol: 'atcp',
            Enum_Protocol.Novell_IPX_Control_Protocol: 'ipxcp',
            Enum_Protocol.Bridging_NCP: 'bcp',
            Enum_Protocol.Banyan_Vines_Control_Protocol: 'bvcp',
            Enum_Protocol.NETBIOS_Framing_Control_Protocol: 'nbfcp',
            Enum_Protocol.Serial_Data_Control_Protocol: 'sdcp',
            Enum_Protocol.SNA_over_802_2_Control_Protocol: 'snacp',
            Enum_Protocol.SNA_Control_Protocol: 'snacp',
            Enum_Protocol.Encryption_Control_Protocol: 'ecp',
            Enum_Protocol.Individual_Link_Encryption_Control_Protocol: 'ecp',
            Enum_Protocol.IPv6_Control_Protocol: 'header',
            Enum_Protocol.PPP_Muxing_Control_Protocol: 'pppmuxcp',
            Enum_Protocol.Vendor_Specific_Network_Control_Protocol: 'vsncp',
            Enum_Protocol.TRILL_Network_Control_Protocol: 'tncp',
            Enum_Protocol.single_link_compression_in_multilink_control: 'ccp',
            Enum_Protocol.Compression_Control_Protocol: 'ccp',
            Enum_Protocol.MPLSCP: 'mplscp',
            Enum_Protocol.Link_Control_Protocol: 'header',
            Enum_Protocol.Password_Authentication_Protocol: 'header',
            Enum_Protocol.Link_Quality_Report: 'lqr',
            Enum_Protocol.CallBack_Control_Protocol: 'cbcp',
            Enum_Protocol.BACP_Bandwidth_Allocation_Control_Protocol: 'bacp',
            Enum_Protocol.BAP: 'bap',
            Enum_Protocol.Vendor_Specific_Authentication_Protocol: 'header',
            Enum_Protocol.Challenge_Handshake_Authentication_Protocol: 'header',
        },
    )  # type: DefaultDict[Enum_Protocol | int, str | tuple[ControlParser, ControlConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Point-to-Point Protocol"]':
        """Name of current protocol."""
        return 'Point-to-Point Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, a Multilink header or a control packet included."""
        info = self._info
        size = (0 if info.address is None else 2) + (1 if info.pfc else 2)
        if info.multilink is not None:
            size += 2 if info.multilink.short_sequence else 4
        if info.control_packet is not None:
            fixed = Schema_ControlPacket.registry[info.protocol].__fixed__  # pylint: disable=unsubscriptable-object
            # NOTE: Only a layout without a fixed size has a Length field.
            size += fixed if fixed is not None else max(info.control_packet.length, 4)  # type: ignore[union-attr]
        return size

    @property
    def protocol(self) -> 'Enum_Protocol':
        """Protocol number of next layer protocol."""
        return self._info.protocol

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, alias: 'Optional[int]' = None,
             **kwargs: 'Any') -> 'Data_PPP':  # pylint: disable=unused-argument
        """Read Point-to-Point Protocol.

        Structure of PPP frame [:rfc:`1661`][:rfc:`1662`]:

        .. code-block:: text

           +----------+----------+----------+-------------+---------+
           |   Flag   | Address  | Control  |  Protocol   | Padding |
           | 01111110 | 11111111 | 00000011 | 8/16 bits   |    *    |
           +----------+----------+----------+-------------+---------+

        The Flag sequence and the Frame Check Sequence are not captured.

        Args:
            length: Length of packet data.
            alias: Code the frame was dispatched under, as
                :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame` and
                :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` pass
                the link type.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the frame does not open with the Address and
                Control fields under ``LINKTYPE_PPP_HDLC``; if a control packet
                is refused as the class says; or, on a construction, if a
                control packet's Length is below its fixed fields, which it
                counts: LCP discards such a packet (:rfc:`1661#section-5`), as
                the protocols sharing its format do (:rfc:`1332#section-2`,
                :rfc:`5072#section-3`), and PAP, VSAP, CHAP and BAP count the
                same fields (:rfc:`1334#section-2.2`, :rfc:`3772#section-4.2`,
                :rfc:`1994#section-4`, :rfc:`2125#section-5.5`); if a
                Multilink header's reserved bits are not zero
                (:rfc:`1990#section-3`); or if a CBCP packet's Code is not one
                [MS-CBCP] section 2.2.4 defines, or a User-Specified Number's
                Callback Address one :meth:`_check_callback_address` does not
                allow. Under :envvar:`PCAPKIT_MIMIC`, each is as
                :ref:`mimic-mode-ppp` has it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a control packet's
                Length is below its fixed fields; its data is then empty, as
                :func:`~pcapkit.utilities.conformance.nonconforming` reads on.
                Likewise for a Multilink header's reserved bits other than zero,
                for such a CBCP Code and Callback Address, and for an option
                Length its specification does not allow, as :meth:`_read_options`
                says. Under :envvar:`PCAPKIT_MIMIC`, each is as
                :ref:`mimic-mode-ppp` has it.

        .. versionchanged:: 1.10.0

           Such a Length is refused on a construction alone, and warned of on a
           parse (:issue:`3235`).

        .. versionchanged:: 1.13.0

           Such a Length follows the engine :envvar:`PCAPKIT_MIMIC` names
           (:issue:`3761`).

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: LINKTYPE_PPP_HDLC carries Cisco HDLC too, opening with 0x0F or 0x8F,
        # which is not PPP and would misread as a compressed Protocol field.
        if alias == Enum_LinkType.PPP_HDLC and schema.address is None:
            raise ProtocolError(f'{self.alias}: no HDLC-like framing under LINKTYPE_PPP_HDLC')

        packet = schema.control_packet
        control_packet = None
        if packet is not None:
            if (type(packet).__fixed__ is None and packet.length < 4
                    and getattr(schema, '__short_read__', None) is None):
                silent = schema.protocol in _SILENT_SHORT_LENGTH.get(config.MIMIC or '', frozenset())
                nonconforming(f'{self.alias}: invalid control packet length: {packet.length}',
                              mimic='accept' if silent else None)
            parser, _ = self._lookup_control(schema.protocol)
            control_packet = parser(schema.protocol, packet)
        multilink = self._read_multilink(schema)

        ppp = Data_PPP(
            address=schema.address,
            control=schema.control,
            protocol=schema.protocol,
            pfc=bool(schema.pfc & 0x01),
            multilink=multilink,
            control_packet=control_packet,
        )
        self._info = ppp  # NOTE: :attr:`length` reads the data model.

        # NOTE: A control packet ends the frame's dissection; what follows it is padding.
        proto = -1 if control_packet is not None else schema.protocol
        # NOTE: A packet in a fragment has no Address and Control fields (RFC 1990 Section 3).
        if multilink is not None and not (multilink.begin and multilink.end
                                          and self._get_payload()[:2] != b'\xff\x03'):
            proto = -1
        return self._decode_next_layer(ppp, proto, length - self.length)

    def make(self, *,
             protocol: 'Enum_Protocol | int' = Enum_Protocol.Internet_Protocol_version_4,
             acfc: 'bool' = False,
             pfc: 'bool' = False,
             multilink: 'Optional[Data_MultilinkHeader | Mapping[str, Any]]' = None,
             control_packet: 'Optional[Any]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_PPP':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            protocol: Protocol field.
            acfc: Whether the Address and Control fields are left out, under
                Address-and-Control-Field-Compression.
            pfc: Whether the Protocol field is one octet, under
                Protocol-Field-Compression.
            multilink: Multilink header, given as its ``begin`` and ``end``
                bits, by default set, its ``reserved`` bits and ``sequence``
                number, by default zero, and its ``short_sequence`` format, by
                default the one a :class:`PPPContext` names, else the long one;
                for :attr:`~pcapkit.const.ppp.protocol.Protocol.Multi_Link`
                alone.
            control_packet: Control packet, for a protocol number the
                :class:`~pcapkit.protocols.link.ppp.schema.ControlPacket`
                registry holds a layout for, given as a data model or a mapping
                of its fields, as the method making it takes them: see
                :meth:`_make_control_header`, :meth:`_make_control_ecp` and its
                siblings, :meth:`_make_control_vsncp`, :meth:`_make_control_lqr`,
                :meth:`_make_control_cbcp` and :meth:`_make_control_bap`.
            payload: Payload data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``protocol`` is a name, or does not fit its field;
                if its first octet is odd in two octets, or even in one, since
                the frame would read back with the other width; if
                ``multilink`` or ``control_packet`` is missing for a protocol
                number carrying one, or given for one without; if a field of
                either does not fit; or if, with ``acfc``, the frame would open
                with ``0xFF 0x03``.
            UnexpectedKeyword: If ``multilink`` or ``control_packet`` holds a
                field its constructor never reads (:issue:`3572`).

        Note:
            A control packet's Length below its fixed fields, a Multilink
            header's reserved bits other than zero and a CBCP Code [MS-CBCP]
            does not define are not checked here but by :meth:`read`, so
            :meth:`from_fields` and a call of the class refuse them, while a
            direct call of this method or of :meth:`pack`, which reads nothing
            back, makes them.

        .. versionchanged:: 1.10.0

           A direct call makes such a Length rather than refusing it
           (:issue:`3235`).

        .. versionchanged:: 1.12.0

           ``multilink`` is taken (:issue:`2978`).

        """
        protocol_ = self._make_index(protocol, Enum_Protocol, bits=8 if pfc else 16, name='protocol')
        value = int(protocol_)
        # NOTE: The parse picks the width from the first octet's low bit (RFC 1661 Section 6.5),
        # so a value whose first octet says otherwise would not read back.
        if pfc and not value & 0x01:
            raise ProtocolError(f'{self.alias}: compressed protocol must be odd: {value:#04x}')
        if not pfc and (value >> 8) & 0x01:
            raise ProtocolError(f'{self.alias}: protocol with an odd first octet reads as compressed: '
                                f'{value:#06x}')

        short, header = False, None  # type: bool, Optional[MultilinkFields]
        if protocol_ == Enum_Protocol.Multi_Link:
            if multilink is None:
                raise ProtocolError(f'{self.alias}: protocol {protocol_!r} needs a Multilink header')
            if not isinstance(multilink, Mapping):
                raise ProtocolError(f'{self.alias}: invalid Multilink header: must be a mapping of its '
                                    f'fields, not {multilink!r}')
            with self._read_fields(multilink, self._make_multilink, name='[Multilink]') as fields:
                short, header = self._make_multilink(fields)
        elif multilink is not None:
            raise ProtocolError(f'{self.alias}: protocol {protocol_!r} carries no Multilink header')

        layout = Schema_ControlPacket.registry[protocol_]  # pylint: disable=unsubscriptable-object
        packet = None  # type: Optional[Schema_ControlPacket]
        cp_test = None  # type: Optional[ControlTest]
        if layout is None and control_packet is not None:
            raise ProtocolError(f'{self.alias}: protocol {protocol_!r} carries no control packet')
        if layout is not None:
            if control_packet is None:
                raise ProtocolError(f'{self.alias}: protocol {protocol_!r} needs a control packet')
            if not isinstance(control_packet, Mapping):
                raise ProtocolError(f'{self.alias}: invalid control packet: must be a mapping of its '
                                    f'fields, not {control_packet!r}')
            _, constructor = self._lookup_control(protocol_)
            with self._read_fields(control_packet, constructor, name=f'[Control {protocol_}]') as fields:
                packet = constructor(protocol_, fields)
            # NOTE: A layout with a Length opens with Code, Identifier and Length, which the
            # parse matches forward to size the packet.
            if layout.__fixed__ is None:
                head = bytes(packet)[:4].ljust(4, b'\x00')
                cp_test = {'code': head[0], 'identifier': head[1], 'length': int.from_bytes(head[2:4], 'big')}

        if acfc:
            head = self._make_pack(value, size=1 if pfc else 2) + bytes(packet if packet is not None else payload)
            if head[:2] == b'\xff\x03':
                raise ProtocolError(f'{self.alias}: frame without Address and Control fields '
                                    'opens with 0xFF 0x03')

        return Schema_PPP(
            test=0 if acfc else 0xFF03,
            address=None if acfc else 0xFF,
            control=None if acfc else 0x03,
            pfc=1 if pfc else 0,
            protocol=protocol_,
            multilink=None if short else header,
            multilink_short=header if short else None,
            cp_test=cp_test,
            control_packet=packet,
            payload=payload,
        )

    @classmethod
    def register(cls, code: 'Enum_Protocol', protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':  # type: ignore[override]
        r"""Register a new protocol class for a PPP protocol number.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: PPP protocol number
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Important:
            This overrides :meth:`Link.register
            <pcapkit.protocols.link.link.Link.register>` because
            :attr:`self.__proto__ <PPP.__proto__>` is keyed by PPP protocol
            number rather than by EtherType (:issue:`2511`).

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this protocol number is
                already registered and the incumbent differs from the
                replacement; the message names both. See :meth:`Protocol.register
                <pcapkit.protocols.protocol.Protocol.register>` for the guard,
                and for the shipped descriptor a restore puts back (:issue:`1504`).

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'PPP protocol {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def register_control(cls, code: 'Enum_Protocol', meth: 'str | tuple[ControlParser, ControlConstructor]') -> 'None':
        """Register a control packet parser.

        Args:
            code: PPP protocol number.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its control packets; see
                :attr:`__control__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__control__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'PPP control protocol {code} already registered, overwriting', RegistryWarning)
        cls.__control__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_LinkType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `tcpdump`_ link-layer
            header types. ``LINKTYPE_PPP_HDLC`` (50) and EtherType ``0x880B``
            are dispatched here as well.

        .. _tcpdump: https://www.tcpdump.org/linktypes.html

        """
        return Enum_LinkType.PPP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    if TYPE_CHECKING:
        # NOTE: ``protocol`` stops a parse and is a field of a construction, so each
        # shape types it as such (#3081); the ``__init__`` called is the inherited one.
        @overload
        def __init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., /, *,
                     layer: 'Optional[str]' = ...,
                     protocol: 'Optional[str | ProtocolBase | Type[ProtocolBase]]' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     ) -> 'None': ...
        @overload
        def __init__(self, *, protocol: 'Enum_Protocol | int' = ...,
                     context: 'Optional[ContextRegistry | ProtocolContext | Mapping[str, ProtocolContext] | Iterable[ProtocolContext]]' = ...,  # pylint: disable=line-too-long
                     **fields: 'Any') -> 'None': ...
        def __init__(self, *args: 'Any', **kwargs: 'Any') -> 'None': ...  # pylint: disable=super-init-not-called,unused-argument

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None, length: 'Optional[int]' = None,
                      **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        The Multilink header format reaches the schema in the packet context,
        as ``__short_sequence__``: parsing, from :class:`PPPContext`;
        constructing, from the ``multilink`` field, or from that context where
        the field does not name it.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            :meth:`self.make <pcapkit.protocols.link.ppp.protocol.PPP.make>`
            for the construction arguments.

        """
        multilink = kwargs.get('multilink') if file is None else None
        short = multilink.get('short_sequence') if isinstance(multilink, Mapping) else None
        if short is None:
            context = self._get_context(PPPContext)
            short = context is not None and context.short_sequence
        kwargs['__packet__'] = {**kwargs.get('__packet__', {}), '__short_sequence__': bool(short)}
        super().__post_init__(file, length, **kwargs)

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_PPP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'protocol': data.protocol,
            'acfc': data.address is None,
            'pfc': data.pfc,
            'multilink': data.multilink,
            'control_packet': data.control_packet,
            'payload': cls._make_payload(data),
        }

    def _lookup_control(self, protocol: 'Enum_Protocol') -> 'tuple[ControlParser, ControlConstructor]':
        """Look up the parser and constructor of a protocol number's control packets.

        Args:
            protocol: PPP protocol number

        Returns:
            What :attr:`__control__` holds for ``protocol``, as callables.

        Raises:
            ProtocolError: If :attr:`__control__` names a method the class does
                not have.

        """
        name = self._lookup_registry(self.__control__, protocol)
        if not isinstance(name, str):
            return name[0], name[1]
        parser = getattr(self, f'_read_control_{name}', None)
        constructor = getattr(self, f'_make_control_{name}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no control packet methods named {name!r}')
        return parser, constructor

    def _read_multilink(self, schema: 'Schema_PPP') -> 'Optional[Data_MultilinkHeader]':
        """Read a Multilink header.

        Args:
            schema: parsed frame

        Returns:
            Its Multilink header, if the frame is a Multilink fragment.

        Warns:
            ProtocolWarning: If its reserved bits are not zero, as :meth:`read`
                says.

        """
        short = schema.multilink_short is not None
        fields = schema.multilink_short if short else schema.multilink
        if fields is None:
            return None
        if fields['reserved']:
            nonconforming(f'{self.alias}: invalid Multilink reserved bits: {fields["reserved"]:#x}, not zero',
                          mimic='accept' if config.MIMIC == 'wireshark' else None)
        return Data_MultilinkHeader(
            begin=bool(fields['begin']),
            end=bool(fields['end']),
            reserved=fields['reserved'],
            sequence=fields['sequence'],
            short_sequence=short,
        )

    def _make_multilink(self, multilink: 'Data_MultilinkHeader | Mapping[str, Any]') -> 'tuple[bool, MultilinkFields]':
        """Make a Multilink header.

        Args:
            multilink: Its fields, as :meth:`make` takes them.

        Returns:
            Whether it is in the short sequence number format, and its fields.

        Raises:
            ProtocolError: If ``short_sequence`` is not a :obj:`bool`, or a
                field does not fit its bits.

        """
        short = multilink.get('short_sequence')
        if short is None:
            context = self._get_context(PPPContext)
            short = context is not None and context.short_sequence
        if not isinstance(short, bool):
            raise ProtocolError(f'{self.alias}: invalid short sequence flag: {short!r}')
        return short, {
            'begin': self._make_uint(multilink.get('begin', True), bits=1, name='beginning fragment bit'),
            'end': self._make_uint(multilink.get('end', True), bits=1, name='ending fragment bit'),
            'reserved': self._make_uint(multilink.get('reserved', 0), bits=2 if short else 6,
                                        name='Multilink reserved bits'),
            'sequence': self._make_uint(multilink.get('sequence', 0), bits=12 if short else 24,
                                        name='sequence number'),
        }

    def _read_control_header(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                             packet: 'Schema_ControlHeader') -> 'Data_ControlPacket':
        """Read a control packet at header level.

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            Its Code, Identifier, Length and data.

        """
        return Data_ControlPacket(
            code=packet.code,
            identifier=packet.identifier,
            length=packet.length,
            data=packet.data,
        )

    def _read_control_osinlcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                              packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an OSINLCP packet (:rfc:`1377#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.osinlcp_option.OSINLCPOption`.

        """
        return self._read_lcp_format(packet, Enum_OSINLCPOption)

    def _read_control_xnscp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an XNSCP packet (:rfc:`1764#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by number, as XNSCP defines none.

        """
        return self._read_lcp_format(packet, None)

    def _read_control_dncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a DNCP packet (:rfc:`1762#section-3`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by number, as DNCP defines none.

        """
        return self._read_lcp_format(packet, None)

    def _read_control_atcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an ATCP packet (:rfc:`1378#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.atcp_option.ATCPOption`.

        """
        return self._read_lcp_format(packet, Enum_ATCPOption)

    def _read_control_ipxcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an IPXCP packet (:rfc:`1552#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.ipxcp_option.IPXCPOption`.

        """
        return self._read_lcp_format(packet, Enum_IPXCPOption)

    def _read_control_bcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a BCP packet (:rfc:`3518#section-4`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.bcp_option.BCPOption`.

        """
        return self._read_lcp_format(packet, Enum_BCPOption)

    def _read_control_bvcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a BVCP packet (:rfc:`1763#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.bvcp_option.BVCPOption`.

        """
        return self._read_lcp_format(packet, Enum_BVCPOption)

    def _read_control_nbfcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an NBFCP packet (:rfc:`2097#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.nbfcp_option.NBFCPOption`.

        """
        return self._read_lcp_format(packet, Enum_NBFCPOption)

    def _read_control_sdcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an SDCP packet (:rfc:`1963#section-3`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.sdcp_option.SDCPOption`.

        """
        return self._read_lcp_format(packet, Enum_SDCPOption)

    def _read_control_snacp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an SNACP packet, over LLC 802.2 or not (:rfc:`2043#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by number, as SNACP defines none.

        """
        return self._read_lcp_format(packet, None)

    def _read_control_ecp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an ECP packet (:rfc:`1968#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.ecp_option.ECPOption`.

        """
        return self._read_lcp_format(packet, Enum_ECPOption)

    def _read_control_pppmuxcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                               packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a PPPMuxCP packet (:rfc:`3153#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.pppmuxcp_option.PPPMuxCPOption`.

        """
        return self._read_lcp_format(packet, Enum_PPPMuxCPOption)

    def _read_control_vsncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Schema_VSNCPPacket') -> 'Data_VSNCPPacket':
        """Read a VSNCP packet (:rfc:`3772#section-2.1`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by number, as its vendor defines them.

        Raises:
            ProtocolError: If its Length leaves out its OUI, but in a capture
                cut short.

        """
        if packet.length < PPP_VSNCP_FIXED_LENGTH and getattr(self.__header__, '__short_read__', None) is None:
            raise ProtocolError(f'{self.alias}: VSNCP packet of {packet.length} octet(s) has no OUI')
        size = max(packet.length - PPP_VSNCP_FIXED_LENGTH, 0)
        return Data_VSNCPPacket(
            code=packet.code,
            identifier=packet.identifier,
            length=packet.length,
            oui=None if packet.oui is None else int.from_bytes(packet.oui, 'big'),
            options=None if packet.options is None else self._read_options(packet.options, None, size),
            data=packet.data,
        )

    def _read_control_tncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a TNCP packet (:rfc:`6361#section-2.1`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.tncp_option.TNCPOption`.

        """
        return self._read_lcp_format(packet, Enum_TNCPOption)

    def _read_control_ccp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a CCP packet (:rfc:`1962#section-2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.ccp_option.CCPOption`.

        """
        return self._read_lcp_format(packet, Enum_CCPOption)

    def _read_control_mplscp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                             packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read an MPLSCP packet (:rfc:`3032#section-4.2`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by number, as MPLSCP defines none
            (:rfc:`3032#section-4.4`).

        """
        return self._read_lcp_format(packet, None)

    def _read_control_lqr(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Schema_LinkQualityReport') -> 'Data_LinkQualityReport':
        """Read a Link-Quality-Report packet (:rfc:`1989#section-2.6`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            Its fields.

        """
        return Data_LinkQualityReport(**{name: getattr(packet, name) for name in Schema_LinkQualityReport.__fields__})

    def _read_control_cbcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_CBCPPacket') -> 'Data_CBCPPacket':
        """Read a CBCP packet ([MS-CBCP] section 2.2.4).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, the options of a Code CBCP defines typed by
            :class:`~pcapkit.const.ppp.cbcp_option.CBCPOption`, and any other
            Code's data.

        Raises:
            ProtocolError: On a construction, if its Code is not one CBCP
                defines, as :func:`~pcapkit.utilities.conformance.nonconforming`
                refuses it, or a User-Specified Number's Callback Address one
                :meth:`_check_callback_address` does not allow; under
                :envvar:`PCAPKIT_MIMIC`, as :ref:`mimic-mode-ppp` has it.

        Warns:
            ProtocolWarning: Likewise, on a parse or a rebuild.

        """
        short = getattr(self.__header__, '__short_read__', None) is not None
        # NOTE: A receiver drops any other Code ([MS-CBCP] sections 3.1.5.1 and 3.2.5.1).
        if packet.code not in PPP_CBCP_CODES and not short:
            nonconforming(f'{self.alias}: invalid CBCP code: {int(packet.code)}, not 1 to 3',
                          mimic='accept' if config.MIMIC == 'wireshark' else None)
        options = (None if packet.options is None
                   else self._read_options(packet.options, Enum_CBCPOption, max(packet.length - 4, 0)))
        # NOTE: A Length below 5 is the Length check's to report, and a cut reads the octets it leaves
        # out as zeros, so its Address is not that sent (#3972).
        for option in () if options is None or short else options:
            if option.type == Enum_CBCPOption.User_Specified_Number and option.length >= 5:
                self._check_callback_address(option, request=packet.code == Enum_CBCPCode.Callback_Request)
        return Data_CBCPPacket(
            code=packet.code,
            identifier=packet.identifier,
            length=packet.length,
            options=options,
            data=packet.data,
        )

    def _read_control_bacp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Schema_LCPFormatPacket') -> 'Data_LCPFormatPacket':
        """Read a BACP packet (:rfc:`2125#section-3`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The packet, its options typed by
            :class:`~pcapkit.const.ppp.bacp_option.BACPOption`.

        """
        return self._read_lcp_format(packet, Enum_BACPOption)

    def _read_control_bap(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Schema_BAPPacket') -> 'Data_BAPPacket':
        """Read a BAP datagram (:rfc:`2125#section-5.5`).

        Args:
            protocol: PPP protocol number
            packet: parsed control packet

        Returns:
            The datagram, its options typed by
            :class:`~pcapkit.const.ppp.bap_option.BAPOption`.

        Raises:
            ProtocolError: If its Type is one :rfc:`2125` does not define, or a
                Response datagram's Length leaves out its Response Code, but in
                a capture cut short.

        """
        if getattr(self.__header__, '__short_read__', None) is None:
            if packet.type not in list(Enum_BAPType):
                raise ProtocolError(f'{self.alias}: unknown BAP datagram type: {packet.type!r}')
            if packet.type in PPP_BAP_RESPONSES and packet.length < 5:
                raise ProtocolError(f'{self.alias}: BAP {packet.type.name} of {packet.length} octet(s) '
                                    'has no Response Code')
        return Data_BAPPacket(
            type=packet.type,
            identifier=packet.identifier,
            length=packet.length,
            response_code=packet.response_code,
            options=self._read_options(packet.options, Enum_BAPOption,
                                       max(packet.length - (4 if packet.response_code is None else 5), 0)),
        )

    def _make_control_header(self, protocol: 'Enum_Protocol',
                             packet: 'Data_ControlPacket | Mapping[str, Any]') -> 'Schema_ControlPacket':
        """Make a control packet at header level.

        Args:
            protocol: PPP protocol number
            packet: Its ``code``, ``identifier`` and ``data``, and optionally its
                ``length``, by default that of the fixed fields and the data.

        Returns:
            The control packet, in the layout the
            :class:`~pcapkit.protocols.link.ppp.schema.ControlPacket` registry
            holds for ``protocol``.

        Raises:
            ProtocolError: If a field does not fit, or ``length`` would leave
                some of the data out of the packet read back. A ``length``
                below the fixed fields with no data is refused by :meth:`read`
                instead, so a rebuild of a parse that read one round-trips.

        """
        data = packet.get('data', b'')
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid control packet data: {data!r}')
        data = bytes(data)
        code = self._make_uint(packet.get('code', 0), bits=8, name='control packet code')
        identifier = self._make_uint(packet.get('identifier', 0), bits=8, name='control packet identifier')
        length = packet.get('length')
        length = self._make_uint(4 + len(data) if length is None else length, bits=16,
                                 name='control packet length')
        # NOTE: The parse reads at least the fixed fields, so a shorter Length would read back
        # with the data split off; one below them is ``read``'s to refuse (#3235).
        if max(length, 4) < 4 + len(data):
            raise ProtocolError(f'{self.alias}: control packet length {length} is short of '
                                f'{4 + len(data)} octet(s)')
        layout = Schema_ControlPacket.registry[protocol]  # pylint: disable=unsubscriptable-object
        return layout(code=code, identifier=identifier, length=length, data=data)

    def _make_control_osinlcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                              packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an OSINLCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.osinlcp_option.OSINLCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_OSINLCPOption)

    def _make_control_xnscp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an XNSCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types as numbers.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, None)

    def _make_control_dncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a DNCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types as numbers.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, None)

    def _make_control_atcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an ATCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.atcp_option.ATCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_ATCPOption)

    def _make_control_ipxcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an IPXCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.ipxcp_option.IPXCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_IPXCPOption)

    def _make_control_bcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a BCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.bcp_option.BCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_BCPOption)

    def _make_control_bvcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a BVCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.bvcp_option.BVCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_BVCPOption)

    def _make_control_nbfcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an NBFCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.nbfcp_option.NBFCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_NBFCPOption)

    def _make_control_sdcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an SDCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.sdcp_option.SDCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_SDCPOption)

    def _make_control_snacp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an SNACP packet, over LLC 802.2 or not.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types as numbers.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, None)

    def _make_control_ecp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an ECP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.ecp_option.ECPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_ECPOption)

    def _make_control_pppmuxcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                               packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a PPPMuxCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.pppmuxcp_option.PPPMuxCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_PPPMuxCPOption)

    def _make_control_vsncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                            packet: 'Data_VSNCPPacket | Mapping[str, Any]') -> 'Schema_VSNCPPacket':
        """Make a VSNCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its ``oui``, by default zero, and its other fields, as
                :meth:`_make_lcp_format` takes them, the option types as
                numbers and the OUI counted in ``length``; ``oui`` is
                :data:`None` only in a rebuild of a capture cut short whose
                Length leaves it out.

        Returns:
            The packet.

        Raises:
            ProtocolError: If ``oui`` does not fit its three octets, or a field
                is refused as :meth:`_make_lcp_format` says.

        """
        oui = packet.get('oui', 0)
        if oui is not None or self.__short_read__ is None:
            oui = self._make_pack(self._make_uint(oui, bits=24, name='OUI'), size=3)
        made = self._make_lcp_format(packet, None, extra=PPP_VSNCP_FIXED_LENGTH - 4)
        return Schema_VSNCPPacket(code=made.code, identifier=made.identifier, length=made.length,
                                  oui=oui, options=made.options, data=made.data)

    def _make_control_tncp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a TNCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.tncp_option.TNCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_TNCPOption)

    def _make_control_ccp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a CCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.ccp_option.CCPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_CCPOption)

    def _make_control_mplscp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                             packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make an MPLSCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types as numbers.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, None)

    def _make_control_lqr(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Data_LinkQualityReport | Mapping[str, Any]') -> 'Schema_LinkQualityReport':
        """Make a Link-Quality-Report packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as the data model names them, each by default
                zero.

        Returns:
            The packet.

        Raises:
            ProtocolError: If a field does not fit its four octets.

        """
        return Schema_LinkQualityReport(**{
            name: self._make_uint(packet.get(name, 0), bits=32, name=name)
            for name in Schema_LinkQualityReport.__fields__
        })

    def _make_control_cbcp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_CBCPPacket | Mapping[str, Any]') -> 'Schema_CBCPPacket':
        """Make a CBCP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                Codes of :class:`~pcapkit.const.ppp.cbcp_code.CBCPCode`, those
                CBCP defines carrying options, of the types of
                :class:`~pcapkit.const.ppp.cbcp_option.CBCPOption`.

        Returns:
            The packet.

        """
        made = self._make_lcp_format(packet, Enum_CBCPOption, codes=Enum_CBCPCode, carrying=PPP_CBCP_CODES)
        return Schema_CBCPPacket(code=made.code, identifier=made.identifier, length=made.length,
                                 options=made.options, data=made.data)

    def _make_control_bacp(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                           packet: 'Data_LCPFormatPacket | Mapping[str, Any]') -> 'Schema_LCPFormatPacket':
        """Make a BACP packet.

        Args:
            protocol: PPP protocol number
            packet: Its fields, as :meth:`_make_lcp_format` takes them, the
                option types of :class:`~pcapkit.const.ppp.bacp_option.BACPOption`.

        Returns:
            The packet.

        """
        return self._make_lcp_format(packet, Enum_BACPOption)

    def _make_control_bap(self, protocol: 'Enum_Protocol',  # pylint: disable=unused-argument
                          packet: 'Data_BAPPacket | Mapping[str, Any]') -> 'Schema_BAPPacket':
        """Make a BAP datagram.

        Args:
            protocol: PPP protocol number
            packet: Its ``type`` and ``identifier``, by default zero; a
                Response datagram's ``response_code``, by default Request-Ack;
                its ``options``, as :meth:`_make_options` takes them; and
                optionally its ``length``, by default that of its fields.

        Returns:
            The datagram.

        Raises:
            ProtocolError: If a field does not fit; if ``response_code`` is
                given for a datagram other than a Response; or if ``length``
                is not that of its fields, as :meth:`_check_control_length`
                says.

        """
        type_ = self._make_index(packet.get('type', 0), Enum_BAPType, bits=8, name='BAP datagram type')
        identifier = self._make_uint(packet.get('identifier', 0), bits=8, name='control packet identifier')
        response = type_ in PPP_BAP_RESPONSES
        response_code = packet.get('response_code')
        if response:
            response_code = self._make_index(Enum_BAPResponseCode.Request_Ack if response_code is None
                                             else response_code, Enum_BAPResponseCode, bits=8,
                                             name='BAP response code')
        elif response_code is not None:
            raise ProtocolError(f'{self.alias}: BAP {type_!r} has no Response Code')
        options = self._make_options(packet.get('options'), Enum_BAPOption)
        size = int(response) + sum(2 + len(option.data) for option in options)
        length = self._check_control_length(packet.get('length'), size)
        return Schema_BAPPacket(type=type_, identifier=identifier, length=length,
                                response_code=response_code if response else None, options=options)

    def _read_lcp_format(self, packet: 'Schema_LCPFormatPacket',
                         namespace: 'Optional[OptionNamespace]') -> 'Data_LCPFormatPacket':
        """Read a packet in LCP's packet format (:rfc:`1661#section-5`).

        Args:
            packet: parsed control packet
            namespace: enumeration of its option types, :data:`None` for numbers

        Returns:
            Its Code, Identifier and Length, and a Configure packet's options or
            any other's data.

        """
        return Data_LCPFormatPacket(
            code=packet.code,
            identifier=packet.identifier,
            length=packet.length,
            options=(None if packet.options is None
                     else self._read_options(packet.options, namespace, max(packet.length - 4, 0),
                                             rejected=packet.code == Enum_Code.Configure_Reject)),
            data=packet.data,
        )

    def _make_lcp_format(self, packet: 'Data_LCPFormatPacket | Mapping[str, Any]',
                         namespace: 'Optional[OptionNamespace]', *, extra: 'int' = 0,
                         codes: 'Type[Enum_Code | Enum_CBCPCode]' = Enum_Code,
                         carrying: 'tuple[int, ...]' = PPP_CONFIGURE_CODES) -> 'Schema_LCPFormatPacket':
        """Make a packet in LCP's packet format.

        Args:
            packet: Its ``code`` and ``identifier``, by default zero; the
                ``options`` of a Code in ``carrying``, as :meth:`_make_options`
                takes them, or any other's ``data``; and optionally its
                ``length``, by default that of its fields.
            namespace: enumeration of its option types, :data:`None` for numbers
            extra: octets of the fields a caller adds after the Length, which
                ``length`` counts
            codes: enumeration of its Codes
            carrying: the Codes carrying options, by default the Configure
                packets'

        Returns:
            The packet.

        Raises:
            ProtocolError: If a field does not fit; if ``options`` is given for
                a Code not in ``carrying``, or ``data`` for one; or if
                ``length`` is not that of its fields, as
                :meth:`_check_control_length` says.

        """
        code = self._make_index(packet.get('code', 0), codes, bits=8, name='control packet code')
        identifier = self._make_uint(packet.get('identifier', 0), bits=8, name='control packet identifier')
        options, data = packet.get('options'), packet.get('data')
        made = None  # type: Optional[list[Schema_Option]]
        if code in carrying:
            if data is not None:
                raise ProtocolError(f'{self.alias}: {code!r} carries options, not data')
            made = self._make_options(options, namespace)
            size = sum(option.length for option in made)
        else:
            if options is not None:
                raise ProtocolError(f'{self.alias}: {code!r} carries data, not options')
            data = b'' if data is None else data
            if not isinstance(data, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: invalid control packet data: {data!r}')
            data = bytes(data)
            size = len(data)
        length = self._check_control_length(packet.get('length'), extra + size)
        return Schema_LCPFormatPacket(code=code, identifier=identifier, length=length, options=made,
                                      data=None if made is not None else data)

    def _read_options(self, options: 'list[Schema_Option]', namespace: 'Optional[OptionNamespace]',
                      size: 'int', *, rejected: 'bool' = False) -> 'tuple[Data_Option, ...]':
        """Read the options of a control packet.

        Args:
            options: parsed options
            namespace: enumeration of their types, :data:`None` for numbers
            size: octets the packet's Length leaves them
            rejected: whether the packet is a Configure-Reject, which echoes
                the options it rejects unmodified (:rfc:`1661#section-5.4`)

        Returns:
            The options.

        Raises:
            ProtocolError: If an option's Length is below the Type and Length
                fields it counts (:rfc:`1661#section-6`), but in a capture cut
                short, whose zero-filled octets may read so; or if the options'
                Lengths run past ``size``, octets their packet does not hold.
                On a construction, if an option's Length is one its
                specification does not allow, but in a Configure-Reject and
                as :ref:`mimic-mode-ppp` has it. Under
                ``PCAPKIT_MIMIC=wireshark``, on a parse and a construction, if
                a CBCP User-Specified Number's or List of Numbers' Address has
                no terminating zero within it.

        Warns:
            ProtocolWarning: On a parse and a rebuild, of an option Length its
                specification does not allow, which reads on, but in a
                Configure-Reject and as :ref:`mimic-mode-ppp` has it; and on a
                rebuild under ``PCAPKIT_MIMIC=wireshark``, of a CBCP Address
                with no terminating zero.

        .. versionchanged:: 1.12.1

           An option Length its specification does not allow is warned of on
           a parse and refused on a construction (:issue:`3885`).

        .. versionchanged:: 1.13.0

           Under ``PCAPKIT_MIMIC=wireshark``, an OSINLCP, BCP, PPPMuxCP or
           CBCP option Length Wireshark flags is warned of, as are those of
           CCP's types 25 and 27 and BAP's Link-Type and Phone-Delta
           (:issue:`3874`), and VSNCP's (:issue:`3928`). An OSINLCP, ATCP,
           IPXCP, BCP, BVCP, NBFCP, SDCP or PPPMuxCP option Length its
           specification does not allow is warned of on a parse and refused on
           a construction (:issue:`3904`), as are BAP's Link-Type and
           Phone-Delta below 4, NBFCP's Name-Projection other than 2 plus 17
           per NetBIOS name (:issue:`3929`), and a CBCP option Length [MS-CBCP]
           does not allow, with no engine set (:issue:`3962`). Under
           ``PCAPKIT_MIMIC=wireshark``, CBCP's User-Specified Number,
           Pre-Specified Number and List of Numbers at 4 are refused, and its
           List of Numbers below 4 is built with a warning (:issue:`3966`), and
           a User-Specified Number or List of Numbers whose Address has no
           terminating zero within it is refused (:issue:`3972`).

        """
        if getattr(self.__header__, '__short_read__', None) is None:
            for option in options:
                if option.length < 2:
                    raise ProtocolError(f'{self.alias}: invalid option length: {option.length}')
        # NOTE: A cut zero-fills the Lengths it ends in, so an overrun is in the octets captured.
        if sum(option.length for option in options) > size:
            raise ProtocolError(f'{self.alias}: options overrun the {size} octet(s) the packet '
                                'length leaves them')
        read = tuple(Data_Option(
            type=option.type if namespace is None else namespace.get(option.type),
            length=option.length,
            data=option.data,
        ) for option in options)
        protocol = self.__header__.protocol
        rules = {} if namespace is None else _OPTION_LENGTH.get(namespace, {})
        for item in read:
            # NOTE: A Length below 2 is refused above, or is a cut's zeros; a Configure-Reject echoes
            # the options it rejects unmodified (RFC 1661 Section 5.4).
            if item.length >= 2:
                check_length(item.length, None if rejected else rules.get(item.type), _MIMIC_OPTION_LENGTH,
                             (protocol, item.type), name=f'{self.alias}: {item.type!r} option', refused=not rejected)
            # NOTE: A Length of 4 or below is the Length check's to report, and a cut reads the octets it
            # leaves out as zeros, so its Addresses are not those sent (#3972).
            verdict = engine_verdict(_MIMIC_CBCP_ADDRESS, (protocol, item.type))
            if verdict is not None and item.length > 4 and getattr(self.__header__, '__short_read__', None) is None \
                    and self._cbcp_address_runs_past(item.data):
                report(f'{self.alias}: {item.type!r} option Address has no terminating zero', verdict=verdict)
        return read

    @staticmethod
    def _cbcp_address_runs_past(data: 'bytes') -> 'bool':
        """Whether a CBCP callback option's Addresses run past its data.

        Args:
            data: The option's data: a Callback Delay, then each Address Type and
                its zero-terminated Address ([MS-CBCP] section 2.2.2), as
                Wireshark reads them.

        Returns:
            Whether an Address has no terminating zero within ``data``.

        """
        offset = 1
        while offset < len(data):
            end = data.find(b'\x00', offset + 1)
            if end < 0:
                return True
            offset = end + 1
        return False

    def _check_callback_address(self, option: 'Data_Option', *, request: 'bool') -> 'None':
        """Check a CBCP User-Specified Number's Callback Address ([MS-CBCP] sections 2.2.2 and 2.2.3).

        Args:
            option: The option, of a Length of 5 or above: a Callback Delay,
                then one Address Type, of 0x01, and an ASCII Address whose first
                zero is the option's last octet.
            request: Whether a Callback Request carries it, where its Address is
                empty (section 2.2.4.1).

        Raises:
            ProtocolError: On a construction, if the Callback Address breaks
                those rules, as :func:`~pcapkit.utilities.conformance.report`
                refuses it; under :envvar:`PCAPKIT_MIMIC`, as
                :ref:`mimic-mode-ppp` has it.

        Warns:
            ProtocolWarning: Likewise, on a parse or a rebuild.

        """
        verdict = engine_verdict(_MIMIC_CBCP_CALLBACK_ADDRESS, (self.__header__.protocol, option.type))
        name = f'{self.alias}: {option.type!r} option'
        data = option.data
        if data[1] != 0x01:
            report(f'{self.alias}: invalid {option.type!r} option Address Type: {data[1]}, not 1', verdict=verdict)
        end = data.find(b'\x00', 2)
        if end < 0:
            report(f'{name} Address has no terminating zero', verdict=verdict)
        elif end < len(data) - 1:
            report(f'{name} has {len(data) - 1 - end} octet(s) after its Address', verdict=verdict)
        if not data[2:len(data) if end < 0 else end].isascii():
            report(f'{name} Address is not ASCII', verdict=verdict)
        if request and end > 2:
            report(f'{name} Address is not empty in a Callback Request', verdict=verdict)

    def _make_options(self, options: 'Optional[Iterable[OptionArg]]',
                      namespace: 'Optional[OptionNamespace]') -> 'list[Schema_Option]':
        """Make the options of a control packet.

        Args:
            options: Each a ``(type, data)`` pair, or a data model or mapping of
                its ``type``, ``data`` and optionally ``length``, by default
                that of the Type, Length and Data fields, which it has to be
                but in a rebuild of a packet a capture cut short; none if
                :data:`None`.
            namespace: enumeration of their types, :data:`None` for numbers

        Returns:
            The options.

        Raises:
            ProtocolError: If ``options`` is no iterable of options, or an
                option has no ``type``, a type or a length that does not fit,
                data that are not :class:`bytes`, or another length.
            UnexpectedKeyword: If a mapping holds a field the option has not.

        Note:
            An option Length its specification does not allow is not checked
            here but by :meth:`_read_options`, so :meth:`from_fields` and a
            call of the class refuse it, while a direct call of :meth:`make`
            or of :meth:`pack`, which reads nothing back, makes it.

        """
        if options is None:
            return []
        if isinstance(options, (str, bytes, bytearray, Mapping)) or not isinstance(options, Iterable):
            raise ProtocolError(f'{self.alias}: invalid options: must be an iterable of options, not {options!r}')
        made = []
        for option in options:
            if isinstance(option, tuple) and len(option) == 2:
                type_, data, length = option[0], option[1], None
            elif isinstance(option, Mapping) and 'type' in option:
                with self._read_fields(option, self._make_options, name=f'[Option {option["type"]}]',
                                       model=Data_Option) as fields:
                    type_, data, length = fields['type'], fields.get('data', b''), fields.get('length')
            else:
                raise ProtocolError(f'{self.alias}: invalid option: must be a (type, data) pair or a '
                                    f'mapping of its type and data, not {option!r}')
            if not isinstance(data, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: invalid option data: {data!r}')
            code = (self._make_uint(type_, bits=8, name='option type') if namespace is None
                    else int(self._make_index(type_, namespace, bits=8, name='option type')))
            length = self._make_uint(2 + len(data) if length is None else length, bits=8, name='option length')
            # NOTE: Another length would read back with the data cut or run into the next option;
            # a rebuild of a cut packet carries the one its zero-filled last option read.
            if length != 2 + len(data) and self.__short_read__ is None:
                raise ProtocolError(f'{self.alias}: option length {length} is not the {2 + len(data)} '
                                    'octet(s) of its fields')
            made.append(Schema_Option(type=code, length=length, data=bytes(data)))
        return made

    def _check_control_length(self, length: 'Optional[int]', size: 'int') -> 'int':
        """Check a control packet's Length against the octets of its fields.

        Args:
            length: Length given, :data:`None` for that of the fields.
            size: Octets of the fields past the fixed ones.

        Returns:
            The Length.

        Raises:
            ProtocolError: If it does not fit, or is not ``4 + size``: a
                shorter one would read back with fields split off, and a longer
                one with octets past them read in. A rebuild of a packet a
                capture cut short takes the Length it read, which the cut-back
                octets read back with. One below the fixed fields with nothing
                past them is :meth:`read`'s to refuse (:issue:`3235`).

        """
        length = self._make_uint(4 + size if length is None else length, bits=16, name='control packet length')
        if max(length, 4) != 4 + size and self.__short_read__ is None:
            raise ProtocolError(f'{self.alias}: control packet length {length} is not the {4 + size} '
                                'octet(s) of its fields')
        return length
