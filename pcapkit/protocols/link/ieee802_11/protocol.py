# -*- coding: utf-8 -*-
"""IEEE 802.11 - Wireless LAN MAC Header
===========================================

.. module:: pcapkit.protocols.link.ieee802_11.protocol

:mod:`pcapkit.protocols.link.ieee802_11.protocol` contains
:class:`~pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11` only, which implements
the extractor for the IEEE 802.11 MAC header [*]_ of a protocol version 0
frame, as a ``LINKTYPE_IEEE802_11`` capture carries it or
:class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap` hands it on. Its fields, in
the order they appear, numeric ones little-endian:

.. table::

   ======================= ======= ============================================
   Name                    Octets  Present
   ======================= ======= ============================================
   ``frame_control``       2       always (§9.2.4.1)
   ``duration_id``         2       always (§9.2.4.2)
   ``addr1``               6       always (§9.2.4.3)
   ``addr2``               6       Management, Data, and Control frames that
                                   carry a TA (§9.2.4.3, §9.3.1)
   ``addr3``               6       Management and Data frames (§9.2.4.3)
   ``seq_ctrl``            2       Management and Data frames (§9.2.4.4)
   ``addr4``               6       Data frames with To DS and From DS set
                                   (§9.2.4.3)
   ``qos_control``         2       QoS Data subtypes (§9.2.4.5)
   ``ht_control``          4       QoS Data subtypes and Management frames
                                   with +HTC/Order set (§9.2.4.6)
   ======================= ======= ============================================

:func:`~pcapkit.protocols.link.ieee802_11.schema.layout` gives the rule per
frame type. A Control frame of a subtype whose layout this class does not
model, and an Extension frame, are read as the minimal frame format of
§9.2.3: the first three fields only. A Control Frame Extension frame and an
S1G Beacon lay out B8-B15 of Frame Control differently; see
:class:`~pcapkit.protocols.link.ieee802_11.data.FrameControl`.

The frame body (§9.2.4.7) follows the header. That of a data frame of a
subtype carrying one, unprotected and holding an MSDU rather than an A-MSDU,
is an IEEE 802.2 :class:`~pcapkit.protocols.link.llc.protocol.LLC` PDU. That of
an unprotected Management frame is decoded in this layer, as ``body``, where
its subtype has a decoder (§9.3.3); what follows the body, and any other
body, is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. A mesh
STA's Mesh Control field ahead of the MSDU is not read: bit 8 of QoS Control
announces it only in a mesh BSS, which the header does not tell.

The FCS (§9.2.4.8) is read as ``fcs``, out of the body, from the last four
octets, where the :class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap`
header carrying the frame sets the FCS bit of its Flags field and four octets
were on the wire after the header, as Wireshark's ``packet-ieee80211.c`` reads
it. Where the frame's lengths, as
:data:`~pcapkit.utilities.contextvars.frame_length` gives them, say the capture
cut it short, none is read, and the octets of it the capture holds are kept as
``trailer``, neither body nor next layer, as Wireshark trims them; a frame
parsed without those lengths, as on its own, is taken as captured whole.
Whether a ``LINKTYPE_IEEE802_11`` frame ends with one is not told, so its FCS
stays at the end of the body. The pad octets
that radiotap's data-pad flag says follow the header stay at the start of the
body, as radiotap does not pass that flag on. An S1G AP's Association and
Reassociation Responses carry no AID, which the header does not tell, so they
are read as any other's.

A frame of any protocol version but 0 is refused: version 1 is the PV1 frame
format of §9.8, whose Frame Control field is laid out differently, and
versions 2 and 3 are reserved.

.. [*] :ieee:`802.11-2020`, clause 9, *Frame formats*. The clause numbers
   above are its own, checked against Wireshark's ``packet-ieee80211.c`` where
   it cites one: §9.2.4.1.10, §9.2.4.6, §9.2.4.7 and §9.8.

.. versionadded:: 1.6.0

"""
import collections
import collections.abc
from typing import TYPE_CHECKING, cast

from pcapkit.const.ieee802_11.control_subtype import ControlSubtype as Enum_ControlSubtype
from pcapkit.const.ieee802_11.data_subtype import DataSubtype as Enum_DataSubtype
from pcapkit.const.ieee802_11.element_id import ElementID as Enum_ElementID
from pcapkit.const.ieee802_11.element_id_extension import \
    ElementIDExtension as Enum_ElementIDExtension
from pcapkit.const.ieee802_11.extension_subtype import ExtensionSubtype as Enum_ExtensionSubtype
from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype as Enum_ManagementSubtype
from pcapkit.const.ieee802_11.type import Type as Enum_Type
from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.io import _read_stream
from pcapkit.corekit.schema.option_length import check_length
from pcapkit.protocols.link.ieee802_11.const import (AUTHENTICATION_WITH_ELEMENTS, DATA_WITH_BODY,
                                                     SUBTYPE)
from pcapkit.protocols.link.ieee802_11.data import ATIM as Data_ATIM
from pcapkit.protocols.link.ieee802_11.data import IEEE802_11 as Data_IEEE802_11
from pcapkit.protocols.link.ieee802_11.data import RSN as Data_RSN
from pcapkit.protocols.link.ieee802_11.data import SSID as Data_SSID
from pcapkit.protocols.link.ieee802_11.data import TIM as Data_TIM
from pcapkit.protocols.link.ieee802_11.data import AssociationRequest as Data_AssociationRequest
from pcapkit.protocols.link.ieee802_11.data import AssociationResponse as Data_AssociationResponse
from pcapkit.protocols.link.ieee802_11.data import Authentication as Data_Authentication
from pcapkit.protocols.link.ieee802_11.data import Beacon as Data_Beacon
from pcapkit.protocols.link.ieee802_11.data import Country as Data_Country
from pcapkit.protocols.link.ieee802_11.data import CountryTriplet as Data_CountryTriplet
from pcapkit.protocols.link.ieee802_11.data import Disassociation as Data_Disassociation
from pcapkit.protocols.link.ieee802_11.data import DSSSParameterSet as Data_DSSSParameterSet
from pcapkit.protocols.link.ieee802_11.data import Element as Data_Element
from pcapkit.protocols.link.ieee802_11.data import ElementData as Data_ElementData
from pcapkit.protocols.link.ieee802_11.data import FrameControl as Data_FrameControl
from pcapkit.protocols.link.ieee802_11.data import HECapabilities as Data_HECapabilities
from pcapkit.protocols.link.ieee802_11.data import HEOperation as Data_HEOperation
from pcapkit.protocols.link.ieee802_11.data import HTCapabilities as Data_HTCapabilities
from pcapkit.protocols.link.ieee802_11.data import HTControl as Data_HTControl
from pcapkit.protocols.link.ieee802_11.data import HTOperation as Data_HTOperation
from pcapkit.protocols.link.ieee802_11.data import ManagementBody as Data_ManagementBody
from pcapkit.protocols.link.ieee802_11.data import OperatingTriplet as Data_OperatingTriplet
from pcapkit.protocols.link.ieee802_11.data import ProbeRequest as Data_ProbeRequest
from pcapkit.protocols.link.ieee802_11.data import QoSControl as Data_QoSControl
from pcapkit.protocols.link.ieee802_11.data import Rate as Data_Rate
from pcapkit.protocols.link.ieee802_11.data import ReassociationRequest as Data_ReassociationRequest
from pcapkit.protocols.link.ieee802_11.data import SequenceControl as Data_SequenceControl
from pcapkit.protocols.link.ieee802_11.data import SubbandTriplet as Data_SubbandTriplet
from pcapkit.protocols.link.ieee802_11.data import Suite as Data_Suite
from pcapkit.protocols.link.ieee802_11.data import SupportedRates as Data_SupportedRates
from pcapkit.protocols.link.ieee802_11.data import VendorSpecific as Data_VendorSpecific
from pcapkit.protocols.link.ieee802_11.data import VHTCapabilities as Data_VHTCapabilities
from pcapkit.protocols.link.ieee802_11.data import VHTOperation as Data_VHTOperation
from pcapkit.protocols.link.ieee802_11.schema import IEEE802_11 as Schema_IEEE802_11
from pcapkit.protocols.link.ieee802_11.schema import Layout, layout
from pcapkit.protocols.link.link import Link
from pcapkit.protocols.protocol import _replayed_cut
from pcapkit.utilities.contextvars import frame_length
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Iterable, Mapping, Optional, Tuple, Union

    from typing_extensions import Literal

    from pcapkit.corekit.schema.option_length import LengthRule
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    Subtype = Union[Enum_ManagementSubtype, Enum_ControlSubtype, Enum_DataSubtype, Enum_ExtensionSubtype]

    #: Parser of a Management frame body, given its subtype and octets,
    #: returning the body and the octets it holds.
    ManagementParser = Callable[[Enum_ManagementSubtype, bytes], Tuple[Optional[Data_ManagementBody], int]]
    #: Constructor of a Management frame body, given its subtype and fields.
    ManagementConstructor = Callable[[Enum_ManagementSubtype, Mapping[str, Any]], bytes]
    #: Parser of an element's data, given its Element ID and octets.
    ElementParser = Callable[[Enum_ElementID, bytes], Union[Data_ElementData, bytes]]
    #: Constructor of an element's data, given its Element ID and fields.
    ElementConstructor = Callable[[Enum_ElementID, Mapping[str, Any]], bytes]
    #: Parser of an extended element's data, given its Element ID Extension and
    #: the octets after it.
    ExtensionParser = Callable[[Enum_ElementIDExtension, bytes], Union[Data_ElementData, bytes]]
    #: Constructor of an extended element's data, given its Element ID
    #: Extension and fields.
    ExtensionConstructor = Callable[[Enum_ElementIDExtension, Mapping[str, Any]], bytes]

__all__ = ['IEEE802_11']


def _header_length(fields: 'Layout') -> 'int':
    """Octets of a MAC header that carries ``fields`` after Address 1."""
    return (10 + 6 * fields.addr2 + 6 * fields.addr3 + 2 * fields.seq_ctrl
            + 6 * fields.addr4 + 2 * fields.qos_control + 4 * fields.ht_control)


def _fcs_tail(frame: 'bytes', announced: 'bool', replayed: 'Optional[tuple[str, int]]' = None) -> 'tuple[bool, int]':
    """Whether ``frame`` ends with the FCS radiotap announced, and the octets of a cut one it holds.

    As Wireshark's ``packet-ieee80211.c`` reads it: none where fewer than four
    octets were on the wire after the header; none where the capture cut the
    frame short, as :data:`~pcapkit.utilities.contextvars.frame_length` tells,
    the octets of it captured held apart; the last four octets otherwise.
    Without those lengths, as for a frame parsed on its own, what was captured
    is the whole frame, unless a rebuild of the frame ``replayed`` the cut its
    parse recorded, on the trailer those octets were (:issue:`4101`).

    """
    if not announced or len(frame) < 2:
        return False, 0
    lengths = frame_length.get()
    if lengths is None and replayed is not None:
        return False, replayed[1] if replayed[0] == 'trailer' else 0
    cut = 0 if lengths is None else max(lengths[1] - lengths[0], 0)
    wire = len(frame) + cut - _header_length(layout(int.from_bytes(frame[:2], 'little')))
    if wire < 4:
        return False, 0
    if cut:
        return False, max(0, 4 - cut)
    return True, 0


def _ppe_thresholds_length(octet: 'int') -> 'int':
    """Octets of the PPE Thresholds field of an HE Capabilities element that opens with ``octet``.

    NSTS (B0-B2) and RU Index Bitmask (B3-B6) take 7 bits, then a PPET16 and a
    PPET8 of 3 bits each per NSS and per RU the bitmask sets, padded to the
    octet (:ieee:`802.11ax-2021` §9.4.2.248.5).

    """
    bits = 7 + bin((octet >> 3) & 0b1111).count('1') * ((octet & 0b111) + 1) * 6
    return (bits + 7) // 8


class IEEE802_11(Link[Data_IEEE802_11, Schema_IEEE802_11],
                 schema=Schema_IEEE802_11, data=Data_IEEE802_11):
    """This class implements the IEEE 802.11 MAC header.

    The frame body of a data frame carrying an MSDU is dissected as
    :class:`~pcapkit.protocols.link.llc.protocol.LLC`. That of an unprotected
    Management frame is decoded as ``body`` where :attr:`__management__` names
    a decoder for its subtype and the body holds its fixed fields: those
    fields, then the elements that follow, read while one fits. An element is
    decoded where :attr:`__element__` names a decoder for its Element ID, or
    :attr:`__extension__` one for its Element ID Extension under Element ID
    255, and its Length is one its specification allows, and keeps its octets
    otherwise. What follows, and any other body, is kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`; see the module docstring.

    .. list-table::
       :header-rows: 1

       * - Subtype or Element
         - Data Model
       * - Association Request
         - :class:`~pcapkit.protocols.link.ieee802_11.data.AssociationRequest`
       * - Association Response, Reassociation Response
         - :class:`~pcapkit.protocols.link.ieee802_11.data.AssociationResponse`
       * - Reassociation Request
         - :class:`~pcapkit.protocols.link.ieee802_11.data.ReassociationRequest`
       * - Probe Request
         - :class:`~pcapkit.protocols.link.ieee802_11.data.ProbeRequest`
       * - Beacon, Probe Response
         - :class:`~pcapkit.protocols.link.ieee802_11.data.Beacon`
       * - ATIM
         - :class:`~pcapkit.protocols.link.ieee802_11.data.ATIM`
       * - Disassociation, Deauthentication
         - :class:`~pcapkit.protocols.link.ieee802_11.data.Disassociation`
       * - Authentication
         - :class:`~pcapkit.protocols.link.ieee802_11.data.Authentication`
       * - SSID
         - :class:`~pcapkit.protocols.link.ieee802_11.data.SSID`
       * - Supported Rates, Extended Supported Rates
         - :class:`~pcapkit.protocols.link.ieee802_11.data.SupportedRates`
       * - DSSS Parameter Set
         - :class:`~pcapkit.protocols.link.ieee802_11.data.DSSSParameterSet`
       * - TIM
         - :class:`~pcapkit.protocols.link.ieee802_11.data.TIM`
       * - Country
         - :class:`~pcapkit.protocols.link.ieee802_11.data.Country`
       * - HT Capabilities
         - :class:`~pcapkit.protocols.link.ieee802_11.data.HTCapabilities`
       * - RSNE
         - :class:`~pcapkit.protocols.link.ieee802_11.data.RSN`
       * - HT Operation
         - :class:`~pcapkit.protocols.link.ieee802_11.data.HTOperation`
       * - VHT Capabilities
         - :class:`~pcapkit.protocols.link.ieee802_11.data.VHTCapabilities`
       * - VHT Operation
         - :class:`~pcapkit.protocols.link.ieee802_11.data.VHTOperation`
       * - Vendor Specific
         - :class:`~pcapkit.protocols.link.ieee802_11.data.VendorSpecific`
       * - HE Capabilities
         - :class:`~pcapkit.protocols.link.ieee802_11.data.HECapabilities`
       * - HE Operation
         - :class:`~pcapkit.protocols.link.ieee802_11.data.HEOperation`

    .. versionchanged:: 1.9.0

       The frame body of a data frame carrying an MSDU is dissected as LLC,
       where it was kept raw (:issue:`2936`).

    .. versionchanged:: 1.12.0

       The frame body of a Management frame is decoded, with the elements it
       carries, where it was kept raw, and the FCS a radiotap header announces
       is read as ``fcs`` (:issue:`2975`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Management frame subtype to method mapping, see :meth:`read`. A
    #: :obj:`str` value names the methods ``_read_mgmt_${name}`` and
    #: ``_make_mgmt_${name}``, falling back to :meth:`_read_mgmt_unknown` and
    #: :meth:`_make_mgmt_unknown`; any other value is a ``(parser,
    #: constructor)`` pair of callables, the parser returning the body and the
    #: octets it holds.
    __management__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_ManagementSubtype.Association_Request: 'association_request',        # §9.3.3.5
            Enum_ManagementSubtype.Association_Response: 'association_response',      # §9.3.3.6
            Enum_ManagementSubtype.Reassociation_Request: 'reassociation_request',    # §9.3.3.7
            Enum_ManagementSubtype.Reassociation_Response: 'association_response',    # §9.3.3.8
            Enum_ManagementSubtype.Probe_Request: 'probe_request',                    # §9.3.3.9
            Enum_ManagementSubtype.Probe_Response: 'beacon',                          # §9.3.3.10
            Enum_ManagementSubtype.Beacon: 'beacon',                                  # §9.3.3.2
            Enum_ManagementSubtype.ATIM: 'atim',                                      # §9.3.3.3
            Enum_ManagementSubtype.Disassociation: 'disassociation',                  # §9.3.3.4
            Enum_ManagementSubtype.Authentication: 'authentication',                  # §9.3.3.11
            Enum_ManagementSubtype.Deauthentication: 'disassociation',                # §9.3.3.12
        },
    )  # type: DefaultDict[Enum_ManagementSubtype | int, str | tuple[ManagementParser, ManagementConstructor]]

    #: Element ID to method mapping, see :meth:`read`. A :obj:`str` value names
    #: the methods ``_read_elem_${name}`` and ``_make_elem_${name}``, falling
    #: back to :meth:`_read_elem_unknown` and :meth:`_make_elem_unknown`; any
    #: other value is a ``(parser, constructor)`` pair of callables. Element ID
    #: 255 announces an Element ID Extension, which :attr:`__extension__` maps,
    #: so an entry for it is stored and not reached.
    __element__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_ElementID.SSID: 'ssid',                                              # §9.4.2.2
            Enum_ElementID.Supported_Rates: 'rates',                                  # §9.4.2.3
            Enum_ElementID.DS_Parameter_Set: 'ds_parameter_set',                      # §9.4.2.4
            Enum_ElementID.TIM: 'tim',                                                # §9.4.2.5
            Enum_ElementID.Country: 'country',                                        # §9.4.2.8
            Enum_ElementID.HT_Capabilities: 'ht_capabilities',                        # §9.4.2.56
            Enum_ElementID.Robust_Security_Network: 'rsn',                            # §9.4.2.24
            Enum_ElementID.Extended_supported_rates: 'rates',                         # §9.4.2.13
            Enum_ElementID.HT_Operation: 'ht_operation',                              # §9.4.2.57
            Enum_ElementID.VHT_Capabilities: 'vht_capabilities',                      # §9.4.2.157
            Enum_ElementID.VHT_Operation: 'vht_operation',                            # §9.4.2.158
            Enum_ElementID.Vendor_specific: 'vendor_specific',                        # §9.4.2.25
        },
    )  # type: DefaultDict[Enum_ElementID | int, str | tuple[ElementParser, ElementConstructor]]

    #: Element ID Extension to method mapping, see :meth:`read`. A :obj:`str`
    #: value names the methods ``_read_ext_${name}`` and ``_make_ext_${name}``,
    #: falling back to :meth:`_read_ext_unknown` and :meth:`_make_ext_unknown`;
    #: any other value is a ``(parser, constructor)`` pair of callables.
    __extension__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_ElementIDExtension.HE_Capabilities: 'he_capabilities',               # 802.11ax §9.4.2.248
            Enum_ElementIDExtension.HE_Operation: 'he_operation',                     # 802.11ax §9.4.2.249
        },
    )  # type: DefaultDict[Enum_ElementIDExtension | int, str | tuple[ExtensionParser, ExtensionConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["IEEE 802.11 Wireless LAN"]':
        """Name of current protocol."""
        return 'IEEE 802.11 Wireless LAN'

    @property
    def alias(self) -> 'Literal["802.11"]':
        """Acronym of corresponding protocol."""
        return '802.11'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, from the fields its Frame Control
        declares, and the Management frame body :meth:`read` decodes."""
        info = self._info
        return _header_length(Layout(
            addr2=info.addr2 is not None,
            addr3=info.addr3 is not None,
            seq_ctrl=info.seq_ctrl is not None,
            addr4=info.addr4 is not None,
            qos_control=info.qos_control is not None,
            ht_control=info.ht_control is not None,
        )) + self._body_length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["IEEE802_11"]]':
        """Index ID of the protocol."""
        return ('IEEE802_11',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_IEEE802_11':  # pylint: disable=unused-argument
        """Read IEEE 802.11 MAC header.

        Structure of the MAC header with every field present
        (:ieee:`802.11-2020` §9.2.3, *General frame format*), in octets:

        .. code-block:: text

           +-------+--------+------+------+------+------+------+-----+-----+------+-----+
           | Frame | Dura-  | Addr | Addr | Addr | Seq  | Addr | QoS | HT  | Body | FCS |
           | Ctrl  | tion/ID|  1   |  2   |  3   | Ctrl |  4   | Ctl | Ctl |      |     |
           +-------+--------+------+------+------+------+------+-----+-----+------+-----+
               2       2       6      6      6      2      6      2     4    var.    4

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the protocol version is not ``0``.

        """
        #: int: Octets of the frame body this layer decodes, which
        #: :meth:`_get_payload` skips.
        self._body_length = 0  # pylint: disable=attribute-defined-outside-init
        if length is None:
            length = len(self)
        schema = self.__header__

        frame_control = schema.frame_control
        if frame_control & 0b11:
            raise ProtocolError(f'{self.alias}: unsupported protocol version: {frame_control & 0b11}')

        ieee802_11 = Data_IEEE802_11(
            frame_control=self._read_frame_control(frame_control),
            duration_id=schema.duration_id,
            addr1=self._read_mac_addr(schema.addr1),
            addr2=None if schema.addr2 is None else self._read_mac_addr(schema.addr2),
            addr3=None if schema.addr3 is None else self._read_mac_addr(schema.addr3),
            seq_ctrl=None if schema.seq_ctrl is None else self._read_seq_ctrl(schema.seq_ctrl),
            addr4=None if schema.addr4 is None else self._read_mac_addr(schema.addr4),
            qos_control=None if schema.qos_control is None else self._read_qos_control(schema.qos_control),
            ht_control=None if schema.ht_control is None else self._read_ht_control(schema.ht_control),
        )
        hdr_len = _header_length(layout(frame_control))
        tail = (0 if schema.fcs is None else 4) + len(schema.trailer)

        # NOTE: A protected body is ciphertext, and a capture cut inside the header has none.
        control = ieee802_11.frame_control
        if control.type == Enum_Type.Management and not control.protected and length >= hdr_len:
            body, self._body_length = self._read_ieee802_11_body(  # pylint: disable=attribute-defined-outside-init
                cast('Enum_ManagementSubtype', control.subtype), schema.get_payload()[:length - hdr_len - tail])
            if body is not None:
                ieee802_11.__update__(body=body)
        if schema.fcs is not None:
            ieee802_11.__update__(fcs=schema.fcs)
        if schema.trailer:
            ieee802_11.__update__(trailer=schema.trailer)

        # NOTE: Only an MSDU is an LLC PDU; a protected body is ciphertext, and an
        # A-MSDU a run of subframes.
        msdu = (control.type == Enum_Type.Data and control.subtype in DATA_WITH_BODY
                and not control.protected
                and not (ieee802_11.qos_control is not None and ieee802_11.qos_control.amsdu_present))
        return self._decode_next_layer(ieee802_11, Enum_Type.Data if msdu else -1,
                                       max(0, length - hdr_len - self._body_length - tail))

    def make(self, *,
             type: 'Enum_Type | int' = Enum_Type.Data,  # pylint: disable=redefined-builtin
             subtype: 'Subtype | int' = 0,
             version: 'Literal[0]' = 0,
             to_ds: 'Optional[bool]' = None,
             from_ds: 'Optional[bool]' = None,
             more_fragments: 'Optional[bool]' = None,
             retry: 'Optional[bool]' = None,
             control_frame_extension: 'Optional[int]' = None,
             power_management: 'Optional[bool]' = None,
             more_data: 'Optional[bool]' = None,
             protected: 'Optional[bool]' = None,
             order: 'Optional[bool]' = None,
             s1g_beacon_flags: 'Optional[int]' = None,
             duration_id: 'int' = 0,
             addr1: 'str | bytes | bytearray' = '00:00:00:00:00:00',
             addr2: 'Optional[str | bytes | bytearray]' = None,
             addr3: 'Optional[str | bytes | bytearray]' = None,
             seq_ctrl: 'Optional[Data_SequenceControl | Mapping[str, int]]' = None,
             addr4: 'Optional[str | bytes | bytearray]' = None,
             qos_control: 'Optional[Data_QoSControl | Mapping[str, Any]]' = None,
             ht_control: 'Optional[int]' = None,
             body: 'Optional[Data_ManagementBody | Mapping[str, Any]]' = None,
             fcs: 'Optional[int]' = None,
             trailer: 'bytes' = b'',
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_IEEE802_11':
        """Make (construct) packet data.

        The Frame Control subfields decide which fields the header carries,
        as :func:`~pcapkit.protocols.link.ieee802_11.schema.layout` reads them.
        A field the header carries and the caller leaves out is written as
        zeros; a field the header does not carry must be left out.

        Args:
            type: Type.
            subtype: Subtype, a member or code of the registry ``type``
                selects.
            version: Protocol Version; only ``0`` is built.
            to_ds: To DS.
            from_ds: From DS.
            more_fragments: More Fragments.
            retry: Retry.
            control_frame_extension: Control Frame Extension, which takes the
                four bits above in a Control Frame Extension frame and is
                refused in any other.
            power_management: Power Management.
            more_data: More Data.
            protected: Protected Frame.
            order: +HTC/Order.
            s1g_beacon_flags: B8-B15 of an S1G Beacon, which take the place of
                every flag above there and are refused in any other frame.
            duration_id: Duration/ID.
            addr1: Address 1.
            addr2: Address 2.
            addr3: Address 3.
            seq_ctrl: Sequence Control, a mapping of ``fragment_number`` and
                ``sequence_number``.
            addr4: Address 4.
            qos_control: QoS Control, a mapping of the keys
                :class:`~pcapkit.protocols.link.ieee802_11.data.QoSControl`
                has.
            ht_control: HT Control, the whole field as an integer.
            body: Frame body of an unprotected Management frame, a mapping of
                the keys of the data model its subtype decodes to, as
                :attr:`__management__` names the builder; its elements are
                mappings of ``id``, ``extension`` under Element ID 255,
                ``length``, computed when left out, and ``data``, its octets
                or a mapping of the keys of the data model the element decodes
                to. It is written ahead of ``payload``.
            fcs: FCS, as a little-endian integer, written after ``payload``;
                the frame ends with ``payload`` when it is left out.
            trailer: Octets of the FCS a capture cut short inside it holds,
                fewer than four, written after ``payload`` in place of
                ``fcs``.
            payload: Payload data: the frame body, or what follows ``body``.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If a value does not fit its field, if ``type`` or
                ``subtype`` is a name or a member or code its field cannot
                carry, if ``version`` is not ``0``, if a field is given that
                the header does not carry, if ``body`` is given for a frame
                other than an unprotected Management frame, or is one its
                builder refuses, or if ``trailer`` is not bytes, holds four
                octets or more, or is given with ``fcs``.

        """
        type_ = self._make_index(type, Enum_Type, bits=2, name='type')
        subtype_ = self._make_index(subtype, SUBTYPE[type_], bits=4, name='subtype')

        frame_control = self._make_frame_control(
            version=version, type=type_, subtype=subtype_,
            to_ds=to_ds, from_ds=from_ds, more_fragments=more_fragments, retry=retry,
            control_frame_extension=control_frame_extension,
            power_management=power_management, more_data=more_data,
            protected=protected, order=order, s1g_beacon_flags=s1g_beacon_flags,
        )
        fields = layout(frame_control)
        for name, given, carried in (('addr2', addr2, fields.addr2), ('addr3', addr3, fields.addr3),
                                     ('seq_ctrl', seq_ctrl, fields.seq_ctrl),
                                     ('addr4', addr4, fields.addr4),
                                     ('qos_control', qos_control, fields.qos_control),
                                     ('ht_control', ht_control, fields.ht_control)):
            if given is not None and not carried:
                raise ProtocolError(f'{self.alias}: {name} given, but this frame carries none')

        if body is not None:
            if type_ != Enum_Type.Management or protected:
                raise ProtocolError(f'{self.alias}: body given, but this frame is no unprotected Management frame')
            payload = self._make_ieee802_11_body(cast('Enum_ManagementSubtype', subtype_), body) + bytes(payload)

        # NOTE: A trailer is what a capture kept of an FCS it cut, so it is never a whole one.
        if not isinstance(trailer, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid trailer: {trailer!r}, must be bytes')
        if len(trailer) >= 4:
            raise ProtocolError(f'{self.alias}: trailer {bytes(trailer)!r} holds a whole FCS; give it as fcs')
        if trailer and fcs is not None:
            raise ProtocolError(f'{self.alias}: trailer and fcs given, but a frame ends with one or the other')

        return Schema_IEEE802_11(
            frame_control=frame_control,
            duration_id=self._make_uint(duration_id, bits=16, name='duration_id'),
            addr1=self._make_mac_addr(addr1),
            addr2=self._make_mac_addr(addr2) if fields.addr2 else None,
            addr3=self._make_mac_addr(addr3) if fields.addr3 else None,
            seq_ctrl=self._make_seq_ctrl(seq_ctrl) if fields.seq_ctrl else None,
            addr4=self._make_mac_addr(addr4) if fields.addr4 else None,
            qos_control=self._make_qos_control(qos_control) if fields.qos_control else None,
            ht_control=self._make_ht_control(ht_control) if fields.ht_control else None,
            payload=payload,
            fcs=None if fcs is None else self._make_uint(fcs, bits=32, name='fcs'),
            trailer=bytes(trailer),
        )

    @classmethod
    def register_management(cls, code: 'Enum_ManagementSubtype',
                            meth: 'str | tuple[ManagementParser, ManagementConstructor]') -> 'None':
        """Register a Management frame body parser.

        Args:
            code: Management frame subtype.
            meth: Name of the ``_read_mgmt_${name}`` and ``_make_mgmt_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__management__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        .. versionadded:: 1.12.0

        """
        incumbent = cls.__management__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'{code} already registered, overwriting', RegistryWarning)
        cls.__management__[code] = meth

    @classmethod
    def register_element(cls, code: 'Enum_ElementID',
                         meth: 'str | tuple[ElementParser, ElementConstructor]') -> 'None':
        """Register an element parser.

        Args:
            code: Element ID.
            meth: Name of the ``_read_elem_${name}`` and ``_make_elem_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__element__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        .. versionadded:: 1.12.0

        """
        incumbent = cls.__element__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'{code} already registered, overwriting', RegistryWarning)
        cls.__element__[code] = meth

    @classmethod
    def register_extension(cls, code: 'Enum_ElementIDExtension',
                           meth: 'str | tuple[ExtensionParser, ExtensionConstructor]') -> 'None':
        """Register an extended element parser.

        Args:
            code: Element ID Extension.
            meth: Name of the ``_read_ext_${name}`` and ``_make_ext_${name}``
                methods, or a ``(parser, constructor)`` pair of callables; see
                :attr:`__extension__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op.

        .. versionadded:: 1.12.0

        """
        incumbent = cls.__extension__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'{code} already registered, overwriting', RegistryWarning)
        cls.__extension__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_LinkType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `tcpdump`_ link-layer
            header types, which
            :attr:`Radiotap.__proto__ <pcapkit.protocols.link.radiotap.protocol.Radiotap.__proto__>`
            is keyed by too.

        .. _tcpdump: https://www.tcpdump.org/linktypes.html

        """
        return Enum_LinkType.IEEE802_11  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[36]':
        """Return an estimated length for the object.

        The longest form -- every optional field present, 36 octets -- per
        the reason ``L2TPv2.__length_hint__`` gives for a variable-length
        header.

        """
        return 36

    def __post_init__(self, file: 'Optional[Any]' = None, length: 'Optional[int]' = None,
                      **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            fcs (bool): Parsing, whether the frame ends with its FCS, as the
                :class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap`
                header carrying it hands on; read only where four octets
                were on the wire after the header and the capture holds the
                whole frame, as Wireshark's ``packet-ieee80211.c`` reads it.
                Where the capture cut the frame inside its FCS, the octets of
                it captured are read as ``trailer``.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            :meth:`self.make <pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11.make>`
            for the construction arguments.

        .. versionadded:: 1.12.0

        .. versionchanged:: 1.13.0

           A stream given a ``length`` past what one read can take parses as its
           octets do, rather than raising :exc:`OverflowError` or
           :exc:`MemoryError` (:issue:`4092`).

        """
        if file is not None:
            data = file if isinstance(file, bytes) else _read_stream(file, length)
            fcs, trailer = _fcs_tail(data if length is None else data[:length], bool(kwargs.pop('fcs', False)),
                                     _replayed_cut(type(self)))
            file = data
        else:
            # NOTE: A rebuild of a cut frame parses its octets again, as its capture was (#2761);
            # make() refuses a trailer that is not bytes.
            given = kwargs.get('trailer')
            fcs, trailer = kwargs.get('fcs') is not None, len(given) if isinstance(given, (bytes, bytearray)) else 0
        kwargs['__packet__'] = {**kwargs.get('__packet__', {}), '__fcs__': fcs, '__trailer__': trailer}
        super().__post_init__(file, length, **kwargs)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_IEEE802_11') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        frame_control = data.frame_control
        return {
            'type': frame_control.type,
            'subtype': frame_control.subtype,
            'version': frame_control.version,
            'to_ds': frame_control.to_ds,
            'from_ds': frame_control.from_ds,
            'more_fragments': frame_control.more_fragments,
            'retry': frame_control.retry,
            'control_frame_extension': frame_control.control_frame_extension,
            'power_management': frame_control.power_management,
            'more_data': frame_control.more_data,
            'protected': frame_control.protected,
            'order': frame_control.order,
            's1g_beacon_flags': frame_control.s1g_beacon_flags,
            'duration_id': data.duration_id,
            'addr1': data.addr1,
            'addr2': data.addr2,
            'addr3': data.addr3,
            'seq_ctrl': data.seq_ctrl,
            'addr4': data.addr4,
            'qos_control': data.qos_control,
            'ht_control': None if data.ht_control is None else data.ht_control['value'],
            'body': data.get('body'),
            'fcs': data.get('fcs'),
            'trailer': data.get('trailer', b''),
            'payload': cls._make_payload(data),
        }

    def _read_frame_control(self, value: 'int') -> 'Data_FrameControl':
        """Read the Frame Control field (:ieee:`802.11-2020` §9.2.4.1).

        In a Control Frame Extension frame, B8-B11 are the Control Frame
        Extension subfield rather than To DS, From DS, More Fragments and
        Retry (§9.2.4.1.1). In an S1G Beacon, B8-B15 are the subfields
        Wireshark's ``packet-ieee80211.c`` reads as ``wlan.fc.s1g.*``, so none
        of the eight flags is read there.

        Args:
            value: Frame Control field, as a little-endian integer.

        Returns:
            Parsed Frame Control field.

        """
        type_ = Enum_Type.get((value >> 2) & 0b11)
        subtype = SUBTYPE[type_].get((value >> 4) & 0b1111)
        extension = type_ == Enum_Type.Control and subtype == Enum_ControlSubtype.Control_Frame_Extension
        s1g_beacon = type_ == Enum_Type.Extension and subtype == Enum_ExtensionSubtype.S1G_Beacon
        low_flags = not (extension or s1g_beacon)

        return Data_FrameControl(
            version=value & 0b11,
            type=type_,
            subtype=subtype,
            to_ds=bool(value >> 8 & 1) if low_flags else None,
            from_ds=bool(value >> 9 & 1) if low_flags else None,
            more_fragments=bool(value >> 10 & 1) if low_flags else None,
            retry=bool(value >> 11 & 1) if low_flags else None,
            control_frame_extension=(value >> 8) & 0b1111 if extension else None,
            power_management=None if s1g_beacon else bool(value >> 12 & 1),
            more_data=None if s1g_beacon else bool(value >> 13 & 1),
            protected=None if s1g_beacon else bool(value >> 14 & 1),
            order=None if s1g_beacon else bool(value >> 15 & 1),
            s1g_beacon_flags=value >> 8 if s1g_beacon else None,
        )

    def _make_frame_control(self, *, version: 'int', type: 'int', subtype: 'int',  # pylint: disable=redefined-builtin
                            to_ds: 'Optional[bool]', from_ds: 'Optional[bool]',
                            more_fragments: 'Optional[bool]', retry: 'Optional[bool]',
                            control_frame_extension: 'Optional[int]',
                            power_management: 'Optional[bool]', more_data: 'Optional[bool]',
                            protected: 'Optional[bool]', order: 'Optional[bool]',
                            s1g_beacon_flags: 'Optional[int]') -> 'int':
        """Make the Frame Control field (:ieee:`802.11-2020` §9.2.4.1).

        Args:
            version: Protocol Version.
            type: Type.
            subtype: Subtype.
            to_ds: To DS.
            from_ds: From DS.
            more_fragments: More Fragments.
            retry: Retry.
            control_frame_extension: Control Frame Extension.
            power_management: Power Management.
            more_data: More Data.
            protected: Protected Frame.
            order: +HTC/Order.
            s1g_beacon_flags: B8-B15 of an S1G Beacon.

        Returns:
            Frame Control field, as a little-endian integer.

        Raises:
            ProtocolError: If ``version`` is not ``0``; if a Control Frame
                Extension frame sets any of ``to_ds``, ``from_ds``,
                ``more_fragments`` and ``retry``, or an S1G Beacon sets any
                flag; if ``control_frame_extension`` or ``s1g_beacon_flags`` is
                given for a frame that does not carry it; or if a subfield does
                not fit.

        """
        if not isinstance(version, int) or isinstance(version, bool) or version:
            raise ProtocolError(f'{self.alias}: unsupported protocol version: {version!r}')

        flags = {'to_ds': to_ds, 'from_ds': from_ds, 'more_fragments': more_fragments, 'retry': retry}
        high_flags = {'power_management': power_management, 'more_data': more_data,
                      'protected': protected, 'order': order}
        if type == Enum_Type.Extension and subtype == Enum_ExtensionSubtype.S1G_Beacon:
            for name, flag in {**flags, **high_flags}.items():
                if flag:
                    raise ProtocolError(f'{self.alias}: {name} set in an S1G Beacon')
            if control_frame_extension is not None:
                raise ProtocolError(f'{self.alias}: control_frame_extension given, but this '
                                    'frame is not a Control Frame Extension frame')
            byte = self._make_uint(s1g_beacon_flags or 0, bits=8, name='s1g_beacon_flags')
            return version | type << 2 | subtype << 4 | byte << 8
        if s1g_beacon_flags is not None:
            raise ProtocolError(f'{self.alias}: s1g_beacon_flags given, but this frame is not '
                                'an S1G Beacon')

        if type == Enum_Type.Control and subtype == Enum_ControlSubtype.Control_Frame_Extension:
            for name, flag in flags.items():
                if flag:
                    raise ProtocolError(f'{self.alias}: {name} set in a Control Frame Extension frame')
            low = self._make_uint(control_frame_extension or 0, bits=4, name='control_frame_extension')
        else:
            if control_frame_extension is not None:
                raise ProtocolError(f'{self.alias}: control_frame_extension given, but this '
                                    'frame is not a Control Frame Extension frame')
            low = 0
            for shift, (name, flag) in enumerate(flags.items()):
                low |= self._make_uint(False if flag is None else flag, bits=1, name=name) << shift

        high = 0
        for shift, (name, flag) in enumerate(high_flags.items()):
            high |= self._make_uint(False if flag is None else flag, bits=1, name=name) << shift

        return version | type << 2 | subtype << 4 | low << 8 | high << 12

    def _read_seq_ctrl(self, value: 'int') -> 'Data_SequenceControl':
        """Read the Sequence Control field (:ieee:`802.11-2020` §9.2.4.4).

        Args:
            value: Sequence Control field, as a little-endian integer.

        Returns:
            Parsed Sequence Control field.

        """
        return Data_SequenceControl(
            fragment_number=value & 0b1111,
            sequence_number=value >> 4,
        )

    def _make_seq_ctrl(self, seq_ctrl: 'Optional[Data_SequenceControl | Mapping[str, int]]') -> 'int':
        """Make the Sequence Control field (:ieee:`802.11-2020` §9.2.4.4).

        Args:
            seq_ctrl: Sequence Control field; :obj:`None` makes zeros.

        Returns:
            Sequence Control field, as a little-endian integer.

        Raises:
            ProtocolError: If a subfield does not fit.

        """
        if seq_ctrl is None:
            return 0
        fragment_number = self._make_uint(seq_ctrl['fragment_number'], bits=4, name='fragment_number')
        sequence_number = self._make_uint(seq_ctrl['sequence_number'], bits=12, name='sequence_number')
        return fragment_number | sequence_number << 4

    def _read_qos_control(self, value: 'int') -> 'Data_QoSControl':
        """Read the QoS Control field (:ieee:`802.11-2020` §9.2.4.5).

        Args:
            value: QoS Control field, as a little-endian integer.

        Returns:
            Parsed QoS Control field.

        """
        return Data_QoSControl(
            tid=value & 0b1111,
            eosp=bool(value >> 4 & 1),
            ack_policy=(value >> 5) & 0b11,
            amsdu_present=bool(value >> 7 & 1),
            bits_8_15=value >> 8,
        )

    def _make_qos_control(self, qos_control: 'Optional[Data_QoSControl | Mapping[str, Any]]') -> 'int':
        """Make the QoS Control field (:ieee:`802.11-2020` §9.2.4.5).

        Args:
            qos_control: QoS Control field; :obj:`None` makes zeros.

        Returns:
            QoS Control field, as a little-endian integer.

        Raises:
            ProtocolError: If a subfield does not fit.

        """
        if qos_control is None:
            return 0
        return (self._make_uint(qos_control['tid'], bits=4, name='tid')
                | self._make_uint(qos_control['eosp'], bits=1, name='eosp') << 4
                | self._make_uint(qos_control['ack_policy'], bits=2, name='ack_policy') << 5
                | self._make_uint(qos_control['amsdu_present'], bits=1, name='amsdu_present') << 7
                | self._make_uint(qos_control['bits_8_15'], bits=8, name='bits_8_15') << 8)

    def _read_ht_control(self, value: 'int') -> 'Data_HTControl':
        """Read the HT Control field (:ieee:`802.11-2020` §9.2.4.6).

        Args:
            value: HT Control field, as a little-endian integer.

        Returns:
            Parsed HT Control field.

        """
        if not value & 0b1:
            variant = 'HT'  # type: Literal['HT', 'VHT', 'HE']
        elif not value & 0b10:
            variant = 'VHT'
        else:
            variant = 'HE'
        return Data_HTControl(variant=variant, value=value)

    def _make_ht_control(self, value: 'Optional[int]') -> 'int':
        """Make the HT Control field (:ieee:`802.11-2020` §9.2.4.6).

        Args:
            value: HT Control field, as an integer; :obj:`None` makes zeros.

        Returns:
            HT Control field, as a little-endian integer.

        Raises:
            ProtocolError: If ``value`` does not fit in 32 bits.

        """
        if value is None:
            return 0
        return self._make_uint(value, bits=32, name='ht_control')

    def _read_ieee802_11_body(self, code: 'Enum_ManagementSubtype',
                              data: 'bytes') -> 'tuple[Optional[Data_ManagementBody], int]':
        """Decode a Management frame body, by the parser :attr:`__management__`
        registers for its subtype.

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body and the octets it holds, or :obj:`None` and ``0`` where the
            subtype has no parser or its parser refuses ``data``.

        """
        meth = self._lookup_registry(self.__management__, code)
        if isinstance(meth, str):
            parser = cast('ManagementParser', getattr(self, f'_read_mgmt_{meth}', self._read_mgmt_unknown))
        else:
            parser = meth[0]
        try:
            with CaughtByCaller(ProtocolError):
                return parser(code, data)
        except ProtocolError:
            return None, 0

    def _make_ieee802_11_body(self, code: 'Enum_ManagementSubtype',
                              body: 'Data_ManagementBody | Mapping[str, Any]') -> 'bytes':
        """Make a Management frame body, by the constructor :attr:`__management__`
        registers for its subtype.

        Args:
            code: Management frame subtype.
            body: The body's fields.

        Returns:
            The body's octets.

        Raises:
            ProtocolError: If ``body`` is no mapping, or its constructor refuses it.
            UnexpectedKeyword: If ``body`` holds a key its builder never reads
                and its data model does not define (:issue:`3572`).

        """
        if not isinstance(body, collections.abc.Mapping):
            raise ProtocolError(f'{self.alias}: [Subtype {code}] invalid body: {body!r}')
        meth = self._lookup_registry(self.__management__, code)
        if isinstance(meth, str):
            maker = cast('ManagementConstructor', getattr(self, f'_make_mgmt_{meth}', self._make_mgmt_unknown))
        else:
            maker = meth[1]
        with self._read_fields(body, maker, name=f'[Subtype {code}]') as fields:
            octets = maker(code, fields)
        return octets

    def _make_mac_addr(self, addr: 'Optional[str | bytes | bytearray]', *, size: 'Optional[int]' = 6,
                       name: 'str' = 'MAC address', alias: 'Optional[str]' = None) -> 'bytes':
        """Make MAC address.

        Args:
            addr: MAC address; :obj:`None` makes all zeros.
            size: Octets in the address, as for :meth:`Protocol._make_mac_addr
                <pcapkit.protocols.protocol.Protocol._make_mac_addr>`.
            name: Name of the address, for the error message.
            alias: Prefix of the error message, :attr:`alias` by default.

        Returns:
            MAC address packed as ``size`` octets, 6 by default.

        Raises:
            ProtocolError: If ``addr`` is not a ``:``- or ``-``-separated *hex*
                encoded MAC address.

        """
        if addr is None:
            return bytes(size or 0)
        return super()._make_mac_addr(addr, size=size, name=name, alias=alias)

    def _read_mgmt_unknown(self, code: 'Enum_ManagementSubtype',  # pylint: disable=unused-argument
                           data: 'bytes') -> 'tuple[None, int]':  # pylint: disable=unused-argument
        """Read a Management frame body with no decoder registered: none.

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            :obj:`None`, holding ``0`` octets, so that ``data`` is kept raw.

        """
        return None, 0

    def _read_mgmt_association_request(self, code: 'Enum_ManagementSubtype',
                                       data: 'bytes') -> 'tuple[Data_AssociationRequest, int]':
        """Read the body of an Association Request frame (:ieee:`802.11-2020` §9.3.3.5).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 4)
        elements, used = self._read_ieee802_11_elements(data[4:])
        return Data_AssociationRequest(
            capability=int.from_bytes(data[0:2], 'little'),
            listen_interval=int.from_bytes(data[2:4], 'little'),
            elements=elements,
        ), 4 + used

    def _read_mgmt_association_response(self, code: 'Enum_ManagementSubtype',
                                        data: 'bytes') -> 'tuple[Data_AssociationResponse, int]':
        """Read the body of an Association Response or Reassociation Response
        frame (:ieee:`802.11-2020` §9.3.3.6 and §9.3.3.8).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 6)
        elements, used = self._read_ieee802_11_elements(data[6:])
        return Data_AssociationResponse(
            capability=int.from_bytes(data[0:2], 'little'),
            status_code=int.from_bytes(data[2:4], 'little'),
            aid=int.from_bytes(data[4:6], 'little'),
            elements=elements,
        ), 6 + used

    def _read_mgmt_reassociation_request(self, code: 'Enum_ManagementSubtype',
                                         data: 'bytes') -> 'tuple[Data_ReassociationRequest, int]':
        """Read the body of a Reassociation Request frame (:ieee:`802.11-2020` §9.3.3.7).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 10)
        elements, used = self._read_ieee802_11_elements(data[10:])
        return Data_ReassociationRequest(
            capability=int.from_bytes(data[0:2], 'little'),
            listen_interval=int.from_bytes(data[2:4], 'little'),
            current_ap=self._read_mac_addr(data[4:10]),
            elements=elements,
        ), 10 + used

    def _read_mgmt_probe_request(self, code: 'Enum_ManagementSubtype',  # pylint: disable=unused-argument
                                 data: 'bytes') -> 'tuple[Data_ProbeRequest, int]':
        """Read the body of a Probe Request frame (:ieee:`802.11-2020` §9.3.3.9).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        """
        elements, used = self._read_ieee802_11_elements(data)
        return Data_ProbeRequest(elements=elements), used

    def _read_mgmt_beacon(self, code: 'Enum_ManagementSubtype',
                          data: 'bytes') -> 'tuple[Data_Beacon, int]':
        """Read the body of a Beacon or Probe Response frame (:ieee:`802.11-2020`
        §9.3.3.2 and §9.3.3.10).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 12)
        elements, used = self._read_ieee802_11_elements(data[12:])
        return Data_Beacon(
            timestamp=int.from_bytes(data[0:8], 'little'),
            beacon_interval=int.from_bytes(data[8:10], 'little'),
            capability=int.from_bytes(data[10:12], 'little'),
            elements=elements,
        ), 12 + used

    def _read_mgmt_atim(self, code: 'Enum_ManagementSubtype',  # pylint: disable=unused-argument
                        data: 'bytes') -> 'tuple[Data_ATIM, int]':  # pylint: disable=unused-argument
        """Read the body of an ATIM frame, which is null (:ieee:`802.11-2020` §9.3.3.3).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header, none of them the body.

        Returns:
            The body, holding ``0`` octets.

        """
        return Data_ATIM(), 0

    def _read_mgmt_disassociation(self, code: 'Enum_ManagementSubtype',
                                  data: 'bytes') -> 'tuple[Data_Disassociation, int]':
        """Read the body of a Disassociation or Deauthentication frame
        (:ieee:`802.11-2020` §9.3.3.4 and §9.3.3.12).

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 2)
        elements, used = self._read_ieee802_11_elements(data[2:])
        return Data_Disassociation(
            reason_code=int.from_bytes(data[0:2], 'little'),
            elements=elements,
        ), 2 + used

    def _read_mgmt_authentication(self, code: 'Enum_ManagementSubtype',
                                  data: 'bytes') -> 'tuple[Data_Authentication, int]':
        """Read the body of an Authentication frame (:ieee:`802.11-2020` §9.3.3.11).

        The elements are read only for an algorithm in
        :data:`~pcapkit.protocols.link.ieee802_11.const.AUTHENTICATION_WITH_ELEMENTS`;
        what follows the Status Code of any other is not read.

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.

        Returns:
            The body, and the octets it holds.

        Raises:
            ProtocolError: If ``data`` is shorter than the fixed fields.

        """
        self._check_ieee802_11_fixed(code, data, 6)
        algorithm = int.from_bytes(data[0:2], 'little')
        elements = None  # type: Optional[tuple[Data_Element, ...]]
        used = 0
        if algorithm in AUTHENTICATION_WITH_ELEMENTS:
            elements, used = self._read_ieee802_11_elements(data[6:])
        return Data_Authentication(
            algorithm=algorithm,
            sequence=int.from_bytes(data[2:4], 'little'),
            status_code=int.from_bytes(data[4:6], 'little'),
            elements=elements,
        ), 6 + used

    def _read_elem_unknown(self, code: 'Enum_ElementID', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read an element with no decoder registered: its raw octets.

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_elem_ssid(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_SSID':
        """Read the SSID element, up to 32 octets (:ieee:`802.11-2020` §9.4.2.2).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is over 32 octets.

        """
        self._check_ieee802_11_length(code, data, 0, 32)
        return Data_SSID(ssid=data)

    def _read_elem_rates(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_SupportedRates':
        """Read the Supported Rates and BSS Membership Selectors element, 1 to 8
        octets (:ieee:`802.11-2020` §9.4.2.3), or the Extended Supported Rates
        and BSS Membership Selectors element, 1 to 255 (§9.4.2.13).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` holds a number of octets the element
                does not allow.

        """
        self._check_ieee802_11_length(code, data, 1, 8 if code == Enum_ElementID.Supported_Rates else 255)
        return Data_SupportedRates(rates=tuple(Data_Rate(basic=bool(octet >> 7), value=octet & 0x7F)
                                               for octet in data))

    def _read_elem_ds_parameter_set(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_DSSSParameterSet':
        """Read the DSSS Parameter Set element, one octet (:ieee:`802.11-2020` §9.4.2.4).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not one octet.

        """
        self._check_ieee802_11_length(code, data, 1, 1)
        return Data_DSSSParameterSet(current_channel=data[0])

    def _read_elem_tim(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_TIM':
        """Read the TIM element, 4 to 254 octets (:ieee:`802.11-2020` §9.4.2.5).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not 4 to 254 octets.

        """
        self._check_ieee802_11_length(code, data, 4, 254)
        return Data_TIM(
            dtim_count=data[0],
            dtim_period=data[1],
            traffic_indicator=bool(data[2] & 0b1),
            bitmap_offset=data[2] >> 1,
            partial_virtual_bitmap=data[3:],
        )

    def _read_elem_country(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_Country':
        """Read the Country element (:ieee:`802.11-2020` §9.4.2.8).

        The Country String's three octets lead, then one triplet or more, and
        the Pad octet where it evens the Length. A triplet whose first octet is
        201 or more is an Operating triplet, and any other a Subband triplet.

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` holds no triplet, or a Pad octet but for
                an even number of triplets.

        """
        count, pad = divmod(len(data) - 3, 3)
        if count < 1 or pad != (1 - count % 2):
            raise ProtocolError(f'{self.alias}: [Element {code}] invalid length: {len(data)}')
        triplets = []  # type: list[Data_CountryTriplet]
        for offset in range(3, 3 + 3 * count, 3):
            first, second, third = data[offset:offset + 3]
            if first >= 201:
                triplets.append(Data_OperatingTriplet(operating_extension_id=first, operating_class=second,
                                                      coverage_class=third))
            else:
                triplets.append(Data_SubbandTriplet(first_channel=first, number_of_channels=second,
                                                    max_tx_power=third - 256 if third >= 128 else third))
        return Data_Country(country=data[:3], triplets=tuple(triplets), pad=data[-1] if pad else None)

    def _read_elem_ht_capabilities(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_HTCapabilities':
        """Read the HT Capabilities element, 26 octets (:ieee:`802.11-2020` §9.4.2.56).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not 26 octets.

        """
        self._check_ieee802_11_length(code, data, 26, 26)
        return Data_HTCapabilities(
            capability_information=int.from_bytes(data[0:2], 'little'),
            ampdu_parameters=data[2],
            supported_mcs_set=data[3:19],
            extended_capabilities=int.from_bytes(data[19:21], 'little'),
            txbf_capabilities=int.from_bytes(data[21:25], 'little'),
            asel_capabilities=data[25],
        )

    def _read_elem_rsn(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_RSN':
        """Read the RSNE of version 1 (:ieee:`802.11-2020` §9.4.2.24.1).

        Every field after Version is optional, but one present has every field
        before it present too, so the element ends between two fields.

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is shorter than Version, of a version
                other than ``1``, or ends inside a field or past the last.

        """
        self._check_ieee802_11_size(f'[Element {code}]', data, (2, False))
        version = int.from_bytes(data[0:2], 'little')
        if version != 1:
            raise ProtocolError(f'{self.alias}: [Element {code}] unsupported version: {version}')

        values = []  # type: list[Any]
        offset = 2
        for kind in ('suite', 'suites', 'suites', 'uint16', 'pmkids', 'suite'):
            if offset == len(data):
                break
            if kind in ('suites', 'pmkids'):
                start = offset + 2
                self._check_ieee802_11_size(f'[Element {code}]', data, (start, False))
                offset = start + int.from_bytes(data[offset:start], 'little') * (4 if kind == 'suites' else 16)
            else:
                start, offset = offset, offset + (4 if kind == 'suite' else 2)
            self._check_ieee802_11_size(f'[Element {code}]', data, (offset, False))
            chunk = data[start:offset]
            if kind == 'suite':
                value = Data_Suite(oui=chunk[:3], type=chunk[3])  # type: Any
            elif kind == 'suites':
                value = tuple(Data_Suite(oui=chunk[index:index + 3], type=chunk[index + 3])
                              for index in range(0, len(chunk), 4))
            elif kind == 'pmkids':
                value = tuple(chunk[index:index + 16] for index in range(0, len(chunk), 16))
            else:
                value = int.from_bytes(chunk, 'little')
            values.append(value)
        self._check_ieee802_11_size(f'[Element {code}]', data, (offset, True))
        values += [None] * (6 - len(values))
        return Data_RSN(
            version=version,
            group_data_cipher=values[0],
            pairwise_ciphers=values[1],
            akm_suites=values[2],
            rsn_capabilities=values[3],
            pmkids=values[4],
            group_management_cipher=values[5],
        )

    def _read_elem_ht_operation(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_HTOperation':
        """Read the HT Operation element, 22 octets (:ieee:`802.11-2020` §9.4.2.57).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not 22 octets.

        """
        self._check_ieee802_11_length(code, data, 22, 22)
        return Data_HTOperation(
            primary_channel=data[0],
            information=int.from_bytes(data[1:6], 'little'),
            basic_mcs_set=data[6:22],
        )

    def _read_elem_vht_capabilities(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_VHTCapabilities':
        """Read the VHT Capabilities element, 12 octets (:ieee:`802.11-2020` §9.4.2.157).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not 12 octets.

        """
        self._check_ieee802_11_length(code, data, 12, 12)
        return Data_VHTCapabilities(
            information=int.from_bytes(data[0:4], 'little'),
            mcs_nss_set=int.from_bytes(data[4:12], 'little'),
        )

    def _read_elem_vht_operation(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_VHTOperation':
        """Read the VHT Operation element, 5 octets (:ieee:`802.11-2020` §9.4.2.158).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not 5 octets.

        """
        self._check_ieee802_11_length(code, data, 5, 5)
        return Data_VHTOperation(
            channel_width=data[0],
            ccfs0=data[1],
            ccfs1=data[2],
            basic_mcs_nss_set=int.from_bytes(data[3:5], 'little'),
        )

    def _read_elem_vendor_specific(self, code: 'Enum_ElementID', data: 'bytes') -> 'Data_VendorSpecific':
        """Read the Vendor Specific element, 3 octets or more (:ieee:`802.11-2020` §9.4.2.25).

        Args:
            code: Element ID.
            data: Element data.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is shorter than an OUI.

        """
        self._check_ieee802_11_length(code, data, 3, 255)
        return Data_VendorSpecific(oui=data[:3], data=data[3:])

    def _read_ext_unknown(self, code: 'Enum_ElementIDExtension', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read an extended element with no decoder registered: its raw octets.

        Args:
            code: Element ID Extension.
            data: Element data after the Element ID Extension.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_ext_he_capabilities(self, code: 'Enum_ElementIDExtension', data: 'bytes') -> 'Data_HECapabilities':
        """Read the HE Capabilities element (:ieee:`802.11ax-2021` §9.4.2.248).

        Args:
            code: Element ID Extension.
            data: Element data after the Element ID Extension.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not as long as HE PHY Capabilities
                Information says the element is.

        """
        self._check_ieee802_11_size(f'[Extension {code}]', data, (17, False))
        phy = int.from_bytes(data[6:17], 'little')
        end = 17 + 4 + 4 * (phy >> 3 & 1) + 4 * (phy >> 4 & 1)
        rest = data[end:]
        if phy >> 55 & 1:
            self._check_ieee802_11_size(f'[Extension {code}]', data, (end + 1, False))
            self._check_ieee802_11_size(f'[Extension {code}]', data, (end + _ppe_thresholds_length(rest[0]), True))
        else:
            self._check_ieee802_11_size(f'[Extension {code}]', data, (end, True))
        return Data_HECapabilities(
            mac_capabilities=int.from_bytes(data[0:6], 'little'),
            phy_capabilities=phy,
            mcs_nss_set=data[17:end],
            ppe_thresholds=rest if phy >> 55 & 1 else None,
        )

    def _read_ext_he_operation(self, code: 'Enum_ElementIDExtension', data: 'bytes') -> 'Data_HEOperation':
        """Read the HE Operation element (:ieee:`802.11ax-2021` §9.4.2.249).

        Args:
            code: Element ID Extension.
            data: Element data after the Element ID Extension.

        Returns:
            Parsed element data.

        Raises:
            ProtocolError: If ``data`` is not as long as HE Operation
                Parameters says the element is.

        """
        self._check_ieee802_11_size(f'[Extension {code}]', data, (6, False))
        parameters = int.from_bytes(data[0:3], 'little')
        sizes = (3 * (parameters >> 14 & 1), parameters >> 15 & 1, 5 * (parameters >> 17 & 1))
        self._check_ieee802_11_size(f'[Extension {code}]', data, (6 + sum(sizes), True))
        vht = data[6:6 + sizes[0]]
        cohosted = data[6 + sizes[0]:6 + sizes[0] + sizes[1]]
        six_ghz = data[6 + sizes[0] + sizes[1]:]
        return Data_HEOperation(
            parameters=parameters,
            bss_color_information=data[3],
            basic_mcs_nss_set=int.from_bytes(data[4:6], 'little'),
            vht_operation_information=vht if sizes[0] else None,
            max_cohosted_bssid_indicator=cohosted[0] if sizes[1] else None,
            six_ghz_operation_information=six_ghz if sizes[2] else None,
        )

    def _make_mgmt_unknown(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a Management frame body with no constructor registered.

        Args:
            code: Management frame subtype.
            data: Body fields; none can be written.

        Returns:
            An empty body, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: no constructor for {code!r}; give its body as payload')
        return b''

    def _make_mgmt_association_request(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of an Association Request frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``capability``, ``listen_interval`` and
                ``elements``.

        Returns:
            The body's octets.

        """
        return (self._make_ieee802_11_uint(data.get('capability', 0), size=2, name=f'[Subtype {code}] capability')
                + self._make_ieee802_11_uint(data.get('listen_interval', 0), size=2,
                                             name=f'[Subtype {code}] listen_interval')
                + self._make_ieee802_11_elements(data.get('elements', ())))

    def _make_mgmt_association_response(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of an Association Response or Reassociation Response frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``capability``, ``status_code``, ``aid``
                and ``elements``.

        Returns:
            The body's octets.

        """
        return (self._make_ieee802_11_uint(data.get('capability', 0), size=2, name=f'[Subtype {code}] capability')
                + self._make_ieee802_11_uint(data.get('status_code', 0), size=2,
                                             name=f'[Subtype {code}] status_code')
                + self._make_ieee802_11_uint(data.get('aid', 0), size=2, name=f'[Subtype {code}] aid')
                + self._make_ieee802_11_elements(data.get('elements', ())))

    def _make_mgmt_reassociation_request(self, code: 'Enum_ManagementSubtype',
                                         data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of a Reassociation Request frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``capability``, ``listen_interval``,
                ``current_ap`` and ``elements``.

        Returns:
            The body's octets.

        """
        return (self._make_ieee802_11_uint(data.get('capability', 0), size=2, name=f'[Subtype {code}] capability')
                + self._make_ieee802_11_uint(data.get('listen_interval', 0), size=2,
                                             name=f'[Subtype {code}] listen_interval')
                + self._make_mac_addr(data.get('current_ap'), name=f'[Subtype {code}] current_ap')
                + self._make_ieee802_11_elements(data.get('elements', ())))

    def _make_mgmt_probe_request(self, code: 'Enum_ManagementSubtype',  # pylint: disable=unused-argument
                                 data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of a Probe Request frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``elements``.

        Returns:
            The body's octets.

        """
        return self._make_ieee802_11_elements(data.get('elements', ()))

    def _make_mgmt_beacon(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of a Beacon or Probe Response frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``timestamp``, ``beacon_interval``,
                ``capability`` and ``elements``.

        Returns:
            The body's octets.

        """
        return (self._make_ieee802_11_uint(data.get('timestamp', 0), size=8, name=f'[Subtype {code}] timestamp')
                + self._make_ieee802_11_uint(data.get('beacon_interval', 0), size=2,
                                             name=f'[Subtype {code}] beacon_interval')
                + self._make_ieee802_11_uint(data.get('capability', 0), size=2, name=f'[Subtype {code}] capability')
                + self._make_ieee802_11_elements(data.get('elements', ())))

    def _make_mgmt_atim(self, code: 'Enum_ManagementSubtype',  # pylint: disable=unused-argument
                        data: 'Mapping[str, Any]') -> 'bytes':  # pylint: disable=unused-argument
        """Make the body of an ATIM frame, which is null.

        Args:
            code: Management frame subtype.
            data: Body fields, of which there are none.

        Returns:
            No octets.

        """
        return b''

    def _make_mgmt_disassociation(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of a Disassociation or Deauthentication frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``reason_code`` and ``elements``.

        Returns:
            The body's octets.

        """
        return (self._make_ieee802_11_uint(data.get('reason_code', 0), size=2,
                                           name=f'[Subtype {code}] reason_code')
                + self._make_ieee802_11_elements(data.get('elements', ())))

    def _make_mgmt_authentication(self, code: 'Enum_ManagementSubtype', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the body of an Authentication frame.

        Args:
            code: Management frame subtype.
            data: Body fields, i.e. ``algorithm``, ``sequence``,
                ``status_code`` and ``elements``.

        Returns:
            The body's octets.

        Raises:
            ProtocolError: If ``elements`` is given for an algorithm whose
                fields are not built; give them as payload.

        """
        algorithm = data.get('algorithm', 0)
        elements = data.get('elements')
        head = (self._make_ieee802_11_uint(algorithm, size=2, name=f'[Subtype {code}] algorithm')
                + self._make_ieee802_11_uint(data.get('sequence', 0), size=2, name=f'[Subtype {code}] sequence')
                + self._make_ieee802_11_uint(data.get('status_code', 0), size=2,
                                             name=f'[Subtype {code}] status_code'))
        if algorithm not in AUTHENTICATION_WITH_ELEMENTS:
            if elements is not None:
                raise ProtocolError(f'{self.alias}: [Subtype {code}] elements given, but algorithm {algorithm} '
                                    'leads with fields of its own; give them as payload')
            return head
        return head + self._make_ieee802_11_elements(elements)

    def _make_elem_unknown(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an element with no constructor registered.

        Args:
            code: Element ID.
            data: Element fields; none can be written.

        Returns:
            Empty element data, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: no constructor for element {code!r}; give its octets')
        return b''

    def _make_elem_ssid(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the SSID element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``ssid``.

        Returns:
            Element data.

        """
        return self._make_ieee802_11_octets(data.get('ssid', b''), sizes=range(33), name=f'[Element {code}] ssid')

    def _make_elem_rates(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Supported Rates and BSS Membership Selectors element, or the
        Extended Supported Rates and BSS Membership Selectors element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``rates``, each a mapping of ``basic``
                and ``value``.

        Returns:
            Element data.

        Raises:
            ProtocolError: If ``rates`` holds a number of rates the element
                does not allow.

        """
        rates = tuple(data.get('rates', ()))
        if not 1 <= len(rates) <= (8 if code == Enum_ElementID.Supported_Rates else 255):
            raise ProtocolError(f'{self.alias}: [Element {code}] invalid rates: {len(rates)} of them')
        out = bytearray()
        for rate in rates:
            if not isinstance(rate, collections.abc.Mapping):
                raise ProtocolError(f'{self.alias}: [Element {code}] invalid rate: {rate!r}')
            with self._read_fields(rate, self._make_elem_rates, name=f'[Element {code}] rate',
                                   model=Data_Rate) as fields:
                basic, value = fields.get('basic', False), fields.get('value', 0)
            out.append(self._make_uint(basic, bits=1, name=f'[Element {code}] basic') << 7
                       | self._make_uint(value, bits=7, name=f'[Element {code}] value'))
        return bytes(out)

    def _make_elem_ds_parameter_set(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the DSSS Parameter Set element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``current_channel``.

        Returns:
            Element data.

        """
        return self._make_ieee802_11_uint(data.get('current_channel', 0), size=1,
                                          name=f'[Element {code}] current_channel')

    def _make_elem_tim(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the TIM element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``dtim_count``, ``dtim_period``,
                ``traffic_indicator``, ``bitmap_offset`` and
                ``partial_virtual_bitmap``.

        Returns:
            Element data.

        """
        control = (self._make_uint(data.get('traffic_indicator', False), bits=1,
                                   name=f'[Element {code}] traffic_indicator')
                   | self._make_uint(data.get('bitmap_offset', 0), bits=7, name=f'[Element {code}] bitmap_offset') << 1)
        return (self._make_ieee802_11_uint(data.get('dtim_count', 0), size=1, name=f'[Element {code}] dtim_count')
                + self._make_ieee802_11_uint(data.get('dtim_period', 0), size=1, name=f'[Element {code}] dtim_period')
                + bytes([control])
                + self._make_ieee802_11_octets(data.get('partial_virtual_bitmap', b'\x00'), sizes=range(1, 252),
                                               name=f'[Element {code}] partial_virtual_bitmap'))

    def _make_elem_country(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Country element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``country``, ``triplets``, each a mapping
                of the keys of
                :class:`~pcapkit.protocols.link.ieee802_11.data.SubbandTriplet`
                or of
                :class:`~pcapkit.protocols.link.ieee802_11.data.OperatingTriplet`,
                and ``pad``, ``0`` after an even number of triplets where left
                out.

        Returns:
            Element data.

        Raises:
            ProtocolError: If ``triplets`` is empty, if a Subband triplet's
                First Channel Number reads as an Operating Extension
                Identifier or the reverse, or if ``pad`` is given after an odd
                number of triplets.

        """
        triplets = tuple(data.get('triplets', ()))
        if not triplets:
            raise ProtocolError(f'{self.alias}: [Element {code}] invalid triplets: none given')
        out = bytearray(self._make_ieee802_11_octets(data.get('country', b'\x00\x00\x00'), sizes=(3,),
                                                     name=f'[Element {code}] country'))
        for triplet in triplets:
            if not isinstance(triplet, collections.abc.Mapping):
                raise ProtocolError(f'{self.alias}: [Element {code}] invalid triplet: {triplet!r}')
            if isinstance(triplet, Data_OperatingTriplet) or (not isinstance(triplet, Data_SubbandTriplet)
                                                              and 'operating_extension_id' in triplet):
                with self._read_fields(triplet, self._make_elem_country, name=f'[Element {code}] triplet',
                                       model=Data_OperatingTriplet) as fields:
                    values = (fields.get('operating_extension_id'), fields.get('operating_class', 0),
                              fields.get('coverage_class', 0))
                first = self._make_uint(values[0], bits=8, name=f'[Element {code}] operating_extension_id')
                if first < 201:
                    raise ProtocolError(f'{self.alias}: [Element {code}] invalid operating_extension_id: {first}')
                out += bytes([first, self._make_uint(values[1], bits=8, name=f'[Element {code}] operating_class'),
                              self._make_uint(values[2], bits=8, name=f'[Element {code}] coverage_class')])
                continue
            with self._read_fields(triplet, self._make_elem_country, name=f'[Element {code}] triplet',
                                   model=Data_SubbandTriplet) as fields:
                values = (fields.get('first_channel', 0), fields.get('number_of_channels', 0),
                          fields.get('max_tx_power', 0))
            first = self._make_uint(values[0], bits=8, name=f'[Element {code}] first_channel')
            if first >= 201:
                raise ProtocolError(f'{self.alias}: [Element {code}] invalid first_channel: {first}')
            out += bytes([first, self._make_uint(values[1], bits=8, name=f'[Element {code}] number_of_channels'),
                          self._make_sint(values[2], bits=8, name=f'[Element {code}] max_tx_power')])
        pad = data.get('pad')
        if len(triplets) % 2:
            if pad is not None:
                raise ProtocolError(f'{self.alias}: [Element {code}] pad given, but an odd number of '
                                    'triplets leaves the Length even')
        else:
            out.append(self._make_uint(0 if pad is None else pad, bits=8, name=f'[Element {code}] pad'))
        return bytes(out)

    def _make_elem_ht_capabilities(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the HT Capabilities element.

        Args:
            code: Element ID.
            data: Element fields, i.e. those of
                :class:`~pcapkit.protocols.link.ieee802_11.data.HTCapabilities`.

        Returns:
            Element data.

        """
        return (self._make_ieee802_11_uint(data.get('capability_information', 0), size=2,
                                           name=f'[Element {code}] capability_information')
                + self._make_ieee802_11_uint(data.get('ampdu_parameters', 0), size=1,
                                             name=f'[Element {code}] ampdu_parameters')
                + self._make_ieee802_11_octets(data.get('supported_mcs_set', bytes(16)), sizes=(16,),
                                               name=f'[Element {code}] supported_mcs_set')
                + self._make_ieee802_11_uint(data.get('extended_capabilities', 0), size=2,
                                             name=f'[Element {code}] extended_capabilities')
                + self._make_ieee802_11_uint(data.get('txbf_capabilities', 0), size=4,
                                             name=f'[Element {code}] txbf_capabilities')
                + self._make_ieee802_11_uint(data.get('asel_capabilities', 0), size=1,
                                             name=f'[Element {code}] asel_capabilities'))

    def _make_elem_rsn(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the RSNE of version 1.

        Args:
            code: Element ID.
            data: Element fields, i.e. those of
                :class:`~pcapkit.protocols.link.ieee802_11.data.RSN`, each suite
                a mapping of ``oui`` and ``type``; a field left out leaves out
                every field after it.

        Returns:
            Element data.

        Raises:
            ProtocolError: If ``version`` is not ``1``, or a field is given
                after one left out.

        """
        version = data.get('version', 1)
        if version != 1 or isinstance(version, bool):
            raise ProtocolError(f'{self.alias}: [Element {code}] unsupported version: {version!r}; give its octets')
        out = bytearray(b'\x01\x00')
        names = ('group_data_cipher', 'pairwise_ciphers', 'akm_suites', 'rsn_capabilities', 'pmkids',
                 'group_management_cipher')
        values = [data.get(name) for name in names]
        absent = None  # type: Optional[str]
        for name, value in zip(names, values):
            if value is None:
                absent = absent or name
                continue
            if absent is not None:
                raise ProtocolError(f'{self.alias}: [Element {code}] {name} given, but {absent} before it is not')
            if name in ('group_data_cipher', 'group_management_cipher'):
                out += self._make_ieee802_11_suite(code, value)
            elif name == 'rsn_capabilities':
                out += self._make_ieee802_11_uint(value, size=2, name=f'[Element {code}] rsn_capabilities')
            else:
                items = tuple(value)
                out += self._make_ieee802_11_uint(len(items), size=2, name=f'[Element {code}] {name} count')
                for item in items:
                    if name == 'pmkids':
                        out += self._make_ieee802_11_octets(item, sizes=(16,), name=f'[Element {code}] pmkid')
                    else:
                        out += self._make_ieee802_11_suite(code, item)
        return bytes(out)

    def _make_elem_ht_operation(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the HT Operation element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``primary_channel``, ``information``
                and ``basic_mcs_set``.

        Returns:
            Element data.

        """
        return (self._make_ieee802_11_uint(data.get('primary_channel', 0), size=1,
                                           name=f'[Element {code}] primary_channel')
                + self._make_ieee802_11_uint(data.get('information', 0), size=5,
                                             name=f'[Element {code}] information')
                + self._make_ieee802_11_octets(data.get('basic_mcs_set', bytes(16)), sizes=(16,),
                                               name=f'[Element {code}] basic_mcs_set'))

    def _make_elem_vht_capabilities(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the VHT Capabilities element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``information`` and ``mcs_nss_set``.

        Returns:
            Element data.

        """
        return (self._make_ieee802_11_uint(data.get('information', 0), size=4, name=f'[Element {code}] information')
                + self._make_ieee802_11_uint(data.get('mcs_nss_set', 0), size=8,
                                             name=f'[Element {code}] mcs_nss_set'))

    def _make_elem_vht_operation(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the VHT Operation element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``channel_width``, ``ccfs0``, ``ccfs1``
                and ``basic_mcs_nss_set``.

        Returns:
            Element data.

        """
        return (self._make_ieee802_11_uint(data.get('channel_width', 0), size=1,
                                           name=f'[Element {code}] channel_width')
                + self._make_ieee802_11_uint(data.get('ccfs0', 0), size=1, name=f'[Element {code}] ccfs0')
                + self._make_ieee802_11_uint(data.get('ccfs1', 0), size=1, name=f'[Element {code}] ccfs1')
                + self._make_ieee802_11_uint(data.get('basic_mcs_nss_set', 0), size=2,
                                             name=f'[Element {code}] basic_mcs_nss_set'))

    def _make_elem_vendor_specific(self, code: 'Enum_ElementID', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the Vendor Specific element.

        Args:
            code: Element ID.
            data: Element fields, i.e. ``oui`` and ``data``.

        Returns:
            Element data.

        """
        return (self._make_ieee802_11_octets(data.get('oui', b'\x00\x00\x00'), sizes=(3,),
                                             name=f'[Element {code}] oui')
                + self._make_ieee802_11_octets(data.get('data', b''), sizes=None, name=f'[Element {code}] data'))

    def _make_ext_unknown(self, code: 'Enum_ElementIDExtension', data: 'Mapping[str, Any]') -> 'bytes':
        """Make an extended element with no constructor registered.

        Args:
            code: Element ID Extension.
            data: Element fields; none can be written.

        Returns:
            Empty element data, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: no constructor for element {code!r}; give its octets')
        return b''

    def _make_ext_he_capabilities(self, code: 'Enum_ElementIDExtension', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the HE Capabilities element.

        Args:
            code: Element ID Extension.
            data: Element fields, i.e. ``mac_capabilities``,
                ``phy_capabilities``, ``mcs_nss_set``, zeros of the length
                ``phy_capabilities`` gives where left out, and
                ``ppe_thresholds``.

        Returns:
            Element data after the Element ID Extension.

        Raises:
            ProtocolError: If ``mcs_nss_set`` is not as long as
                ``phy_capabilities`` says, or ``ppe_thresholds`` is given where
                B55 of it is clear, left out where it is set, or not as long
                as its first octet says.

        """
        phy = self._make_uint(data.get('phy_capabilities', 0), bits=88, name=f'[Extension {code}] phy_capabilities')
        size = 4 + 4 * (phy >> 3 & 1) + 4 * (phy >> 4 & 1)
        out = (self._make_ieee802_11_uint(data.get('mac_capabilities', 0), size=6,
                                          name=f'[Extension {code}] mac_capabilities')
               + phy.to_bytes(11, 'little')
               + self._make_ieee802_11_octets(data.get('mcs_nss_set', bytes(size)), sizes=(size,),
                                              name=f'[Extension {code}] mcs_nss_set'))
        ppe = data.get('ppe_thresholds')
        if (ppe is not None) != bool(phy >> 55 & 1):
            raise ProtocolError(f'{self.alias}: [Extension {code}] invalid ppe_thresholds: {ppe!r}, where B55 of '
                                f'phy_capabilities is {phy >> 55 & 1}')
        if ppe is None:
            return out
        if not isinstance(ppe, (bytes, bytearray)) or not ppe or len(ppe) != _ppe_thresholds_length(ppe[0]):
            raise ProtocolError(f'{self.alias}: [Extension {code}] invalid ppe_thresholds: {ppe!r}')
        return out + bytes(ppe)

    def _make_ext_he_operation(self, code: 'Enum_ElementIDExtension', data: 'Mapping[str, Any]') -> 'bytes':
        """Make the HE Operation element.

        Args:
            code: Element ID Extension.
            data: Element fields, i.e. those of
                :class:`~pcapkit.protocols.link.ieee802_11.data.HEOperation`.

        Returns:
            Element data after the Element ID Extension.

        Raises:
            ProtocolError: If an optional field is given where its bit of
                ``parameters`` is clear, or left out where it is set.

        """
        parameters = self._make_uint(data.get('parameters', 0), bits=24, name=f'[Extension {code}] parameters')
        out = (parameters.to_bytes(3, 'little')
               + self._make_ieee802_11_uint(data.get('bss_color_information', 0), size=1,
                                            name=f'[Extension {code}] bss_color_information')
               + self._make_ieee802_11_uint(data.get('basic_mcs_nss_set', 0), size=2,
                                            name=f'[Extension {code}] basic_mcs_nss_set'))
        for name, bit, size in (('vht_operation_information', 14, 3), ('max_cohosted_bssid_indicator', 15, None),
                                ('six_ghz_operation_information', 17, 5)):
            value = data.get(name)
            if (value is not None) != bool(parameters >> bit & 1):
                raise ProtocolError(f'{self.alias}: [Extension {code}] invalid {name}: {value!r}, where B{bit} of '
                                    f'parameters is {parameters >> bit & 1}')
            if value is None:
                continue
            if size is None:
                out += self._make_ieee802_11_uint(value, size=1, name=f'[Extension {code}] {name}')
            else:
                out += self._make_ieee802_11_octets(value, sizes=(size,), name=f'[Extension {code}] {name}')
        return out

    def _read_ieee802_11_elements(self, data: 'bytes') -> 'tuple[tuple[Data_Element, ...], int]':
        """Read the elements that open ``data`` (:ieee:`802.11-2020` §9.4.2.1).

        Elements are read while one fits: the first that does not, and every
        octet after it, are left to the payload.

        Args:
            data: The octets after a body's fixed fields.

        Returns:
            The elements, and the octets they hold.

        """
        elements = []  # type: list[Data_Element]
        offset = 0
        while len(data) - offset >= 2 and offset + 2 + data[offset + 1] <= len(data):
            code = Enum_ElementID.get(data[offset])
            size = data[offset + 1]
            chunk = data[offset + 2:offset + 2 + size]
            extension = None  # type: Optional[Enum_ElementIDExtension]
            if code == Enum_ElementID.Element_ID_Extension_1 and chunk:
                extension = Enum_ElementIDExtension.get(chunk[0])
                meth = self._lookup_registry(self.__extension__, extension)
                if isinstance(meth, str):
                    parser = getattr(self, f'_read_ext_{meth}', self._read_ext_unknown)
                else:
                    parser = meth[0]
                value = self._read_ieee802_11_data(parser, extension, chunk[1:])
            elif code == Enum_ElementID.Element_ID_Extension_1:
                value = chunk
            else:
                meth = self._lookup_registry(self.__element__, code)
                if isinstance(meth, str):
                    parser = getattr(self, f'_read_elem_{meth}', self._read_elem_unknown)
                else:
                    parser = meth[0]
                value = self._read_ieee802_11_data(parser, code, chunk)
            elements.append(Data_Element(id=code, length=size, extension=extension, data=value))
            offset += 2 + size
        return tuple(elements), offset

    def _read_ieee802_11_data(self, parser: 'Callable[[Any, bytes], Union[Data_ElementData, bytes]]',
                              code: 'Enum_ElementID | Enum_ElementIDExtension',
                              data: 'bytes') -> 'Union[Data_ElementData, bytes]':
        """Decode an element's data, keeping its octets where its parser refuses them.

        Args:
            parser: The parser :attr:`__element__` or :attr:`__extension__`
                registers for ``code``.
            code: Element ID, or Element ID Extension.
            data: Element data, after the Element ID Extension if any.

        Returns:
            The decoded data, or ``data`` itself where ``parser`` refuses it.

        """
        try:
            with CaughtByCaller(ProtocolError):
                return parser(code, data)
        except ProtocolError:
            return data

    def _make_ieee802_11_elements(self, elements: 'Optional[Iterable[Data_Element | Mapping[str, Any]]]') -> 'bytes':
        """Make a run of elements (:ieee:`802.11-2020` §9.4.2.1).

        Args:
            elements: The elements, each a mapping of ``id``, ``extension``
                under Element ID 255, ``length``, computed when left out, and
                ``data``, its octets or its fields; :obj:`None` for none.

        Returns:
            The elements' octets.

        Raises:
            ProtocolError: If an element is malformed, carries an
                ``extension`` under another Element ID, holds more than 255
                octets, or gives a ``length`` its data does not hold.
            UnexpectedKeyword: If an element holds a key besides those of
                :class:`~pcapkit.protocols.link.ieee802_11.data.Element`, or its
                data's fields one its builder never reads (:issue:`3572`).

        """
        out = bytearray()
        for element in () if elements is None else elements:
            if not isinstance(element, collections.abc.Mapping):
                raise ProtocolError(f'{self.alias}: invalid element: {element!r}')
            with self._read_fields(element, self._make_ieee802_11_elements, name='[Element]',
                                   model=Data_Element) as entry:
                values = entry.get('id'), entry.get('extension'), entry.get('length'), entry.get('data')
            code = self._make_index(values[0], Enum_ElementID, bits=8, name='element ID')
            if code == Enum_ElementID.Element_ID_Extension_1 and values[1] is not None:
                extension = self._make_index(values[1], Enum_ElementIDExtension, bits=8,
                                             name='element ID extension')
                meth = self._lookup_registry(self.__extension__, extension)
                if isinstance(meth, str):
                    maker = getattr(self, f'_make_ext_{meth}', self._make_ext_unknown)
                else:
                    maker = meth[1]
                data = bytes([extension]) + self._make_ieee802_11_data(maker, extension, values[3])
            elif values[1] is not None:
                raise ProtocolError(f'{self.alias}: [Element {code}] extension given, but this Element ID '
                                    'announces none')
            elif code == Enum_ElementID.Element_ID_Extension_1 and values[3]:
                raise ProtocolError(f'{self.alias}: [Element {code}] data given, but no extension')
            elif code == Enum_ElementID.Element_ID_Extension_1:
                data = b''
            else:
                meth = self._lookup_registry(self.__element__, code)
                if isinstance(meth, str):
                    maker = getattr(self, f'_make_elem_{meth}', self._make_elem_unknown)
                else:
                    maker = meth[1]
                data = self._make_ieee802_11_data(maker, code, values[3])
            if len(data) > 255:
                raise ProtocolError(f'{self.alias}: [Element {code}] invalid element: {len(data)} octets of '
                                    'data exceed one element')
            if values[2] is not None and self._make_uint(values[2], bits=8, name='element length') != len(data):
                raise ProtocolError(f'{self.alias}: [Element {code}] invalid length: {values[2]!r}, but its data '
                                    f'holds {len(data)} octets')
            out += bytes([code, len(data)]) + data
        return bytes(out)

    def _make_ieee802_11_data(self, maker: 'Callable[[Any, Mapping[str, Any]], bytes]',
                              code: 'Enum_ElementID | Enum_ElementIDExtension',
                              value: 'Optional[Data_ElementData | Mapping[str, Any] | bytes]') -> 'bytes':
        """Make an element's data, from its octets or by its constructor.

        Args:
            maker: The constructor :attr:`__element__` or :attr:`__extension__`
                registers for ``code``.
            code: Element ID, or Element ID Extension.
            value: Element data, its octets or its fields; :obj:`None` for no
                fields.

        Returns:
            Element data, after the Element ID Extension if any.

        Raises:
            ProtocolError: If ``value`` is neither octets nor a mapping, or
                ``maker`` refuses it.
            UnexpectedKeyword: If ``value`` holds a field its builder never
                reads and its data model does not define (:issue:`3572`).

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if value is None:
            value = {}
        if not isinstance(value, collections.abc.Mapping):
            raise ProtocolError(f'{self.alias}: [Element {code}] invalid data: {value!r}')
        with self._read_fields(value, maker, name=f'[Element {code}]') as fields:
            data = maker(code, fields)
        return data

    def _make_ieee802_11_suite(self, code: 'Enum_ElementID', suite: 'Data_Suite | Mapping[str, Any]') -> 'bytes':
        """Make a cipher or AKM suite selector.

        Args:
            code: Element ID.
            suite: The selector, a mapping of ``oui`` and ``type``.

        Returns:
            The selector's four octets.

        Raises:
            ProtocolError: If ``suite`` is no mapping, or a field does not fit.
            UnexpectedKeyword: If ``suite`` holds a key besides those of
                :class:`~pcapkit.protocols.link.ieee802_11.data.Suite`.

        """
        if not isinstance(suite, collections.abc.Mapping):
            raise ProtocolError(f'{self.alias}: [Element {code}] invalid suite: {suite!r}')
        with self._read_fields(suite, self._make_ieee802_11_suite, name=f'[Element {code}] suite',
                               model=Data_Suite) as fields:
            oui, type_ = fields.get('oui', b'\x00\x0f\xac'), fields.get('type', 0)
        return (self._make_ieee802_11_octets(oui, sizes=(3,), name=f'[Element {code}] oui')
                + self._make_ieee802_11_uint(type_, size=1, name=f'[Element {code}] type'))

    def _make_ieee802_11_uint(self, value: 'Any', *, size: 'int', name: 'str') -> 'bytes':
        """Make an unsigned little-endian field.

        Args:
            value: The field's value.
            size: Octets of the field.
            name: The field, for the error message.

        Returns:
            The field's octets.

        Raises:
            ProtocolError: If ``value`` does not fit.

        """
        return self._make_uint(value, bits=8 * size, name=name).to_bytes(size, 'little')

    def _make_ieee802_11_octets(self, value: 'Any', *, sizes: 'Optional[Iterable[int]]', name: 'str') -> 'bytes':
        """Make a field of octets.

        Args:
            value: The field's octets.
            sizes: The lengths the field may take, or :obj:`None` for any.
            name: The field, for the error message.

        Returns:
            The field's octets.

        Raises:
            ProtocolError: If ``value`` is not :obj:`bytes`, or is of a length
                the field does not take.

        """
        if not isinstance(value, (bytes, bytearray)) or (sizes is not None and len(value) not in sizes):
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        return bytes(value)

    def _check_ieee802_11_fixed(self, code: 'Enum_ManagementSubtype', data: 'bytes', size: 'int') -> 'None':
        """Check that a Management frame body holds its fixed fields.

        Args:
            code: Management frame subtype.
            data: The octets after the MAC header.
            size: Octets of the fixed fields.

        Raises:
            ProtocolError: If ``data`` is shorter than ``size``, as
                :func:`~pcapkit.corekit.schema.option_length.check_length`
                refuses a structural Length (:issue:`3945`).

        """
        check_length(len(data), (size, False), None, code, name=f'{self.alias}: [Subtype {code}]', structural=True,
                     message=f'{{name}} invalid body: {{length}} octets, short of its {size} octets of fixed fields')

    def _check_ieee802_11_length(self, code: 'Enum_ElementID', data: 'bytes', low: 'int', high: 'int') -> 'None':
        """Check that an element's data is of a length it allows.

        Args:
            code: Element ID.
            data: Element data.
            low: Fewest octets it allows.
            high: Most octets it allows.

        Raises:
            ProtocolError: If ``data`` is shorter than ``low`` or longer than
                ``high``, as :meth:`_check_ieee802_11_size` refuses it.

        """
        self._check_ieee802_11_size(f'[Element {code}]', data, (range(low, high + 1),))

    def _check_ieee802_11_size(self, label: 'str', data: 'bytes', rule: 'LengthRule') -> 'None':
        """Refuse an element's data of a Length its reader does not decode.

        Args:
            label: The element, as ``'[Element 48]'`` or ``'[Extension 35]'``.
            data: Element data.
            rule: The Lengths the reader decodes, the fields of a
                :class:`~pcapkit.corekit.schema.option_length.Length`.

        Raises:
            ProtocolError: If ``data`` breaks ``rule``, under every engine, as
                :func:`~pcapkit.corekit.schema.option_length.check_length`
                refuses a structural Length (:issue:`3945`).

        """
        check_length(len(data), rule, None, label, name=f'{self.alias}: {label}', structural=True,
                     message='{name} invalid length: {length}')

    def _get_payload(self) -> 'bytes':
        """Get the octets after the frame body :meth:`read` decodes.

        The header schema's payload starts right after the MAC header, so it
        also holds a Management frame body this layer decodes; the next layer
        starts ``self._body_length`` octets in, as :meth:`read` records it.

        Returns:
            The octets after the decoded frame body, as :obj:`bytes`.

        """
        return self.__header__.get_payload()[self._body_length:]

    @beholder  # type: ignore[arg-type]
    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index: the Data type where :meth:`read`
                found the frame body an MSDU, and ``-1`` otherwise
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack
                <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of next layer: :class:`~pcapkit.protocols.link.llc.protocol.LLC`
            for an MSDU, and :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            otherwise.

        """
        if proto == -1:
            return super()._import_next_layer(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return self._import_llc(proto, length, packet=packet)
