# -*- coding: utf-8 -*-
"""data models for IEEE 802.11 MAC headers

.. versionchanged:: 1.12.0

   The management frame bodies and the elements they carry have data models of
   their own (:issue:`2975`).

"""

# NOTE: ``Optional`` is imported at run time so that ``from_dict`` can resolve the
# nested annotations below and rebuild them as their own classes.
from typing import TYPE_CHECKING, Optional  # pylint: disable=unused-import

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.ieee802_11.control_subtype import ControlSubtype
    from pcapkit.const.ieee802_11.data_subtype import DataSubtype
    from pcapkit.const.ieee802_11.element_id import ElementID
    from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension
    from pcapkit.const.ieee802_11.extension_subtype import ExtensionSubtype
    from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype
    from pcapkit.const.ieee802_11.type import Type
    from pcapkit.protocols.link.ieee802_11.protocol import HTControlVariant

__all__ = [
    'IEEE802_11',
    'FrameControl', 'SequenceControl', 'QoSControl', 'HTControl',

    'ManagementBody', 'AssociationRequest', 'AssociationResponse', 'ReassociationRequest',
    'ProbeRequest', 'Beacon', 'ATIM', 'Disassociation', 'Authentication',

    'Element', 'ElementData', 'SSID', 'Rate', 'SupportedRates', 'DSSSParameterSet', 'TIM',
    'CountryTriplet', 'SubbandTriplet', 'OperatingTriplet', 'Country', 'HTCapabilities',
    'Suite', 'RSN', 'HTOperation', 'VHTCapabilities', 'VHTOperation', 'VendorSpecific',
    'HECapabilities', 'HEOperation',
]


@info_final
class FrameControl(Data):
    """Data model for the Frame Control field (:ieee:`802.11-2020` §9.2.4.1).

    Two frames lay out B8-B15 differently, and the flags they replace are
    :obj:`None` there: a Control Frame Extension frame carries
    :attr:`control_frame_extension` in B8-B11, and an S1G Beacon carries
    :attr:`s1g_beacon_flags` in all of B8-B15.

    """

    #: Protocol Version.
    version: 'int'
    #: Type.
    type: 'Type'
    #: Subtype, from the registry :attr:`type` selects.
    subtype: 'ManagementSubtype | ControlSubtype | DataSubtype | ExtensionSubtype'
    #: To DS.
    to_ds: 'Optional[bool]'
    #: From DS.
    from_ds: 'Optional[bool]'
    #: More Fragments.
    more_fragments: 'Optional[bool]'
    #: Retry.
    retry: 'Optional[bool]'
    #: Control Frame Extension (B8-B11) of a Control Frame Extension frame;
    #: :obj:`None` in any other frame.
    control_frame_extension: 'Optional[int]'
    #: Power Management.
    power_management: 'Optional[bool]'
    #: More Data.
    more_data: 'Optional[bool]'
    #: Protected Frame.
    protected: 'Optional[bool]'
    #: +HTC/Order.
    order: 'Optional[bool]'
    #: B8-B15 of an S1G Beacon, kept whole -- Next TBTT Present, Compressed SSID
    #: Present, ANO Present, BSS BW, Security and AP PM, as Wireshark's
    #: ``packet-ieee80211.c`` names them; :obj:`None` in any other frame.
    s1g_beacon_flags: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Type',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     subtype: 'ManagementSubtype | ControlSubtype | DataSubtype | ExtensionSubtype',  # pylint: disable=unused-argument
                     to_ds: 'Optional[bool]', from_ds: 'Optional[bool]',  # pylint: disable=unused-argument
                     more_fragments: 'Optional[bool]', retry: 'Optional[bool]',  # pylint: disable=unused-argument
                     control_frame_extension: 'Optional[int]', power_management: 'Optional[bool]',  # pylint: disable=unused-argument
                     more_data: 'Optional[bool]', protected: 'Optional[bool]',  # pylint: disable=unused-argument
                     order: 'Optional[bool]', s1g_beacon_flags: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class SequenceControl(Data):
    """Data model for the Sequence Control field (:ieee:`802.11-2020` §9.2.4.4)."""

    #: Fragment Number.
    fragment_number: 'int'
    #: Sequence Number.
    sequence_number: 'int'

    if TYPE_CHECKING:
        def __init__(self, fragment_number: 'int', sequence_number: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class QoSControl(Data):
    """Data model for the QoS Control field (:ieee:`802.11-2020` §9.2.4.5).

    Only the subfields every QoS Data subtype places alike are decoded. What
    bits 8-15 carry depends on the subtype and on the kind of station that
    sent the frame, which the MAC header does not say, so they are kept
    whole as :attr:`bits_8_15`.

    """

    #: TID (bits 0-3).
    tid: 'int'
    #: EOSP (bit 4). In a frame a non-AP station sends, the same bit says
    #: whether :attr:`bits_8_15` is TXOP Duration Requested or Queue Size.
    eosp: 'bool'
    #: Ack Policy Indicator (bits 5-6).
    ack_policy: 'int'
    #: A-MSDU Present (bit 7); reserved in the subtypes that carry no data.
    amsdu_present: 'bool'
    #: Bits 8-15, which are TXOP Limit, TXOP Duration Requested, Queue Size,
    #: AP PS Buffer State, or the mesh subfields, by subtype and sender.
    bits_8_15: 'int'

    if TYPE_CHECKING:
        def __init__(self, tid: 'int', eosp: 'bool', ack_policy: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     amsdu_present: 'bool', bits_8_15: 'int') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class HTControl(Data):
    """Data model for the HT Control field (:ieee:`802.11-2020` §9.2.4.6).

    Its first bits name the variant the rest of the field takes; the
    variants' own subfields are not decoded.

    """

    #: The variant, HT when bit 0 is clear, VHT when bit 0 is set and bit 1
    #: clear, and HE when both are set (:ieee:`802.11ax-2021`).
    #:
    #: .. versionchanged:: 1.13.0
    #:
    #:    A :class:`~pcapkit.protocols.link.ieee802_11.protocol.HTControlVariant`
    #:    member, where it was its name as a :class:`str` (:issue:`4455`).
    variant: 'HTControlVariant'
    #: The whole field, as the little-endian integer read off the wire.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, variant: 'HTControlVariant', value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class IEEE802_11(Protocol):
    """Data model for an IEEE 802.11 MAC header (:ieee:`802.11-2020` §9.2).

    A field the header does not carry is :obj:`None`; see
    :func:`~pcapkit.protocols.link.ieee802_11.schema.layout`.

    """

    #: Frame Control.
    frame_control: 'FrameControl'
    #: Duration/ID; the AID in a PS-Poll frame.
    duration_id: 'int'
    #: Address 1.
    addr1: 'str'
    #: Address 2.
    addr2: 'Optional[str]'
    #: Address 3.
    addr3: 'Optional[str]'
    #: Sequence Control.
    seq_ctrl: 'Optional[SequenceControl]'
    #: Address 4.
    addr4: 'Optional[str]'
    #: QoS Control.
    qos_control: 'Optional[QoSControl]'
    #: HT Control.
    ht_control: 'Optional[HTControl]'

    if TYPE_CHECKING:
        #: Frame body of an unprotected Management frame whose subtype
        #: :attr:`IEEE802_11.__management__ <pcapkit.protocols.link.ieee802_11.protocol.IEEE802_11.__management__>`
        #: decodes, present only where the body holds its fixed fields.
        body: 'ManagementBody'
        #: FCS (§9.2.4.8), as a little-endian integer, present only where the
        #: frame was built with one or the radiotap header carrying it says it
        #: ends with one.
        fcs: 'int'
        #: Octets of the FCS a capture cut short inside it holds, which no FCS
        #: is read from, present only when there are any.
        trailer: 'bytes'

        def __init__(self, frame_control: 'FrameControl', duration_id: 'int', addr1: 'str',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     addr2: 'Optional[str]', addr3: 'Optional[str]',  # pylint: disable=unused-argument
                     seq_ctrl: 'Optional[SequenceControl]', addr4: 'Optional[str]',  # pylint: disable=unused-argument
                     qos_control: 'Optional[QoSControl]',  # pylint: disable=unused-argument
                     ht_control: 'Optional[HTControl]') -> 'None': ...  # pylint: disable=unused-argument


class ManagementBody(Data):
    """Data model for the frame body of a Management frame (:ieee:`802.11-2020` §9.3.3).

    Its fixed fields lead, numeric ones little-endian, and the elements follow
    where the subtype carries them.

    .. versionadded:: 1.12.0

    """


@info_final
class AssociationRequest(ManagementBody):
    """Data model for the body of an Association Request frame (:ieee:`802.11-2020` §9.3.3.5).

    .. versionadded:: 1.12.0

    """

    #: Capability Information (§9.4.1.4), kept whole.
    capability: 'int'
    #: Listen Interval (§9.4.1.6).
    listen_interval: 'int'
    #: The elements that follow.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, capability: 'int', listen_interval: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class AssociationResponse(ManagementBody):
    """Data model for the body of an Association Response or Reassociation
    Response frame (:ieee:`802.11-2020` §9.3.3.6 and §9.3.3.8).

    .. versionadded:: 1.12.0

    """

    #: Capability Information (§9.4.1.4), kept whole.
    capability: 'int'
    #: Status Code (§9.4.1.9).
    status_code: 'int'
    #: AID (§9.4.1.8), kept whole.
    aid: 'int'
    #: The elements that follow.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, capability: 'int', status_code: 'int', aid: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ReassociationRequest(ManagementBody):
    """Data model for the body of a Reassociation Request frame (:ieee:`802.11-2020` §9.3.3.7).

    .. versionadded:: 1.12.0

    """

    #: Capability Information (§9.4.1.4), kept whole.
    capability: 'int'
    #: Listen Interval (§9.4.1.6).
    listen_interval: 'int'
    #: Current AP Address (§9.4.1.5).
    current_ap: 'str'
    #: The elements that follow.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, capability: 'int', listen_interval: 'int', current_ap: 'str',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ProbeRequest(ManagementBody):
    """Data model for the body of a Probe Request frame (:ieee:`802.11-2020` §9.3.3.9).

    .. versionadded:: 1.12.0

    """

    #: The elements, which are all the body carries.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Beacon(ManagementBody):
    """Data model for the body of a Beacon or Probe Response frame
    (:ieee:`802.11-2020` §9.3.3.2 and §9.3.3.10).

    .. versionadded:: 1.12.0

    """

    #: Timestamp (§9.4.1.10).
    timestamp: 'int'
    #: Beacon Interval (§9.4.1.3), in TUs.
    beacon_interval: 'int'
    #: Capability Information (§9.4.1.4), kept whole.
    capability: 'int'
    #: The elements that follow.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, timestamp: 'int', beacon_interval: 'int', capability: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class ATIM(ManagementBody):
    """Data model for the body of an ATIM frame, which is null (:ieee:`802.11-2020` §9.3.3.3).

    .. versionadded:: 1.12.0

    """

    if TYPE_CHECKING:
        def __init__(self) -> 'None': ...  # pylint: disable=super-init-not-called,multiple-statements


@info_final
class Disassociation(ManagementBody):
    """Data model for the body of a Disassociation or Deauthentication frame
    (:ieee:`802.11-2020` §9.3.3.4 and §9.3.3.12).

    .. versionadded:: 1.12.0

    """

    #: Reason Code (§9.4.1.7).
    reason_code: 'int'
    #: The elements that follow.
    elements: 'tuple[Element, ...]'

    if TYPE_CHECKING:
        def __init__(self, reason_code: 'int', elements: 'tuple[Element, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Authentication(ManagementBody):
    """Data model for the body of an Authentication frame (:ieee:`802.11-2020` §9.3.3.11).

    Only Open System, Shared Key, FT and FILS Shared Key authentication
    without PFS follow the Status Code with elements alone; for any other
    algorithm fields lead, and what follows the Status Code is not read.

    .. versionadded:: 1.12.0

    """

    #: Authentication Algorithm Number (§9.4.1.1).
    algorithm: 'int'
    #: Authentication Transaction Sequence Number (§9.4.1.2).
    sequence: 'int'
    #: Status Code (§9.4.1.9).
    status_code: 'int'
    #: The elements that follow, or :obj:`None` for an algorithm whose fields
    #: are not read.
    elements: 'Optional[tuple[Element, ...]]'

    if TYPE_CHECKING:
        def __init__(self, algorithm: 'int', sequence: 'int', status_code: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     elements: 'Optional[tuple[Element, ...]]') -> 'None': ...  # pylint: disable=unused-argument


class ElementData(Data):
    """Data model for the decoded data of an element.

    .. versionadded:: 1.12.0

    """


@info_final
class Element(Data):
    """Data model for an element (:ieee:`802.11-2020` §9.4.2.1).

    :attr:`data` holds the decoded data where the element's parser decodes
    :attr:`id`, or :attr:`extension` under Element ID Extension, and reads it
    exactly, and the raw octets otherwise.

    .. versionadded:: 1.12.0

    """

    #: Element ID.
    id: 'ElementID'
    #: Length, the octets after it, the Element ID Extension included.
    length: 'int'
    #: Element ID Extension, present only under the Element ID that announces
    #: one, and only where the Length holds it; :obj:`None` otherwise.
    extension: 'Optional[ElementIDExtension]'
    #: Data, decoded or as raw octets, the Element ID Extension left out.
    data: 'ElementData | bytes'

    if TYPE_CHECKING:
        def __init__(self, id: 'ElementID', length: 'int', extension: 'Optional[ElementIDExtension]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin
                     data: 'ElementData | bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class SSID(ElementData):
    """Data model for the SSID element (:ieee:`802.11-2020` §9.4.2.2).

    .. versionadded:: 1.12.0

    """

    #: SSID, up to 32 octets; no encoding is assumed.
    ssid: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, ssid: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Rate(Data):
    """Data model for one octet of a Supported Rates and BSS Membership
    Selectors element (:ieee:`802.11-2020` §9.4.2.3).

    .. versionadded:: 1.12.0

    """

    #: Whether the rate is in the basic rate set, or :attr:`value` is a BSS
    #: membership selector (B7).
    basic: 'bool'
    #: A rate, in units of 500 kb/s, or a BSS membership selector (B0-B6).
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, basic: 'bool', value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class SupportedRates(ElementData):
    """Data model for the Supported Rates and BSS Membership Selectors element
    (:ieee:`802.11-2020` §9.4.2.3) and the Extended Supported Rates and BSS
    Membership Selectors element (§9.4.2.13).

    .. versionadded:: 1.12.0

    """

    #: The rates and selectors, one per octet, up to 8 in the first element
    #: and up to 255 in the second.
    rates: 'tuple[Rate, ...]'

    if TYPE_CHECKING:
        def __init__(self, rates: 'tuple[Rate, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class DSSSParameterSet(ElementData):
    """Data model for the DSSS Parameter Set element (:ieee:`802.11-2020` §9.4.2.4).

    .. versionadded:: 1.12.0

    """

    #: Current Channel.
    current_channel: 'int'

    if TYPE_CHECKING:
        def __init__(self, current_channel: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class TIM(ElementData):
    """Data model for the TIM element (:ieee:`802.11-2020` §9.4.2.5).

    .. versionadded:: 1.12.0

    """

    #: DTIM Count.
    dtim_count: 'int'
    #: DTIM Period.
    dtim_period: 'int'
    #: B0 of Bitmap Control, the Traffic Indicator.
    traffic_indicator: 'bool'
    #: B1-B7 of Bitmap Control, the Bitmap Offset.
    bitmap_offset: 'int'
    #: Partial Virtual Bitmap, 1 to 251 octets.
    partial_virtual_bitmap: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, dtim_count: 'int', dtim_period: 'int', traffic_indicator: 'bool',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     bitmap_offset: 'int', partial_virtual_bitmap: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


class CountryTriplet(Data):
    """Data model for a triplet of the Country element (:ieee:`802.11-2020` §9.4.2.8).

    .. versionadded:: 1.12.0

    """


@info_final
class SubbandTriplet(CountryTriplet):
    """Data model for a Subband triplet of the Country element, whose first
    octet is up to 200 (:ieee:`802.11-2020` §9.4.2.8).

    .. versionadded:: 1.12.0

    """

    #: First Channel Number.
    first_channel: 'int'
    #: Number of Channels.
    number_of_channels: 'int'
    #: Maximum Transmit Power Level, in dBm, signed.
    max_tx_power: 'int'

    if TYPE_CHECKING:
        def __init__(self, first_channel: 'int', number_of_channels: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     max_tx_power: 'int') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class OperatingTriplet(CountryTriplet):
    """Data model for an Operating triplet of the Country element, whose
    first octet is 201 or more (:ieee:`802.11-2020` §9.4.2.8).

    .. versionadded:: 1.12.0

    """

    #: Operating Extension Identifier.
    operating_extension_id: 'int'
    #: Operating Class.
    operating_class: 'int'
    #: Coverage Class.
    coverage_class: 'int'

    if TYPE_CHECKING:
        def __init__(self, operating_extension_id: 'int', operating_class: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     coverage_class: 'int') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Country(ElementData):
    """Data model for the Country element (:ieee:`802.11-2020` §9.4.2.8).

    .. versionadded:: 1.12.0

    """

    #: Country String, the country code and the environment in three octets.
    country: 'bytes'
    #: The triplets, at least one.
    triplets: 'tuple[CountryTriplet, ...]'
    #: Pad, the octet that evens the Length after an even number of
    #: triplets; :obj:`None` after an odd number.
    pad: 'Optional[int]'

    if TYPE_CHECKING:
        def __init__(self, country: 'bytes', triplets: 'tuple[CountryTriplet, ...]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     pad: 'Optional[int]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class HTCapabilities(ElementData):
    """Data model for the HT Capabilities element (:ieee:`802.11-2020` §9.4.2.56).

    Each field is kept whole, numeric ones as little-endian integers.

    .. versionadded:: 1.12.0

    """

    #: HT Capability Information, 2 octets.
    capability_information: 'int'
    #: A-MPDU Parameters, 1 octet.
    ampdu_parameters: 'int'
    #: Supported MCS Set, 16 octets.
    supported_mcs_set: 'bytes'
    #: HT Extended Capabilities, 2 octets.
    extended_capabilities: 'int'
    #: Transmit Beamforming Capabilities, 4 octets.
    txbf_capabilities: 'int'
    #: ASEL Capabilities, 1 octet.
    asel_capabilities: 'int'

    if TYPE_CHECKING:
        def __init__(self, capability_information: 'int', ampdu_parameters: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     supported_mcs_set: 'bytes', extended_capabilities: 'int',  # pylint: disable=unused-argument
                     txbf_capabilities: 'int', asel_capabilities: 'int') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class Suite(Data):
    """Data model for a cipher or AKM suite selector of the RSNE
    (:ieee:`802.11-2020` §9.4.2.24.2 and §9.4.2.24.3).

    .. versionadded:: 1.12.0

    """

    #: OUI or CID, three octets.
    oui: 'bytes'
    #: Suite Type.
    type: 'int'

    if TYPE_CHECKING:
        def __init__(self, oui: 'bytes', type: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


@info_final
class RSN(ElementData):
    """Data model for the RSNE, version 1 (:ieee:`802.11-2020` §9.4.2.24.1).

    Every field after Version is optional, and one absent leaves out every
    field after it: each is :obj:`None` from the first the element ends before.

    .. versionadded:: 1.12.0

    """

    #: Version.
    version: 'int'
    #: Group Data Cipher Suite.
    group_data_cipher: 'Optional[Suite]'
    #: Pairwise Cipher Suite List, its count implied.
    pairwise_ciphers: 'Optional[tuple[Suite, ...]]'
    #: AKM Suite List, its count implied.
    akm_suites: 'Optional[tuple[Suite, ...]]'
    #: RSN Capabilities, kept whole.
    rsn_capabilities: 'Optional[int]'
    #: PMKID List, 16 octets each, its count implied.
    pmkids: 'Optional[tuple[bytes, ...]]'
    #: Group Management Cipher Suite.
    group_management_cipher: 'Optional[Suite]'

    if TYPE_CHECKING:
        def __init__(self, version: 'int', group_data_cipher: 'Optional[Suite]',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     pairwise_ciphers: 'Optional[tuple[Suite, ...]]',  # pylint: disable=unused-argument
                     akm_suites: 'Optional[tuple[Suite, ...]]', rsn_capabilities: 'Optional[int]',  # pylint: disable=unused-argument
                     pmkids: 'Optional[tuple[bytes, ...]]',  # pylint: disable=unused-argument
                     group_management_cipher: 'Optional[Suite]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class HTOperation(ElementData):
    """Data model for the HT Operation element (:ieee:`802.11-2020` §9.4.2.57).

    .. versionadded:: 1.12.0

    """

    #: Primary Channel.
    primary_channel: 'int'
    #: HT Operation Information, 5 octets, as a little-endian integer.
    information: 'int'
    #: Basic HT-MCS Set, 16 octets.
    basic_mcs_set: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, primary_channel: 'int', information: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     basic_mcs_set: 'bytes') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class VHTCapabilities(ElementData):
    """Data model for the VHT Capabilities element (:ieee:`802.11-2020` §9.4.2.157).

    .. versionadded:: 1.12.0

    """

    #: VHT Capabilities Information, 4 octets, as a little-endian integer.
    information: 'int'
    #: Supported VHT-MCS and NSS Set, 8 octets, as a little-endian integer.
    mcs_nss_set: 'int'

    if TYPE_CHECKING:
        def __init__(self, information: 'int', mcs_nss_set: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class VHTOperation(ElementData):
    """Data model for the VHT Operation element (:ieee:`802.11-2020` §9.4.2.158).

    .. versionadded:: 1.12.0

    """

    #: Channel Width.
    channel_width: 'int'
    #: Channel Center Frequency Segment 0.
    ccfs0: 'int'
    #: Channel Center Frequency Segment 1.
    ccfs1: 'int'
    #: Basic VHT-MCS and NSS Set, 2 octets, as a little-endian integer.
    basic_mcs_nss_set: 'int'

    if TYPE_CHECKING:
        def __init__(self, channel_width: 'int', ccfs0: 'int', ccfs1: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     basic_mcs_nss_set: 'int') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class VendorSpecific(ElementData):
    """Data model for the Vendor Specific element (:ieee:`802.11-2020` §9.4.2.25).

    The Organization Identifier is read as three octets, an OUI or CID; the
    last two octets of a five-octet OUI-36 stay in :attr:`data`.

    .. versionadded:: 1.12.0

    """

    #: Organization Identifier, three octets.
    oui: 'bytes'
    #: Vendor-specific content.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, oui: 'bytes', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class HECapabilities(ElementData):
    """Data model for the HE Capabilities element (:ieee:`802.11ax-2021` §9.4.2.248).

    The Supported HE-MCS And NSS Set holds 4 octets, 4 more where B3 of HE
    PHY Capabilities Information (160 MHz) is set, and 4 more where B4
    (80+80 MHz) is; PPE Thresholds is present where B55 is set.

    .. versionadded:: 1.12.0

    """

    #: HE MAC Capabilities Information, 6 octets, as a little-endian integer.
    mac_capabilities: 'int'
    #: HE PHY Capabilities Information, 11 octets, as a little-endian integer.
    phy_capabilities: 'int'
    #: Supported HE-MCS And NSS Set, 4, 8 or 12 octets.
    mcs_nss_set: 'bytes'
    #: PPE Thresholds, or :obj:`None` where absent.
    ppe_thresholds: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, mac_capabilities: 'int', phy_capabilities: 'int', mcs_nss_set: 'bytes',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     ppe_thresholds: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument


@info_final
class HEOperation(ElementData):
    """Data model for the HE Operation element (:ieee:`802.11ax-2021` §9.4.2.249).

    HE Operation Parameters announces the optional fields: B14 VHT Operation
    Information, B15 Max Co-Hosted BSSID Indicator, and B17 6 GHz Operation
    Information.

    .. versionadded:: 1.12.0

    """

    #: HE Operation Parameters, 3 octets, as a little-endian integer.
    parameters: 'int'
    #: BSS Color Information.
    bss_color_information: 'int'
    #: Basic HE-MCS And NSS Set, 2 octets, as a little-endian integer.
    basic_mcs_nss_set: 'int'
    #: VHT Operation Information, 3 octets, or :obj:`None` where absent.
    vht_operation_information: 'Optional[bytes]'
    #: Max Co-Hosted BSSID Indicator, or :obj:`None` where absent.
    max_cohosted_bssid_indicator: 'Optional[int]'
    #: 6 GHz Operation Information, 5 octets, or :obj:`None` where absent.
    six_ghz_operation_information: 'Optional[bytes]'

    if TYPE_CHECKING:
        def __init__(self, parameters: 'int', bss_color_information: 'int',  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
                     basic_mcs_nss_set: 'int', vht_operation_information: 'Optional[bytes]',  # pylint: disable=unused-argument
                     max_cohosted_bssid_indicator: 'Optional[int]',  # pylint: disable=unused-argument
                     six_ghz_operation_information: 'Optional[bytes]') -> 'None': ...  # pylint: disable=unused-argument
