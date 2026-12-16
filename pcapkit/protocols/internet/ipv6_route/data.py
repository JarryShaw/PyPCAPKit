# -*- coding: utf-8 -*-
"""data model for IPv6 Routing Header"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv6Address

    from pcapkit.const.ipv6.routing import Routing
    from pcapkit.const.ipv6.srh_tlv import SRHTLV
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.corekit.infoclass import OrderedMultiInfo
    from pcapkit.corekit.multidict import OrderedMultiDict
    from pcapkit.protocols.internet.ipv6_route.protocol import SRHAuthStatus

__all__ = [
    'IPv6_Route',

    'UnknownType', 'SourceRoute', 'Type2', 'RPL', 'SRH', 'CRH',

    'SRHFlags',

    'TLV',
    'UnknownTLV', 'PadTLV', 'HMACTLV',
]


class IPv6_Route(Protocol):
    """Data model for IPv6-Route protocol."""

    #: Next header.
    next: 'TransType'
    #: Header length, in octets, decoded from ``Hdr Ext Len``.
    length: 'int'
    #: Routing type.
    type: 'Routing'
    #: Segments left.
    seg_left: 'int'


@info_final
class UnknownType(IPv6_Route):
    """Data model for IPv6-Route unknown type."""

    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class SourceRoute(IPv6_Route):
    """Data model for IPv6-Route Source Route data type.

    .. versionchanged:: 1.5.0

       New required field ``reserved`` (:issue:`1223`).

    .. versionchanged:: 1.10.0

       New field ``padding`` (:issue:`3380`).

    """

    #: The four reserved octets, as captured.
    reserved: 'bytes'
    #: Source addresses.
    ip: 'tuple[IPv6Address, ...]'

    if TYPE_CHECKING:
        #: Octets ``Hdr Ext Len`` declares past the addresses, present only
        #: when there are any.
        padding: 'bytes'

        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     reserved: 'bytes', ip: 'tuple[IPv6Address, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class Type2(IPv6_Route):
    """Data model for IPv6-Route Type 2 data type.

    .. versionchanged:: 1.5.0

       New required field ``reserved`` (:issue:`1223`).

    .. versionchanged:: 1.10.0

       New field ``padding`` (:issue:`3270`).

    """

    #: The four reserved octets, as captured.
    reserved: 'bytes'
    #: Address.
    ip: 'IPv6Address'

    if TYPE_CHECKING:
        #: Octets ``Hdr Ext Len`` declares past the home address, present only
        #: when there are any.
        padding: 'bytes'

        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     reserved: 'bytes', ip: 'IPv6Address') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class RPL(IPv6_Route):
    """Data model for RPL Source data type.

    .. versionchanged:: 1.5.0

       New required fields ``reserved`` (:issue:`1235`) and ``padding``
       (:issue:`1223`).

    """

    #: CmprI.
    cmpr_i: 'int'
    #: CmprE.
    cmpr_e: 'int'
    #: Pad.
    pad: 'int'
    #: Reserved bits, carried verbatim so that a rebuild reproduces them.
    reserved: 'int'
    #: Addresses, and last, raw, any octets past ``Addresses[n]`` that a count
    #: :rfc:`6554#section-4.2` does not divide leaves (:issue:`3270`).
    ip: 'tuple[IPv6Address | bytes, ...]'
    #: The ``Pad`` octets after the addresses, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     cmpr_i: 'int', cmpr_e: 'int', pad: 'int', reserved: 'int', ip: 'tuple[IPv6Address | bytes, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class SRHFlags(Data):
    """Data model for IPv6-Route Segment Routing Header flags.

    .. versionadded:: 1.13.0

    """

    #: O-flag [:rfc:`9259#section-2`].
    oam: 'bool'
    #: The flag bits the IANA registry leaves unassigned, as captured, as an
    #: integer over the flags octet with the O-flag cleared.
    unassigned: 'int'

    if TYPE_CHECKING:
        def __init__(self, oam: 'bool', unassigned: 'int') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class SRH(IPv6_Route):
    """Data model for IPv6-Route Segment Routing Header data type.

    .. versionadded:: 1.13.0

    """

    #: Last Entry.
    last_entry: 'int'
    #: Flags.
    flags: 'SRHFlags'
    #: Tag.
    tag: 'int'
    #: Segment List, ``Segment List[0]`` first.
    segments: 'tuple[IPv6Address, ...]'
    #: TLVs.
    tlvs: 'OrderedMultiInfo[SRHTLV, TLV]'

    if TYPE_CHECKING:
        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     last_entry: 'int', flags: 'SRHFlags', tag: 'int', segments: 'tuple[IPv6Address, ...]',
                     tlvs: 'OrderedMultiDict[SRHTLV, TLV]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class CRH(IPv6_Route):
    """Data model for IPv6-Route CRH-16 and CRH-32 data types.

    .. versionadded:: 1.13.0

    """

    #: Segment Identifiers, ``SID[0]`` first, those past the last one included,
    #: which are ``0`` where a header is padded [:rfc:`9631#section-3`].
    sids: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, next: 'TransType', length: 'int', type: 'Routing', seg_left: 'int',
                     sids: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


class TLV(Data):
    """Data model for IPv6-Route Segment Routing Header TLVs.

    .. versionadded:: 1.13.0

    """

    #: Type.
    type: 'SRHTLV'
    #: Whether the TLV data can change en route, the high bit of its type.
    change: 'bool'
    #: Length of the whole TLV, its ``Type`` and ``Length`` octets included.
    length: 'int'


@info_final
class UnknownTLV(TLV):
    """Data model for IPv6-Route Segment Routing Header TLVs of no format of their own.

    .. versionadded:: 1.13.0

    """

    #: Variable-length data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'SRHTLV', change: 'bool', length: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class PadTLV(TLV):
    """Data model for IPv6-Route Segment Routing Header padding TLVs.

    .. versionadded:: 1.13.0

    """

    #: Padding, as captured; empty for a ``Pad1`` TLV.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'SRHTLV', change: 'bool', length: 'int', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long


@info_final
class HMACTLV(TLV):
    """Data model for IPv6-Route Segment Routing Header HMAC TLVs.

    .. versionadded:: 1.13.0

    """

    #: ``D`` flag, that Destination Address verification is disabled.
    dst_disabled: 'bool'
    #: ``RESERVED`` bits, as captured.
    reserved: 'int'
    #: HMAC Key ID.
    key_id: 'int'
    #: HMAC.
    hmac: 'bytes'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`hmac`, present only under an
        #: :class:`~pcapkit.protocols.internet.ipv6_route.protocol.SRHContext`.
        hmac_status: 'SRHAuthStatus'

        def __init__(self, type: 'SRHTLV', change: 'bool', length: 'int', dst_disabled: 'bool', reserved: 'int',
                     key_id: 'int', hmac: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,multiple-statements,super-init-not-called,redefined-builtin,line-too-long
