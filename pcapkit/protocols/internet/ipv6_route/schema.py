# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for IPv6 Routing Header"""

import ipaddress
from typing import TYPE_CHECKING, cast

from pcapkit.const.ipv6.routing import Routing as Enum_Routing
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.fields.collections import ListField
from pcapkit.corekit.fields.ipaddress import IPv6AddressField
from pcapkit.corekit.fields.misc import PayloadField, SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field
from pcapkit.corekit.fields.strings import BitField, BytesField, PaddingField
from pcapkit.corekit.schema.ext_len import ext_len_to_octets
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities import config
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = [
    'IPv6_Route',

    'RoutingType',
    'UnknownType', 'SourceRoute', 'Type2', 'RPL',
]

if TYPE_CHECKING:
    from ipaddress import IPv6Address
    from typing import Any, Optional

    from pcapkit.corekit.fields.field import FieldBase as Field
    from pcapkit.protocols.protocol import ProtocolBase

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing_extensions import TypedDict

    class CmprInfo(TypedDict):
        """Prefix-compression counts, two nibbles of a single octet."""

        cmpr_i: int
        cmpr_e: int

    class PadInfo(TypedDict):
        """Padding length and reserved."""

        pad_len: int
        reserved: int


def ipv6_route_data_length(hdr_ext_len: 'int') -> 'int':
    """Length, in octets, of the IPv6-Route type-specific data for a given ``Hdr Ext Len``.

    Per :rfc:`8200#section-4.4`, ``Hdr Ext Len`` is *"the length of the
    Routing header in 8-octet units, not including the first 8 octets"* --
    i.e. the total on-the-wire header is ``8 + 8 * hdr_ext_len`` octets. Of
    that, the 4 octets of ``next``/``length``/``type``/``seg_left`` are not
    part of the type-specific data, so the data itself -- what
    :func:`ipv6_route_data_selector` hands to the nested
    :class:`~pcapkit.protocols.internet.ipv6_route.schema.RoutingType` schema -- is ``4 + 8 *
    hdr_ext_len`` octets. This is the single place that arithmetic is done on the read side; see
    :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_hdr_ext_len` for its inverse on
    the write side. Dropping the ``4 +`` would leave the data length 4 octets short.

    Args:
        hdr_ext_len: raw ``Hdr Ext Len`` field value, as read off the wire.

    Returns:
        Length, in octets, of the type-specific data.

    """
    return 4 + hdr_ext_len * 8


def ipv6_route_header_length(hdr_ext_len: 'int') -> 'int':
    """Total length, in octets, of the on-the-wire IPv6-Route header for a given ``Hdr Ext Len``.

    The fixed 4 octets and the type-specific data of :func:`ipv6_route_data_length`
    together, which :func:`~pcapkit.corekit.schema.ext_len.ext_len_to_octets` gives.
    Each ``_read_data_type_*`` in :mod:`pcapkit.protocols.internet.ipv6_route.protocol`
    reports it as the parsed route data's ``.length``, which
    :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route.read`
    subtracts from the outer packet length to find the next layer's.
    :func:`~pcapkit.corekit.schema.ext_len.octets_to_ext_len` is its inverse, which
    :meth:`~pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route._make_data`
    passes back as ``hdr_ext_len``.

    Args:
        hdr_ext_len: raw ``Hdr Ext Len`` field value, as read off the wire.

    Returns:
        Total length, in octets, of the on-the-wire IPv6-Route header.

    """
    return ext_len_to_octets(hdr_ext_len)


def ipv6_route_scapy_tail(hdr_ext_len: 'int', type: 'Enum_Routing | int', *, held: 'Optional[int]' = None) -> 'int':
    """Octets of an IPv6-Route header that Scapy 2.8.0 hands to the next layer.

    Scapy 2.8.0's :file:`scapy/layers/inet6.py` reads every routing type but a
    Segment Routing Header as ``IPv6ExtHdrRouting``, whose
    ``IP6ListField.getfield`` reads ``8 * Hdr Ext Len`` octets as whole 16-octet
    addresses and leaves a remainder short of one to the payload. So under
    :data:`~pcapkit.utilities.config.MIMIC` set to ``'scapy'`` an odd
    ``Hdr Ext Len`` leaves the next layer the header's last eight octets
    (:issue:`3380`, :issue:`3405`), and where the octets end before them, those
    past the whole addresses they hold (:issue:`3398`).
    ``IPv6ExtHdrSegmentRouting`` reads a Segment Routing Header by its own
    fields.

    Args:
        hdr_ext_len: raw ``Hdr Ext Len`` field value, as read off the wire.
        type: Routing type.
        held: Octets of the header, and of what follows it, that the data
            holds; :obj:`None` for the whole header.

    Returns:
        For such a header, the octets ``Hdr Ext Len`` declares past those Scapy
        reads, ``8`` where ``held`` reaches the last eight or is short of the
        eight fixed octets, which Scapy cannot read. ``0`` otherwise.

    """
    if config.MIMIC != 'scapy' or not hdr_ext_len % 2 or type == Enum_Routing.Segment_Routing_Header:
        return 0
    total = ipv6_route_header_length(hdr_ext_len)
    if held is None or held < 8:
        return 8
    return total - 8 - (min(held, total) - 8) // 16 * 16


def ipv6_route_data_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`IPv6_Route.data` field.

    Args:
        pkt: Packet data.

    Returns:
        A :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`~pcapkit.protocols.internet.ipv6_route.schema.RoutingType`
        instance based on :attr:`IPv6_Route.type <pcapkit.protocols.internet.ipv6_route.schema.IPv6_Route.type>`,
        short of the octets :func:`ipv6_route_scapy_tail` leaves the next
        layer.

    """
    type = cast('Enum_Routing', pkt['type'])
    length = cast('int', pkt['length'])
    schema = RoutingType.registry[type]
    # NOTE: Scapy 2.8.0 reads no cut in an odd header but an SRH, only the whole addresses held, so
    # its span ends with them where the data does, which leaves the cut to the next layer (#3398).
    left = cast('Optional[int]', pkt.get('__length__'))
    tail = ipv6_route_scapy_tail(length, type, held=None if left is None else 4 + left)
    # NOTE: The data ends with its span, so a Type 2 home address a Hdr Ext Len below 2 cuts is
    # the short read it records, with no overrun warned of (#3270).
    return SchemaField(length=ipv6_route_data_length(length) - tail, schema=schema,
                       packet={'__data_end__': True})


@schema_final
class IPv6_Route(Schema):
    """Header schema for IPv6-Route packet."""

    #: Next header.
    next: 'Enum_TransType' = EnumField(length=1, namespace=Enum_TransType)
    #: Header extension length.
    length: 'int' = UInt8Field()
    #: Routing type.
    type: 'Enum_Routing' = EnumField(length=1, namespace=Enum_Routing)
    #: Segments left.
    seg_left: 'int' = UInt8Field()
    #: Routing data.
    data: 'RoutingType' = SwitchField(
        selector=ipv6_route_data_selector,
    )
    #: Payload.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, next: 'Enum_TransType', length: 'int', type: 'Enum_Routing',
                     seg_left: 'int', data: 'bytes | RoutingType', payload: 'ProtocolBase | Schema | bytes') -> 'None': ...


class RoutingType(EnumSchema[Enum_Routing]):
    """Header schema for IPv6-Route type-specific routing data."""

    __default__ = lambda: UnknownType


@schema_final
class UnknownType(RoutingType):
    """Header schema for IPv6-Route unknown type routing data."""

    #: Type-specific data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['__length__'])

    if TYPE_CHECKING:
        def __init__(self, data: 'bytes') -> 'None': ...


@schema_final
class SourceRoute(RoutingType, code=Enum_Routing.Source_Route):
    """Header schema for IPv6-Route source route routing data.

    .. versionchanged:: 1.10.0

       New field :attr:`padding` (:issue:`3380`), an address wide where
       ``Hdr Ext Len`` cuts one (:issue:`3439`).

    """

    #: Reserved.
    reserved: 'bytes' = PaddingField(length=4)
    #: Addresses. ``Hdr Ext Len`` is twice their number (:rfc:`2460#section-4.4`,
    #: the only text giving the Type 0 layout: :rfc:`8200` obsoletes it, and
    #: :rfc:`5095` deprecates Type 0), so an odd one leaves eight octets past
    #: them, which are :attr:`padding`.
    ip: 'list[IPv6Address]' = ListField(
        length=lambda pkt: pkt['__length__'] // 16 * 16,
        item_type=IPv6AddressField(),
    )
    #: Octets ``Hdr Ext Len`` declares past the addresses, which
    #: :rfc:`2460#section-4.4` fixes at none: part of one more address, so the
    #: field is an address wide and the header cutting it is its short read.
    padding: 'bytes' = PayloadField(length=lambda pkt: 16 if pkt['__length__'] % 16 else 0, default=b'')

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', ip: 'list[IPv6Address | str | int | bytes]',
                     padding: 'bytes' = b'') -> 'None': ...


@schema_final
class Type2(RoutingType, code=Enum_Routing.Type_2_Routing_Header):
    """Header schema for IPv6-Route type 2 routing data.

    .. versionchanged:: 1.10.0

       New field :attr:`padding` (:issue:`3270`).

    """

    #: Reserved.
    reserved: 'bytes' = PaddingField(length=4)
    #: Home address.
    ip: 'IPv6Address' = IPv6AddressField()
    #: Octets ``Hdr Ext Len`` declares past the home address, which
    #: :rfc:`6275#section-6.4.1` fixes at none.
    padding: 'bytes' = PayloadField(default=b'')

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', ip: 'IPv6Address | str | int | bytes',
                     padding: 'bytes' = b'') -> 'None': ...


@schema_final
class RPL(RoutingType, code=Enum_Routing.RPL_Source_Route_Header):
    """Header schema for IPv6-Route RPL routing data.

    .. versionremoved:: 1.5.0

       ``cmpr_i`` and ``cmpr_e``, which are the keys of :attr:`cmpr`
       (:issue:`1456`).

    """

    #: CmprI and CmprE -- two 4-bit counts sharing one octet.
    #:
    #: NOTE: :rfc:`6554#section-3` gives each as a *"4-bit unsigned integer"*,
    #: the high and low nibble of one octet. With :attr:`pad` -- ``Pad`` (4 bits)
    #: and ``Reserved`` (20 bits) -- they form the 32-bit word that section
    #: draws; the split falls on the octet boundary between ``CmprE`` and ``Pad``.
    cmpr: 'CmprInfo' = BitField(length=1, namespace={
        'cmpr_i': (0, 4),
        'cmpr_e': (4, 4),
    })
    #: Padding length and reserved.
    pad: 'PadInfo' = BitField(length=3, namespace={
        'pad_len': (0, 4),
        'reserved': (4, 20),
    })
    #: Addresses.
    addresses: 'bytes' = ListField(
        length=lambda pkt: pkt['__length__'] - max(pkt['pad']['pad_len'] - pkt['__rpl_tail__'], 0),
    )
    #: Padding, short of the octets
    #: :func:`~pcapkit.protocols.internet.ipv6_route.schema.ipv6_route_scapy_tail`
    #: leaves the next layer.
    padding: 'bytes' = PaddingField(length=lambda pkt: max(pkt['pad']['pad_len'] - pkt['__rpl_tail__'], 0))

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for unpacking process.

        Args:
            packet: packet data

        """
        # NOTE: The data selector's span ends short of the octets Scapy 2.8.0 hands on, so the addresses
        # keep the offsets Hdr Ext Len gives them, and Pad loses its octets first (#3405).
        span = packet.get('__length__')
        packet['__rpl_tail__'] = ipv6_route_scapy_tail(
            packet['length'], packet['type'], held=None if span is None else 4 + span,
        ) if 'type' in packet else 0

        # NOTE: Keep the declared span for post_process to split ``Addresses[1..n]`` by, as
        # ``__length__`` is zero by then; pack calls this before setting it, needing no span.
        if '__length__' in packet:
            packet['__rpl_length__'] = packet['__length__'] + packet['__rpl_tail__']

    def pre_pack(self, packet: 'dict[str, Any]') -> 'None':
        """Prepare ``packet`` data for packing process.

        Args:
            packet: packet data

        """
        # NOTE: A pack writes all ``Pad`` octets; ``IPv6_Route._make_data_type_rpl`` cuts a rebuild back
        # to those its parse read (#3405).
        packet['__rpl_tail__'] = 0

    def post_process(self, packet: 'dict[str, Any]') -> 'Schema':
        """Revise ``schema`` data after unpacking process.

        Args:
            packet: Unpacked data.

        Returns:
            Revised schema.

        """
        buffer = self.addresses
        if not isinstance(buffer, bytes):
            # NOTE: Built via ``make``, ``addresses`` holds compressed ``bytes`` packed as is, but
            # ``ip`` must still be set, as IPv6_Route.read hands this schema to _read_data_type_rpl.
            self.ip = [
                cast('IPv6Address', ipaddress.ip_address(item))
                if isinstance(item, bytes) and len(item) == 16 else item
                for item in buffer
            ]
            return self

        dst_val = cast('Optional[IPv6Address]', packet.get('dst'))
        dst = dst_val.packed if dst_val is not None else None

        cmpr_i = self.cmpr['cmpr_i']
        cmpr_e = self.cmpr['cmpr_e']

        ilen = 16 - cmpr_i
        elen = 16 - cmpr_e

        # NOTE: Split by the declared span, not the octets read, which on a cut capture decode
        # ``Addresses[1]`` as ``Addresses[n]``; _read_data_type_rpl rejects a malformed span.
        declared = packet.get('__rpl_length__', len(buffer) + 4 + self.pad['pad_len'])
        area = max(declared - 4 - self.pad['pad_len'], 0)
        widths = [ilen] * (max(area - elen, 0) // ilen) + [elen]

        # NOTE: Only an item read at full width is decoded; a truncated one stays raw, without
        # the ``dst`` prefix, so a rebuild writes it back, and one cut off is not listed.
        addr = []  # type: list[IPv6Address | bytes]
        counter = 0
        for index, width in enumerate(widths):
            buf = buffer[counter:counter + width]
            counter += width
            if not buf:
                break
            if len(buf) < width:
                addr.append(buf)
                break

            cmpr = cmpr_e if index == len(widths) - 1 else cmpr_i
            if dst is not None:
                addr.append(cast('IPv6Address', ipaddress.ip_address(dst[:cmpr] + buf)))
            elif cmpr == 0:
                addr.append(cast('IPv6Address', ipaddress.ip_address(buf)))
            else:
                addr.append(buf)
        else:
            # NOTE: Octets a count RFC 6554 s4.2 does not divide leaves past ``Addresses[n]``
            # stay raw after it, so a rebuild writes them back (#3270).
            if counter < len(buffer):
                addr.append(buffer[counter:])

        self.ip = addr
        return self

    if TYPE_CHECKING:
        #: Addresses (SRH prefix compression decoded).
        ip: 'list[IPv6Address | bytes]'

        def __init__(self, cmpr: 'CmprInfo', pad: 'PadInfo',
                     addresses: 'list[bytes]', padding: 'bytes') -> 'None': ...
