# -*- coding: utf-8 -*-
"""DPKT Tools
================

.. module:: pcapkit.toolkit.dpkt

:mod:`pcapkit.toolkit.dpkt` contains the adapters for the `DPKT`_ engine.
The reassembly and flow tracing adapters return the data their
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` if the frame
cannot be used for it.

"""
import copy
import decimal
import ipaddress
import struct
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.corekit.const.capture import RESOLUTION, RESOLUTION_PLACES
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.foundation.reassembly.ip.data import Packet as IP_Packet
from pcapkit.foundation.reassembly.sctp.data import Packet as SCTP_Packet
from pcapkit.foundation.reassembly.tcp.data import Packet as TCP_Packet
from pcapkit.foundation.traceflow.data import FrameRecord
from pcapkit.foundation.traceflow.ip.data import Packet as TF_IP_Packet
from pcapkit.foundation.traceflow.sctp.data import Packet as TF_SCTP_Packet
from pcapkit.foundation.traceflow.tcp.data import Packet as TF_TCP_Packet
from pcapkit.foundation.traceflow.udp.data import Packet as TF_UDP_Packet
from pcapkit.protocols.misc.pcap.frame.data import FrameInfo as Data_FrameInfo
from pcapkit.toolkit.pcap import _sctp_stops, _tls_segment
from pcapkit.utilities.exceptions import UnsupportedCall

if TYPE_CHECKING:
    from decimal import Decimal
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Optional

    from dpkt.dpkt import Packet
    from dpkt.ip import IP
    from dpkt.ip6 import IP6, IP6FragmentHeader
    from dpkt.sctp import SCTP, Chunk
    from dpkt.tcp import TCP
    from dpkt.udp import UDP

    from pcapkit.const.reg.linktype import LinkType as Enum_LinkType

__all__ = [
    'RecordTimestamp', 'Timestamp', 'DecimalTimestamp', 'ipv6_hdr_len', 'attach_timestamp', 'packet2timestamp', 'attach_buffer', 'packet2bytes',
    'packet2frame', 'packet2chain', 'packet2dict',
    'ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'sctp_reassembly', 'tls_reassembly',
    'tcp_traceflow', 'udp_traceflow', 'ip_traceflow', 'sctp_traceflow',
]

#: Attribute a frame's capture timestamp is stashed under.
#:
#: `DPKT`_'s reader yields ``(timestamp, bytes)`` and only the bytes become a
#: packet, so :class:`~pcapkit.foundation.engines.dpkt.DPKT` stashes the
#: timestamp here for anything that reads a frame after the extraction loop.
TIMESTAMP_ATTR = '__pcapkit_timestamp__'

#: Attribute a frame's record octets are stashed under.
#:
#: A `DPKT`_ packet keeps no copy of the octets it was parsed from, and
#: serialising it again is not the same thing: ``dpkt.ip.IP.__bytes__``
#: recomputes a zeroed checksum and length and writes them back into the
#: packet, as do the transport layers beneath it. So the adapters below slice
#: the wire octets out of this buffer instead, which
#: :class:`~pcapkit.foundation.engines.dpkt.DPKT` attaches alongside
#: :data:`TIMESTAMP_ATTR`.
BUFFER_ATTR = '__pcapkit_buffer__'


class RecordTimestamp:
    """A record's capture timestamp, with what a PCAP frame record needs of it.

    The readers :class:`~pcapkit.foundation.engines.dpkt.DPKT` uses yield
    ``(timestamp, octets)`` and nothing else, so a record's exact timestamp, its
    resolution and its original length would be lost between the reader and
    :func:`packet2frame`. The engine's readers yield a :class:`Timestamp` or a
    :class:`DecimalTimestamp` instead, which *is* the value `DPKT`_ yields --
    so a stored frame's timestamp is unchanged by it -- and also
    carries what would otherwise be lost. Reassembly and flow tracing are handed a plain
    :obj:`float` of it (:issue:`1501`): of its exact value, since `DPKT`_'s
    own for a microsecond PCAP rounds twice (:issue:`1668`; see
    :func:`_capture_time`).

    A copy, a deep copy and a pickle at any protocol all rebuild a timestamp
    from what its :meth:`~object.__reduce__` returns, so each keeps the exact
    timestamp, the resolution and the original length.
    This class answers each of those protocols itself, ahead of the numeric base
    class: the pure-Python :class:`~decimal.Decimal` copies a subclass as
    ``type(self)(str(self))``, with the constructor's defaults for the rest
    (:issue:`1647`).

    """

    __slots__ = ()

    if TYPE_CHECKING:
        #: Exact timestamp, in seconds since the UNIX epoch.
        exact: 'Decimal'
        #: Timestamp resolution of the record, in units per second.
        resolution: 'int'
        #: Original length of the packet, or :data:`None` if unknown.
        orig_len: 'Optional[int]'

    def __reduce__(self) -> 'tuple[Any, ...]':
        raise NotImplementedError(f'{type(self).__name__} does not say how it is rebuilt')

    def __reduce_ex__(self, protocol: 'Any') -> 'tuple[Any, ...]':
        return self.__reduce__()

    def __copy__(self) -> 'Any':
        factory, args = self.__reduce__()
        return factory(*args)

    def __deepcopy__(self, memo: 'Any') -> 'Any':
        factory, args = self.__reduce__()
        return factory(*copy.deepcopy(args, memo))


class Timestamp(RecordTimestamp, float):
    """A :obj:`float` capture timestamp; see :class:`RecordTimestamp`.

    Args:
        value: The timestamp, as `DPKT`_ yields it.
        exact: Exact timestamp; ``value`` itself if not given.
        resolution: Timestamp resolution of the record, in units per second.
        orig_len: Original length of the packet, or :data:`None` if unknown.

    """

    __slots__ = ('exact', 'resolution', 'orig_len')

    def __new__(cls, value: 'Any' = 0.0, exact: 'Optional[Decimal]' = None,
                resolution: 'int' = RESOLUTION[False], orig_len: 'Optional[int]' = None) -> 'Timestamp':
        self = super().__new__(cls, value)
        self.exact = decimal.Decimal(float(self)) if exact is None else exact
        self.resolution = resolution
        self.orig_len = orig_len
        return self

    def __reduce__(self) -> 'tuple[Any, ...]':
        return type(self), (float(self), self.exact, self.resolution, self.orig_len)


class DecimalTimestamp(RecordTimestamp, decimal.Decimal):
    """A :class:`~decimal.Decimal` capture timestamp; see :class:`RecordTimestamp`.

    `DPKT`_ yields a :class:`~decimal.Decimal` for a nanosecond PCAP.

    Args:
        value: The timestamp, as `DPKT`_ yields it, which is exact.
        resolution: Timestamp resolution of the record, in units per second.
        orig_len: Original length of the packet, or :data:`None` if unknown.

    """

    __slots__ = ('exact', 'resolution', 'orig_len')

    def __new__(cls, value: 'Any' = '0', resolution: 'int' = RESOLUTION[True],
                orig_len: 'Optional[int]' = None) -> 'DecimalTimestamp':
        self = super().__new__(cls, value)
        self.exact = decimal.Decimal(self)
        self.resolution = resolution
        self.orig_len = orig_len
        return self

    def __reduce__(self) -> 'tuple[Any, ...]':
        return type(self), (str(self), self.resolution, self.orig_len)


def attach_timestamp(packet: 'Packet', timestamp: 'float') -> 'None':
    """Stash a frame's capture timestamp on the frame.

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, as `DPKT`_'s reader yielded it
            beside the record's octets.

    """
    setattr(packet, TIMESTAMP_ATTR, timestamp)


def packet2timestamp(packet: 'Packet') -> 'float':
    """Read back the capture timestamp of a DPKT packet.

    Args:
        packet: DPKT packet, as stored by
            :class:`~pcapkit.foundation.engines.dpkt.DPKT`.

    Returns:
        Capture timestamp of the packet, in seconds since the epoch. As
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` attaches it, that is a
        :class:`Timestamp`, or for a nanosecond PCAP file a
        :class:`DecimalTimestamp`, which is a :class:`~decimal.Decimal`
        subclass rather than a :obj:`float`.

    Raises:
        UnsupportedCall: If the packet carries no timestamp, i.e. it did not come
            through :class:`~pcapkit.foundation.engines.dpkt.DPKT`. Raised rather
            than defaulted, because a plausible-looking zero would silently
            misdate whatever was going to use it.

    """
    timestamp = getattr(packet, TIMESTAMP_ATTR, None)
    if timestamp is None:
        raise UnsupportedCall(
            f'{type(packet).__name__} carries no capture timestamp; only a frame read by '
            "'Extractor(engine=dpkt)' has one attached"
        )
    return cast('float', timestamp)


def _capture_time(timestamp: 'float | Decimal') -> 'float':
    """The capture timestamp reassembly and flow tracing are handed.

    Args:
        timestamp: Capture timestamp of the packet.

    Returns:
        The :obj:`float` nearest the exact timestamp. `DPKT`_ reads a
        microsecond PCAP's as ``tv_sec + tv_usec / 1e6``, which rounds twice,
        so can be an ulp off at a small ``tv_sec``:
        ``1.0036909999999999`` for ``1.003691`` (:issue:`1668`). A
        :class:`RecordTimestamp` is therefore read by its exact value. Any other
        timestamp -- one passed by hand, or yielded by a |dpkt|_ whose reader
        the engine could not extend -- carries none, and is handed on as it is.

    """
    if isinstance(timestamp, RecordTimestamp):
        return float(timestamp.exact)
    return float(timestamp)


def attach_buffer(packet: 'Packet', buffer: 'bytes') -> 'None':
    """Stash a frame's record octets on the frame.

    Args:
        packet: DPKT packet.
        buffer: Octets of the record the packet was parsed from, as `DPKT`_'s
            reader yielded them.

    """
    setattr(packet, BUFFER_ATTR, bytes(buffer))


def packet2bytes(packet: 'Packet') -> 'bytes':
    """Fetch the octets of a DPKT packet without modifying it.

    Args:
        packet: DPKT packet.

    Returns:
        The record octets attached by :func:`attach_buffer`, i.e. the frame as
        it was captured. A packet that carries none -- one built by hand rather
        than read by :class:`~pcapkit.foundation.engines.dpkt.DPKT` -- is
        serialised from a copy instead, so that `DPKT`_'s checksum and length
        recomputation never reaches the packet itself.

    """
    buffer = getattr(packet, BUFFER_ATTR, None)
    if buffer is not None:
        return cast('bytes', buffer)
    return copy.deepcopy(packet).pack()


def packet2frame(packet: 'Packet', timestamp: 'float | Decimal', *,
                 data_link: 'Enum_LinkType') -> 'FrameRecord':
    """Report a DPKT packet to the flow tracer, with its PCAP frame record.

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet. The one attached by
            :func:`attach_timestamp`, if any, is preferred, since it is the value
            `DPKT`_'s reader yielded.
        data_link: Data link type.

    Returns:
        The :func:`packet2dict` mapping of the packet, which every trace format
        but PCAP writes unchanged, carrying the captured octets, from
        :func:`packet2bytes`, the PCAP record header the PCAP trace dumper
        writes, and the exact timestamp it reads the header's resolution from.

    Note:
        The fraction in ``frame_info.ts_usec`` is in the capture's own resolution,
        and both it and ``orig_len`` come from the reader:
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` reads PCAP and PCAP-NG
        alike into a :class:`RecordTimestamp`. A timestamp that is not one
        -- a packet built by hand, or read by a |dpkt|_ whose reader the engine
        could not extend -- is read as `DPKT`_ yields it: a
        :class:`~decimal.Decimal` counts nanoseconds and a :obj:`float`
        microseconds, and the octets are taken to be whole.

    """
    stamp = getattr(packet, TIMESTAMP_ATTR, timestamp)
    octets = packet2bytes(packet)
    if isinstance(stamp, RecordTimestamp):
        epoch, resolution, orig_len = stamp.exact, stamp.resolution, stamp.orig_len
    elif isinstance(stamp, decimal.Decimal):
        epoch, resolution, orig_len = stamp, RESOLUTION[True], None
    else:
        epoch, resolution, orig_len = (round(decimal.Decimal(stamp), RESOLUTION_PLACES[False]),
                                       RESOLUTION[False], None)
    ts_sec = int(epoch)
    ts_usec = int((epoch - ts_sec) * RESOLUTION[resolution > RESOLUTION[False]])

    # the mapping carries plain value types rather than the timestamp subclasses,
    # so that the dict-capable trace formats write the same bytes as for a plain
    # timestamp (#1507)
    if isinstance(timestamp, float):
        timestamp = float(timestamp)
    elif isinstance(timestamp, decimal.Decimal):
        timestamp = decimal.Decimal(timestamp)
    return FrameRecord(
        packet2dict(packet, timestamp, data_link=data_link),
        packet=octets,
        frame_info=Data_FrameInfo(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            incl_len=len(octets),
            orig_len=len(octets) if orig_len is None else orig_len,
        ),
        time_epoch=decimal.Decimal(epoch),
    )


def _ipv6_ext_hdrs(ipv6: 'IP6') -> 'list[Any]':
    """Fetch an IPv6 packet's extension headers, in the order they were parsed.

    Args:
        ipv6: DPKT IPv6 packet.

    Returns:
        ``dpkt.ip6.IP6.all_extension_headers`` where `DPKT`_ recorded it,
        which keeps the on-wire order and any header type that occurs twice;
        otherwise the values of ``dpkt.ip6.IP6.extension_hdrs``, which
        ``dpkt.ip6.IP6.__len__`` falls back to in the same way.

    """
    ext_hdrs = getattr(ipv6, 'all_extension_headers', None)
    if ext_hdrs:
        return list(ext_hdrs)
    return list(getattr(ipv6, 'extension_hdrs', {}).values())


def _fragment_header(ipv6: 'IP6') -> 'Optional[IP6FragmentHeader]':
    """Fetch the IPv6 Fragment header of a DPKT IPv6 packet, if any.

    Args:
        ipv6: DPKT IPv6 packet.

    Returns:
        The first IPv6 Fragment header (:class:`dpkt.ip6.IP6FragmentHeader`) among
        its extension headers, in the order they were parsed (see
        :func:`_ipv6_ext_hdrs`); where `DPKT`_ recorded no order, the one
        ``dpkt.ip6.IP6.extension_hdrs`` keeps; or :data:`None` if there is none.

    Note:
        The first is the packet's own (:rfc:`8200#section-4.5`). Behind it, in a
        later fragment, `DPKT`_ may decode more extension headers from the
        fragment's data (see :func:`_later_fragment`), and
        ``dpkt.ip6.IP6.extension_hdrs`` keeps the last Fragment header among
        them rather than the first (:issue:`3232`).

    .. versionadded:: 1.10.0

    """
    import dpkt  # isort:skip

    if not getattr(ipv6, 'all_extension_headers', None):
        # NOTE: dpkt keeps each extension header under its protocol number, so 44 is a
        # Fragment header; the dict's value type cannot say so.
        return cast('Optional[IP6FragmentHeader]', getattr(ipv6, 'extension_hdrs', {}).get(44))
    return next((ext_hdr for ext_hdr in ipv6.all_extension_headers
                 if isinstance(ext_hdr, dpkt.ip6.IP6FragmentHeader)), None)


def _wire_hdr_len(packet: 'Packet', payload: 'Packet') -> 'int':
    """Calculate the octets a layer occupies before its payload begins.

    Args:
        packet: DPKT packet, i.e. one layer of a frame.
        payload: That layer's payload, i.e. ``packet.data``.

    Returns:
        The advance :meth:`~dpkt.dpkt.Packet.unpack` itself made to reach the
        payload.

        For IPv6 that is the fixed header plus each extension header's
        ``dpkt.ip6.IP6ExtensionHeader.length``, which is what
        :meth:`dpkt.ip6.IP6.unpack` walks the buffer by. It cannot be taken from
        ``len()``: ``dpkt.ip6.IP6.__len__`` sums ``len()`` of the extension
        headers instead, and that is 12 octets plus the *rest of the frame* for
        an Authentication header -- :class:`dpkt.ip6.IP6AHHeader` trims only into
        ``dpkt.ip6.IP6AHHeader.auth_data`` and leaves
        ``dpkt.dpkt.Packet.data`` running to the end of the buffer -- and 8
        octets short of the wire for a Routing header whose Hdr Ext Len is odd
        (:class:`dpkt.ip6.IP6RoutingHeader` keeps whole addresses only).

        Every other layer's ``len()`` does bound its payload, so the difference
        of the two is used there. For IPv4 that difference is the Internet
        Header Length, options included. An Ethernet frame's falls short of the
        wire where `DPKT`_ dropped some of its VLAN tags, which
        :func:`_layer2bytes` then finds (:issue:`1646`).

    """
    if hasattr(packet, 'extension_hdrs'):
        return packet.__hdr_len__ + sum(
            ext_hdr.length for ext_hdr in _ipv6_ext_hdrs(cast('IP6', packet))
        )
    return len(packet) - len(payload)


def _layer2bytes(packet: 'Packet', layer: 'Packet') -> 'tuple[bytes, bool]':
    """Fetch the octets of a layer of a DPKT packet, from its first octet on.

    Args:
        packet: DPKT packet, i.e. the outermost layer.
        layer: A layer nested within ``packet``.

    Returns:
        The octets, and whether they are the captured ones. With a buffer
        attached by :func:`attach_buffer` they are the record octets from the
        layer's offset to the end of the frame, so any link-layer trailer is
        still there for the caller to trim; otherwise they are the layer alone,
        serialised from a copy (see :func:`packet2bytes`).

        They are that serialisation too if the buffer does not carry the
        layer's own header where the walk above placed it. `DPKT`_ unpacks a
        header field by field and :meth:`~dpkt.dpkt.Packet.pack_hdr` packs those
        fields back without recomputing any of them, so the two agree octet for
        octet wherever the offset is right -- which makes this an exact check
        rather than a plausibility one. A misplaced slice would reach the
        reassembler as a believable datagram, invisible in its output, so it is
        never returned. `DPKT`_'s own lengths misplace the layers behind a stack
        of VLAN tags it reads in two goes, such as 802.1Q then 802.1ad, as it
        keeps only the last go's tags (:issue:`1646`), and behind a Cisco ISL
        header followed by an 802.1Q tag, which it keeps in place of the ISL
        one.

    """
    buffer = getattr(packet, BUFFER_ATTR, None)
    if buffer is not None:
        offset = 0
        current = packet
        while current is not layer:
            payload = getattr(current, 'data', None)
            if payload is None or isinstance(payload, (bytes, bytearray)):
                break
            offset += _wire_hdr_len(current, payload)
            current = payload
        else:
            wire = cast('bytes', buffer)[offset:]
            hdr_len = getattr(layer, '__hdr_len__', 0)
            if not hdr_len or wire[:hdr_len] == layer.pack_hdr():
                return wire, True
    return packet2bytes(layer), False


def _network(packet: 'Packet') -> 'Optional[IP | IP6]':
    """Fetch the network layer of a DPKT packet.

    Args:
        packet: DPKT packet, i.e. the outermost layer.

    Returns:
        The packet itself if it is an IPv4 or IPv6 packet, as `DPKT`_ reads every
        frame of a raw-IP link type (:issue:`1548`); otherwise the IPv4 or IPv6
        payload of its link layer, which `DPKT`_ names ``ip`` or ``ip6`` -- a
        bare IP packet names neither -- or :data:`None` if it has none.

    """
    import dpkt  # isort:skip

    if isinstance(packet, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return packet
    if hasattr(packet, 'ip'):
        return cast('IP', packet.ip)
    return getattr(packet, 'ip6', None)


def _later_fragment(ip: 'IP | IP6') -> 'bool':
    """Tell whether a DPKT IP layer is a later fragment.

    Args:
        ip: DPKT IPv4 or IPv6 layer.

    Returns:
        Whether the layer's fragment offset is non-zero: an IPv4 layer's own, or
        that of any IPv6 Fragment header (:class:`dpkt.ip6.IP6FragmentHeader`)
        among an IPv6 layer's extension headers, wherever in the chain it sits
        (see :func:`_ipv6_ext_hdrs`). A later fragment's data is a slice of the
        datagram's payload, with no extension or upper-layer header in it
        (:rfc:`791#section-3.2`, :rfc:`8200#section-4.5`), so nothing is read
        from what `DPKT`_ decodes there.

    Note:
        `DPKT`_ leaves a later IPv6 fragment's data undecoded only where the
        Fragment header is the first extension header. Behind any other one, it
        decodes the data by the Fragment header's Next Header: an upper layer, or
        more extension headers, which may include another Fragment header
        (:issue:`3232`). Every Fragment header in the chain is read, not only the
        packet's own (see :func:`_fragment_header`), so a non-zero offset in any
        of them makes a later fragment.

    .. versionadded:: 1.10.0

    """
    import dpkt  # isort:skip

    if isinstance(ip, dpkt.ip6.IP6):
        return any(isinstance(ext_hdr, dpkt.ip6.IP6FragmentHeader) and ext_hdr.frag_off != 0
                   for ext_hdr in _ipv6_ext_hdrs(ip))
    return isinstance(ip, dpkt.ip.IP) and ip.offset != 0


def ipv6_hdr_len(ipv6: 'IP6') -> 'int':
    """Calculate length of headers before IPv6 Fragment header.

    Args:
        ipv6: DPKT IPv6 packet.

    Returns:
        Length of headers before IPv6 Fragment header
        :class:`dpkt.ip6.IP6FragmentHeader` (:rfc:`2460#section-4.5`), the first
        in the chain (see :func:`_fragment_header`).

    As specified in :rfc:`2460#section-4.1`, such a header may be a Hop-by-Hop Options
    header :class:`dpkt.ip6.IP6HopOptsHeader` (:rfc:`2460#section-4.3`), a Destination
    Options header :class:`dpkt.ip6.IP6DstOptsHeader` (:rfc:`2460#section-4.6`) or a
    Routing header :class:`dpkt.ip6.IP6RoutingHeader` (:rfc:`2460#section-4.4`). An
    Authentication header (:rfc:`4302`) reaches here as well, though, so the headers are
    walked in the order they were parsed rather than looked up by a fixed list of types.
    Walking them is also what counts a repeated header type once per occurrence, and what leaves
    out one that sits *after* the Fragment header rather than before it.

    """
    frag = _fragment_header(ipv6)
    hdr_len = ipv6.__hdr_len__
    for ext_hdr in _ipv6_ext_hdrs(ipv6):
        if ext_hdr is frag:
            break
        hdr_len += ext_hdr.length
    return hdr_len


def packet2chain(packet: 'Packet') -> 'str':
    """Fetch DPKT packet protocol chain.

    Args:
        packet: DPKT packet.

    Returns:
        Colon (``:``) separated list of protocol chain. It ends at the first
        payload that is no layer, as in :func:`packet2dict`, e.g. VRRP's ``''``.

    """
    chain = [type(packet).__name__]
    payload = packet.data
    while hasattr(payload, '__hdr_fields__'):
        chain.append(type(payload).__name__)
        payload = payload.data
    return ':'.join(chain)


def packet2dict(packet: 'Packet', timestamp: 'float', *,
                data_link: 'Enum_LinkType') -> 'dict[str, Any]':
    """Convert DPKT packet into :obj:`dict`.

    Args:
        packet: DPKT packet.
        timestamp: Timestamp of packet.
        data_link: Data link type.

    Returns:
        A :obj:`dict` mapping of packet data. A layer's payload is mapped as a
        layer of its own only where it is one, i.e. has the header fields a
        :class:`dpkt.dpkt.Packet` has; any other is leaf data.
        `DPKT`_ leaves some undecoded payloads as a :obj:`str` rather than as
        :obj:`bytes`, e.g. ``''`` for VRRP's. A frame the engine keeps as raw
        data, as it keeps one `DPKT`_ cannot decode, has no header fields, so
        maps to an empty :obj:`dict`.

    """
    def wrapper(packet: 'Packet') -> 'dict[str, Any]':
        dict_ = {}  # type: dict[str, Any]
        for field in getattr(packet, '__hdr_fields__', ()):
            dict_[field] = getattr(packet, field, None)
        payload = packet.data
        if hasattr(payload, '__hdr_fields__'):
            dict_[type(payload).__name__] = wrapper(payload)
        return dict_

    return {
        'timestamp': timestamp,
        'packet': packet2bytes(packet),
        data_link.name: wrapper(packet),
    }


def _fragment(packet: 'Packet', version: 'int') -> 'Optional[IP | IP6]':
    """Fetch the IPv4 or IPv6 layer of a DPKT packet that IP reassembly reads.

    Args:
        packet: DPKT packet, i.e. the outermost layer.
        version: ``4`` or ``6``, the IP version of the layer to fetch.

    Returns:
        The first layer of that version, from the network layer in, that is a
        fragment -- for IPv4, one with **MF** set or a non-zero fragment
        offset, for IPv6, one with an IPv6 Fragment header (see
        :func:`_fragment_header`); with none, the network layer if it is of that
        version; otherwise :data:`None`.

    Note:
        As with :func:`pcapkit.toolkit.pcap._fragment`, either datagram of an
        IP-in-IP tunnel may be the fragmented one, and each is reassembled on
        its own header (:issue:`2307`). An IPv6 layer is the one with extension
        headers. The walk goes on past an IP layer only where its payload
        protocol is IPv4 or IPv6, i.e. a tunnel, and it is no later fragment (see
        :func:`_later_fragment`), so a datagram an ICMP error quotes, which
        `DPKT`_ decodes as an IP layer below the ICMP one, is not walked to, nor
        one `DPKT`_ decodes from a later IPv6 fragment's data (:issue:`3232`).

    """
    import dpkt  # isort:skip

    network = _network(packet)
    layer = network  # type: Any
    while isinstance(layer, (dpkt.ip.IP, dpkt.ip6.IP6)):
        if isinstance(layer, dpkt.ip6.IP6):
            if version == 6 and _fragment_header(layer) is not None:
                return layer
        elif version == 4 and (layer.mf or layer.offset):
            return layer
        # ``IP6.p`` is the protocol after the extension headers
        if getattr(layer, 'p', None) not in (Enum_TransType.IPv4, Enum_TransType.IPv6) or _later_fragment(layer):
            break
        layer = layer.data
    if network is None or hasattr(network, 'extension_hdrs') is not (version == 6):
        return None
    return network


def ipv4_reassembly(packet: 'Packet', timestamp: 'float', *,
                    count: 'int' = -1) -> 'IP_Packet[IPv4Address] | None':
    """Make data for IPv4 reassembly.

    A packet can be reassembled if it has an IPv4 layer (:class:`dpkt.ip.IP`) whose
    header was captured whole, and that is a fragment, with **MF** set or a non-zero
    fragment offset, whatever its **DF** (:attr:`dpkt.ip.IP.df`) flag, or a whole
    datagram with **DF** clear, as :func:`pcapkit.toolkit.pcap._ipv4_datagram` reads
    one. The layer is the first that is a fragment (see :func:`_fragment`).

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, which drives the reassembly
            timeout. `DPKT`_'s reader yields it beside the record's octets rather
            than on the packet, so it is passed in -- as :func:`tcp_traceflow`
            does. A caller holding only a frame can read it back with
            :func:`packet2timestamp`, which is where
            :class:`~pcapkit.foundation.engines.dpkt.DPKT` leaves it. Handed on
            as a :obj:`float`, though `DPKT`_ reads
            a nanosecond PCAP's as a :class:`~decimal.Decimal` (:issue:`1501`),
            and as the one nearest the exact value it carries, if any, where
            `DPKT`_'s own may be an ulp off (:issue:`1668`; see
            :func:`_capture_time`).
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IPv4 reassembly (:term:`reasm.ipv4.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    Note:
        The header and payload are sliced out of the record octets
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` attached to the frame, so
        they are the captured ones. A packet built by hand carries no such
        buffer, and its octets are then |dpkt|_'s re-serialisation of it, in
        which a zeroed checksum comes back recomputed, along with the Total
        Length -- :func:`attach_buffer` is what makes them the wire's again.
        They are that re-serialisation too where |dpkt|_'s own lengths
        misplace the layer in the record, as behind some stacks of VLAN tags
        (:issue:`1646`). The packet itself is left untouched either way.

        The header is the IHL's octets, and the payload ends at the Total
        Length, or at the end of the frame for a zero one. A Total Length
        shorter than the IHL leaves the header whole and the payload empty
        (:issue:`1616`).

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv4.reassembly.IPv4`

    .. versionchanged:: 1.5.0

       ``timestamp`` is a new second positional parameter, so a 1.4.x call
       with ``packet`` alone fails.

    .. versionchanged:: 1.10.0

       A packet whose IPv4 layer is a fragment with **DF** set is reassembled too,
       rather than dismissed (:issue:`3216`).

    """
    ipv4 = cast('Optional[IP]', _fragment(packet, 4))
    if ipv4 is not None:
        if ipv4.df and not (ipv4.mf or ipv4.offset):    # dismiss atomic datagram
            return None
        # internet header length, in octets -- ``IP.hl`` counts 32-bit words and
        # covers any IP options, whereas ``IP.__hdr_len__`` is the fixed 20-octet
        # struct size and would leave option octets at the head of the payload
        ihl = ipv4.hl * 4
        wire, captured = _layer2bytes(packet, ipv4)
        # a zero Total Length is what TCP segmentation offload leaves behind, in
        # which case the datagram runs to the end of the frame, as with DPKT; nor
        # does one shorter than the IHL cut into the header (#1616)
        if captured and ipv4.len:
            wire = wire[:max(ipv4.len, ihl)]
        # DPKT decodes a header whose IHL runs past the captured octets, but
        # there is no whole header to hand over
        if len(wire) < ihl:
            return None

        data = IP_Packet(
            bufid=(
                cast('IPv4Address',
                     ipaddress.ip_address(ipv4.src)),           # source IP address
                cast('IPv4Address',
                     ipaddress.ip_address(ipv4.dst)),           # destination IP address
                ipv4.id,                                        # identification
                Enum_TransType.get(ipv4.p),                     # payload protocol type
            ),
            num=count,                                          # original packet range number
            fo=ipv4.offset * 8,                                 # fragment offset
            ihl=ihl,                                            # internet header length
            mf=bool(ipv4.mf),                                   # more fragment flag
            tl=ipv4.len,                                        # total length, header includes
            header=wire[:ihl],                                  # raw bytes type header
            payload=bytearray(wire[ihl:]),                      # raw bytearray type payload
            timestamp=_capture_time(timestamp),                 # capture timestamp
        )
        return data
    return None


def ipv6_reassembly(packet: 'Packet', timestamp: 'float', *,
                    count: 'int' = -1) -> 'IP_Packet[IPv6Address] | None':
    """Make data for IPv6 reassembly.

    A packet can be reassembled if it has an IPv6 layer (:class:`dpkt.ip6.IP6`) with an
    IPv6 Fragment header (:rfc:`2460#section-4.5`, i.e.,
    :class:`dpkt.ip6.IP6FragmentHeader`). The layer is the first that has one (see
    :func:`_fragment`), and it is reassembled on the first Fragment header in its
    chain (see :func:`_fragment_header`).

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, which drives the reassembly
            timeout; :func:`packet2timestamp` reads it back off a stored frame.
            Handed on as a :obj:`float`, as for :func:`ipv4_reassembly`.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IPv6 reassembly (:term:`reasm.ipv6.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    Note:
        The header and payload are sliced out of the record octets
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` attached to the frame, so
        they are the captured ones. A packet built by hand carries no such
        buffer, and its octets are then |dpkt|_'s re-serialisation of it, in
        which a zeroed TCP, UDP or ICMPv6 checksum comes back recomputed --
        :func:`attach_buffer` is what makes them the wire's again. They are that
        re-serialisation too where |dpkt|_'s own lengths misplace the layer
        in the record, as behind some stacks of VLAN tags (:issue:`1646`). The
        packet itself is left untouched either way.

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`

    .. versionchanged:: 1.5.0

       ``timestamp`` is a new second positional parameter, so a 1.4.x call
       with ``packet`` alone fails.

    """
    ipv6 = cast('Optional[IP6]', _fragment(packet, 6))
    if ipv6 is not None:
        ipv6_frag = _fragment_header(ipv6)
        if ipv6_frag is None:       # dismiss not fragmented packet
            return None
        hdr_len = ipv6_hdr_len(ipv6)
        wire, captured = _layer2bytes(packet, ipv6)
        # a zero Payload Length is a jumbogram or TCP segmentation offload, in
        # which case the datagram runs to the end of the frame, as with DPKT
        if captured and ipv6.plen:
            wire = wire[:ipv6.__hdr_len__ + ipv6.plen]
        # payload following the IPv6 Fragment header
        payload = wire[hdr_len + ipv6_frag.__hdr_len__:]

        data = IP_Packet(
            bufid=(
                cast('IPv6Address',
                     ipaddress.ip_address(ipv6.src)),            # source IP address
                cast('IPv6Address',
                     ipaddress.ip_address(ipv6.dst)),            # destination IP address
                # NOTE: keyed on the Fragment header's Identification, not the Flow
                # Label, which is routinely zero and would merge every datagram.
                ipv6_frag.id,                                    # identification
                Enum_TransType.get(ipv6_frag.nxt),               # next header field in IPv6 Fragment Header
            ),
            num=count,                                           # original packet range number
            # NOTE: ``frag_off`` is already shifted out of the flags word, so it
            # counts 8-octet units; reassembly indexes by octets.
            fo=ipv6_frag.frag_off * 8,                           # fragment offset
            ihl=hdr_len,                                         # header length, only headers before IPv6-Frag
            mf=bool(ipv6_frag.m_flag),                           # more fragment flag
            tl=hdr_len + len(payload),                           # total length, header includes
            header=wire[:hdr_len],                               # raw bytes type header before IPv6-Frag
            payload=bytearray(payload),                          # raw bytearray type payload after IPv6-Frag
            timestamp=_capture_time(timestamp),                  # capture timestamp
        )
        return data
    return None


def _tcp_flags(tcp: 'TCP') -> 'tuple[bool, bool, bool]':
    """Read the RST, SYN and FIN flags of a DPKT TCP segment.

    Args:
        tcp: DPKT TCP packet.

    Returns:
        Whether RST, SYN and FIN are set, in that order.

    Note:
        Each flag is masked out of :attr:`dpkt.tcp.TCP.flags` by its ``TH_*``
        value, so it is read from the flags octet alone. `DPKT`_ 1.9.8 makes
        that field nine bits wide, its top bit the NS bit (:rfc:`3540`): read by
        its position among the field's binary digits, every flag would be one bit
        low with NS set, a SYN reading as a FIN (:issue:`1618`).

    """
    from dpkt.tcp import TH_FIN, TH_RST, TH_SYN  # isort:skip

    flags = tcp.flags
    return bool(flags & TH_RST), bool(flags & TH_SYN), bool(flags & TH_FIN)


def tcp_reassembly(packet: 'Packet', timestamp: 'float', *,
                   count: 'int' = -1) -> 'TCP_Packet | None':
    """Make data for TCP reassembly.

    A packet can be reassembled if its network layer carries a TCP layer
    (:class:`dpkt.tcp.TCP`), behind any IPv6 extension headers |dpkt|_ decodes, and is
    no later fragment (see :func:`_later_fragment`). TCP in an IP-in-IP tunnel, or
    behind an AH or IPv6 extension header carried in IPv4, is not read.

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, which drives the reassembly
            timeout; :func:`packet2timestamp` reads it back off a stored frame.
            Handed on as a :obj:`float`, as for :func:`ipv4_reassembly`.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    Note:
        The header is sliced out of the record octets
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` attached to the frame, so
        it is the captured one, and the payload is the segment data |dpkt|_
        itself read from the frame. A packet built by hand carries no such
        buffer, and its header is then |dpkt|_'s serialisation of the TCP
        layer, which recomputes nothing. It is that serialisation too where
        |dpkt|_'s own lengths misplace the layer in the record, as behind some
        stacks of VLAN tags (:issue:`1646`). The packet itself is left untouched
        either way.

    See Also:
        :class:`pcapkit.foundation.reassembly.tcp.reassembly.TCP`

    .. versionchanged:: 1.5.0

       ``timestamp`` is a new second positional parameter, so a 1.4.x call
       with ``packet`` alone fails.

    """
    ip = _network(packet)
    if ip is None or _later_fragment(ip):
        return None

    tcp = getattr(ip, 'tcp', None)  # type: Optional[TCP]
    if tcp is None and type(getattr(ip, 'data', None)).__name__ == 'TCP':
        tcp = cast('TCP', ip.data)
    if tcp is not None:
        rst, syn, fin = _tcp_flags(tcp)
        wire, _ = _layer2bytes(packet, tcp)
        raw_len = len(tcp.data)                                 # payload length, header excludes

        data = TCP_Packet(
            bufid=(
                ipaddress.ip_address(ip.src),                   # source IP address
                tcp.sport,                                      # source port
                ipaddress.ip_address(ip.dst),                   # destination IP address
                tcp.dport,                                      # destination port
            ),
            num=count,                                          # original packet range number
            ack=tcp.ack,                                        # acknowledgement
            dsn=tcp.seq,                                        # data sequence number
            rst=rst,                                            # reset connection flag
            syn=syn,                                            # synchronise flag
            fin=fin,                                            # finish flag
            header=wire[:tcp.off * 4],                          # raw bytes type header
            payload=bytearray(bytes(tcp.data)),                 # raw bytearray type payload
            first=tcp.seq,                                      # first sequence number of payload
            last=tcp.seq + raw_len - 1,                         # last sequence number of payload
            len=raw_len,                                        # payload length, header excludes
            timestamp=_capture_time(timestamp),                 # capture timestamp
        )
        return data
    return None


def _sctp_carrier(packet: 'Packet') -> 'Optional[tuple[IP | IP6, SCTP | bytes]]':
    """Fetch the SCTP layer of a DPKT packet, and the IP layer that carries it.

    Args:
        packet: DPKT packet, i.e. the outermost layer.

    Returns:
        The first SCTP layer (:class:`dpkt.sctp.SCTP`), from the network layer in,
        or the octets `DPKT`_ kept of an SCTP packet it decoded no layer from, and
        the IPv4 or IPv6 layer whose payload it is; or :data:`None` if there is
        none, or an IP layer on the way is a later fragment (see
        :func:`_later_fragment`), which holds no SCTP packet.

    Note:
        As with :func:`pcapkit.toolkit.pcap._sctp_fragments`, that IP layer is the
        nearest above the SCTP one, the innermost of an IP-in-IP tunnel. The walk
        goes on past an IP layer only where its payload protocol is IPv4 or IPv6,
        as :func:`_fragment`'s does, so an SCTP packet an ICMP error quotes is not
        walked to, nor one behind an AH or IPv6 extension header carried in IPv4.

    .. versionadded:: 1.10.0

    """
    import dpkt  # isort:skip

    layer = _network(packet)  # type: Any
    while isinstance(layer, (dpkt.ip.IP, dpkt.ip6.IP6)):
        if _later_fragment(layer):
            return None
        if isinstance(layer.data, dpkt.sctp.SCTP):
            return layer, layer.data
        # ``IP6.p`` is the protocol after the extension headers
        protocol = getattr(layer, 'p', None)
        # NOTE: dpkt keeps the octets of an SCTP packet it cannot decode.
        if protocol == Enum_TransType.SCTP and isinstance(layer.data, bytes):
            return layer, layer.data
        if protocol not in (Enum_TransType.IPv4, Enum_TransType.IPv6):
            break
        layer = layer.data
    return None


def _sctp_chunks(packet: 'Packet', ip: 'IP | IP6',
                 sctp: 'SCTP | bytes') -> 'Optional[tuple[tuple[int, int, int], list[Chunk]]]':
    """Fetch the buffer ID and the chunks of an SCTP packet.

    Args:
        packet: DPKT packet, i.e. the outermost layer.
        ip: IPv4 or IPv6 layer carrying the SCTP packet (see :func:`_sctp_carrier`).
        sctp: Its SCTP layer (:class:`dpkt.sctp.SCTP`), or the octets `DPKT`_ kept
            where it decoded none.

    Returns:
        The SCTP ports and verification tag, and the chunks
        (:class:`dpkt.sctp.Chunk`) in order: the SCTP layer's own, or, where `DPKT`_
        misplaced one or decoded no layer, those walked again from the SCTP packet's
        octets, each padded to a multiple of four octets (:rfc:`9260#section-3.2`),
        up to a Length shorter than the chunk header. :data:`None` if the octets are
        shorter than the common header.

    Note:
        `DPKT`_ reads the padding after a DATA chunk alone, so it misplaces the
        chunks after any other chunk whose Length is not a multiple of four, an
        I-DATA chunk among them, and decodes no SCTP layer where such a chunk ends
        the packet. The octets of a layer it decoded are sliced out of the record
        octets :class:`~pcapkit.foundation.engines.dpkt.DPKT` attached to the frame,
        to the end of the IP payload as `DPKT`_ cuts it. Where those are not at hand
        (see :func:`_layer2bytes`), as for a packet built by hand or behind some
        stacks of VLAN tags (:issue:`1646`), the chunks stop at the one after which
        `DPKT`_ misplaced the rest.

    .. versionadded:: 1.10.0

    """
    import dpkt  # isort:skip

    if isinstance(sctp, dpkt.sctp.SCTP):
        bufid = (sctp.sport, sctp.dport, sctp.vtag)
        chunks = getattr(sctp, 'chunks', [])  # type: list[Chunk]
        # NOTE: a chunk built by hand has no ``padding``, as dpkt never walked to it.
        misplaced = next((index for (index, chunk) in enumerate(chunks)
                          if getattr(chunk, 'padding', None) is not None
                          and len(chunk.padding) != pad_length(chunk.len, 4)), None)
        if misplaced is None:
            return bufid, chunks
        wire, captured = _layer2bytes(packet, ip)
        if not captured:
            return bufid, chunks[:misplaced + 1]
        # dpkt runs a zero Total Length or Payload Length to the end of the frame
        if isinstance(ip, dpkt.ip6.IP6):
            end = ip.__hdr_len__ + ip.plen if ip.plen else None  # type: Optional[int]
        else:
            end = ip.len or None
        octets = wire[_wire_hdr_len(ip, sctp):end]
    else:
        octets = sctp
    # NOTE: the common header is 12 octets and a chunk header 4 (RFC 9260 3.1, 3.2).
    if len(octets) < 12:
        return None

    walked, offset = [], 12  # type: list[Chunk], int
    while len(octets) - offset >= 4:
        length = int.from_bytes(octets[offset + 2:offset + 4], 'big')
        if length < 4:
            break
        walked.append(dpkt.sctp.Chunk(octets[offset:]))
        offset += length + pad_length(length, 4)
    return cast('tuple[int, int, int]', struct.unpack_from('!HHI', octets)), walked


def _sctp_fragment(chunk: 'Chunk', *, bufid: 'tuple[int, int, int]', src: 'IPv4Address | IPv6Address',
                   dst: 'IPv4Address | IPv6Address', num: 'int', timestamp: 'float',
                   whole: 'bool' = False) -> 'Optional[SCTP_Packet]':
    """Make data for SCTP user-message reassembly from a DPKT SCTP chunk.

    Args:
        chunk: DPKT SCTP chunk (:class:`dpkt.sctp.Chunk`).
        bufid: Buffer ID: the SCTP ports and verification tag.
        src: Source address of the IP layer carrying the chunk.
        dst: Destination address of the IP layer carrying the chunk.
        num: Original packet range number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.
        whole: Whether a chunk carrying a whole message makes a record too, as
            SCTP flow tracing feeds its reassembler (see :func:`sctp_traceflow`).

    Returns:
        Data for SCTP reassembly (:term:`reasm.sctp.packet`) if ``chunk`` is a DATA
        chunk (:rfc:`9260#section-3.3.1`) or an I-DATA chunk
        (:rfc:`8260#section-2.1`) captured as far as its Length, which leaves room
        for its fields, and is a fragment, its ``B`` and ``E`` bits not both set
        unless ``whole``, even with no user data (:rfc:`9260#section-6.9`);
        otherwise :data:`None`.

    Note:
        `DPKT`_ decodes a chunk's header alone, so the fields after it are read off
        its value: a DATA chunk's TSN, Stream Identifier, Stream Sequence Number and
        Payload Protocol Identifier, or an I-DATA chunk's TSN, Stream Identifier,
        Reserved, Message Identifier, and the Payload Protocol Identifier on the
        first fragment, whose FSN is ``0``, or the FSN on any later one.

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.11.0

       Takes ``whole`` (:issue:`3198`).

    """
    if chunk.type == Enum_Chunk.Payload_Data:
        layout = '!IHHI'
    elif chunk.type == Enum_Chunk.Payload_Data_supporting_Interleaving:
        layout = '!IHHII'
    else:
        return None

    value = bytes(chunk.data)
    size = struct.calcsize(layout)
    unordered, beginning, ending = bool(chunk.flags & 0x04), bool(chunk.flags & 0x02), bool(chunk.flags & 0x01)
    # NOTE: dpkt cuts the value to the Length, so a shorter one ran past the octets captured.
    if chunk.__hdr_len__ + len(value) != chunk.len or len(value) < size or (beginning and ending and not whole):
        return None

    if chunk.type == Enum_Chunk.Payload_Data:
        tsn, stream_id, ssn, ppid = struct.unpack_from(layout, value)  # type: int, int, Optional[int], Optional[int]
        mid = fsn = None  # type: Optional[int]
    else:
        tsn, stream_id, _, mid, field = struct.unpack_from(layout, value)
        ssn = None
        ppid, fsn = (field, 0) if beginning else (None, field)
    return SCTP_Packet(
        bufid=bufid,                                    # buffer identifier
        src=src,                                        # source IP address
        dst=dst,                                        # destination IP address
        num=num,                                        # original packet range number
        chunk=Enum_Chunk.get(chunk.type),               # chunk type
        tsn=tsn,                                        # transmission sequence number
        stream_id=stream_id,                            # stream identifier
        unordered=unordered,                            # unordered bit
        beginning=beginning,                            # beginning fragment bit
        ending=ending,                                  # ending fragment bit
        ssn=ssn,                                        # stream sequence number, DATA only
        mid=mid,                                        # message identifier, I-DATA only
        fsn=fsn,                                        # fragment sequence number, I-DATA only
        ppid=None if ppid is None else Enum_PayloadProtocolIdentifier.get(ppid),  # payload protocol identifier
        payload=value[size:],                           # raw bytes type user data
        timestamp=timestamp,                            # capture timestamp
    )


def sctp_reassembly(packet: 'Packet', timestamp: 'float', *,
                    count: 'int' = -1) -> 'Optional[tuple[SCTP_Packet, ...]]':
    """Make data for SCTP user-message reassembly.

    A packet can be reassembled if an IPv4 or IPv6 layer carries an SCTP packet
    (see :func:`_sctp_carrier`) bundling a DATA or I-DATA chunk that is a fragment
    of a user message (:rfc:`9260#section-6.9`, :rfc:`8260#section-2.2.3`; see
    :func:`_sctp_fragment`). The chunks are those :func:`_sctp_chunks` walks, up to
    one whose type stops the processing of the packet (see
    :func:`pcapkit.toolkit.pcap._sctp_stops`).

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, as for :func:`tcp_reassembly`.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for SCTP reassembly (:term:`reasm.sctp.packet`), one per fragment, in
        the order the packet bundles them, if the ``packet`` can be reassembled;
        otherwise :data:`None`. The buffer ID is the SCTP ports and verification
        tag, and each record also carries the addresses of the IP layer carrying
        the SCTP one.

    See Also:
        :class:`pcapkit.foundation.reassembly.sctp.reassembly.SCTP`

    .. versionadded:: 1.10.0

    """
    found = _sctp_carrier(packet)
    if found is None:
        return None
    ip, sctp = found
    walked = _sctp_chunks(packet, ip, sctp)
    if walked is None:
        return None
    bufid, chunks = walked

    src, dst = ipaddress.ip_address(ip.src), ipaddress.ip_address(ip.dst)
    packets = []  # type: list[SCTP_Packet]
    for chunk in chunks:
        if _sctp_stops(chunk.type):
            break
        record = _sctp_fragment(chunk, bufid=bufid, src=src, dst=dst, num=count,
                                timestamp=_capture_time(timestamp))
        if record is not None:
            packets.append(record)
    return tuple(packets) or None


def tls_reassembly(packet: 'Packet', timestamp: 'float', *, count: 'int' = -1) -> 'TCP_Packet | None':
    """Make data for TLS record reassembly.

    A packet can be reassembled if it can be for TCP reassembly (see
    :func:`tcp_reassembly`) and the port its TCP segment's next layer is looked up
    by binds TLS (see :func:`pcapkit.toolkit.pcap._tls_segment`), whether its
    payload opens a record or continues one.

    Args:
        packet: DPKT packet.
        timestamp: Capture timestamp of the packet, as for :func:`tcp_reassembly`.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tls.reassembly.TLS`

    .. versionadded:: 1.9.0

    """
    return _tls_segment(tcp_reassembly(packet, timestamp, count=count))


def tcp_traceflow(packet: 'Packet', timestamp: 'float', *,
                  data_link: 'Enum_LinkType', count: 'int' = -1) -> 'TF_TCP_Packet | None':
    """Trace packet flow for TCP.

    A packet can be traced if its network layer carries a TCP layer
    (:class:`dpkt.tcp.TCP`), behind any IPv6 extension headers |dpkt|_ decodes, and is
    no later fragment (see :func:`_later_fragment`). TCP in an IP-in-IP tunnel, or
    behind an AH or IPv6 extension header carried in IPv4, is not read.

    Args:
        packet: DPKT packet.
        timestamp: Timestamp of the packet, handed on as a :obj:`float`, as for
            :func:`ipv4_reassembly`. The PCAP frame record is built from the
            exact timestamp attached by :func:`attach_timestamp`, if any; see
            :func:`packet2frame`.
        data_link: Data link layer protocol: the global header's for PCAP, and
            that of the interface the packet was captured on for PCAP-NG.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP flow tracing (:term:`trace.tcp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    Note:
        The header is sliced out of the record octets
        :class:`~pcapkit.foundation.engines.dpkt.DPKT` attached to the frame, so
        it is the captured one, and the payload is the segment data |dpkt|_
        itself read from the frame. A packet built by hand carries no such
        buffer, and its header is then |dpkt|_'s serialisation of the TCP
        layer, which recomputes nothing. It is that serialisation too where
        |dpkt|_'s own lengths misplace the layer in the record, as behind some
        stacks of VLAN tags (:issue:`1646`). The packet itself is left untouched
        either way.

    See Also:
        :class:`pcapkit.foundation.traceflow.tcp.traceflow.TCP`

    """
    ip = _network(packet)
    if ip is None or _later_fragment(ip):
        return None

    tcp = getattr(ip, 'tcp', None)  # type: Optional[TCP]
    if tcp is None and type(getattr(ip, 'data', None)).__name__ == 'TCP':
        tcp = cast('TCP', ip.data)
    if tcp is not None:
        rst, syn, fin = _tcp_flags(tcp)
        wire, _ = _layer2bytes(packet, tcp)

        data = TF_TCP_Packet(  # type: ignore[type-var]
            protocol=data_link,                                         # data link type
            index=count,                                                # frame number
            frame=packet2frame(packet, timestamp, data_link=data_link),  # extracted packet
            syn=syn,                                                    # TCP synchronise (SYN) flag
            fin=fin,                                                    # TCP finish (FIN) flag
            rst=rst,                                                    # TCP reset (RST) flag
            src=ipaddress.ip_address(ip.src),                           # source IP
            dst=ipaddress.ip_address(ip.dst),                           # destination IP
            srcport=tcp.sport,                                          # TCP source port
            dstport=tcp.dport,                                          # TCP destination port
            timestamp=_capture_time(timestamp),                         # timestamp
            seq=tcp.seq,                                                # TCP sequence number
            ack=tcp.ack,                                                # TCP acknowledgement number
            header=wire[:tcp.off * 4],                                  # raw bytes type header
            payload=bytearray(bytes(tcp.data)),                         # raw bytearray type payload
        )
        return data
    return None


def udp_traceflow(packet: 'Packet', timestamp: 'float', *,
                  data_link: 'Enum_LinkType', count: 'int' = -1) -> 'TF_UDP_Packet | None':
    """Trace packet flow for UDP.

    A packet can be traced if its network layer carries a UDP layer
    (:class:`dpkt.udp.UDP`), behind any IPv6 extension headers |dpkt|_ decodes, and is
    no later fragment (see :func:`_later_fragment`). UDP in an IP-in-IP tunnel, or
    behind an AH or IPv6 extension header carried in IPv4, is not read, as for
    :func:`tcp_traceflow`.

    Args:
        packet: DPKT packet.
        timestamp: Timestamp of the packet, as for :func:`tcp_traceflow`.
        data_link: Data link layer protocol: the global header's for PCAP, and
            that of the interface the packet was captured on for PCAP-NG.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for UDP flow tracing (:term:`trace.udp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.udp.traceflow.UDP`

    .. versionadded:: 1.10.0

    """
    ip = _network(packet)
    if ip is None or _later_fragment(ip):
        return None

    udp = getattr(ip, 'udp', None)  # type: Optional[UDP]
    if udp is None and type(getattr(ip, 'data', None)).__name__ == 'UDP':
        udp = cast('UDP', ip.data)
    if udp is None:
        return None
    return TF_UDP_Packet(
        protocol=data_link,                                         # data link type
        index=count,                                                # frame number
        frame=packet2frame(packet, timestamp, data_link=data_link),  # extracted packet
        src=ipaddress.ip_address(ip.src),                           # source IP
        dst=ipaddress.ip_address(ip.dst),                           # destination IP
        srcport=udp.sport,                                          # UDP source port
        dstport=udp.dport,                                          # UDP destination port
        timestamp=_capture_time(timestamp),                         # timestamp
        payload=bytes(udp.data),                                    # raw bytes type payload
    )


def ip_traceflow(packet: 'Packet', timestamp: 'float', *,
                 data_link: 'Enum_LinkType', count: 'int' = -1) -> 'TF_IP_Packet | None':
    """Trace packet flow for IP conversations.

    A packet can be traced if it has a network layer (see :func:`_network`), the
    outermost IPv4 or IPv6 layer, whose conversation it belongs to.

    Args:
        packet: DPKT packet.
        timestamp: Timestamp of the packet, as for :func:`tcp_traceflow`.
        data_link: Data link layer protocol: the global header's for PCAP, and
            that of the interface the packet was captured on for PCAP-NG.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IP flow tracing (:term:`trace.ip.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.ip.traceflow.IP`

    .. versionadded:: 1.10.0

    """
    ip = _network(packet)
    if ip is None:
        return None
    return TF_IP_Packet(
        protocol=data_link,                                         # data link type
        index=count,                                                # frame number
        frame=packet2frame(packet, timestamp, data_link=data_link),  # extracted packet
        src=ipaddress.ip_address(ip.src),                           # source IP
        dst=ipaddress.ip_address(ip.dst),                           # destination IP
        timestamp=_capture_time(timestamp),                         # timestamp
    )


def sctp_traceflow(packet: 'Packet', timestamp: 'float', *,
                   data_link: 'Enum_LinkType', count: 'int' = -1) -> 'TF_SCTP_Packet | None':
    """Trace packet flow for SCTP associations.

    A packet can be traced if an IPv4 or IPv6 layer carries an SCTP packet (see
    :func:`_sctp_carrier`). The chunks are those :func:`_sctp_chunks` walks, up to
    one whose type stops the processing of the packet (see
    :func:`pcapkit.toolkit.pcap._sctp_stops`).

    Args:
        packet: DPKT packet.
        timestamp: Timestamp of the packet, as for :func:`tcp_traceflow`.
        data_link: Data link layer protocol: the global header's for PCAP, and
            that of the interface the packet was captured on for PCAP-NG.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) if the ``packet`` can
        be traced; otherwise :data:`None`.

    Note:
        `DPKT`_ decodes a chunk's header alone, so an INIT or INIT ACK chunk's
        Initiate Tag is read off its value, where its Length leaves room for its
        fixed fields and they are captured (:rfc:`9260#section-3.3.2`), and the T
        bit of an ABORT or SHUTDOWN COMPLETE chunk off its flags
        (:rfc:`9260#section-3.3.7`).

    See Also:
        :class:`pcapkit.foundation.traceflow.sctp.traceflow.SCTP`

    .. versionadded:: 1.11.0

    """
    found = _sctp_carrier(packet)
    if found is None:
        return None
    ip, sctp = found
    walked = _sctp_chunks(packet, ip, sctp)
    if walked is None:
        return None
    bufid, chunks = walked

    src, dst = ipaddress.ip_address(ip.src), ipaddress.ip_address(ip.dst)
    stamp = _capture_time(timestamp)
    kinds = []  # type: list[Enum_Chunk]
    user_data = []  # type: list[SCTP_Packet]
    init_tag = None  # type: Optional[int]
    initiated = reflected = False
    for chunk in chunks:
        if _sctp_stops(chunk.type):
            break
        kinds.append(Enum_Chunk.get(chunk.type))
        if chunk.type in (Enum_Chunk.Initiation, Enum_Chunk.Initiation_Acknowledgement) and not initiated:
            initiated = True
            value = bytes(chunk.data)
            # NOTE: the fixed fields after the chunk header (RFC 9260 3.3.2, 3.3.3).
            fixed = struct.calcsize('!IIHHI')
            if chunk.len >= chunk.__hdr_len__ + fixed and len(value) >= fixed:
                init_tag = int.from_bytes(value[:4], 'big')
        elif chunk.type in (Enum_Chunk.Abort, Enum_Chunk.Shutdown_Complete) and chunk.flags & 0x01:
            reflected = True
        record = _sctp_fragment(chunk, bufid=bufid, src=src, dst=dst, num=count, timestamp=stamp, whole=True)
        if record is not None:
            user_data.append(record)
    return TF_SCTP_Packet(
        protocol=data_link,                                         # data link type
        index=count,                                                # frame number
        frame=packet2frame(packet, timestamp, data_link=data_link),  # extracted packet
        src=src,                                                    # source IP
        dst=dst,                                                    # destination IP
        srcport=bufid[0],                                           # SCTP source port
        dstport=bufid[1],                                           # SCTP destination port
        vtag=bufid[2],                                              # verification tag
        timestamp=stamp,                                            # timestamp
        chunks=tuple(kinds),                                        # chunk types
        init_tag=init_tag,                                          # initiate tag of an INIT or INIT ACK
        reflected=reflected,                                        # T bit of an ABORT or SHUTDOWN COMPLETE
        user_data=tuple(user_data),                                 # DATA and I-DATA chunks
    )
