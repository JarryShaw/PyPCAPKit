# -*- coding: utf-8 -*-
"""Scapy Tools
=================

.. module:: pcapkit.toolkit.scapy

:mod:`pcapkit.toolkit.scapy` contains the adapters for the `Scapy`_ engine.
The reassembly and flow tracing adapters return the data their
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` if the frame
cannot be used for it.

.. warning::

   This module requires `Scapy`_ to be installed.

.. note::

   The `Scapy`_ layer modules imported inside functions here, such as
   :class:`scapy.layers.inet6.IPv6ExtHdrFragment` in :func:`ipv6_reassembly`,
   are imported for the classes they name. The layer registries they populate
   as a side effect are filled too late, after ``sniff`` has dissected every
   frame, so relying on them would make dissection depend on what imported
   `Scapy`_ earlier (:issue:`406`).
   :class:`~pcapkit.foundation.engines.scapy.Scapy` imports ``scapy.all`` in
   its constructor instead.

"""
import decimal
import ipaddress
import struct
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.corekit.const.capture import RESOLUTION, RESOLUTION_PLACES
from pcapkit.corekit.const.ip_header import IPV4_HEADER_LEN, IPV6_HEADER_LEN
from pcapkit.corekit.const.tcp_header import TCP_DATA_OFFSET_OCTET, TCP_MIN_HEADER_LEN
from pcapkit.corekit.schema.jumbogram import jumbo_payload_length
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.foundation.engines.scapy import Scapy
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
from pcapkit.toolkit.pypcapfile import (IP_TUNNELS, IPV4_EXTENSION_HEADERS, _default_accepts,
                                        _walk_extension_headers)
from pcapkit.utilities.compat import ModuleNotFoundError  # pylint: disable=redefined-builtin
from pcapkit.utilities.exceptions import MissingKeyError, ModuleNotFound, stacklevel
from pcapkit.utilities.warnings import ScapyWarning, warn

#: Message prefix shared by every message below, read off
#: :attr:`Scapy.__engine_name__
#: <pcapkit.foundation.engines.scapy.Scapy.__engine_name__>` rather than spelled
#: out, so the engine cannot be renamed there and still be named the old way
#: here (:issue:`2304`).
_ENGINE = Scapy.__engine_name__

try:
    import scapy
except ModuleNotFoundError:
    scapy = None
    warn(f"{_ENGINE}: dependency package 'scapy' not found",
         ScapyWarning, stacklevel=stacklevel())

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Iterator, Optional, TypeVar

    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
    from scapy.layers.sctp import SCTP
    from scapy.packet import Packet

    #: A layer :func:`_carrier` fetches.
    _TL = TypeVar('_TL', UDP, SCTP)

__all__ = [
    'attach_linktype', 'attach_resolution', 'packet2chain', 'packet2dict', 'packet2frame',
    'ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'sctp_reassembly', 'tls_reassembly',
    'tcp_traceflow', 'udp_traceflow', 'ip_traceflow', 'sctp_traceflow',
]


#: Attribute a packet's timestamp resolution is stashed under, in units per
#: second, by :func:`attach_resolution`.
RESOLUTION_ATTR = '__pcapkit_resolution__'

#: Attribute a packet's data link type is stashed under, as the capture's
#: ``LINKTYPE_*`` number, by :func:`attach_linktype`.
LINKTYPE_ATTR = '__pcapkit_linktype__'


def attach_resolution(packet: 'Packet', resolution: 'int') -> 'None':
    """Stash the timestamp resolution of a packet's capture on the packet.

    Args:
        packet: Scapy packet.
        resolution: Timestamp resolution, in units per second: the PCAP global
            header's, or the PCAP-NG interface's the packet was captured on.

    """
    setattr(packet, RESOLUTION_ATTR, resolution)


def attach_linktype(packet: 'Packet', linktype: 'int') -> 'None':
    """Stash the data link type of a packet's capture on the packet.

    Args:
        packet: Scapy packet.
        linktype: ``LINKTYPE_*`` number: the PCAP global header's, or the
            PCAP-NG interface's the packet was captured on.

    """
    setattr(packet, LINKTYPE_ATTR, linktype)


def packet2chain(packet: 'Packet') -> 'str':
    """Fetch Scapy packet protocol chain.

    Args:
        packet: Scapy packet.

    Returns:
        Colon (``:``) separated list of protocol chain.

    Raises:
        ModuleNotFound: If `Scapy`_ is not installed.

    """
    if scapy is None:
        raise ModuleNotFound("No module named 'scapy'", name='scapy')
    from scapy.packet import NoPayload

    chain = [packet.name]
    payload = packet.payload
    while not isinstance(payload, NoPayload):
        chain.append(payload.name)
        payload = payload.payload
    return ':'.join(chain)


def packet2dict(packet: 'Packet') -> 'dict[str, Any]':
    """Convert Scapy packet into :obj:`dict`.

    Args:
        packet: Scapy packet.

    Returns:
        A :obj:`dict` mapping of packet data. Its ``packet`` is the octets of
        the frame (see :func:`_frame`), none for a zero-length one. Each layer
        carries only the fields
        set on it (for a dissected packet, those read from the wire, with no
        defaults filled in). Field values that are themselves
        Scapy packets (e.g. IP options, DNS records), including those inside
        lists, are converted recursively. The ``packet`` itself is not modified.

    Raises:
        ModuleNotFound: If `Scapy`_ is not installed.

    """
    if scapy is None:
        raise ModuleNotFound("No module named 'scapy'", name='scapy')
    from scapy.packet import NoPayload, Packet

    def convert(value: 'Any') -> 'Any':
        if isinstance(value, Packet):
            return wrapper(value)
        if isinstance(value, list):
            return [convert(item) for item in value]
        if isinstance(value, tuple):
            return tuple(convert(item) for item in value)
        return value

    def wrapper(packet: 'Packet') -> 'dict[str, Any]':
        # copy, so the payload names are not written into ``packet.fields``
        dict_ = {key: convert(val) for key, val in packet.fields.items()}
        payload = packet.payload
        if not isinstance(payload, NoPayload):
            dict_[payload.name] = wrapper(payload)
        return dict_

    return {
        'packet': _frame(packet),
        packet.name: wrapper(packet),
    }


def packet2frame(packet: 'Packet') -> 'FrameRecord':
    """Report a Scapy packet to the flow tracer, with its PCAP frame record.

    Args:
        packet: Scapy packet.

    Returns:
        The :func:`packet2dict` mapping of the packet, which every trace format
        but PCAP writes unchanged, carrying the octets `Scapy`_ dissected
        the packet from, the PCAP record header the PCAP trace dumper writes, and
        the exact timestamp it reads the header's resolution from.

    Raises:
        ModuleNotFound: If `Scapy`_ is not installed.

    Note:
        The octets are ``packet.original``, which `Scapy`_'s readers keep as read,
        rather than ``bytes(packet)``, which rebuilds them; for a packet not read
        from a capture, such as one built by hand, they are the octets it builds
        into (see :func:`_frame`). ``orig_len`` is ``packet.wirelen``, the
        record's original length.

        The fraction in ``frame_info.ts_usec`` is in the capture's own
        resolution. That resolution is the one
        :class:`~pcapkit.foundation.engines.scapy.Scapy` attaches with
        :func:`attach_resolution`, never one guessed from the value: a
        nanosecond count that is a whole number of microseconds has the same
        digits as the microsecond count. A packet that carries none, e.g. one
        built by hand, is taken to count microseconds.

    """
    if scapy is None:
        raise ModuleNotFound("No module named 'scapy'", name='scapy')
    mapping = packet2dict(packet)

    octets = _frame(packet)
    wirelen = getattr(packet, 'wirelen', None)
    orig_len = len(octets) if wirelen is None else int(wirelen)

    nanosecond = getattr(packet, RESOLUTION_ATTR, RESOLUTION[False]) > RESOLUTION[False]
    stamp = packet.time
    epoch = (decimal.Decimal(stamp) if isinstance(stamp, decimal.Decimal)
             else round(decimal.Decimal(stamp), RESOLUTION_PLACES[nanosecond]))
    ts_sec = int(epoch)
    ts_usec = int((epoch - ts_sec) * RESOLUTION[nanosecond])

    return FrameRecord(mapping, packet=octets, frame_info=Data_FrameInfo(
        ts_sec=ts_sec,
        ts_usec=ts_usec,
        incl_len=len(octets),
        orig_len=orig_len,
    ), time_epoch=decimal.Decimal(epoch))


def _frame(packet: 'Packet') -> 'bytes':
    """Return the octets of the frame a Scapy packet stands for.

    Args:
        packet: Scapy packet.

    Returns:
        For a packet read from a capture, which every `Scapy`_ reader gives a
        ``wirelen``, the record's original length, ``packet.original``: the
        octets of the record, which the readers keep as read. For any other,
        such as one built by hand, ``bytes(packet)``: the octets it builds into.

    Note:
        `Scapy`_ dissects a packet only from a non-empty string, so a
        zero-length frame comes back as the first layer its link type names,
        every field left to its default. ``bytes()`` of it builds a header out
        of nothing -- 20 octets at ``RAW`` and ``IPV4``, 14 at ``ETHERNET`` --
        where the record has none (:issue:`1676`).

    """
    original = getattr(packet, 'original', None)
    if getattr(packet, 'wirelen', None) is not None and isinstance(original, (bytes, bytearray)):
        return bytes(original)
    return bytes(packet)


def _within_datagrams(layer: 'Packet') -> 'bytes':
    """Return the octets from ``layer`` on that lie inside every IP datagram carrying it.

    Args:
        layer: A layer of a dissected Scapy packet.

    Returns:
        The octets of ``layer`` and everything after it, up to the nearest end
        that the Total Length or Payload Length of an IP layer above it declares.

    Note:
        When `Scapy`_ dissects an IP layer, it files whatever follows the
        datagram's declared length as a :class:`~scapy.packet.Padding` layer --
        an Ethernet frame's padding up to its 60-octet minimum, or a trailer
        such as an FCS -- and ``bytes()`` of *any* layer above that one ends
        with it. Those octets are no part of the datagram (:issue:`1584`), so
        they are cut off here. An IPv4 Total Length of zero, as TCP
        segmentation offload leaves, declares nothing, so the datagram runs to
        the end of the frame (:issue:`1547`); an IPv6 Payload Length of zero
        gives way to a Jumbo Payload option (:issue:`1434`), whose length is
        read here rather than left to Scapy, which reads it in host byte order
        and adds the Hop-by-Hop Options header to it a second time.

        Every IP layer above ``layer`` bounds it, not only the nearest: a
        datagram tunnelled in IP may declare more than the one carrying it
        holds, or nothing at all. An IPv4 layer built by hand has no ``ihl``
        until it is built, so one given a Total Length alone has its IHL read
        off the octets it builds into (:issue:`1676`).

    """
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

    data = bytes(layer)
    end = len(data)
    carrier = layer.underlayer if data else None
    while carrier is not None:
        length = None
        if isinstance(carrier, IPv6):
            if carrier.plen is not None:    # it is until a packet built by hand is built
                # a zero is a jumbogram's, or else it declares nothing
                length = carrier.plen or jumbo_payload_length(carrier.nh, bytes(carrier.payload)) or 0
        elif isinstance(carrier, IP) and carrier.len:   # a zero is TSO's
            ihl = carrier.ihl
            if ihl is None:     # on a layer built by hand, given a Total Length but no IHL
                ihl = bytes(carrier)[0] & 0x0F
            length = max(carrier.len - ihl * 4, 0)
        if length is not None:
            # ``bytes()`` of a layer spans it and every layer after it, padding
            # included, so the difference is the octets between the end of the
            # IP header and ``layer``
            end = min(end, max(length - (len(carrier.payload) - len(data)), 0))
        carrier = carrier.underlayer
    return data[:end]


def _tcp_segment(tcp: 'TCP') -> 'tuple[bytes, bytes] | None':
    """Split the TCP segment ``tcp`` heads into its header and its payload.

    Args:
        tcp: TCP layer of a dissected Scapy packet.

    Returns:
        The header, as many octets as the Data Offset counts, and the payload
        after it, up to the end of the datagrams that carry the segment, cf.
        ``_within_datagrams()``; or :data:`None` if the datagrams hold fewer
        than the 20 octets of the fixed header, or the Data Offset counts fewer
        (:rfc:`9293#section-3.1`), as there is then no header to split off.

    Note:
        The Data Offset is read off the octets, which for a dissected layer
        carry the ``dataofs`` `Scapy`_ read, and for a layer built by hand the
        one it builds, as it leaves ``dataofs`` :data:`None` until then
        (:issue:`1676`).

    """
    segment = _within_datagrams(tcp)
    hdr_len = (segment[TCP_DATA_OFFSET_OCTET] >> 4) * 4 if len(segment) >= TCP_MIN_HEADER_LEN else 0
    if hdr_len < TCP_MIN_HEADER_LEN:
        return None
    return segment[:hdr_len], segment[hdr_len:]


def _tcp_behind_extension_headers(segment: 'bytes') -> 'tuple[bytes, bytes] | None':
    """Split a TCP segment carried behind an AH or IPv6 extension header in IPv4.

    Args:
        segment: Raw octets from the TCP header on, as far as the IPv4 layer
            carrying it goes (see :func:`_tcp_carrier`).

    Returns:
        The header, as many octets as the Data Offset counts, and the payload
        after it; or :data:`None` if there are fewer than
        :data:`TCP_MIN_HEADER_LEN <pcapkit.corekit.const.tcp_header.TCP_MIN_HEADER_LEN>`
        octets, the Data Offset counts fewer or more than were captured, or
        pcapkit's own TCP parser rejects the options (see
        :func:`~pcapkit.toolkit.pypcapfile._default_accepts`).

    Note:
        `Scapy`_ dissects no TCP layer there (see :func:`_tcp_carrier`), so
        the segment is read off the octets, and its options are left to
        pcapkit's parser to check.

    """
    hdr_len = (segment[TCP_DATA_OFFSET_OCTET] >> 4) * 4 if len(segment) >= TCP_MIN_HEADER_LEN else 0
    if hdr_len < TCP_MIN_HEADER_LEN or hdr_len > len(segment):
        return None
    if hdr_len > TCP_MIN_HEADER_LEN and not _default_accepts('TCP', segment[:hdr_len]):
        return None
    return segment[:hdr_len], segment[hdr_len:]


def _tcp_carrier(packet: 'Packet') -> 'tuple[IP | IPv6, TCP, bytes, bytes] | None':
    """Fetch the TCP segment of a Scapy packet, and the IP layer that carries it.

    Args:
        packet: Scapy packet.

    Returns:
        The nearest :class:`~scapy.layers.inet.IP` or
        :class:`~scapy.layers.inet6.IPv6` layer above the packet's TCP layer,
        that layer, and the segment's header and payload (see
        :func:`_tcp_segment`); or :data:`None` if there is no such IP layer, or
        an IPv4 layer above it is a later fragment, whose data is a slice of
        the datagram's payload with no upper-layer header in it
        (:rfc:`791#section-3.2`, :issue:`1617`).

        An IPv4 layer whose protocol names an AH or IPv6 extension header
        (:data:`~pcapkit.toolkit.pypcapfile.IPV4_EXTENSION_HEADERS`) has those
        headers stepped over in its octets, up to
        :data:`~pcapkit.utilities.config.EXTENSION_HEADER_LIMIT` of
        them in a row (see
        :func:`~pcapkit.toolkit.pypcapfile._walk_extension_headers`), and what
        follows them is dissected from the octets: a tunnel, walked on as
        above, or a TCP segment (see :func:`_tcp_behind_extension_headers`,
        :issue:`1606`). In the datagram an ICMP error quotes, they are left as
        `Scapy`_ dissects them.

    Note:
        The nearest is the innermost IP layer of an IP-in-IP tunnel
        (:rfc:`2003`, :rfc:`2473`, :rfc:`4213`), whose addresses are the TCP
        endpoints' (:issue:`1581`). ``packet['IP']`` finds the outermost IPv4
        layer instead, which is the tunnel's, or with IPv4 carried in IPv6 the
        inner one. The extension header layers `Scapy`_ dissects between an
        IPv6 layer and its payload are not IP layers, so are stepped over.

        Inside IPv4, `Scapy`_ dissects an AH alone of those headers, and behind
        one only IPv6 and, for a Next Header of ``0``, IPv4, so the octets are
        read instead. It also dissects IPv6 and AH inside a later fragment,
        binding neither to a zero fragment offset as it binds TCP.

    """
    from scapy.layers.inet import IP, TCP, IPerror
    from scapy.layers.inet6 import IPv6
    from scapy.packet import NoPayload

    tcp = cast('TCP | None', packet.getlayer('TCP'))
    carrier = None  # type: IP | IPv6 | None
    layer = packet  # type: Packet
    while layer is not tcp:
        if isinstance(layer, NoPayload):
            return None
        if isinstance(layer, IP):
            if layer.frag:
                return None
            carrier = layer
            # the datagram an ICMP error quotes is left as Scapy dissects it
            if layer.proto in IPV4_EXTENSION_HEADERS and not isinstance(layer, IPerror):
                upper = _walk_extension_headers(layer.proto, _within_datagrams(layer.payload))
                if upper is not None and upper[0] == Enum_TransType.TCP:
                    segment = _tcp_behind_extension_headers(upper[1])
                    return None if segment is None else (carrier, TCP(upper[1]), *segment)
                if upper is None or upper[0] not in IP_TUNNELS:
                    return None
                version, data = IP_TUNNELS[upper[0]], upper[1]
                if len(data) < (IPV4_HEADER_LEN if version == 4 else IPV6_HEADER_LEN):
                    return None
                layer = IP(data) if version == 4 else IPv6(data)
                tcp = cast('TCP | None', layer.getlayer('TCP'))
                continue
        elif isinstance(layer, IPv6):
            carrier = layer
        layer = layer.payload

    if carrier is None or (segment := _tcp_segment(tcp)) is None:
        return None
    return carrier, tcp, *segment


def _fragment_header(ipv6: 'IPv6') -> 'IPv6ExtHdrFragment | None':
    """Fetch the IPv6 Fragment header of an IPv6 layer, if any.

    Args:
        ipv6: Scapy IPv6 layer.

    Returns:
        The IPv6 Fragment header (:class:`scapy.layers.inet6.IPv6ExtHdrFragment`)
        among the extension headers `Scapy`_ dissects in that layer's own
        chain, or :data:`None` if there is none.

    """
    from scapy.layers.inet6 import IPv6ExtHdrFragment, _IPv6ExtHdr

    header = ipv6.payload
    while isinstance(header, _IPv6ExtHdr) and not isinstance(header, IPv6ExtHdrFragment):
        header = header.payload
    return header if isinstance(header, IPv6ExtHdrFragment) else None


def _fragment(packet: 'Packet', name: 'str') -> 'IP | IPv6 | None':
    """Fetch the IPv4 or IPv6 layer of a packet that IP reassembly reads.

    Args:
        packet: Scapy packet.
        name: ``'IP'`` or ``'IPv6'``, the layer to fetch.

    Returns:
        The first ``name`` layer, from the outside in, that is a fragment --
        for IPv4, one with **MF** set or a non-zero fragment offset, for IPv6,
        one with an IPv6 Fragment header (see :func:`_fragment_header`); with
        none, ``packet[name]``, the outermost; with no ``name`` layer,
        :data:`None`.

    Note:
        As with :func:`pcapkit.toolkit.pcap._fragment`, either datagram of an
        IP-in-IP tunnel may be the fragmented one, and each is reassembled on
        its own header (:issue:`2307`). The datagram an ICMP error quotes is
        of another class, so is not ``packet[name]`` and is not walked to.

    """
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.packet import NoPayload

    if name not in packet:
        return None
    outermost = cast('IP | IPv6', packet[name])
    kind = IP if name == 'IP' else IPv6
    layer = outermost  # type: Packet
    while not isinstance(layer, NoPayload):
        # an exact match, as ``packet[name]`` is, so a quoted datagram is not one
        if type(layer) is kind:  # pylint: disable=unidiomatic-typecheck
            if kind is IP:
                if layer.flags.MF or layer.frag:
                    return layer
            elif _fragment_header(cast('IPv6', layer)) is not None:
                return layer
        layer = layer.payload
    return outermost


def ipv4_reassembly(packet: 'Packet', *, count: 'int' = -1) -> 'IP_Packet[IPv4Address] | None':
    """Make data for IPv4 reassembly.

    A packet can be reassembled if it contains an IPv4 layer
    (:class:`scapy.layers.inet.IP`) whose header -- as many octets as its IHL counts,
    and at least 20 -- lies inside the frame and every IP datagram carrying it (see
    :func:`_within_datagrams`), and that is a fragment, with **MF** set or a non-zero
    fragment offset, whatever its **DF** (``scapy.layers.inet.IP.flags.DF``) flag, or a
    whole datagram with **DF** clear, as :func:`pcapkit.toolkit.pcap._ipv4_datagram`
    reads one. A zero-length frame has none, though `Scapy`_ hands it back as an IPv4
    layer of defaults at the ``RAW`` and ``IPV4`` link types (see :func:`_frame`). In
    an IP-in-IP tunnel, the layer is the first that is a fragment (see
    :func:`_fragment`).

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IPv4 reassembly (:term:`reasm.ipv4.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv4.reassembly.IPv4`

    .. versionchanged:: 1.10.0

       A packet whose IPv4 layer is a fragment with **DF** set is reassembled too,
       rather than dismissed (:issue:`3216`).

    """
    if (ipv4 := cast('IP | None', _fragment(packet, 'IP'))) is not None:
        # NOTE: a whole datagram is dismissed if atomic, DF set (RFC 6864, section 4.1), or
        # if it is the layer of defaults Scapy makes of a zero-length frame (#1676).
        if not (ipv4.flags.MF or ipv4.frag) and (ipv4.flags.DF or not _frame(packet)):
            return None
        # NOTE: keep only the octets inside every enclosing datagram, dropping the
        # trailer Scapy files as padding (#1623); read IHL and Total Length off them (#1676).
        octets = _within_datagrams(ipv4)
        ihl = (octets[0] & 0x0F) * 4 if octets else IPV4_HEADER_LEN
        if len(octets) < max(ihl, IPV4_HEADER_LEN):     # a header those octets cut short
            return None

        data = IP_Packet(
            bufid=(
                cast('IPv4Address',
                     ipaddress.ip_address(ipv4.src)),  # source IP address
                cast('IPv4Address',
                     ipaddress.ip_address(ipv4.dst)),  # destination IP address
                ipv4.id,                               # identification
                Enum_TransType.get(ipv4.proto),        # payload protocol type
            ),
            num=count,                                 # original packet range number
            # NOTE: ``IP.frag`` counts 8-octet units (:rfc:`791#section-3.1`);
            # reassembly indexes by octets.
            fo=ipv4.frag * 8,                          # fragment offset
            ihl=ihl,                                   # internet header length
            mf=bool(ipv4.flags.MF),                    # more fragment flag
            tl=int.from_bytes(octets[2:4], 'big'),     # total length, header includes
            header=octets[:ihl],                       # raw bytes type header
            # NOTE: octets past the Total Length stay, as reassembly cuts at
            # ``tl - ihl`` itself (#1584).
            payload=bytearray(octets[ihl:]),           # raw bytearray type payload
            timestamp=float(packet.time),              # capture timestamp
        )
        return data
    return None


def ipv6_reassembly(packet: 'Packet', *, count: 'int' = -1) -> 'IP_Packet[IPv6Address] | None':
    """Make data for IPv6 reassembly.

    A packet can be reassembled if it contains an IPv6 layer
    (:class:`scapy.layers.inet6.IPv6`), in no later IPv4 fragment, and an IPv6 Fragment
    header (:rfc:`2460#section-4.5`, i.e.,
    :class:`scapy.layers.inet6.IPv6ExtHdrFragment`) among the extension headers `Scapy`_
    dissects in that layer's own chain. In an IP-in-IP tunnel, the layer is the first
    that has one (see :func:`_fragment`).

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IPv6 reassembly (:term:`reasm.ipv6.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    Raises:
        ModuleNotFound: If `Scapy`_ is not installed.

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`

    Note:
        A later IPv4 fragment's data is a slice of the datagram's payload, with
        no upper-layer header in it (:rfc:`791#section-3.2`), but `Scapy`_
        dissects IPv6 there whatever the fragment offset. And the header and
        addresses handed on are those of the IPv6 layer the Fragment header
        follows.

    """
    if scapy is None:
        raise ModuleNotFound("No module named 'scapy'", name='scapy')
    from scapy.layers.inet import IP

    if (ipv6 := cast('IPv6 | None', _fragment(packet, 'IPv6'))) is not None:
        above = ipv6.underlayer
        while above is not None:
            if isinstance(above, IP) and above.frag:    # data of a later fragment
                return None
            above = above.underlayer
        if (ipv6_frag := _fragment_header(ipv6)) is None:
            return None                        # dismiss not fragmented packet

        # NOTE: ``len()`` of a Scapy layer spans everything after it, so this is
        # the unfragmentable part before the Fragment header (:rfc:`8200#section-4.5`).
        hdr_len = len(ipv6) - len(ipv6_frag)
        # the fragment's data stops at the Payload Length, so neither it nor
        # ``tl`` below counts the frame's trailer (#1584)
        payload = bytearray(_within_datagrams(ipv6_frag.payload))

        data = IP_Packet(
            bufid=(
                cast('IPv6Address',
                     ipaddress.ip_address(ipv6.src)),     # source IP address
                cast('IPv6Address',
                     ipaddress.ip_address(ipv6.dst)),     # destination IP address
                ipv6_frag.id,                             # identification
                Enum_TransType.get(ipv6_frag.nh),         # next header field in IPv6 Fragment Header
            ),
            num=count,                                    # original packet range number
            # NOTE: ``IPv6ExtHdrFragment.offset`` counts 8-octet units
            # (:rfc:`8200#section-4.5`); reassembly indexes by octets.
            fo=ipv6_frag.offset * 8,                      # fragment offset
            ihl=hdr_len,                                  # header length, only headers before IPv6-Frag
            mf=bool(ipv6_frag.m),                         # more fragment flag
            # NOTE: not ``len(ipv6)``, which counts the Fragment header and would
            # leave 8 stray zero octets in every reassembled datagram.
            tl=hdr_len + len(payload),                    # total length, header includes
            header=bytes(ipv6)[:hdr_len],                 # raw bytes type header before IPv6-Frag
            payload=payload,                              # raw bytearray type payload after IPv6-Frag
            timestamp=float(packet.time),                 # capture timestamp
        )
        return data
    return None


def tcp_reassembly(packet: 'Packet', *, count: 'int' = -1) -> 'TCP_Packet | None':
    """Make data for TCP reassembly.

    A packet can be reassembled if it contains a TCP layer
    (:class:`scapy.layers.inet.TCP`) whose fixed header lies inside its datagram, and
    whose Data Offset counts at least that header, in no later IPv4 fragment; or a TCP
    segment behind an AH or IPv6 extension header in IPv4, read off the octets. It is
    keyed by the IP layer that carries it -- in an IP-in-IP tunnel, the innermost (see
    :func:`_tcp_carrier`).

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tcp.reassembly.TCP`

    """
    if (found := _tcp_carrier(packet)) is not None:
        ip, tcp, header, payload = found

        raw_len = len(payload)                      # payload length, header excludes
        data = TCP_Packet(
            bufid=(
                ipaddress.ip_address(ip.src),       # source IP address
                tcp.sport,                          # source port
                ipaddress.ip_address(ip.dst),       # destination IP address
                tcp.dport,                          # destination port
            ),
            num=count,                              # original packet range number
            ack=tcp.ack,                            # acknowledgement
            dsn=tcp.seq,                            # data sequence number
            syn=bool(tcp.flags.S),                  # synchronise flag
            fin=bool(tcp.flags.F),                  # finish flag
            rst=bool(tcp.flags.R),                  # reset connection flag
            header=header,                          # raw bytes type header
            payload=bytearray(payload),             # raw bytearray type payload
            first=tcp.seq,                          # first sequence number of payload
            last=tcp.seq + raw_len - 1,             # last sequence number of payload
            len=raw_len,                            # payload length, header excludes
            timestamp=float(packet.time),           # capture timestamp
        )
        return data
    return None


def _sctp_chunks(sctp: 'SCTP') -> 'Iterator[Packet]':
    """Walk the chunks `Scapy`_ dissects in an SCTP packet.

    Args:
        sctp: SCTP layer of a Scapy packet.

    Yields:
        Each chunk layer after ``sctp``, in order. The walk stops at a chunk
        `Scapy`_ has no class for, which it dissects as raw data, and after any
        chunk it read at another length than its Length padded to a multiple of
        four octets (:rfc:`9260#section-3.2`), such as a PAD chunk whose Length is
        not a multiple of four, since it misplaces the chunks after that one.

    Note:
        A chunk built by hand, or changed since it was dissected, is dissected
        again from the octets it builds into, as `Scapy`_ leaves its fields
        :data:`None` until it is built (:issue:`1676`).

    .. versionadded:: 1.10.0

    """
    from scapy.packet import NoPayload, Raw

    layer = sctp.payload  # type: Packet
    while not isinstance(layer, (NoPayload, Raw)):
        chunk, octets = layer, layer.raw_packet_cache
        if octets is None:
            built = bytes(layer)
            octets = built[:len(built) - len(bytes(layer.payload))]
            chunk = type(layer)(octets)
        yield chunk
        if len(octets) != chunk.len + pad_length(chunk.len, 4):
            return
        layer = layer.payload


def _sctp_fragment(chunk: 'Packet', *, bufid: 'tuple[int, int, int]', src: 'IPv4Address | IPv6Address',
                   dst: 'IPv4Address | IPv6Address', num: 'int', timestamp: 'float',
                   whole: 'bool' = False) -> 'Optional[SCTP_Packet]':
    """Make data for SCTP user-message reassembly from a Scapy SCTP chunk.

    Args:
        chunk: Scapy SCTP chunk, as :func:`_sctp_chunks` walks it.
        bufid: Buffer ID: the SCTP ports and verification tag.
        src: Source address of the IP layer carrying the chunk.
        dst: Destination address of the IP layer carrying the chunk.
        num: Original packet range number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.
        whole: Whether a chunk carrying a whole message makes a record too, as
            SCTP flow tracing feeds its reassembler (see :func:`sctp_traceflow`).

    Returns:
        Data for SCTP reassembly (:term:`reasm.sctp.packet`) if ``chunk`` is a DATA
        chunk (:class:`scapy.layers.sctp.SCTPChunkData`) or an I-DATA chunk
        (:class:`scapy.layers.sctp.SCTPChunkIData`) captured as far as its Length,
        which leaves room for its fields, and is a fragment, its ``B`` and ``E``
        bits not both set unless ``whole``, even with no user data
        (:rfc:`9260#section-6.9`, :rfc:`8260#section-2.2.3`); otherwise
        :data:`None`.

    .. versionadded:: 1.11.0

    """
    from scapy.layers.sctp import SCTPChunkData, SCTPChunkIData

    if not isinstance(chunk, (SCTPChunkData, SCTPChunkIData)) or (chunk.beginning and chunk.ending and not whole):
        return None
    # NOTE: Scapy reads the user data the Length leaves, as far as captured, so the Length its
    # field computes back from it differs for a cut chunk or one too short for its fields.
    if chunk.get_field('len').i2m(chunk, None) != chunk.len:
        return None
    # NOTE: Scapy 2.8 holds a DATA chunk's user data as a packet, and as None where it is empty.
    payload = b'' if chunk.data is None else bytes(chunk.data)
    if isinstance(chunk, SCTPChunkData):
        ssn, mid, fsn, ppid = chunk.stream_seq, None, None, chunk.proto_id
    else:
        # NOTE: the first fragment carries the PPID, its FSN being 0 (RFC 8260 2.1).
        ssn, mid = None, chunk.message_id
        ppid, fsn = (chunk.ppid_fsn, 0) if chunk.beginning else (None, chunk.ppid_fsn)
    return SCTP_Packet(
        bufid=bufid,                                # buffer identifier
        src=src,                                    # source IP address
        dst=dst,                                    # destination IP address
        num=num,                                    # original packet range number
        chunk=Enum_Chunk.get(chunk.type),           # chunk type
        tsn=chunk.tsn,                              # transmission sequence number
        stream_id=chunk.stream_id,                  # stream identifier
        unordered=bool(chunk.unordered),            # unordered bit
        beginning=bool(chunk.beginning),            # beginning fragment bit
        ending=bool(chunk.ending),                  # ending fragment bit
        ssn=ssn,                                    # stream sequence number, DATA only
        mid=mid,                                    # message identifier, I-DATA only
        fsn=fsn,                                    # fragment sequence number, I-DATA only
        ppid=None if ppid is None else Enum_PayloadProtocolIdentifier.get(ppid),  # payload protocol identifier
        payload=payload,                            # raw bytes type user data
        timestamp=timestamp,                        # capture timestamp
    )


def sctp_reassembly(packet: 'Packet', *, count: 'int' = -1) -> 'Optional[tuple[SCTP_Packet, ...]]':
    """Make data for SCTP user-message reassembly.

    A packet can be reassembled if it contains an SCTP layer
    (:class:`scapy.layers.sctp.SCTP`) with an IP layer above it (see
    :func:`_carrier`), bundling a DATA chunk
    (:class:`scapy.layers.sctp.SCTPChunkData`) or an I-DATA chunk
    (:class:`scapy.layers.sctp.SCTPChunkIData`) that is a fragment of a user
    message, its ``B`` and ``E`` bits not both set (:rfc:`9260#section-6.9`,
    :rfc:`8260#section-2.2.3`), even with no user data, captured as far as its
    Length, which leaves room for its fields. The chunks are those
    :func:`_sctp_chunks` walks, up to one whose type stops the processing of the
    packet (see :func:`pcapkit.toolkit.pcap._sctp_stops`).

    Args:
        packet: Scapy packet.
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
    from scapy.layers.sctp import SCTP

    if (found := _carrier(packet, SCTP)) is None:
        return None
    ip, sctp = found

    bufid = (sctp.sport, sctp.dport, sctp.tag)
    src, dst = ipaddress.ip_address(ip.src), ipaddress.ip_address(ip.dst)
    packets = []  # type: list[SCTP_Packet]
    for chunk in _sctp_chunks(sctp):
        if _sctp_stops(chunk.type):
            break
        record = _sctp_fragment(chunk, bufid=bufid, src=src, dst=dst, num=count, timestamp=float(packet.time))
        if record is not None:
            packets.append(record)
    return tuple(packets) or None


def tls_reassembly(packet: 'Packet', *, count: 'int' = -1) -> 'TCP_Packet | None':
    """Make data for TLS record reassembly.

    A packet can be reassembled if it can be for TCP reassembly (see
    :func:`tcp_reassembly`) and the port its TCP segment's next layer is looked up
    by binds TLS (see :func:`pcapkit.toolkit.pcap._tls_segment`), whether its
    payload opens a record or continues one.

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``packet`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tls.reassembly.TLS`

    .. versionadded:: 1.9.0

    """
    return _tls_segment(tcp_reassembly(packet, count=count))


def _linktype(packet: 'Packet') -> 'Enum_LinkType':
    """Read the data link type of a Scapy packet, for a flow tracing record.

    Args:
        packet: Scapy packet.

    Returns:
        The link type :func:`attach_linktype` attached, not one inferred from
        the first layer, which raw IPv4 shares with no link type (:issue:`1517`);
        for a packet built by hand, which carries none, the link type its first
        layer's name looks up.

    Raises:
        MissingKeyError: If that name is no link type's. It is looked up with no
            default rather than substituting a DLT (:issue:`775`), since ``NULL``
            and ``RAW`` are real DLTs; ``'IP'`` misses, but ``'IPV6'`` silently
            resolves to ``LinkType.IPV6``.

    .. versionadded:: 1.10.0

    """
    linktype = getattr(packet, LINKTYPE_ATTR, None)
    if linktype is not None:
        return Enum_LinkType.get(linktype)
    name = packet.name.upper()
    try:
        return Enum_LinkType.get(name)
    except KeyError:
        raise MissingKeyError(name) from None


def tcp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_TCP_Packet | None':
    """Trace packet flow for TCP.

    A packet can be traced if it contains a TCP layer (:class:`scapy.layers.inet.TCP`),
    on the terms :func:`tcp_reassembly` sets.

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for TCP flow tracing (:term:`trace.tcp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.tcp.traceflow.TCP`

    """
    if (found := _tcp_carrier(packet)) is not None:
        ip, tcp, header, payload = found

        data = TF_TCP_Packet(  # type: ignore[type-var]
            protocol=_linktype(packet),                          # data link type
            index=count,                                         # frame number
            frame=packet2frame(packet),                          # extracted packet
            syn=bool(tcp.flags.S),                               # TCP synchronise (SYN) flag
            fin=bool(tcp.flags.F),                               # TCP finish (FIN) flag
            rst=bool(tcp.flags.R),                               # TCP reset (RST) flag
            src=ipaddress.ip_address(ip.src),                    # source IP
            dst=ipaddress.ip_address(ip.dst),                    # destination IP
            srcport=tcp.sport,                                   # TCP source port
            dstport=tcp.dport,                                   # TCP destination port
            # NOTE: the capture's clock, not ``time.time()``, so tracing a capture
            # twice gives the same flow labels and output filenames.
            timestamp=float(packet.time),                        # capture timestamp
            seq=tcp.seq,                                         # TCP sequence number
            ack=tcp.ack,                                         # TCP acknowledgement number
            header=header,                                       # raw bytes type header
            payload=bytearray(payload),                          # raw bytearray type payload
        )
        return data
    return None


def _carrier(packet: 'Packet', transport: 'type[_TL]') -> 'tuple[IP | IPv6, _TL] | None':
    """Fetch the UDP or SCTP layer of a Scapy packet, and the IP layer that carries it.

    Args:
        packet: Scapy packet.
        transport: :class:`scapy.layers.inet.UDP` or :class:`scapy.layers.sctp.SCTP`,
            the layer to fetch.

    Returns:
        The nearest :class:`~scapy.layers.inet.IP` or
        :class:`~scapy.layers.inet6.IPv6` layer above the packet's first
        ``transport`` layer, and that layer; or :data:`None` if there is no such IP
        layer, an IPv4 layer above it is a later fragment (:rfc:`791#section-3.2`),
        or the ``transport`` layer is in the datagram an ICMP error quotes, which
        `Scapy`_ dissects as its own ``*error`` layers.

    Note:
        The nearest is the innermost IP layer of an IP-in-IP tunnel, as for
        :func:`_tcp_carrier`, which, unlike this, also reads a segment behind an
        AH or IPv6 extension header carried in IPv4.

    .. versionadded:: 1.10.0

    """
    from scapy.layers.inet import IP, IPerror
    from scapy.layers.inet6 import IPerror6, IPv6
    from scapy.packet import NoPayload

    carrier = None  # type: IP | IPv6 | None
    layer = packet  # type: Packet
    while not isinstance(layer, (NoPayload, IPerror, IPerror6)):
        # an exact match, so the ``*error`` subclass of a quoted datagram is not one
        if type(layer) is transport:  # pylint: disable=unidiomatic-typecheck
            return None if carrier is None else (carrier, layer)
        if isinstance(layer, IP):
            if layer.frag:
                return None
            carrier = layer
        elif isinstance(layer, IPv6):
            carrier = layer
        layer = layer.payload
    return None


def udp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_UDP_Packet | None':
    """Trace packet flow for UDP.

    A packet can be traced if it contains a UDP layer (:class:`scapy.layers.inet.UDP`)
    with an IP layer above it (see :func:`_carrier`).

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for UDP flow tracing (:term:`trace.udp.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    Raises:
        MissingKeyError: If the packet's link type cannot be read (see
            :func:`_linktype`).

    See Also:
        :class:`pcapkit.foundation.traceflow.udp.traceflow.UDP`

    .. versionadded:: 1.10.0

    """
    from scapy.layers.inet import UDP

    if (found := _carrier(packet, UDP)) is None:
        return None
    ip, udp = found
    return TF_UDP_Packet(
        protocol=_linktype(packet),                          # data link type
        index=count,                                         # frame number
        frame=packet2frame(packet),                          # extracted packet
        src=ipaddress.ip_address(ip.src),                    # source IP
        dst=ipaddress.ip_address(ip.dst),                    # destination IP
        srcport=udp.sport,                                   # UDP source port
        dstport=udp.dport,                                   # UDP destination port
        timestamp=float(packet.time),                        # capture timestamp
        payload=_within_datagrams(udp.payload),              # raw bytes type payload
    )


def sctp_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_SCTP_Packet | None':
    """Trace packet flow for SCTP associations.

    A packet can be traced if it contains an SCTP layer
    (:class:`scapy.layers.sctp.SCTP`) with an IP layer above it (see
    :func:`_carrier`). The chunks are those :func:`_sctp_chunks` walks, up to one
    whose type stops the processing of the packet (see
    :func:`pcapkit.toolkit.pcap._sctp_stops`).

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) if the ``packet`` can
        be traced; otherwise :data:`None`. An INIT or INIT ACK chunk gives its
        Initiate Tag where its Length leaves room for its fixed fields
        (:rfc:`9260#section-3.3.2`), and the T bit of an ABORT or SHUTDOWN
        COMPLETE chunk is the field `Scapy`_ names ``TCB``.

    Raises:
        MissingKeyError: If the packet's link type cannot be read (see
            :func:`_linktype`).

    See Also:
        :class:`pcapkit.foundation.traceflow.sctp.traceflow.SCTP`

    .. versionadded:: 1.11.0

    """
    from scapy.layers.sctp import (SCTP, SCTPChunkAbort, SCTPChunkInit, SCTPChunkInitAck,
                                   SCTPChunkShutdownComplete)

    if (found := _carrier(packet, SCTP)) is None:
        return None
    ip, sctp = found

    bufid = (sctp.sport, sctp.dport, sctp.tag)
    src, dst = ipaddress.ip_address(ip.src), ipaddress.ip_address(ip.dst)
    timestamp = float(packet.time)
    kinds = []  # type: list[Enum_Chunk]
    user_data = []  # type: list[SCTP_Packet]
    init_tag = None  # type: Optional[int]
    initiated = reflected = False
    for chunk in _sctp_chunks(sctp):
        if _sctp_stops(chunk.type):
            break
        kinds.append(Enum_Chunk.get(chunk.type))
        if isinstance(chunk, (SCTPChunkInit, SCTPChunkInitAck)) and not initiated:
            initiated = True
            # NOTE: Scapy reads the fixed fields whatever the Length (RFC 9260 3.3.2).
            if chunk.len >= struct.calcsize('!BBHIIHHI'):
                init_tag = chunk.init_tag
        elif isinstance(chunk, (SCTPChunkAbort, SCTPChunkShutdownComplete)) and chunk.TCB:
            reflected = True
        record = _sctp_fragment(chunk, bufid=bufid, src=src, dst=dst, num=count, timestamp=timestamp, whole=True)
        if record is not None:
            user_data.append(record)
    return TF_SCTP_Packet(
        protocol=_linktype(packet),                          # data link type
        index=count,                                         # frame number
        frame=packet2frame(packet),                          # extracted packet
        src=src,                                             # source IP
        dst=dst,                                             # destination IP
        srcport=sctp.sport,                                  # SCTP source port
        dstport=sctp.dport,                                  # SCTP destination port
        vtag=sctp.tag,                                       # verification tag
        timestamp=timestamp,                                 # capture timestamp
        chunks=tuple(kinds),                                 # chunk types
        init_tag=init_tag,                                   # initiate tag of an INIT or INIT ACK
        reflected=reflected,                                 # T bit of an ABORT or SHUTDOWN COMPLETE
        user_data=tuple(user_data),                          # DATA and I-DATA chunks
    )


def ip_traceflow(packet: 'Packet', *, count: 'int' = -1) -> 'TF_IP_Packet | None':
    """Trace packet flow for IP conversations.

    A packet can be traced if it contains an :class:`~scapy.layers.inet.IP` or
    :class:`~scapy.layers.inet6.IPv6` layer, and belongs to the conversation of
    its outermost one, the tunnel's in an IP-in-IP tunnel.

    Args:
        packet: Scapy packet.
        count: Packet index. If not provided, defaults to ``-1``.

    Returns:
        Data for IP flow tracing (:term:`trace.ip.packet`) if the ``packet`` can be
        traced; otherwise :data:`None`.

    Raises:
        MissingKeyError: If the packet's link type cannot be read (see
            :func:`_linktype`).

    See Also:
        :class:`pcapkit.foundation.traceflow.ip.traceflow.IP`

    .. versionadded:: 1.10.0

    """
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.packet import NoPayload

    layer = packet  # type: Packet
    while not isinstance(layer, (NoPayload, IP, IPv6)):
        layer = layer.payload
    if isinstance(layer, NoPayload):
        return None
    return TF_IP_Packet(
        protocol=_linktype(packet),                          # data link type
        index=count,                                         # frame number
        frame=packet2frame(packet),                          # extracted packet
        src=ipaddress.ip_address(layer.src),                 # source IP
        dst=ipaddress.ip_address(layer.dst),                 # destination IP
        timestamp=float(packet.time),                        # capture timestamp
    )
