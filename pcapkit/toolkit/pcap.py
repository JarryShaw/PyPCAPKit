# -*- coding: utf-8 -*-
"""PCAP Tools
================

.. module:: pcapkit.toolkit.pcap

:mod:`pcapkit.toolkit.pcap` contains the adapters for the PCAP format.
The reassembly and flow tracing adapters return the data their
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` if the frame
cannot be used for it. The TCP adapters here and in
:mod:`pcapkit.toolkit.pcapng` read the segment with
:func:`~pcapkit.toolkit.pcap.tcp_segment`, the IPv4 reassembly ones the datagram
with :func:`~pcapkit.toolkit.pcap._ipv4_datagram`, the UDP flow tracing ones the
datagram with :func:`~pcapkit.toolkit.pcap._carrier`, the DTLS ones the record with
:func:`~pcapkit.toolkit.pcap._dtls_fragments`, the SCTP ones the packet with
:func:`~pcapkit.toolkit.pcap._sctp_fragments`, the UDP FRAG ones the fragment with
:func:`~pcapkit.toolkit.pcap._udp_fragment`, and the SCTP flow tracing ones the
association's packet with :func:`~pcapkit.toolkit.pcap._sctp_flow`. The TLS
adapters of every engine keep the TCP ones' records of a TLS stream with
:func:`~pcapkit.toolkit.pcap._tls_segment`, and the SCTP adapters of every engine
stop reading a packet's chunks where :func:`~pcapkit.toolkit.pcap._sctp_stops` says.

"""
from typing import TYPE_CHECKING, NamedTuple, cast

from pcapkit.const.ipv6.extension_header import ExtensionHeader as Enum_ExtensionHeader
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.tls.content_type import ContentType as Enum_ContentType
from pcapkit.const.udp.option import Option as Enum_Option
from pcapkit.corekit.const.tcp_header import TCP_DATA_OFFSET_OCTET, TCP_MIN_HEADER_LEN
from pcapkit.corekit.schema.declared_length import replay_declared
from pcapkit.foundation.reassembly.dtls.data import Packet as DTLS_Packet
from pcapkit.foundation.reassembly.ip.data import Packet as IP_Packet
from pcapkit.foundation.reassembly.sctp.data import Packet as SCTP_Packet
from pcapkit.foundation.reassembly.tcp.data import Packet as TCP_Packet
from pcapkit.foundation.reassembly.udp.data import Packet as UDP_Packet
from pcapkit.foundation.traceflow.ip.data import Packet as TF_IP_Packet
from pcapkit.foundation.traceflow.sctp.data import Packet as TF_SCTP_Packet
from pcapkit.foundation.traceflow.tcp.data import Packet as TF_TCP_Packet
from pcapkit.foundation.traceflow.udp.data import Packet as TF_UDP_Packet
from pcapkit.protocols.application.dtls.data import DTLS as Data_DTLS
from pcapkit.protocols.application.dtls.data import DTLSHandshake as Data_DTLSHandshake
from pcapkit.protocols.application.dtls.protocol import DTLS
from pcapkit.protocols.application.tls.protocol import TLS
from pcapkit.protocols.internet.ip.protocol import IP as Protocol_IP
from pcapkit.protocols.internet.ipv4.protocol import IPv4
from pcapkit.protocols.internet.ipv6.protocol import IPv6
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.misc.raw.protocol import Raw
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.transport.sctp.data import AbortChunk as Data_AbortChunk
from pcapkit.protocols.transport.sctp.data import DATAChunk as Data_DATAChunk
from pcapkit.protocols.transport.sctp.data import IDATAChunk as Data_IDATAChunk
from pcapkit.protocols.transport.sctp.data import INITACKChunk as Data_INITACKChunk
from pcapkit.protocols.transport.sctp.data import INITChunk as Data_INITChunk
from pcapkit.protocols.transport.sctp.data import \
    ShutdownCompleteChunk as Data_ShutdownCompleteChunk
from pcapkit.protocols.transport.sctp.protocol import SCTP
from pcapkit.protocols.transport.tcp.protocol import TCP
from pcapkit.protocols.transport.udp.data import Fragmentation as Data_Fragmentation
from pcapkit.protocols.transport.udp.protocol import UDP
from pcapkit.toolkit.mimic import MIMIC_RULES
from pcapkit.utilities.conformance import Verdict, engine_verdict

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Any, Optional

    from pcapkit.const.reg.linktype import LinkType
    from pcapkit.protocols.internet.ipv4.data import IPv4 as Data_IPv4
    from pcapkit.protocols.internet.ipv6.data import IPv6 as Data_IPv6
    from pcapkit.protocols.internet.ipv6_frag.protocol import IPv6_Frag
    from pcapkit.protocols.misc.pcap import Frame

__all__ = ['ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'dtls_reassembly',
           'sctp_reassembly', 'tls_reassembly', 'udp_reassembly', 'tcp_traceflow', 'udp_traceflow',
           'ip_traceflow', 'sctp_traceflow', 'tcp_segment', 'TCPSegment']


class TCPSegment(NamedTuple):
    """The fields of a TCP segment that the reassembly and flow tracing records take.

    :func:`tcp_segment` returns one.

    """

    #: Info of the IP layer carrying the segment, the innermost one in a tunnel.
    ip: 'Data_IPv4 | Data_IPv6'
    #: TCP source port.
    srcport: 'int'
    #: TCP destination port.
    dstport: 'int'
    #: TCP sequence number.
    seq: 'int'
    #: TCP acknowledgement number.
    ack: 'int'
    #: TCP synchronise (SYN) flag.
    syn: 'bool'
    #: TCP finish (FIN) flag.
    fin: 'bool'
    #: TCP reset (RST) flag.
    rst: 'bool'
    #: Raw TCP header, as captured.
    header: 'bytes'
    #: Raw TCP payload, as captured.
    payload: 'bytes'


def _carrier(frame: 'ProtocolBase', transport: 'type[TCP | UDP | SCTP]' = TCP) -> 'tuple[Optional[IPv4 | IPv6], Optional[TCP | UDP | SCTP]]':  # pylint: disable=line-too-long
    """Fetch the TCP, UDP or SCTP layer of a frame and the IP layer that carries it.

    Args:
        frame: PCAP frame or PCAP-NG block.
        transport: :class:`~pcapkit.protocols.transport.tcp.protocol.TCP`, the
            default, :class:`~pcapkit.protocols.transport.udp.protocol.UDP`, or
            :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`, the layer to
            fetch.

    Returns:
        The IPv4 or IPv6 layer nearest above the frame's ``transport`` layer, and
        that layer; with no such layer, the last IPv4 or IPv6 layer of the frame
        and :data:`None`. With no IP layer, neither.

    Note:
        The nearest IP layer is the innermost one of an IP-in-IP tunnel
        (:rfc:`2003`, :rfc:`2473`, :rfc:`4213`), whose addresses are the TCP,
        UDP or SCTP endpoints', as in Wireshark's conversations; the outermost, which
        ``frame['IP']`` finds, is the tunnel's (:issue:`1581`). It is found by
        walking down from the outermost, so the headers between them do not
        intervene: IPv6 dissects its own extension headers, and an AH or other
        header inside IPv4 is a layer of its own but not an IP layer.

    .. versionchanged:: 1.10.0

       Takes ``transport`` (:issue:`2956`).

    .. versionchanged:: 1.11.0

       Takes :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` as
       ``transport`` (:issue:`3198`).

    """
    if 'IP' not in frame:
        return None, None
    ip = cast('IPv4 | IPv6', frame['IP'])
    layer = ip.payload
    while isinstance(layer, ProtocolBase) and not isinstance(layer, (NoPayload, transport)):
        if isinstance(layer, Protocol_IP):
            ip = cast('IPv4 | IPv6', layer)
        layer = layer.payload
    name = transport.__name__
    return ip, (cast('TCP | UDP | SCTP', frame[name]) if name in frame else None)


def tcp_segment(frame: 'ProtocolBase') -> 'Optional[TCPSegment]':
    """The TCP segment ``frame`` carries, or :data:`None` if it carries none.

    The TCP reassembly and flow tracing adapters of this module and of
    :mod:`pcapkit.toolkit.pcapng` all read the segment with this.

    Args:
        frame: PCAP frame or PCAP-NG block.

    Returns:
        The fields of the TCP layer if :mod:`pcapkit` parsed one, with those of
        the IP layer that carries it -- in a tunnel, the innermost
        (:issue:`1581`). Otherwise, the fields of the fixed 20-octet TCP header
        (:rfc:`9293#section-3.1`) if the payload of the innermost IP layer is a
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw` the TCP parser rejected, of
        protocol TCP, from a datagram that is not a later fragment, with at
        least those 20 octets captured; else :data:`None`. A segment past
        :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` is kept raw
        without being parsed, not rejected, so it is not read (:issue:`1610`).

    Note:
        A capture snapped inside the TCP header leaves a Data Offset that runs
        past the captured octets, and the TCP parser rejects such a header by
        design (:issue:`1404`), so the segment arrives as
        :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. The ports, numbers and flags
        are all in the fixed header, so the segment still belongs to its flow,
        as it does for |dpkt|_, :mod:`scapy` and Wireshark (:issue:`1518`).
        The header and payload are then the captured octets either side of the
        Data Offset. Inside a tunnel, this holds of the IP layer carrying the
        segment, as it does without one.

    """
    ip, tcp = cast('tuple[Optional[IPv4 | IPv6], Optional[TCP]]', _carrier(frame))
    if ip is None:
        return None
    if tcp is not None:
        tcp_info = tcp.info
        return TCPSegment(
            ip=ip.info,
            srcport=tcp_info.srcport.port,
            dstport=tcp_info.dstport.port,
            seq=tcp_info.seq,
            ack=tcp_info.ack,
            syn=tcp_info.flags.syn,
            fin=tcp_info.flags.fin,
            rst=tcp_info.flags.rst,
            header=tcp.packet.header,
            payload=tcp.packet.payload,
        )

    ip_info = ip.info
    raw = ip.payload
    # NOTE: neither a Raw with no error (the caller stopped at a ``layer`` or
    # ``protocol``) nor one past config.FRAME_LAYER_LIMIT is a rejected segment (#1610).
    if (not isinstance(raw, Raw) or raw.info.error is None
            or raw._past_layer_limit  # pylint: disable=protected-access
            or ip_info.protocol != Enum_TransType.TCP):
        return None

    # A later fragment's payload starts mid-datagram, with no TCP header in it.
    # NOTE: the layer's class says which header it is (#1666).
    if isinstance(ip, IPv4):
        offset = ip.info.offset
    else:
        frag = ip.extension_headers.get(Enum_ExtensionHeader.IPv6_Frag)  # type: ignore[call-overload]
        offset = 0 if frag is None else cast('IPv6_Frag', frag).info.offset
    if offset:
        return None

    octets = bytes(raw.packet.payload)
    hdr_len = (octets[TCP_DATA_OFFSET_OCTET] >> 4) * 4 if len(octets) >= TCP_MIN_HEADER_LEN else 0
    if hdr_len < TCP_MIN_HEADER_LEN:
        return None
    flags = octets[13]
    return TCPSegment(
        ip=ip_info,
        srcport=int.from_bytes(octets[0:2], 'big'),
        dstport=int.from_bytes(octets[2:4], 'big'),
        seq=int.from_bytes(octets[4:8], 'big'),
        ack=int.from_bytes(octets[8:12], 'big'),
        syn=bool(flags & 0x02),
        fin=bool(flags & 0x01),
        rst=bool(flags & 0x04),
        header=octets[:hdr_len],
        payload=octets[hdr_len:],
    )


def _fragment(frame: 'ProtocolBase', version: 'type[IPv4 | IPv6]') -> 'Optional[IPv4 | IPv6]':
    """Fetch the IPv4 or IPv6 layer of a frame that IP reassembly reads.

    Args:
        frame: PCAP frame or PCAP-NG block.
        version: :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` or
            :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`, the layer to fetch.

    Returns:
        The first ``version`` layer, from the outside in, that is a fragment --
        for IPv4, one with **MF** set or a non-zero Fragment Offset, for IPv6,
        one with an IPv6 Fragment header; with none, the outermost ``version``
        layer; with no ``version`` layer, :data:`None`.

    Note:
        In an IP-in-IP tunnel (:rfc:`2003`, :rfc:`2473`, :rfc:`4213`) either
        datagram may be the fragmented one: the inner, each fragment of it
        carried whole by the tunnel, or the tunnel's own, whose first fragment
        alone carries the inner header. Each is reassembled on its own header
        (:issue:`2307`). A frame of no tunnel has one layer to choose from.

    """
    if version.__name__ not in frame:
        return None
    outermost = cast('IPv4 | IPv6', frame[version.__name__])
    layer = outermost  # type: ProtocolBase
    while isinstance(layer, ProtocolBase) and not isinstance(layer, NoPayload):
        if isinstance(layer, IPv4) and version is IPv4:
            if layer.info.flags.mf or layer.info.offset:
                return layer
        elif isinstance(layer, IPv6) and version is IPv6:
            if Enum_ExtensionHeader.IPv6_Frag in layer.extension_headers:
                return layer
        layer = layer.payload
    return outermost


def _ipv4_datagram(frame: 'ProtocolBase') -> 'Optional[IPv4]':
    """Fetch the IPv4 datagram of a frame that IPv4 reassembly reads.

    The IPv4 adapters of this module and of :mod:`pcapkit.toolkit.pcapng` read
    the layer with this, so both hand over the same frames.

    Args:
        frame: PCAP frame or PCAP-NG block.

    Returns:
        The IPv4 layer :func:`_fragment` picks, if that layer is a fragment, with
        **MF** set or a non-zero fragment offset, whatever its **DF** flag, as
        Wireshark defragments one (:issue:`2961`), or a whole datagram with
        **DF** clear, which releases the buffer its BUFID names
        (:rfc:`791#section-3.2`); otherwise :data:`None`. A whole datagram with
        **DF** set is atomic, and :rfc:`6864#section-4.1` has its Identification
        ignored (:issue:`3231`).

    .. versionadded:: 1.10.0

    """
    ipv4 = cast('Optional[IPv4]', _fragment(frame, IPv4))
    if ipv4 is None or (ipv4.info.flags.df and not (ipv4.info.flags.mf or ipv4.info.offset)):
        return None     # dismiss atomic datagram
    return ipv4


def ipv4_reassembly(frame: 'Frame') -> 'IP_Packet[IPv4Address] | None':
    """Make data for IPv4 reassembly.

    A frame can be reassembled if it contains an IPv4 layer
    (:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`) that is a fragment,
    whatever its **DF**
    (:attr:`IPv4.flags.df <pcapkit.protocols.internet.ipv4.data.Flags.df>`) flag,
    or a whole datagram with **DF** clear (see :func:`_ipv4_datagram`). In an
    IP-in-IP tunnel, the layer is the first that is a fragment (see
    :func:`_fragment`).

    Args:
        frame: PCAP frame.

    Returns:
        Data for IPv4 reassembly (:term:`reasm.ipv4.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv4.reassembly.IPv4`

    .. versionchanged:: 1.10.0

       A frame whose IPv4 layer is a fragment with **DF** set is reassembled too,
       rather than dismissed (:issue:`2961`).

    """
    if (ipv4 := _ipv4_datagram(frame)) is not None:
        ipv4_info = ipv4.info
        data = IP_Packet(
            bufid=(
                ipv4_info.src,                       # source IP address
                ipv4_info.dst,                       # destination IP address
                ipv4_info.id,                        # identification
                ipv4_info.protocol,                  # payload protocol type
            ),
            num=frame.info.number,                   # original packet range number
            fo=ipv4_info.offset,                     # fragment offset
            ihl=ipv4_info.hdr_len,                   # internet header length
            mf=ipv4_info.flags.mf,                   # more fragment flag
            tl=ipv4_info.len,                        # total length, header includes
            header=ipv4.packet.header,               # raw bytes type header
            payload=bytearray(ipv4.packet.payload),  # raw bytearray type payload
            timestamp=float(frame.info.time_epoch),   # capture timestamp
        )
        return data
    return None


def ipv6_reassembly(frame: 'Frame') -> 'IP_Packet[IPv6Address] | None':
    """Make data for IPv6 reassembly.

    A frame can be reassembled if it contains an IPv6 layer
    (:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`) and an IPv6 Fragment header
    (:rfc:`2460#section-4.5`, i.e.,
    :class:`~pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag`). In an IP-in-IP tunnel,
    the layer is the first that has one (see :func:`_fragment`).

    Args:
        frame: PCAP frame.

    Returns:
        Data for IPv6 reassembly (:term:`reasm.ipv6.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`

    """
    if (ipv6 := cast('Optional[IPv6]', _fragment(frame, IPv6))) is not None:
        ipv6_info = ipv6.info
        if (ipv6_frag := ipv6.extension_headers.get(  # type: ignore[call-overload]
            Enum_ExtensionHeader.IPv6_Frag
        )) is None:  # dismiss not fragmented frame
            return None
        ipv6_frag_info = cast('IPv6_Frag', ipv6_frag).info

        # NOTE: ``Data_IPv6.hdr_len`` counts the Fragment header, which the
        # reassembled packet does not carry (RFC 8200, section 4.5), so subtract it.
        hdr_len = ipv6_info.hdr_len - cast('IPv6_Frag', ipv6_frag).length
        # NOTE: ``tl`` comes from the payload handed over, not ``raw_len``, as
        # reassembly writes the payload over ``tl - ihl``.
        payload = bytearray(ipv6_info.fragment.payload)

        data = IP_Packet(
            bufid=(
                ipv6_info.src,                              # source IP address
                ipv6_info.dst,                              # destination IP address
                ipv6_frag_info.id,                          # identification
                ipv6_frag_info.next,                        # next header field in IPv6 Fragment Header
            ),
            num=frame.info.number,                          # original packet range number
            fo=ipv6_frag_info.offset,                       # fragment offset
            ihl=hdr_len,                                    # header length, only headers before IPv6-Frag
            mf=ipv6_frag_info.mf,                           # more fragment flag
            tl=hdr_len + len(payload),                      # total length, header includes
            header=ipv6_info.fragment.header[:hdr_len],     # raw bytes type header before IPv6-Frag
            payload=payload,                                # raw bytearray type payload after IPv6-Frag
            timestamp=float(frame.info.time_epoch),         # capture timestamp
        )
        return data
    return None


def tcp_reassembly(frame: 'Frame') -> 'TCP_Packet | None':
    """Make data for TCP reassembly.

    A frame can be reassembled if it contains a TCP layer
    (:class:`~pcapkit.protocols.transport.tcp.protocol.TCP`), or a TCP segment whose header the
    TCP parser rejected, as it does one the snapshot length cut short (:issue:`1518`).

    Args:
        frame: PCAP frame.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tcp.reassembly.TCP`

    """
    if (segment := tcp_segment(frame)) is not None:
        raw_len = len(segment.payload)
        data = TCP_Packet(
            bufid=(
                segment.ip.src,                     # source IP address
                segment.srcport,                    # source port
                segment.ip.dst,                     # destination IP address
                segment.dstport,                    # destination port
            ),
            num=frame.info.number,                  # original packet range number
            ack=segment.ack,                        # acknowledgement
            dsn=segment.seq,                        # data sequence number
            syn=segment.syn,                        # synchronise flag
            fin=segment.fin,                        # finish flag
            rst=segment.rst,                        # reset connection flag
            header=segment.header,                  # raw bytes type header
            payload=bytearray(segment.payload),     # raw bytearray type payload
            first=segment.seq,                      # first sequence number of payload
            last=segment.seq + raw_len - 1,         # last sequence number of payload
            len=raw_len,                            # payload length, header excludes
            timestamp=float(frame.info.time_epoch),  # capture timestamp
        )
        return data
    return None


def _dtls_fragments(frame: 'ProtocolBase', *, num: 'int',
                    timestamp: 'float') -> 'Optional[tuple[DTLS_Packet, ...]]':
    """Make data for DTLS handshake-message reassembly from a frame's DTLS record.

    The DTLS adapters of this module and of :mod:`pcapkit.toolkit.pcapng` read
    the record with this.

    Args:
        frame: PCAP frame or PCAP-NG block.
        num: Original packet range number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.

    Returns:
        One record per fragmented handshake message in the frame's first
        :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` layer, if UDP carries
        it and it is a cleartext ``handshake`` record holding one; otherwise
        :data:`None`. The buffer ID is the IP and UDP endpoints nearest above
        the record, with its epoch (:rfc:`6347#section-4.1`).

    .. versionadded:: 1.6.0

    """
    ip = prev = None  # type: Optional[ProtocolBase]
    layer = frame  # type: ProtocolBase
    while isinstance(layer, ProtocolBase) and not isinstance(layer, (NoPayload, DTLS)):
        if isinstance(layer, Protocol_IP):
            ip = layer
        prev, layer = layer, layer.payload
    if not isinstance(layer, DTLS) or not isinstance(prev, UDP) or ip is None:
        return None

    dtls_info = layer.info
    # NOTE: a record past epoch 0 is ciphertext, so its content is bytes, not messages.
    if (not isinstance(dtls_info, Data_DTLS) or dtls_info.content_type != Enum_ContentType.handshake
            or not isinstance(dtls_info.content, tuple)):
        return None

    ip_info = cast('Data_IPv4 | Data_IPv6', ip.info)
    udp_info = prev.info
    bufid = (
        ip_info.src,                # source IP address
        udp_info.srcport.port,      # source port
        ip_info.dst,                # destination IP address
        udp_info.dstport.port,      # destination port
        dtls_info.epoch,            # DTLS epoch
    )
    packets = tuple(
        DTLS_Packet(  # type: ignore[type-var]
            bufid=bufid,                                # buffer identifier
            num=num,                                    # original packet range number
            msg_type=message.msg_type,                  # handshake message type
            length=message.length,                      # total message length
            message_seq=message.message_seq,            # message sequence number
            fragment_offset=message.fragment_offset,    # fragment offset
            fragment_length=message.fragment_length,    # fragment length
            payload=cast('bytes', message.body),        # raw bytes type fragment body
            timestamp=timestamp,                        # capture timestamp
        )
        for message in dtls_info.content
        if isinstance(message, Data_DTLSHandshake) and message.is_fragmented
    )
    return packets or None


def dtls_reassembly(frame: 'Frame') -> 'Optional[tuple[DTLS_Packet, ...]]':
    """Make data for DTLS handshake-message reassembly.

    A frame can be reassembled if UDP carries a DTLS layer
    (:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`) whose cleartext
    ``handshake`` record holds a fragmented message
    (:attr:`DTLSHandshake.is_fragmented
    <pcapkit.protocols.application.dtls.data.DTLSHandshake.is_fragmented>`,
    :rfc:`6347#section-4.2.3`). Only the frame's first record is read.

    Args:
        frame: PCAP frame.

    Returns:
        Data for DTLS reassembly (:term:`reasm.dtls.packet`), one per fragmented
        message, if the ``frame`` can be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.dtls.reassembly.DTLS`

    .. versionadded:: 1.6.0

    """
    return _dtls_fragments(frame, num=frame.info.number, timestamp=float(frame.info.time_epoch))


def _sctp_stops(kind: 'int') -> 'bool':
    """Tell whether an SCTP chunk's type stops the reading of its packet's chunks.

    The SCTP adapters of every engine read no chunk from such a one on.

    Args:
        kind: Chunk type.

    Returns:
        Whether ``kind`` stops the processing of the packet, discarding that
        chunk and all further chunks, by
        :data:`~pcapkit.utilities.config.MIMIC`:

        * unset, if ``kind`` is a chunk type the processing endpoint does not
          recognize whose highest-order two bits are ``00`` or ``01``
          (:rfc:`9260#section-3.2`). A type is recognized if
          :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` has a
          parser registered for it, or the registry
          (:class:`~pcapkit.const.sctp.chunk.Chunk`) assigns it rather than
          reserving it or leaving it unassigned;
        * never at ``'wireshark'``, as Wireshark's ``dissect_sctp_chunks`` in
          :file:`epan/dissectors/packet-sctp.c` reads every chunk, an
          unrecognized one with ``dissect_unknown_chunk`` (:issue:`3224`), nor
          at ``'dpkt'``, as ``SCTP.unpack`` in `DPKT`_'s :file:`dpkt/sctp.py`
          does;
        * at ``'scapy'``, if ``kind`` is not in
          :data:`~pcapkit.toolkit.mimic._SCAPY_SCTP_CHUNKS`
          (:issue:`3230`).

    Note:
        So an AUTH chunk, which the dissector keeps unparsed, does not stop the
        chunks it authenticates, which follow it (:rfc:`4895#section-5`).

    .. versionadded:: 1.10.0

    """
    stops = engine_verdict(MIMIC_RULES.sctp_stops, kind)
    if stops is not None:
        return stops == Verdict.STOP
    # NOTE: a type whose highest-order bit is set, 10 or 11, is skipped rather than stopping.
    if kind & 0x80 or kind in SCTP.__chunk__:
        return False
    return Enum_Chunk.get(kind).name.startswith(('Unassigned', 'Reserved'))


def _sctp_fragments(frame: 'ProtocolBase', *, num: 'int', timestamp: 'float',
                    whole: 'bool' = False) -> 'Optional[tuple[SCTP_Packet, ...]]':
    """Make data for SCTP user-message reassembly from a frame's SCTP packet.

    The SCTP adapters of this module and of :mod:`pcapkit.toolkit.pcapng` read
    the packet with this.

    Args:
        frame: PCAP frame or PCAP-NG block.
        num: Original packet range number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.
        whole: Whether a chunk carrying a whole message makes a record too, as
            SCTP flow tracing feeds its reassembler (see :func:`_sctp_flow`).

    Returns:
        One record per DATA or I-DATA chunk of the frame's first
        :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` layer that is a
        fragment, its ``B`` and ``E`` bits not both set unless ``whole``
        (:rfc:`9260#section-3.3.1`, :rfc:`8260#section-2.1`), in the order the
        packet bundles them, up to a chunk whose type stops the processing of
        the packet (see :func:`_sctp_stops`); :data:`None` if it holds none.
        The buffer ID is the SCTP ports and verification tag, and each record
        also carries the addresses of the IP layer nearest above the SCTP one.
        A chunk whose Length ends inside its fixed fields, which its parse reads
        on, makes no record, as the fields past that Length hold no values
        (:issue:`3258`).

    .. versionadded:: 1.9.0

    .. versionchanged:: 1.11.0

       Takes ``whole`` (:issue:`3198`).

    """
    ip = None  # type: Optional[ProtocolBase]
    layer = frame  # type: ProtocolBase
    while isinstance(layer, ProtocolBase) and not isinstance(layer, (NoPayload, SCTP)):
        if isinstance(layer, Protocol_IP):
            ip = layer
        layer = layer.payload
    if not isinstance(layer, SCTP) or ip is None:
        return None

    ip_info = cast('Data_IPv4 | Data_IPv6', ip.info)
    sctp_info = layer.info
    bufid = (
        sctp_info.srcport.port,     # source port
        sctp_info.dstport.port,     # destination port
        sctp_info.vtag,             # verification tag
    )
    packets = []  # type: list[SCTP_Packet]
    for (_, chunk) in sctp_info.chunks.items(multi=True):
        if _sctp_stops(chunk.type):
            break
        if not isinstance(chunk, (Data_DATAChunk, Data_IDATAChunk)) or (chunk.flags.B and chunk.flags.E
                                                                        and not whole):
            continue
        # NOTE: Its user data sized by its Length, such a chunk disagrees with it only inside its fixed fields.
        if replay_declared(chunk) is not None:
            continue
        if isinstance(chunk, Data_DATAChunk):
            ssn, mid, fsn = chunk.stream_seq, None, None  # type: Optional[int], Optional[int], Optional[int]
        else:
            ssn, mid, fsn = None, chunk.mid, chunk.fsn
        packets.append(SCTP_Packet(
            bufid=bufid,                    # buffer identifier
            src=ip_info.src,                # source IP address
            dst=ip_info.dst,                # destination IP address
            num=num,                        # original packet range number
            chunk=chunk.type,               # chunk type
            tsn=chunk.tsn,                  # transmission sequence number
            stream_id=chunk.stream_id,      # stream identifier
            unordered=chunk.flags.U,        # unordered bit
            beginning=chunk.flags.B,        # beginning fragment bit
            ending=chunk.flags.E,           # ending fragment bit
            ssn=ssn,                        # stream sequence number, DATA only
            mid=mid,                        # message identifier, I-DATA only
            fsn=fsn,                        # fragment sequence number, I-DATA only
            ppid=chunk.ppid,                # payload protocol identifier
            payload=chunk.data,             # raw bytes type user data
            timestamp=timestamp,            # capture timestamp
        ))
    return tuple(packets) or None


def sctp_reassembly(frame: 'Frame') -> 'Optional[tuple[SCTP_Packet, ...]]':
    """Make data for SCTP user-message reassembly.

    A frame can be reassembled if it contains an SCTP layer
    (:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`) bundling a DATA or
    I-DATA chunk that is a fragment of a user message (:rfc:`9260#section-6.9`,
    :rfc:`8260#section-2.2.3`). Only the frame's first SCTP layer is read.

    Args:
        frame: PCAP frame.

    Returns:
        Data for SCTP reassembly (:term:`reasm.sctp.packet`), one per fragment,
        if the ``frame`` can be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.sctp.reassembly.SCTP`

    .. versionadded:: 1.9.0

    """
    return _sctp_fragments(frame, num=frame.info.number, timestamp=float(frame.info.time_epoch))


def _udp_fragment(frame: 'ProtocolBase', *, num: 'int', timestamp: 'float') -> 'Optional[UDP_Packet]':
    """Make data for UDP FRAG reassembly from a frame's UDP datagram.

    The UDP FRAG adapters of this module and of :mod:`pcapkit.toolkit.pcapng`
    read the datagram with this.

    Args:
        frame: PCAP frame or PCAP-NG block.
        num: Original packet range number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.

    Returns:
        The fragment the FRAG option of the frame's first
        :class:`~pcapkit.protocols.transport.udp.protocol.UDP` layer holds, if
        its options read and hold one (:rfc:`9868#section-11.4`); otherwise
        :data:`None`. The buffer ID is the addresses of the IP layer nearest
        above the UDP one (see :func:`_carrier`), the ports and the
        Identification.

    .. versionadded:: 1.13.0

    """
    ip, udp = _carrier(frame, UDP)
    if ip is None or udp is None:
        return None
    udp_info = udp.info
    frag = cast('Any', udp_info.get('options', {})).get(Enum_Option.Fragmentation)
    if not isinstance(frag, Data_Fragmentation):
        return None
    ip_info = cast('Data_IPv4 | Data_IPv6', ip.info)
    return UDP_Packet(  # type: ignore[type-var]
        bufid=(ip_info.src, udp_info.srcport.port, ip_info.dst, udp_info.dstport.port, frag.id),
        num=num,                        # original packet range number
        offset=frag.offset,             # Frag. Offset
        rdos=frag.get('rdos'),          # RDOS, terminal fragment only
        payload=frag.data,              # raw bytes type fragment data
        timestamp=timestamp,            # capture timestamp
    )


def udp_reassembly(frame: 'Frame') -> 'Optional[UDP_Packet]':
    """Make data for UDP FRAG reassembly.

    A frame can be reassembled if its first UDP layer
    (:class:`~pcapkit.protocols.transport.udp.protocol.UDP`) holds a FRAG option
    (:rfc:`9868#section-11.4`).

    Args:
        frame: PCAP frame.

    Returns:
        Data for UDP reassembly (:term:`reasm.udp.packet`) if the ``frame`` can
        be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.udp.reassembly.UDP`

    .. versionadded:: 1.13.0

    """
    return _udp_fragment(frame, num=frame.info.number, timestamp=float(frame.info.time_epoch))


def _tls_segment(packet: 'Optional[TCP_Packet]') -> 'Optional[TCP_Packet]':
    """Keep a segment's TCP reassembly record if its stream carries TLS.

    The TLS adapters of this module and of the other :mod:`pcapkit.toolkit` modules
    keep their TCP adapter's record with this.

    Args:
        packet: Data for TCP reassembly (:term:`reasm.tcp.packet`), or :data:`None`.

    Returns:
        ``packet`` if the port a frame's TCP layer looks its next layer up by
        binds TLS in :attr:`TCP.__proto__
        <pcapkit.protocols.transport.tcp.protocol.TCP.__proto__>`; otherwise
        :data:`None`.

    .. versionadded:: 1.9.0

    """
    if packet is None:
        return None
    port = TCP._next_layer_port((packet.bufid[1], packet.bufid[3]))  # pylint: disable=protected-access
    if not issubclass(TCP._lookup_next_layer(TCP.__proto__, port), TLS):  # pylint: disable=protected-access
        return None
    return packet


def tls_reassembly(frame: 'Frame') -> 'TCP_Packet | None':
    """Make data for TLS record reassembly.

    A frame can be reassembled if it can be for TCP reassembly (see
    :func:`tcp_reassembly`) and the port its TCP layer looks the next layer up by
    binds TLS (see :func:`_tls_segment`), whether its payload opens a record or
    continues one.

    Args:
        frame: PCAP frame.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tls.reassembly.TLS`

    .. versionadded:: 1.9.0

    """
    return _tls_segment(tcp_reassembly(frame))


def tcp_traceflow(frame: 'Frame', *, data_link: 'LinkType') -> 'TF_TCP_Packet | None':
    """Trace packet flow for TCP.

    A frame can be traced if it contains a TCP layer
    (:class:`~pcapkit.protocols.transport.tcp.protocol.TCP`), or a TCP segment whose header the
    TCP parser rejected, as it does one the snapshot length cut short (:issue:`1518`).

    Args:
        frame: PCAP frame.
        data_link: Data link layer protocol (from global header).

    Returns:
        Data for TCP flow tracing (:term:`trace.tcp.packet`) if the ``frame`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.tcp.traceflow.TCP`

    """
    if (segment := tcp_segment(frame)) is not None:
        data = TF_TCP_Packet(  # type: ignore[type-var]
            protocol=data_link,                      # data link type from global header
            index=frame.info.number,                 # frame number
            frame=frame.info,                        # extracted frame info
            syn=segment.syn,                         # TCP synchronise (SYN) flag
            fin=segment.fin,                         # TCP finish (FIN) flag
            rst=segment.rst,                         # TCP reset (RST) flag
            src=segment.ip.src,                      # source IP
            dst=segment.ip.dst,                      # destination IP
            srcport=segment.srcport,                 # TCP source port
            dstport=segment.dstport,                 # TCP destination port
            timestamp=float(frame.info.time_epoch),  # frame timestamp
            seq=segment.seq,                         # TCP sequence number
            ack=segment.ack,                         # TCP acknowledgement number
            header=segment.header,                   # raw bytes type header
            payload=bytearray(segment.payload),      # raw bytearray type payload
        )
        return data
    return None


def udp_traceflow(frame: 'Frame', *, data_link: 'LinkType') -> 'TF_UDP_Packet | None':
    """Trace packet flow for UDP.

    A frame can be traced if it contains a UDP layer
    (:class:`~pcapkit.protocols.transport.udp.protocol.UDP`), whose endpoints are
    those of the IP layer nearest above it (see :func:`_carrier`). A later
    fragment of an IP datagram carries no UDP header, so is not traced.

    Args:
        frame: PCAP frame.
        data_link: Data link layer protocol (from global header).

    Returns:
        Data for UDP flow tracing (:term:`trace.udp.packet`) if the ``frame`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.udp.traceflow.UDP`

    .. versionadded:: 1.10.0

    """
    ip, udp = _carrier(frame, UDP)
    if ip is None or udp is None:
        return None
    ip_info, udp_info = ip.info, udp.info
    return TF_UDP_Packet(
        protocol=data_link,                      # data link type from global header
        index=frame.info.number,                 # frame number
        frame=frame.info,                        # extracted frame info
        src=ip_info.src,                         # source IP
        dst=ip_info.dst,                         # destination IP
        srcport=udp_info.srcport.port,           # UDP source port
        dstport=udp_info.dstport.port,           # UDP destination port
        timestamp=float(frame.info.time_epoch),  # frame timestamp
        payload=bytes(udp.packet.payload),       # raw bytes type payload
    )


def ip_traceflow(frame: 'Frame', *, data_link: 'LinkType') -> 'TF_IP_Packet | None':
    """Trace packet flow for IP conversations.

    A frame can be traced if it contains an IPv4 or IPv6 layer
    (:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`,
    :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`), and belongs to the
    conversation of its outermost one, the tunnel's in an IP-in-IP tunnel.

    Args:
        frame: PCAP frame.
        data_link: Data link layer protocol (from global header).

    Returns:
        Data for IP flow tracing (:term:`trace.ip.packet`) if the ``frame`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.ip.traceflow.IP`

    .. versionadded:: 1.10.0

    """
    if 'IP' not in frame:
        return None
    ip_info = cast('Data_IPv4 | Data_IPv6', frame['IP'].info)
    return TF_IP_Packet(
        protocol=data_link,                      # data link type from global header
        index=frame.info.number,                 # frame number
        frame=frame.info,                        # extracted frame info
        src=ip_info.src,                         # source IP
        dst=ip_info.dst,                         # destination IP
        timestamp=float(frame.info.time_epoch),  # frame timestamp
    )


def _sctp_flow(frame: 'ProtocolBase', *, protocol: 'LinkType', record: 'Any', num: 'int',
               timestamp: 'float') -> 'Optional[TF_SCTP_Packet]':
    """Make data for SCTP flow tracing from a frame's SCTP packet.

    The SCTP flow tracing adapters of this module and of
    :mod:`pcapkit.toolkit.pcapng` read the packet with this.

    Args:
        frame: PCAP frame or PCAP-NG block.
        protocol: Data link type of the frame.
        record: Extracted frame info.
        num: Frame number.
        timestamp: Capture timestamp, in seconds since the Unix epoch.

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) from the frame's
        first :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` layer and
        the IP layer nearest above it (see :func:`_carrier`); :data:`None` if it
        has none. Its chunks are read up to one whose type stops the processing
        of the packet (see :func:`_sctp_stops`), and an INIT or INIT ACK chunk
        whose Length ends inside its fixed fields gives no Initiate Tag.

    .. versionadded:: 1.11.0

    """
    ip, sctp = _carrier(frame, SCTP)
    if ip is None or sctp is None:
        return None
    ip_info = ip.info
    sctp_info = cast('SCTP', sctp).info

    chunks = []  # type: list[Enum_Chunk]
    init_tag = None  # type: Optional[int]
    initiated = reflected = False
    for (_, chunk) in sctp_info.chunks.items(multi=True):
        if _sctp_stops(chunk.type):
            break
        chunks.append(chunk.type)
        if isinstance(chunk, (Data_INITChunk, Data_INITACKChunk)) and not initiated:
            initiated = True
            if replay_declared(chunk) is None:
                init_tag = chunk.init_tag
        elif isinstance(chunk, (Data_AbortChunk, Data_ShutdownCompleteChunk)) and chunk.flags.T:
            reflected = True
    return TF_SCTP_Packet(
        protocol=protocol,                      # data link type
        index=num,                              # frame number
        frame=record,                           # extracted frame info
        src=ip_info.src,                        # source IP
        dst=ip_info.dst,                        # destination IP
        srcport=sctp_info.srcport.port,         # SCTP source port
        dstport=sctp_info.dstport.port,         # SCTP destination port
        vtag=sctp_info.vtag,                    # verification tag
        timestamp=timestamp,                    # frame timestamp
        chunks=tuple(chunks),                   # chunk types
        init_tag=init_tag,                      # initiate tag of an INIT or INIT ACK
        reflected=reflected,                    # T bit of an ABORT or SHUTDOWN COMPLETE
        user_data=_sctp_fragments(frame, num=num, timestamp=timestamp, whole=True) or (),
                                                # DATA and I-DATA chunks
    )


def sctp_traceflow(frame: 'Frame', *, data_link: 'LinkType') -> 'TF_SCTP_Packet | None':
    """Trace packet flow for SCTP associations.

    A frame can be traced if it contains an SCTP layer
    (:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`) with an IP layer
    above it, as for :func:`udp_traceflow`. Only the frame's first SCTP layer is
    read (see :func:`_sctp_flow`).

    Args:
        frame: PCAP frame.
        data_link: Data link layer protocol (from global header).

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) if the ``frame`` can
        be traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.sctp.traceflow.SCTP`

    .. versionadded:: 1.11.0

    """
    return _sctp_flow(frame, protocol=data_link, record=frame.info, num=frame.info.number,
                      timestamp=float(frame.info.time_epoch))
