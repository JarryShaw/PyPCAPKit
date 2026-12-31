# -*- coding: utf-8 -*-
"""PCAP-NG Tools
===================

.. module:: pcapkit.toolkit.pcapng

:mod:`pcapkit.toolkit.pcapng` contains the adapters for the PCAP-NG format.
The reassembly and flow tracing adapters return the data their
:mod:`pcapkit.foundation` counterpart consumes, or :data:`None` if the frame
cannot be used for it.

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.ipv6.extension_header import ExtensionHeader as Enum_ExtensionHeader
from pcapkit.corekit.const.capture import RESOLUTION
from pcapkit.foundation.reassembly.ip.data import Packet as IP_Packet
from pcapkit.foundation.reassembly.tcp.data import Packet as TCP_Packet
from pcapkit.foundation.traceflow.ip.data import Packet as TF_IP_Packet
from pcapkit.foundation.traceflow.tcp.data import Packet as TF_TCP_Packet
from pcapkit.foundation.traceflow.udp.data import Packet as TF_UDP_Packet
from pcapkit.protocols.internet.ipv6.protocol import IPv6
from pcapkit.protocols.misc.pcap.frame.data import Frame as Data_Frame
from pcapkit.protocols.misc.pcap.frame.data import FrameInfo as Data_FrameInfo
from pcapkit.protocols.transport.udp.protocol import UDP
from pcapkit.toolkit.pcap import (_carrier, _dtls_fragments, _fragment, _ipv4_datagram, _sctp_flow,
                                  _sctp_fragments, _tls_segment, _udp_fragment, tcp_segment)

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Optional

    from pcapkit.foundation.reassembly.dtls.data import Packet as DTLS_Packet
    from pcapkit.foundation.reassembly.sctp.data import Packet as SCTP_Packet
    from pcapkit.foundation.reassembly.udp.data import Packet as UDP_Packet
    from pcapkit.foundation.traceflow.sctp.data import Packet as TF_SCTP_Packet
    from pcapkit.protocols.internet.ipv4.data import IPv4 as Data_IPv4
    from pcapkit.protocols.internet.ipv6.data import IPv6 as Data_IPv6
    from pcapkit.protocols.internet.ipv6_frag.protocol import IPv6_Frag
    from pcapkit.protocols.misc.pcapng.data import \
        InterfaceDescriptionBlock as Data_InterfaceDescriptionBlock
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG, Packet

__all__ = ['ipv4_reassembly', 'ipv6_reassembly', 'tcp_reassembly', 'dtls_reassembly',
           'sctp_reassembly', 'tls_reassembly', 'udp_reassembly', 'tcp_traceflow', 'udp_traceflow',
           'ip_traceflow', 'sctp_traceflow', 'block2frame']


def ipv4_reassembly(frame: 'PCAPNG') -> 'IP_Packet[IPv4Address] | None':
    """Make data for IPv4 reassembly.

    A frame can be reassembled if it contains an IPv4 layer
    (:class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`) that is a fragment,
    whatever its **DF** flag, or a whole datagram with **DF** clear (see
    :func:`pcapkit.toolkit.pcap._ipv4_datagram`). In an IP-in-IP tunnel, the layer
    is the first that is a fragment (see :func:`pcapkit.toolkit.pcap._fragment`).

    Args:
        frame: PCAP-NG frame.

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
        frame_info = cast('Packet', frame.info)
        data = IP_Packet(
            bufid=(
                ipv4_info.src,                       # source IP address
                ipv4_info.dst,                       # destination IP address
                ipv4_info.id,                        # identification
                ipv4_info.protocol,                  # payload protocol type
            ),
            num=frame_info.number,                   # original packet range number
            fo=ipv4_info.offset,                     # fragment offset
            ihl=ipv4_info.hdr_len,                   # internet header length
            mf=ipv4_info.flags.mf,                   # more fragment flag
            tl=ipv4_info.len,                        # total length, header includes
            header=ipv4.packet.header,               # raw bytes type header
            payload=bytearray(ipv4.packet.payload),  # raw bytearray type payload
            timestamp=float(frame_info.timestamp_epoch),  # capture timestamp
        )
        return data
    return None


def ipv6_reassembly(frame: 'PCAPNG') -> 'IP_Packet[IPv6Address] | None':
    """Make data for IPv6 reassembly.

    A frame can be reassembled if it contains an IPv6 layer
    (:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`) and an IPv6 Fragment header
    (:rfc:`2460#section-4.5`, i.e.,
    :class:`~pcapkit.protocols.internet.ipv6_frag.protocol.IPv6_Frag`). In an IP-in-IP tunnel,
    the layer is the first that has one (see :func:`pcapkit.toolkit.pcap._fragment`).

    Args:
        frame: PCAP-NG frame.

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

        frame_info = cast('Packet', frame.info)
        data = IP_Packet(
            bufid=(
                ipv6_info.src,                              # source IP address
                ipv6_info.dst,                              # destination IP address
                ipv6_frag_info.id,                          # identification
                ipv6_frag_info.next,                        # next header field in IPv6 Fragment Header
            ),
            num=frame_info.number,                          # original packet range number
            fo=ipv6_frag_info.offset,                       # fragment offset
            ihl=hdr_len,                                    # header length, only headers before IPv6-Frag
            mf=ipv6_frag_info.mf,                           # more fragment flag
            tl=hdr_len + len(payload),                      # total length, header includes
            header=ipv6_info.fragment.header[:hdr_len],     # raw bytes type header before IPv6-Frag
            payload=payload,                                # raw bytearray type payload after IPv6-Frag
            timestamp=float(frame_info.timestamp_epoch),    # capture timestamp
        )
        return data
    return None


def tcp_reassembly(frame: 'PCAPNG') -> 'TCP_Packet | None':
    """Make data for TCP reassembly.

    A frame can be reassembled if it contains a TCP layer
    (:class:`~pcapkit.protocols.transport.tcp.protocol.TCP`), or a TCP segment whose header the
    TCP parser rejected, as it does one the snapshot length cut short (:issue:`1518`).

    Args:
        frame: PCAP-NG frame.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tcp.reassembly.TCP`

    """
    if (segment := tcp_segment(frame)) is not None:
        raw_len = len(segment.payload)
        frame_info = cast('Packet', frame.info)

        data = TCP_Packet(
            bufid=(
                segment.ip.src,                     # source IP address
                segment.srcport,                    # source port
                segment.ip.dst,                     # destination IP address
                segment.dstport,                    # destination port
            ),
            num=frame_info.number,                  # original packet range number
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
            timestamp=float(frame_info.timestamp_epoch),  # capture timestamp
        )
        return data
    return None


def dtls_reassembly(frame: 'PCAPNG') -> 'Optional[tuple[DTLS_Packet, ...]]':
    """Make data for DTLS handshake-message reassembly.

    A frame can be reassembled if UDP carries a DTLS layer
    (:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`) whose cleartext
    ``handshake`` record holds a fragmented message
    (:attr:`DTLSHandshake.is_fragmented
    <pcapkit.protocols.application.dtls.data.DTLSHandshake.is_fragmented>`,
    :rfc:`6347#section-4.2.3`). Only the frame's first record is read (see
    :func:`pcapkit.toolkit.pcap._dtls_fragments`).

    Args:
        frame: PCAP-NG frame.

    Returns:
        Data for DTLS reassembly (:term:`reasm.dtls.packet`), one per fragmented
        message, if the ``frame`` can be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.dtls.reassembly.DTLS`

    .. versionadded:: 1.6.0

    """
    frame_info = cast('Packet', frame.info)
    return _dtls_fragments(frame, num=frame_info.number, timestamp=float(frame_info.timestamp_epoch))


def sctp_reassembly(frame: 'PCAPNG') -> 'Optional[tuple[SCTP_Packet, ...]]':
    """Make data for SCTP user-message reassembly.

    A frame can be reassembled if it contains an SCTP layer
    (:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`) bundling a DATA or
    I-DATA chunk that is a fragment of a user message (:rfc:`9260#section-6.9`,
    :rfc:`8260#section-2.2.3`). Only the frame's first SCTP layer is read (see
    :func:`pcapkit.toolkit.pcap._sctp_fragments`).

    Args:
        frame: PCAP-NG frame.

    Returns:
        Data for SCTP reassembly (:term:`reasm.sctp.packet`), one per fragment,
        if the ``frame`` can be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.sctp.reassembly.SCTP`

    .. versionadded:: 1.9.0

    """
    frame_info = cast('Packet', frame.info)
    return _sctp_fragments(frame, num=frame_info.number, timestamp=float(frame_info.timestamp_epoch))


def udp_reassembly(frame: 'PCAPNG') -> 'Optional[UDP_Packet]':
    """Make data for UDP FRAG reassembly.

    A frame can be reassembled if its first UDP layer
    (:class:`~pcapkit.protocols.transport.udp.protocol.UDP`) holds a FRAG option
    (:rfc:`9868#section-11.4`; see :func:`pcapkit.toolkit.pcap._udp_fragment`).

    Args:
        frame: PCAP-NG frame.

    Returns:
        Data for UDP reassembly (:term:`reasm.udp.packet`) if the ``frame`` can
        be reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.udp.reassembly.UDP`

    .. versionadded:: 1.13.0

    """
    frame_info = cast('Packet', frame.info)
    return _udp_fragment(frame, num=frame_info.number, timestamp=float(frame_info.timestamp_epoch))


def tls_reassembly(frame: 'PCAPNG') -> 'TCP_Packet | None':
    """Make data for TLS record reassembly.

    A frame can be reassembled if it can be for TCP reassembly (see
    :func:`tcp_reassembly`) and the port its TCP layer looks the next layer up by
    binds TLS (see :func:`pcapkit.toolkit.pcap._tls_segment`), whether its payload
    opens a record or continues one.

    Args:
        frame: PCAP-NG frame.

    Returns:
        Data for TCP reassembly (:term:`reasm.tcp.packet`) if the ``frame`` can be
        reassembled; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.reassembly.tls.reassembly.TLS`

    .. versionadded:: 1.9.0

    """
    return _tls_segment(tcp_reassembly(frame))


def tcp_traceflow(frame: 'PCAPNG', *, nanosecond: 'bool' = False) -> 'TF_TCP_Packet | None':
    """Trace packet flow for TCP.

    A frame can be traced if it contains a TCP layer
    (:class:`~pcapkit.protocols.transport.tcp.protocol.TCP`), or a TCP segment whose header the
    TCP parser rejected, as it does one the snapshot length cut short (:issue:`1518`).

    Args:
        frame: PCAP-NG frame.
        nanosecond: Whether to use nanosecond precision.

    Returns:
        Data for TCP flow tracing (:term:`trace.tcp.packet`) if the ``frame`` can be
        traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.tcp.traceflow.TCP`

    """
    if (segment := tcp_segment(frame)) is not None:
        frame_info = cast('Packet', frame.info)
        data = TF_TCP_Packet(  # type: ignore[type-var]
            protocol=frame.linktype,                      # data link type of the block's interface
            index=frame_info.number,                      # frame number
            frame=block2frame(frame_info, nanosecond=nanosecond,
                              interface=frame.section_context.interfaces[frame_info.interface_id]),
                                                          # extracted frame info
            syn=segment.syn,                              # TCP synchronise (SYN) flag
            fin=segment.fin,                              # TCP finish (FIN) flag
            rst=segment.rst,                              # TCP reset (RST) flag
            src=segment.ip.src,                           # source IP
            dst=segment.ip.dst,                           # destination IP
            srcport=segment.srcport,                      # TCP source port
            dstport=segment.dstport,                      # TCP destination port
            timestamp=float(frame_info.timestamp_epoch),  # frame timestamp
            seq=segment.seq,                              # TCP sequence number
            ack=segment.ack,                              # TCP acknowledgement number
            header=segment.header,                        # raw bytes type header
            payload=bytearray(segment.payload),           # raw bytearray type payload
        )
        return data
    return None


def udp_traceflow(frame: 'PCAPNG', *, nanosecond: 'bool' = False) -> 'TF_UDP_Packet | None':
    """Trace packet flow for UDP.

    A frame can be traced if it contains a UDP layer
    (:class:`~pcapkit.protocols.transport.udp.protocol.UDP`), as for
    :func:`pcapkit.toolkit.pcap.udp_traceflow`.

    Args:
        frame: PCAP-NG frame.
        nanosecond: Whether to use nanosecond precision.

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
    frame_info = cast('Packet', frame.info)
    return TF_UDP_Packet(
        protocol=frame.linktype,                      # data link type of the block's interface
        index=frame_info.number,                      # frame number
        frame=block2frame(frame_info, nanosecond=nanosecond,
                          interface=frame.section_context.interfaces[frame_info.interface_id]),
                                                      # extracted frame info
        src=ip_info.src,                              # source IP
        dst=ip_info.dst,                              # destination IP
        srcport=udp_info.srcport.port,                # UDP source port
        dstport=udp_info.dstport.port,                # UDP destination port
        timestamp=float(frame_info.timestamp_epoch),  # frame timestamp
        payload=bytes(udp.packet.payload),            # raw bytes type payload
    )


def ip_traceflow(frame: 'PCAPNG', *, nanosecond: 'bool' = False) -> 'TF_IP_Packet | None':
    """Trace packet flow for IP conversations.

    A frame can be traced if it contains an IPv4 or IPv6 layer, as for
    :func:`pcapkit.toolkit.pcap.ip_traceflow`.

    Args:
        frame: PCAP-NG frame.
        nanosecond: Whether to use nanosecond precision.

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
    frame_info = cast('Packet', frame.info)
    return TF_IP_Packet(
        protocol=frame.linktype,                      # data link type of the block's interface
        index=frame_info.number,                      # frame number
        frame=block2frame(frame_info, nanosecond=nanosecond,
                          interface=frame.section_context.interfaces[frame_info.interface_id]),
                                                      # extracted frame info
        src=ip_info.src,                              # source IP
        dst=ip_info.dst,                              # destination IP
        timestamp=float(frame_info.timestamp_epoch),  # frame timestamp
    )


def sctp_traceflow(frame: 'PCAPNG', *, nanosecond: 'bool' = False) -> 'TF_SCTP_Packet | None':
    """Trace packet flow for SCTP associations.

    A frame can be traced if it contains an SCTP layer
    (:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`), as for
    :func:`pcapkit.toolkit.pcap.sctp_traceflow`.

    Args:
        frame: PCAP-NG frame.
        nanosecond: Whether to use nanosecond precision.

    Returns:
        Data for SCTP flow tracing (:term:`trace.sctp.packet`) if the ``frame`` can
        be traced; otherwise :data:`None`.

    See Also:
        :class:`pcapkit.foundation.traceflow.sctp.traceflow.SCTP`

    .. versionadded:: 1.11.0

    """
    if 'SCTP' not in frame:
        return None
    frame_info = cast('Packet', frame.info)
    record = block2frame(frame_info, nanosecond=nanosecond,
                         interface=frame.section_context.interfaces[frame_info.interface_id])
    return _sctp_flow(frame, protocol=frame.linktype, record=record, num=frame_info.number,
                      timestamp=float(frame_info.timestamp_epoch))


def block2frame(block: 'Packet', *, nanosecond: 'bool' = False,
                interface: 'Optional[Data_InterfaceDescriptionBlock]' = None) -> 'Data_Frame':
    """Convert PCAP-NG block to PCAP frame.

    Args:
        block: PCAP-NG block.
        nanosecond: Whether to use nanosecond precision.
        interface: The block's Interface Description Block, if known.

    Returns:
        PCAP frame. Given ``interface``, it keeps that and the block's options
        under the metadata keys ``__interface__`` and ``__options__``, which
        :class:`~pcapkit.dumpkit.pcapng.PCAPNGIO` writes back.

    .. versionchanged:: 1.7.0

       Takes ``interface`` (:issue:`2835`).

    """
    ts_sec = int(block.timestamp_epoch)
    ts_usec = int((block.timestamp_epoch - ts_sec) * RESOLUTION[bool(nanosecond)])

    frame = Data_Frame(
        frame_info=Data_FrameInfo(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            incl_len=block.captured_len,
            orig_len=block.original_len,
        ),
        time=block.timestamp,
        number=block.number,
        time_epoch=block.timestamp_epoch,
        # NOTE: ``len`` on-wire and ``cap_len`` captured, as Wireshark's
        # ``packet-frame.c`` registers them; the PCAP reader follows suit (#618).
        len=block.original_len,
        cap_len=block.captured_len,
    )
    frame.__update__(packet=block.packet)
    if interface is not None:
        frame.__update__([('__interface__', interface),
                          ('__options__', getattr(block, 'options_raw', getattr(block, 'options', None)))])
    return frame
