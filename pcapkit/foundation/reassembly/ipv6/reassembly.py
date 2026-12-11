# -*- coding: utf-8 -*-
"""IPv6 Datagram Reassembly
==============================

.. module:: pcapkit.foundation.reassembly.ipv6.reassembly

:mod:`pcapkit.foundation.reassembly.ipv6.reassembly` contains
:class:`~pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`
only, which reconstructs fragmented IPv6 packets back to
origin. Please refer to :doc:`ip` for more information.

"""
from typing import TYPE_CHECKING

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.const.ip_header import IPV6_HEADER_LEN, IPV6_NEXT_HEADER_OFFSET
from pcapkit.corekit.schema.ext_len import ext_len_to_octets
from pcapkit.foundation.reassembly.ip.reassembly import IP
from pcapkit.protocols.internet.ipv6.protocol import IPv6 as IPv6_Protocol

if TYPE_CHECKING:
    from ipaddress import IPv6Address

    from pcapkit.const.reg.transtype import TransType
    from pcapkit.foundation.reassembly.ip.data import Packet

__all__ = ['IPv6']


def _next_header_offset(header: 'bytes') -> 'int':
    """Locate the Next Header field of a datagram's last header.

    :rfc:`8200#section-4.5` gives the Next Header field of the *last* header of
    the unfragmentable part -- not necessarily the fixed IPv6 header's, since
    Hop-by-Hop Options, Routing and Destination Options headers may precede the
    Fragment header. Each of those starts with its own Next Header field, so the
    answer is found by walking the chain to its end.

    Args:
        header: Unfragmentable part of a datagram, i.e. every octet of the
            fragment before its Fragment header.

    Returns:
        Offset, within ``header``, of the Next Header field to rewrite.

    """
    offset = IPV6_NEXT_HEADER_OFFSET
    position = IPV6_HEADER_LEN
    proto = header[offset]

    # NOTE: the length encoding of the header at ``position`` is decided by the previous
    # header's Next Header value, hence ``proto`` trailing one step behind.
    while position + 1 < len(header):
        offset = position
        # NOTE: AH is the one extension header whose length is not in 8-octet
        # units (:rfc:`4302#section-2.2`), so it is singled out.
        if proto == Enum_TransType.AH:
            position += (header[position + 1] + 2) * 4
        else:
            position += ext_len_to_octets(header[position + 1])
        proto = header[offset]
    return offset


# BUG: It is supposed to be ``IP[IPv6Address]``. But somehow Python
# thinks that ``IP`` should take 4 arguments as in its parent class
# ``Reassembly``. So we have to drop the type hint here.
class IPv6(IP):
    """Reassembly for IPv6 payload.

    Args:
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs; otherwise as one
            contiguous payload, its holes zero-filled -- or, while the total
            length is unknown, only the prefix up to the first hole
        store: if store reassembled datagram in memory, i.e.,
            :attr:`self._dtgram <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
            (if not, datagram will be discarded after callback)
        timeout: reassembly timeout in seconds, on the capture's own clock;
            :data:`None` selects :attr:`__timeout__`

    Example:
        >>> from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6
        # Initialise instance:
        >>> ipv6_reassembly = IPv6()
        # Call reassembly:
        >>> ipv6_reassembly(packet_dict)
        # Fetch result:
        >>> result = ipv6_reassembly.datagram

    .. versionchanged:: 1.5.0

       The reassembled ``header`` leaves out the Fragment header and carries
       its Next Header, per :rfc:`8200#section-4.5`, whichever engine fed it;
       1.4.x kept the Fragment header on the ``default`` and ``pcapng``
       engines (:issue:`415`). An atomic fragment is reassembled in
       isolation, without flushing a buffer that shares its BUFID
       (:issue:`2270`).

    .. versionchanged:: 1.6.0

       A fragment overlapping another of its datagram, other than an exact
       duplicate, abandons that datagram, which is reported as
       :attr:`Completion.OVERLAP
       <pcapkit.foundation.reassembly.data.Completion.OVERLAP>`, per
       :rfc:`8200#section-4.5`; 1.5.x overwrote the octets it overlapped, as
       :rfc:`791` has IPv4 do (:issue:`2547`).

    .. versionchanged:: 1.10.0

       A fragment after which the datagram would end before octets received
       for it abandons the datagram as ``OVERLAP``, where 1.9.x completed it
       without them (:issue:`3275`). With
       :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, no fragment
       abandons its datagram (:issue:`3227`), and one the capture cut short,
       holding fewer octets than its Payload Length declares, stays out of
       reassembly (:issue:`3288`), as does one whose Payload Length declares no
       data (:issue:`3356`). With ``'scapy'``, a datagram ends at the
       furthest octet received once a fragment with **M** clear has come
       (:issue:`3306`).

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol name of current reassembly object.
    __protocol_name__ = 'IPv6'
    #: Protocol of current reassembly object.
    __protocol_type__ = IPv6_Protocol

    #: float: Default reassembly timeout, in seconds, on the capture's clock.
    #:
    #: :rfc:`8200#section-4.5` is unambiguous and mandatory: "If insufficient
    #: fragments are received to complete reassembly of a packet within 60
    #: seconds of the reception of the first-arriving fragment of that packet,
    #: reassembly of that packet must be abandoned and all the fragments that
    #: have been received for that packet must be discarded."
    #:
    #: Note "first-arriving", not "first" -- the deadline is counted from
    #: whichever fragment opened the buffer, not from the one at fragment offset
    #: zero, which is why
    #: :attr:`Buffer.timestamp <pcapkit.foundation.reassembly.ip.data.Buffer.timestamp>`
    #: is set once and never revised. The offset-zero fragment matters only to
    #: the second half of the rule, the ICMP Time Exceeded that a live stack
    #: "should" send and that an offline parser cannot -- see
    #: :meth:`~pcapkit.foundation.reassembly.reassembly.Reassembly.expire`,
    #: which reports the condition in its log record instead.
    #:
    #: With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or
    #: ``'scapy'``, a ``timeout`` left out is :data:`math.inf` instead:
    #: Wireshark's ``fragment_add_check`` in :file:`epan/reassemble.c` abandons
    #: no buffer by time (:issue:`3224`), and Scapy's ``defragment6`` in
    #: :file:`scapy/layers/inet6.py` reads no clock (:issue:`3257`).
    __timeout__ = 60.0

    #: bool: An atomic fragment, one with fragment offset zero and **M**
    #: clear, is reassembled on its own and leaves the buffer its BUFID names
    #: untouched: :rfc:`6946#section-4` says it "MUST" be processed in
    #: isolation and that the fragments queued under that BUFID "MUST NOT" be
    #: discarded (:issue:`2270`).
    #:
    #: With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, an
    #: atomic fragment is ignored instead, as a whole IPv4 datagram is:
    #: Wireshark's ``dissect_fraghdr`` in :file:`epan/dissectors/packet-ipv6.c`
    #: reassembles a fragment only under a non-zero offset or **M**
    #: (:issue:`3224`). At ``'scapy'``, it joins the buffer its BUFID names, as
    #: any other fragment does: Scapy's ``defragment6`` in
    #: :file:`scapy/layers/inet6.py` groups fragments by Identification and
    #: never reads **M** (:issue:`3257`). Joined, it ends the datagram no
    #: sooner than the furthest octet received, as :attr:`__discard_overlap__`
    #: has it (:issue:`3306`).
    __isolate_atomic__ = True

    #: bool: A fragment that overlaps another of its datagram abandons that
    #: datagram: :rfc:`8200#section-4.5` says "reassembly of that packet must be
    #: abandoned and all the fragments that have been received for that packet
    #: must be discarded". It also lets an implementation "drop exact duplicate
    #: fragments while keeping the other fragments belonging to the same
    #: packet", which this one does: a fragment with the same offset, length,
    #: **M** flag and data as one already merged changes nothing but
    #: :attr:`Datagram.index <pcapkit.foundation.reassembly.ip.data.Datagram.index>`.
    #: A later fragment of an abandoned datagram opens a new buffer, as one
    #: does after a datagram completes (:issue:`2547`).
    #:
    #: A fragment after which the datagram would end before octets received
    #: for it does not fit either, so it abandons the datagram too: one with
    #: **M** clear ending before them, or one with **M** set reaching past where
    #: such a fragment ended it (:issue:`3275`). With
    #: :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, none
    #: abandons, as ``fragment_add_work`` in :file:`epan/reassemble.c` abandons
    #: no datagram; the octets past its end are reported instead, as for IPv4
    #: (:issue:`3227`).
    #:
    #: At ``'scapy'``, an overlap still abandons: Scapy's ``defragment6`` in
    #: :file:`scapy/layers/inet6.py` concatenates it after a warning, and
    #: :issue:`3316` reads such a flag as unset. ``defragment6`` never reads
    #: **M**, so a datagram ends at the furthest octet received once a
    #: fragment with **M** clear has come, and none abandons it by ending it
    #: early; a hole it pads with ``X`` after the same warning, so the datagram
    #: waits for it (:issue:`3306`).
    __discard_overlap__ = True

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _rectify_header(self, header: 'bytes', proto: 'TransType') -> 'bytes':
        """Remove the Fragment header from a datagram's header chain.

        :rfc:`8200#section-4.5` states that the Fragment header is not present in
        the reassembled packet, and that the Next Header field of the last header
        of the unfragmentable part comes from the Fragment header's. Left alone,
        the reassembled datagram would advertise a Fragment header on a datagram
        that is by definition no longer a fragment. The toolkit adapters
        that build IPv6 reassembly data, :mod:`~pcapkit.toolkit.pcap`,
        :mod:`~pcapkit.toolkit.pcapng`, :mod:`~pcapkit.toolkit.dpkt` and
        :mod:`~pcapkit.toolkit.scapy`, leave the Fragment header's *octets* out
        of ``header``, but none rewrites the field that points at it, so only
        that field is left to fix.

        Args:
            header: Raw header octets of the fragment at fragment offset zero.
            proto: Payload protocol type, i.e. the Fragment header's Next Header
                field, which is what the rewritten field must carry.

        Returns:
            Header octets to keep for the reassembled datagram.

        """
        # a header too short to hold the fixed IPv6 header cannot be walked, and
        # a chain not ending in the Fragment header has nothing to rewrite --
        # which also makes this idempotent
        if len(header) < IPV6_HEADER_LEN:
            return header
        offset = _next_header_offset(header)
        if header[offset] != Enum_TransType.IPv6_Frag:
            return header
        return header[:offset] + bytes((int(proto),)) + header[offset + 1:]

    def _header_overhead(self, length: 'int') -> 'int':
        """Count the header octets that the Payload Length includes.

        The Payload Length counts every octet after the fixed IPv6 header
        (:rfc:`8200#section-3`), so a reassembled packet's is its unfragmentable
        part's extension headers plus its data (:rfc:`8200#section-4.5`). The
        header here is the unfragmentable part, its Fragment header excluded.

        Args:
            length: Length of the datagram's header.

        Returns:
            How many of those octets the Payload Length counts.

        """
        return max(length - IPV6_HEADER_LEN, 0)

    def _cut_short(self, info: 'Packet[IPv6Address]') -> 'bool':
        """Tell whether the capture holds fewer of a fragment's octets than its header declares.

        The adapters derive ``tl`` from the octets captured, so the fragment's
        length is read from the Payload Length in ``header``: every octet after
        the fixed header (:rfc:`8200#section-3`), less the unfragmentable part's
        extension headers and the 8-octet Fragment header
        (:rfc:`8200#section-4.5`). A Payload Length of 0 declares nothing, so
        no cut shows there.

        Args:
            info: :term:`info` record of the fragment.

        Returns:
            Whether the capture cut the fragment short, which
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` leaves
            out of reassembly, as Wireshark's ``ipv6_reassemble_do`` does
            (:issue:`3288`).

        """
        if len(info.header) < IPV6_HEADER_LEN:
            return False
        declared = int.from_bytes(info.header[4:6], 'big') - self._header_overhead(info.ihl) - 8
        return len(info.payload) < declared

    def _carries_no_data(self, info: 'Packet[IPv6Address]') -> 'bool':
        """Tell whether a fragment carries no octet of data.

        As for :meth:`_cut_short`, the length is read from the Payload Length
        in ``header``, so one that counts no octet past the unfragmentable
        part's extension headers and the 8-octet Fragment header
        (:rfc:`8200#section-4.5`) declares no data. That includes a Payload
        Length of 0, which Wireshark takes as it stands, presuming no TSO for
        IPv6 by default, so it reads no octet past the fixed header. A header
        too short to read leaves the octets captured as the data.

        Args:
            info: :term:`info` record of the fragment.

        Returns:
            Whether the fragment carries no data, which
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` leaves
            out of reassembly, as Wireshark's ``dissect_fraghdr`` reassembles
            one only while ``frag_plen`` is above 0 (:issue:`3356`).

        """
        if len(info.header) < IPV6_HEADER_LEN:
            return not info.payload
        return int.from_bytes(info.header[4:6], 'big') <= self._header_overhead(info.ihl) + 8
