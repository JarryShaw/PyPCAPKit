# -*- coding: utf-8 -*-
"""Mimic Mode Tables for Reassembly
======================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for :mod:`pcapkit.foundation.reassembly`, which
:func:`~pcapkit.utilities.conformance.engine_verdict` reads, and the engine
emulations their readers call.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.const.ip_header import IPV6_HEADER_LEN
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from typing import Any

    from pcapkit.foundation.reassembly.ip.data import Packet
    from pcapkit.foundation.reassembly.ip.reassembly import IP

__all__ = ['MIMIC_RULES']


def _line_up(fragment: list[tuple[int, int, bytes]]) -> bytes | None:
    """Join a buffer's fragments as Scapy's ``_defrag_ip_pkt`` does.

    Arguments:
        fragment: this buffer's
            :attr:`~pcapkit.foundation.reassembly.ip.data.Buffer.fragment`,
            the arriving fragment included.

    Returns:
        The octets the fragments hold, joined in order of offset, the
        earliest-arrived first among equal ones, or :data:`None` if one
        does not start where the lengths declared before it end. On such a
        gap or overlap, ``_defrag_iter_and_check_offsets``
        (:file:`scapy/layers/inet.py`) raises ``BadFragments``
        (:issue:`3306`).

    """
    offset = 0
    joined = []  # type: list[bytes]
    for (first, length, octets) in sorted(fragment, key=lambda item: item[0]):
        if first != offset:
            return None
        offset += length
        joined.append(octets)
    return b''.join(joined)


def _cut_short(reassembler: IP[Any], info: Packet[Any]) -> bool:
    """Tell whether the capture holds fewer of a fragment's octets than its header declares.

    IPv4's measures the payload against the Total Length less the header
    (:rfc:`791#section-3.1`). A Total Length of 0 declares nothing
    (:issue:`1555`), so no cut shows there. IPv6's adapters derive ``tl`` from
    the octets captured, so its fragment's length is read from the Payload
    Length in ``header``: every octet after the fixed header
    (:rfc:`8200#section-3`), less the unfragmentable part's extension headers
    and the 8-octet Fragment header (:rfc:`8200#section-4.5`). A Payload Length
    of 0 declares nothing, so no cut shows there either.

    Args:
        reassembler: The reassembler taking the fragment, read as IPv6's if it
            is an instance of
            :class:`~pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`,
            whatever its ``__protocol_name__``, as IPv4's otherwise.
        info: :term:`info` record of the fragment.

    Returns:
        Whether the capture cut the fragment short, which Wireshark's
        ``dissect_ip_v4`` and ``ipv6_reassemble_do`` leave out of reassembly
        (:issue:`3288`).

    """
    from pcapkit.foundation.reassembly.ipv6.reassembly import \
        IPv6  # pylint: disable=import-outside-toplevel

    if isinstance(reassembler, IPv6):
        if len(info.header) < IPV6_HEADER_LEN:
            return False
        overhead = reassembler._header_overhead(info.ihl)  # pylint: disable=protected-access
        declared = int.from_bytes(info.header[4:6], 'big') - overhead - 8
        return len(info.payload) < declared
    return len(info.payload) < info.tl - info.ihl


def _carries_no_data(reassembler: IP[Any], info: Packet[Any]) -> bool:
    """Tell whether a fragment carries no octet of data.

    IPv4's finds a Total Length equal to the header length
    (:rfc:`791#section-3.1`). A Total Length of 0 declares nothing
    (:issue:`1555`), so there the data is the octets captured. One below the
    header length is ``_below_header``'s, as ``dissect_ip_v4`` returns at it
    before this check. As for ``_cut_short``, IPv6's length is read from the
    Payload Length in ``header``, so one that counts no octet past the
    unfragmentable part's extension headers and the 8-octet Fragment header
    (:rfc:`8200#section-4.5`) declares no data. That includes a Payload Length of
    0, which Wireshark takes as it stands, presuming no TSO for IPv6 by default,
    so it reads no octet past the fixed header. A header too short to read
    leaves the octets captured as the data.

    Args:
        reassembler: The reassembler taking the fragment, as for ``_cut_short``.
        info: :term:`info` record of the fragment.

    Returns:
        Whether the fragment carries no data, which Wireshark's ``dissect_ip_v4``
        and ``dissect_fraghdr`` leave out of reassembly, the latter reassembling
        one only while ``frag_plen`` is above 0 (:issue:`3356`).

    """
    from pcapkit.foundation.reassembly.ipv6.reassembly import \
        IPv6  # pylint: disable=import-outside-toplevel

    if isinstance(reassembler, IPv6):
        if len(info.header) < IPV6_HEADER_LEN:
            return not info.payload
        overhead = reassembler._header_overhead(info.ihl)  # pylint: disable=protected-access
        return int.from_bytes(info.header[4:6], 'big') <= overhead + 8
    if info.tl:
        return info.tl == info.ihl
    return not info.payload


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: the
#: reassembly timeout of
#: :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyBase`, and how
#: :meth:`IP.reassembly <pcapkit.foundation.reassembly.ip.reassembly.IP.reassembly>`
#: and :meth:`UDP.reassembly <pcapkit.foundation.reassembly.udp.reassembly.UDP.reassembly>`
#: take a fragment, as :doc:`/pcapkit/foundation/reassembly/index` describes.
MIMIC_RULES = RuleSet(
    # NOTE: Wireshark's reassembly tables (#3224) and Scapy's defragmenters
    # (#3257) abandon no buffer by time.
    Rule('expiry', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.NEVER),
    # A whole IPv4 datagram releases no buffer, as ``dissect_ip_v4`` and ``_defrag_ip_pkt``
    # defragment only under MF or a non-zero offset (#3231).
    Rule('whole_datagram', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.KEEP),
    # An IPv6 atomic fragment is ignored as a whole IPv4 datagram (#3224), or joins its BUFID's
    # buffer, as ``defragment6`` groups fragments by Identification and never reads M (#3257).
    Rule('atomic_fragment', MimicEngine.WIRESHARK, Verdict.IGNORE),
    Rule('atomic_fragment', MimicEngine.SCAPY, Verdict.JOIN),
    # ``dissect_ip_v4`` and ``ipv6_reassemble_do`` leave out a fragment the capture cut short (#3288).
    Rule('cut_short', MimicEngine.WIRESHARK, Verdict.LEAVE, when=_cut_short),
    # ``dissect_ip_v4`` and ``dissect_fraghdr`` leave out a fragment carrying no data (#3356).
    Rule('no_data', MimicEngine.WIRESHARK, Verdict.LEAVE, when=_carries_no_data),
    # ``_defrag_ip_pkt`` lines up a fragment whose Total Length is below its header's by that
    # length (#3353).
    Rule('below_header', MimicEngine.SCAPY, Verdict.LINE_UP),
    # ``fragment_add_work`` sets ``datalen`` once, keeping the first tail's (#3227).
    Rule('tail', MimicEngine.WIRESHARK, Verdict.FIRST),
    # ``defragment6`` never reads M, so a datagram ends at the furthest octet received (#3306).
    Rule('datagram_end', MimicEngine.SCAPY, Verdict.FURTHEST),
    # ``fragment_add_work`` abandons no datagram (#3227).
    Rule('overlap', MimicEngine.WIRESHARK, Verdict.KEEP),
    # ``_defrag_ip_pkt`` keeps every fragment and lines them up at one with MF clear (#3306).
    Rule('join', MimicEngine.SCAPY, Verdict.LINE_UP),
    # ``fragment_add_work`` copies each fragment only past the octets copied before it (#3227).
    Rule('overwrite', MimicEngine.WIRESHARK, Verdict.EARLIER),
    # ... and keeps the header of the first fragment at offset zero (#3227).
    Rule('header', MimicEngine.WIRESHARK, Verdict.FIRST),
    # No engine reassembles a UDP FRAG fragment: Wireshark's ``dissect`` returns on its Length of 8
    # and hands nothing on, DPKT's ``UDP`` keeps the surplus area in its data, and Scapy's
    # ``UDP.extract_padding`` keeps it as padding, so none reads a FRAG (#4438).
    Rule('udp_fragment', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.IGNORE),
)
