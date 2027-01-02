# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RSVP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RSVP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
from pcapkit.protocols.application.rsvp.const import _EXPLICIT_READS, _INTSERV_READS, _RECORD_READS
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from typing import Optional

    from aenum import IntEnum

__all__ = ['MIMIC_RULES']


def _mimic_rsvp_contents(class_num: Enum_ClassNum, c_type: IntEnum | int, size: int, captured: int,
                         wire: int, octets: bytes = b'') -> Optional[Verdict]:
    """What Wireshark does with contents breaking their format.

    Args:
        class_num: Class-Num.
        c_type: C-Type.
        size: Octets of the contents, as the Length gives them.
        captured: Octets the capture holds after the object, or, negated,
            those of it a cut leaves out.
        wire: Octets on the wire after the object.
        octets: The contents and the octets the capture holds after
            them, through which an EXPLICIT_ROUTE's or RECORD_ROUTE's
            subobject Lengths step.

    Returns:
        ``dissect_rsvp_session``, ``dissect_rsvp_hop``,
        ``dissect_rsvp_error``, ``dissect_rsvp_scope``,
        ``dissect_rsvp_template_filter``, ``dissect_rsvp_confirm`` and
        ``dissect_rsvp_hello`` read the fields of a SESSION, an RSVP_HOP,
        an ERROR_SPEC, a SCOPE, a FILTER_SPEC, a SENDER_TEMPLATE, a
        RESV_CONFIRM or a HELLO of C-Type 1 or 2,
        ``dissect_rsvp_label_request`` those of a LABEL_REQUEST of C-Type
        1, 2 or 3, and ``dissect_rsvp_integrity``,
        ``dissect_rsvp_time_values``, ``dissect_rsvp_style`` and
        ``dissect_rsvp_label`` those of an INTEGRITY, a TIME_VALUES, a
        STYLE or an RSVP_LABEL of C-Type 1, and
        ``dissect_rsvp_session_attribute`` those of a SESSION_ATTRIBUTE of
        C-Type 1 or 7 ahead of its Session Name, at their offsets whatever
        the Length, those of a short object out of the octets after it, and
        throw at the first the capture does not hold: ``'refuse'`` where it
        runs past the octets on the wire too (:issue:`3296`), and
        :obj:`None` where not, as a capture cut stays a short read
        (:issue:`2880`). ``'accept'`` where the capture holds them, and for
        other contents. ``dissect_rsvp_error`` reads no field of an
        ERROR_SPEC of no contents, ``dissect_rsvp_scope`` reads a SCOPE's
        addresses while the Length leaves octets, the last one whole, and
        ``dissect_rsvp_template_filter`` reads a FILTER_SPEC or
        SENDER_TEMPLATE of C-Type 3 as data, to the Length, as
        ``dissect_rsvp_policy`` reads a POLICY_DATA and
        ``dissect_rsvp_unknown`` a CHALLENGE, so only a cut inside it is
        :obj:`None`. ``dissect_rsvp_integrity`` reads an INTEGRITY's
        Keyed Message Digest by the Length less 20, and throws past the
        octets on the wire where that is negative but -1, which reads to
        the end of those captured. ``dissect_rsvp_ro_subobjects`` reads
        each subobject of an EXPLICIT_ROUTE or RECORD_ROUTE of C-Type 1 at
        its Type's offsets, stepping by its Length while inside the
        contents, the same way, and stops at a Length below 1, which it
        flags, :obj:`None` where the capture holds the fields before it.
        ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` and
        ``dissect_rsvp_adspec`` read a FLOWSPEC's, SENDER_TSPEC's or
        ADSPEC's Integrated Services contents of C-Type 2 the same way, as
        :func:`_mimic_intserv_reads` steps through them, :obj:`None` where
        they flag them.

    """
    address, flagged = 4 if c_type == 1 else 16, False
    if class_num == Enum_ClassNum.SESSION and c_type in (1, 2):
        # NOTE: The Info column's summary of an IPv4 SESSION reads its Port ahead of its other fields.
        ends = [address + 4] if c_type == 1 else [address, address + 1, address + 2, address + 4]
    elif class_num == Enum_ClassNum.RSVP_HOP and c_type in (1, 2):
        ends = [address, address + 4]
    elif class_num == Enum_ClassNum.INTEGRITY and c_type == 1:
        # NOTE: The digest's negative length, at a Length below 19, throws past the octets on the wire.
        ends = [1, 8, 16] if size >= 15 else [1, 8, 16, size + wire + 1]
    elif class_num == Enum_ClassNum.TIME_VALUES and c_type == 1:
        ends = [4]
    elif class_num == Enum_ClassNum.ERROR_SPEC and c_type in (1, 2):
        ends = [address, address + 1, address + 2, address + 4] if size else []
    elif class_num == Enum_ClassNum.SCOPE and c_type in (1, 2):
        # NOTE: ``dissect_rsvp_scope`` reads an address at each multiple of its width below the Length.
        ends = list(range(address, size + address, address))
    elif class_num == Enum_ClassNum.STYLE and c_type == 1:
        ends = [1, 4]
    elif class_num in (Enum_ClassNum.FILTER_SPEC, Enum_ClassNum.SENDER_TEMPLATE) and c_type in (1, 2, 3):
        # NOTE: ``summary_template`` reads an IPv4 one's SrcPort ahead of its SrcAddress, and
        # ``dissect_rsvp_template_filter`` a Flow-label one's contents as data, to the Length.
        ends = [address + 4] if c_type == 1 else [address, address + 4] if c_type == 2 else [size]
    elif class_num == Enum_ClassNum.RESV_CONFIRM and c_type in (1, 2):
        ends = [address]
    elif class_num == Enum_ClassNum.RSVP_LABEL and c_type == 1:
        ends = [4]
    elif class_num == Enum_ClassNum.LABEL_REQUEST and c_type in (1, 2, 3):
        # NOTE: ``dissect_rsvp_label_request`` reads the L3PID first, then an ATM range's M bit
        # ahead of the 2 octets holding it, and a Frame Relay range's DLI ahead of its DLCIs.
        ends = [4] if c_type == 1 else [4, 5, 6, 8, 10, 12] if c_type == 2 else [4, 6, 8, 12]
    elif class_num == Enum_ClassNum.HELLO and c_type in (1, 2):
        ends = [4, 8]
    elif class_num in (Enum_ClassNum.POLICY_DATA, Enum_ClassNum.CHALLENGE) and c_type == 1:
        ends = [size]
    elif class_num in (Enum_ClassNum.EXPLICIT_ROUTE, Enum_ClassNum.ROUTE_RECORD) and c_type == 1:
        explicit, ends, offset = class_num == Enum_ClassNum.EXPLICIT_ROUTE, [], 0
        while offset < size:
            type_ = octets[offset] & 0x7F if explicit else octets[offset]
            ends.extend(offset + end for end in (_EXPLICIT_READS if explicit else _RECORD_READS).get(type_, (3,)))
            if offset + 1 >= len(octets) or octets[offset + 1] < 1:
                flagged = offset + 1 < len(octets)
                break
            offset += octets[offset + 1]
    elif class_num in (Enum_ClassNum.FLOWSPEC, Enum_ClassNum.SENDER_TSPEC, Enum_ClassNum.ADSPEC) and c_type == 2:
        ends, flagged = _mimic_intserv_reads(class_num, size, octets)
    elif class_num == Enum_ClassNum.SESSION_ATTRIBUTE and c_type in (1, 7):
        # NOTE: ``dissect_rsvp_session_attribute`` reads an LSP_TUNNEL_RA one's affinities ahead of the rest,
        # then the Session Name by its Name Length, flagging a NUL ahead of another octet of it.
        ends = [4, 8, 12, 13, 14, 15, 16] if c_type == 1 else [1, 2, 3, 4]
        if len(octets) >= ends[-1]:
            ends.append(ends[-1] + octets[ends[-1] - 1])
            flagged = bool(octets[ends[-2]:ends[-1]].rstrip(b'\x00').count(0))
    else:
        return Verdict.ACCEPT
    end = next((end for end in ends if end > size + captured), None)
    if end is None:
        return None if flagged else Verdict.ACCEPT
    return Verdict.REFUSE if end > size + wire else None


def _mimic_intserv_reads(class_num: int, size: int, octets: bytes) -> tuple[list[int], bool]:
    """Where ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` or ``dissect_rsvp_adspec`` reads Integrated
    Services contents.

    Args:
        class_num: Class-Num of the object.
        size: Octets of the contents, as the Length gives them.
        octets: The contents and the octets the capture holds after them.

    Returns:
        The octets past each field it reads, in its order, and whether it
        flags the contents. It reads the message header, then while the
        Length leaves octets each fragment's header and, to the fragment's
        length, each parameter's header and the fields it reads of the
        parameter's number whatever its length, flagging a number it
        reads none of. For
        a FLOWSPEC, it flags contents below a message header, or leaving
        below a fragment header, reading no field of them. For an ADSPEC,
        it counts the octets left by each parameter's length rather than
        by the fragment's.

    """
    flowspec, adspec = class_num == Enum_ClassNum.FLOWSPEC, class_num == Enum_ClassNum.ADSPEC
    ends, flagged, left, offset = [], False, size - 4, 4  # type: list[int], bool, int, int
    if flowspec and size < 4:
        return ends, True
    ends.extend((1, 4))
    while left > 0:
        if flowspec and left < 4:
            return ends, True
        ends.extend((offset + 1, offset + 4))
        if len(octets) < offset + 4:
            return ends, flagged
        words, done, left, offset = int.from_bytes(octets[offset + 2:offset + 4], 'big'), 0, left - 4, offset + 4
        while done < words:
            ends.extend((offset + 1, offset + 4))
            if len(octets) < offset + 4:
                return ends, flagged
            reads = _INTSERV_READS[class_num].get(octets[offset])
            flagged = flagged or reads is None
            ends.extend(offset + end for end in reads or ())
            step = int.from_bytes(octets[offset + 2:offset + 4], 'big') + 1
            done, offset = done + step, offset + step * 4
            left -= step * 4 if adspec else 0
        left -= 0 if adspec else words * 4
    return ends, flagged


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark's
#: ``dissect_rsvp_msg_tree`` (:file:`epan/dissectors/packet-rsvp.c`) and Scapy 2.8.0's
#: ``RSVP`` (:file:`scapy/contrib/rsvp.py`), as DPKT has no RSVP (:ref:`mimic-mode-rsvp`).
MIMIC_RULES = RuleSet(
    # A Vers other than 1, which both engines read as 1's.
    Rule('version', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # An RSVP Length below the header's, which Wireshark reads as the header alone.
    Rule('length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # Integrated Services contents of a version other than 0, which Wireshark makes as 0's.
    Rule('intserv_version', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # NOTE: ``dissect_rsvp_flowspec`` and ``dissect_rsvp_tspec`` check no version, reading another as 0's.
    Rule('intserv_layout', MimicEngine.WIRESHARK, Verdict.READ),
    # A message breaking a rule, which Wireshark flags none of, and Scapy checks none of.
    Rule('rsvp', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # Contents breaking their format, where Wireshark reads silently, or throws at a field past
    # the octets captured, given what _mimic_rsvp_contents takes.
    Rule('contents', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('contents', MimicEngine.WIRESHARK, _mimic_rsvp_contents),
    # A NUL ahead of another octet of a Session Name, and an Integrated Services parameter number
    # given no format, which Wireshark flags.
    Rule('name', MimicEngine.WIRESHARK, Verdict.FLAG),
    Rule('parameter', MimicEngine.WIRESHARK, Verdict.FLAG),
)
