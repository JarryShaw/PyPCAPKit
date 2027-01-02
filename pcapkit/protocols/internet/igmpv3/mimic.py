# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IGMPv3
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IGMPv3, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict
from pcapkit.utilities.contextvars import frame_depth

if TYPE_CHECKING:
    from pcapkit.protocols.internet.igmpv3.schema import GroupRecord

__all__ = ['MIMIC_RULES']


def _scapy_last_record(records: list[GroupRecord], raw: bytes) -> bool:
    """Whether Scapy 2.8.0 reads a Report's last group record as a ``Raw`` among its records.

    Args:
        records: The group records read.
        raw: The octets they were read from.

    Returns:
        :data:`True` inside a frame for a last record short of its sources,
        with octets left past the records, as the data then holds the whole
        message and ``IGMPv3_MR`` reads the record as a ``Raw``
        (:issue:`3458`); :data:`False` otherwise.

    """
    # NOTE: Octets left past a last record short of its sources mean the data holds the message,
    # as a record the data ends inside reads to the end of the data (see ``_message_held``, #3890).
    return bool(records and frame_depth.get()
                and len(records[-1].sources) < records[-1].num_sources
                and sum(len(octets) for record in records for octets in record.__buffer__.values()) < len(raw))


#: Each site's verdicts, by engine (:ref:`mimic-mode-igmpv3`).
MIMIC_RULES = RuleSet(
    # A Report whose group records run past its message. Wireshark's ``dissect_igmp_v3_report``
    # (dissectors/packet-igmp.c) refuses one where the field the data does not hold whole ends past
    # the message, and Scapy 2.8.0's ``IGMPv3_MR`` reads and builds it silently.
    Rule('past', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda beyond: beyond),
    Rule('past', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A construction with octets past a Query's sources or a Report's last group record, which
    # both engines build (#3452).
    Rule('additional_data', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A group record's Auxiliary Data: Wireshark's ``dissect_v3_group_record`` reads it unflagged,
    # and a construction fills it out with zeros to the words counted (#3487); Scapy 2.8.0's
    # ``IGMPv3_MR_Group`` has none, so reads the octets as the next record's and builds them whole
    # (#3459).
    Rule('aux_data', MimicEngine.WIRESHARK, Verdict.FILLED),
    Rule('aux_data', MimicEngine.SCAPY, Verdict.ABSENT),
    # A Report's last group record, short of its sources, that Scapy 2.8.0 reads as a ``Raw``
    # among its records, which is the Report's payload (#3458).
    Rule('last_record', MimicEngine.SCAPY, Verdict.PAYLOAD, when=_scapy_last_record),
)
