# -*- coding: utf-8 -*-
"""constants for IGMPv3 protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on a Report whose group records run past its
#: message (:ref:`mimic-mode-igmpv3`). Wireshark's ``dissect_igmp_v3_report``
#: (:file:`dissectors/packet-igmp.c`) refuses one where the field the data does
#: not hold whole ends past the message, and Scapy 2.8.0's ``IGMPv3_MR`` reads
#: and builds it silently.
_MIMIC_RULES = {
    'past': {'wireshark': lambda beyond: 'refuse' if beyond else None, 'scapy': 'accept'},
}  # type: dict[str, dict[str, Any]]
