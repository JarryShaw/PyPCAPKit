# -*- coding: utf-8 -*-
"""constants for MPLS label stacks

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

#: Each site's verdicts on a label stack breaking a rule, ``{site: {engine: verdict}}``.
#: The sites are any entry (``'stack'``), which every engine reads silently;
#: label 13 with S clear, or a second Generic Associated Channel Label
#: (``'label_13'``), which Wireshark flags; and a Generic Associated Channel
#: Label off the bottom (``'gal_off_bottom'``), which :rfc:`6423#section-3`
#: allows but Wireshark flags (:ref:`mimic-mode-mpls`).
_MIMIC_RULES = {
    'stack': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'label_13': {'wireshark': 'flag', 'dpkt': 'accept', 'scapy': 'accept'},
    'gal_off_bottom': {'wireshark': 'flag'},
}  # type: dict[str, dict[str, Verdict]]
