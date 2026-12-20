# -*- coding: utf-8 -*-
"""constants for CDP protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = []  # type: list[str]

#: Each engine's verdict on a version other than ``1``, in a packet PPP carries
#: (``'ppp'``), where neither DPKT nor Scapy reads CDP, or in any other, alone,
#: under SNAP or after an EtherType (``'other'``), as their CDP classes read and
#: build it (:ref:`mimic-mode-cdp`).
_MIMIC_VERSION = {
    'other': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'ppp': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]

#: The lowest last octet of an odd count each engine pads as ``0xFF`` and the
#: octet less one, padding a lower one as a zero and the octet, keyed as
#: ``_MIMIC_VERSION`` is; :rfc:`1071` pads a zero after it (:ref:`mimic-mode-cdp`).
_MIMIC_PADDING = {
    'other': {'wireshark': 0x80, 'scapy': 0x81},
    'ppp': {'wireshark': 0x80},
}  # type: dict[str, dict[str, int]]
