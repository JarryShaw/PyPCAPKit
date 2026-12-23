# -*- coding: utf-8 -*-
"""constants for IPv4 protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing_extensions import Literal

__all__ = []  # type: list[str]

#: Each site's verdicts, by engine, on a value IPv4 reads on. The sites are a
#: Total Length below the header length, but 0 (``'trailer'``), and of 0 (``'tso'``); a
#: route option's pointer below 4 (``'route_pointer'``), which Wireshark flags,
#: or inside an address (``'route_boundary'``); and a Timestamp pointer below 5
#: (``'ts_pointer'``), or inside an entry (``'ts_boundary'``)
#: (:ref:`mimic-mode-ipv4`).
_MIMIC_RULES = {
    'trailer': {'dpkt': 'accept', 'scapy': 'accept'},
    'tso': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'route_pointer': {'dpkt': 'accept', 'scapy': 'accept'},
    'route_boundary': {'dpkt': 'accept', 'scapy': 'accept'},
    'ts_pointer': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
    'ts_boundary': {'wireshark': 'accept', 'dpkt': 'accept', 'scapy': 'accept'},
}  # type: dict[str, dict[str, Literal['accept']]]
