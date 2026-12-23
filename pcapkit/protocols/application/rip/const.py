# -*- coding: utf-8 -*-
"""constants for RIP protocol family

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = [
    'RIP_LATER_VERSIONS', 'RIP_HEADER_LENGTH', 'RIP_EXTENSION_LENGTH', 'RIP_ENTRY_LENGTH', 'RIP_MAX_ENTRIES',
    'RIP_INFINITY', 'RIP_AUTHENTICATION', 'RIP_IP_FAMILIES', 'RIP_ENTRY_COMMANDS', 'RIP_RESPONSE_COMMANDS',
    'RIP_TRIGGER_COMMANDS', 'RIP_TRIGGERED_REQUEST', 'RIP_UPDATE_REQUEST', 'RIP_UPDATE_COMMANDS',
    'RIP_HEADER_ONLY_COMMANDS', 'RIP_COMMANDS', 'RIP_UPDATE_VERSION', 'RIP_MIMIC',
]

#: The Versions after RIPv2's, which RIPv1 reads, the must-be-zero fields of
#: :rfc:`1058` ignored, as :rfc:`1058#section-3.4` has a version over 1 processed
#: (:rfc:`2453#section-5`).
RIP_LATER_VERSIONS = range(3, 256)
#: The octets of the header every version opens with, its Command, its Version and
#: two more (:rfc:`1058#section-3.1`, :rfc:`2453#section-4`, :rfc:`2080#section-2.1`).
RIP_HEADER_LENGTH = 4
#: The octets the header of a triggered message of :rfc:`1582` Section 3 or an update
#: message of :rfc:`2091` Section 5 adds to it.
RIP_EXTENSION_LENGTH = 4
#: The octets of an entry, alike for a route entry, an authentication entry and
#: a RIPng route table entry (:rfc:`2453#section-4`, :rfc:`2080#section-2.1`).
RIP_ENTRY_LENGTH = 20
#: The most entries a message carries, an authentication entry among them
#: (:rfc:`1058#section-3.1`, :rfc:`2453#section-4.1`).
RIP_MAX_ENTRIES = 25
#: The metric of an unreachable destination, the highest a route has
#: (:rfc:`1058#section-3.1`, :rfc:`2080#section-2.1`).
RIP_INFINITY = 16
#: The Address Family Identifier of an authentication entry and of the
#: authentication trailer (:rfc:`2453#section-4.1`, :rfc:`4822#section-2.1`).
RIP_AUTHENTICATION = 0xFFFF
#: The families whose entry is an IPv4 route, IP and Unspecified, which a
#: request for the whole table gives (:rfc:`1058#section-3.4.1`).
RIP_IP_FAMILIES = frozenset({0, 2})
#: The commands whose message carries entries, Request and Response
#: (:rfc:`1058#section-3.1`), Triggered Response (:rfc:`1582` Section 3) and
#: Update Response (:rfc:`2091` Section 5).
RIP_ENTRY_COMMANDS = frozenset({1, 2, 7, 10})
#: The commands of the entry commands whose metrics give routes; a Request's
#: are the responder's to fill in (:rfc:`2453#section-3.9.1`).
RIP_RESPONSE_COMMANDS = frozenset({2, 7, 10})
#: The commands whose header the Sequence Number, Fragment Number and Number of
#: Fragments follow: Triggered Response and Triggered Acknowledgement (:rfc:`1582`
#: Section 3).
RIP_TRIGGER_COMMANDS = frozenset({7, 8})
#: The Triggered Request command (:rfc:`1582` Section 3), which in RIPv2 should
#: carry the header a Triggered Response adds, as zeros (:rfc:`1582` Section 4).
RIP_TRIGGERED_REQUEST = 6
#: The Update Request command, whose header a Version and three zero octets
#: follow (:rfc:`2091` Section 5.1).
RIP_UPDATE_REQUEST = 9
#: The Update Response and Update Acknowledge commands, whose header a Version, a
#: Flush and a Sequence Number follow (:rfc:`2091` Section 5.1).
RIP_UPDATE_COMMANDS = frozenset({10, 11})
#: The commands whose message ends with its headers, Triggered Request
#: (:rfc:`1582` Section 3), Triggered Acknowledgement, Update Request and Update
#: Acknowledge (:rfc:`2091` Section 5).
RIP_HEADER_ONLY_COMMANDS = frozenset({6, 8, 9, 11})
#: The commands that have a format; the body of another is kept as captured, as
#: :rfc:`1058#section-3.1` has traceon and traceoff ignored.
RIP_COMMANDS = RIP_ENTRY_COMMANDS | RIP_HEADER_ONLY_COMMANDS
#: The Version of an update message's own header, the one :rfc:`2091` Section 5.1
#: defines.
RIP_UPDATE_VERSION = 1

#: Each site's verdicts, ``{site: {engine: verdict}}``, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark and
#: Scapy read silently a value breaking a rule RIPv1 or RIPv2 checks, and Wireshark
#: flags an entry of a family it does not know, and a message it marks malformed,
#: RIPng's among them. DPKT, left out, is as unset, as the Mimic Mode tables say.
RIP_MIMIC = {
    'update_reserved': {'wireshark': 'accept', 'scapy': 'accept'},
    'flush': {'wireshark': 'accept', 'scapy': 'accept'},
    'entries': {'wireshark': 'accept', 'scapy': 'accept'},
    'reserved': {'wireshark': 'accept', 'scapy': 'accept'},
    'payload': {'wireshark': 'accept', 'scapy': 'accept'},
    'entry_reserved': {'wireshark': 'accept', 'scapy': 'accept'},
    'metric': {'wireshark': 'accept', 'scapy': 'accept'},
    'next_hop': {'wireshark': 'accept', 'scapy': 'accept'},
    'auth_reserved': {'wireshark': 'accept', 'scapy': 'accept'},
    'trailer': {'wireshark': 'accept', 'scapy': 'accept'},
    'auth_data_len': {'wireshark': 'accept', 'scapy': 'accept'},
    'family': {'wireshark': 'flag'},
    'malformed': {'wireshark': 'flag'},
}  # type: dict[str, dict[str, Verdict]]
