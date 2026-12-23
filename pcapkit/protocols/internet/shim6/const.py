# -*- coding: utf-8 -*-
"""constants for Shim6 protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pcapkit.utilities.conformance import Verdict

__all__ = ['SHIM6_FIXED_LENGTH', 'SHIM6_CONTEXT_TAG_TYPES', 'SHIM6_OPTION_HEADER_LENGTH']

#: Octets of each control message's fixed part after its Checksum, ahead of its
#: options, by Type (:rfc:`5533#section-5.4` to :rfc:`5533#section-5.11`). A type
#: not listed, as Keepalive, Probe and Error, keeps the rest of its header as
#: octets.
SHIM6_FIXED_LENGTH = {
    1: 10,    # I1
    2: 10,    # R1
    3: 18,    # I2
    4: 10,    # R2
    5: 10,    # R1bis
    6: 26,    # I2bis
    64: 10,   # Update Request
    65: 10,   # Update Acknowledgement
}

#: Types whose fixed part opens with the R bit and a 47-bit context tag.
SHIM6_CONTEXT_TAG_TYPES = frozenset({1, 3, 4, 5, 6, 64, 65})

#: Octets of an option's Type, C bit and Length (:rfc:`5533#section-5.15`).
SHIM6_OPTION_HEADER_LENGTH = 4

#: What each engine does with a payload extension header whose Hdr Ext Len is not
#: ``0`` (:ref:`mimic-mode-shim6`).
_MIMIC_PAYLOAD_LENGTH = {
    'payload': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]

#: Each site's verdicts, by engine, on a Shim6 header read behind a version other
#: than 6, as IPv4, which Wireshark alone reads (:issue:`3968`).
_MIMIC_VERSION = {
    'shim6': {'wireshark': 'accept'},
}  # type: dict[str, dict[str, Verdict]]
