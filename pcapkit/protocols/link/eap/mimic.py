# -*- coding: utf-8 -*-
"""Mimic Mode Tables for EAP
===============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for EAP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

import operator

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES']


def _wireshark_identity(data: bytes) -> bool:
    """Whether Wireshark flags an Identity's Type-Data breaking none of its text rules.

    Args:
        data: The Type-Data.

    Returns:
        :data:`True` where an octet of it is not printable ASCII, a null or one
        not UTF-8 among them, as ``dissect_eap`` in
        :file:`epan/dissectors/packet-eap.c` flags it; :data:`False` otherwise.

    """
    if all(0x20 <= octet < 0x7F for octet in data):
        return False
    # Wireshark spares the identity dissect_eap_identity_3gpp in packet-eap.c takes for an
    # Encrypted IMSI: a null, then printable ASCII whose second token split at commas opens
    # CertificateSerialNumber= in any letter case. Its realm and MCC/MNC checks past that
    # decide only what it decodes, by 3GPP TS 23.003, which this module does not follow.
    tokens = data[1:].split(b',')
    if (len(data) >= 2 and data[0] == 0 and all(0x20 <= octet < 0x7F for octet in data[1:])
            and len(tokens) >= 2 and tokens[1].lower().startswith(b'certificateserialnumber=')):
        return False
    return True


def _wireshark_typed_bare(typed: bool, untyped: bool, bare: bool) -> bool:
    """Whether Wireshark refuses a Length below 4: a Request or a Response whose packet ends there.

    Args:
        typed: Whether the Code is a Request or a Response.
        untyped: Whether it is a Success or a Failure.
        bare: Whether the packet ends after the Length.

    """
    return typed and bare


def _scapy_bare_typed(typed: bool, untyped: bool, bare: bool) -> bool:
    """Whether Scapy 2.8.0 refuses a Length below 4: a packet ending there that is not a Success or a Failure.

    Args:
        typed: Whether the Code is a Request or a Response.
        untyped: Whether it is a Success or a Failure.
        bare: Whether the packet ends after the Length.

    """
    return bare and not untyped


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark's
#: ``dissect_eap`` (:file:`epan/dissectors/packet-eap.c`) and Scapy 2.8.0's ``EAP``
#: (:file:`scapy/layers/eap.py`), as DPKT has no EAP (:ref:`mimic-mode-eap`).
#: A predicate is called with what its site reads of the octets.
MIMIC_RULES = RuleSet(
    # A Length below 4, given whether the Code is a Request or a Response, whether it is a Success
    # or a Failure, and whether the packet ends there, where Wireshark reads the Type of the first
    # and Scapy of all but the second, and each throws on finding none.
    Rule('length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_typed_bare),
    Rule('length', MimicEngine.SCAPY, Verdict.REFUSE, when=_scapy_bare_typed),
    Rule('length', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A Request or a Response of no Type, given whether the packet ends after the Length.
    Rule('type', MimicEngine.WIRESHARK, Verdict.REFUSE, when=bool),
    Rule('type', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('type', MimicEngine.SCAPY, Verdict.REFUSE, when=bool),
    Rule('type', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A Success or a Failure carrying data, a Nak in a Request, and a Nak's invalid types.
    Rule('eap', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A text Type-Data breaking its rules, given whether it is an Identity's, which Wireshark flags.
    Rule('text', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('text', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=operator.not_),
    # An Identity's Type-Data breaking none of them, given the Type-Data.
    Rule('identity', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_identity),
)
