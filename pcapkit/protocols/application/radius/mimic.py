# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RADIUS
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RADIUS, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads,
and the engine facts their records read.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

__all__ = ['MIMIC_RULES', 'RADIUS_WIRESHARK_MINIMUM', 'RADIUS_WIRESHARK_CODES']

#: The fewest octets of a value of each data type below which Wireshark's
#: ``dissect_attribute_value_pairs`` flags it with ``ei_radius_invalid_length``,
#: those it reads ahead of the data (:file:`dissectors/packet-radius.c`).
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.radius.const` (:issue:`4338`).
RADIUS_WIRESHARK_MINIMUM = {
    'vsa': 4,
    'extended': 1,
    'long_extended': 2,
    'evs': 4,
}

#: The Codes Wireshark's ``radius_pkt_type_codes`` lists, a packet of any other
#: of which its ``is_radius`` takes for no RADIUS packet; ``129`` to ``132`` are
#: Alcatel-Lucent's, which IANA does not assign (:file:`dissectors/packet-radius.c`).
#:
#: .. versionadded:: 1.12.0
#:
#: .. versionchanged:: 1.13.0
#:
#:    Moved here from :mod:`pcapkit.protocols.application.radius.const` (:issue:`4338`).
RADIUS_WIRESHARK_CODES = frozenset((*range(1, 14), *range(21, 28), *range(29, 35), *range(40, 46), 50, 51,
                                    *range(129, 133)))


def _wireshark_code(code: int) -> bool:
    """Whether Wireshark reads a packet of ``code``: where
    :data:`RADIUS_WIRESHARK_CODES` lists it, and it refuses one otherwise, as
    ``is_radius`` takes it for no RADIUS packet."""
    return code in RADIUS_WIRESHARK_CODES


def _wireshark_value(name: object, data: bytes) -> bool:
    """Whether Wireshark reads a value breaking its data type's format silently.

    Args:
        name: The value's data type, by its method name in
            :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`.
        data: Value.

    Returns:
        :data:`False` where ``dissect_attribute_value_pairs`` or ``radius_tlv``
        flags it with ``ei_radius_invalid_length``: a value short of the octets
        :data:`RADIUS_WIRESHARK_MINIMUM`
        gives its data type, or a TLV short of its TLV-Type and TLV-Length, or
        whose TLV-Length is below 2 or runs past the value; :data:`True`
        otherwise, as Wireshark only names the value wrong in its item.

    """
    if name == 'tlv':
        offset = 0
        while offset < len(data):
            if len(data) - offset < 2 or not 2 <= data[offset + 1] <= len(data) - offset:
                return False
            offset += data[offset + 1]
        return True
    return not (isinstance(name, str) and len(data) < RADIUS_WIRESHARK_MINIMUM.get(name, 0))


#: What each engine does with a packet breaking a rule, keyed by the rule:
#: Wireshark's ``dissect_radius`` (:file:`dissectors/packet-radius.c`) refuses
#: a Length outside 20 to 4096 and a Code it does not list, and reads every
#: other rule silently but a value it flags; Scapy 2.8.0's ``Radius``
#: (:file:`scapy/layers/radius.py`) checks none, and reads a packet short of its
#: Length on the wire; DPKT's ``UDP`` dispatches no port to its ``RADIUS``
#: (:ref:`mimic-mode-radius`).
MIMIC_RULES = RuleSet(
    Rule('wire', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A Length past the octets there are, which Scapy reads as a cut there, reading the attributes
    # from those octets, so the fields past it do not warn of an overrun.
    Rule('cut', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('length', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('length', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('code', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('code', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_code),
    Rule('code', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('value', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('value', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_value),
    Rule('rule', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
)
