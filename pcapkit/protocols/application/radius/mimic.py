# -*- coding: utf-8 -*-
"""Mimic Mode Tables for RADIUS
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for RADIUS, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from pcapkit.protocols.application.radius.const import (RADIUS_WIRESHARK_CODES,
                                                        RADIUS_WIRESHARK_MINIMUM)
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = ['MIMIC_RULES']


def _wireshark_code(code: 'int') -> 'bool':
    """Whether Wireshark reads a packet of ``code``: where
    :data:`~pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_CODES`
    lists it, and it refuses one otherwise, as ``is_radius`` takes it for no
    RADIUS packet."""
    return code in RADIUS_WIRESHARK_CODES


def _wireshark_value(name: 'object', data: 'bytes') -> 'bool':
    """Whether Wireshark reads a value breaking its data type's format silently.

    Args:
        name: The value's data type, by its method name in
            :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`.
        data: Value.

    Returns:
        :data:`False` where ``dissect_attribute_value_pairs`` or ``radius_tlv``
        flags it with ``ei_radius_invalid_length``: a value short of the octets
        :data:`~pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_MINIMUM`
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
    Rule('wire', 'scapy', 'accept'),
    Rule('length', 'wireshark', 'refuse'),
    Rule('length', 'scapy', 'accept'),
    Rule('code', 'scapy', 'accept'),
    Rule('code', 'wireshark', 'accept', when=_wireshark_code),
    Rule('code', 'wireshark', 'refuse'),
    Rule('value', 'scapy', 'accept'),
    Rule('value', 'wireshark', 'accept', when=_wireshark_value),
    Rule('rule', ('wireshark', 'scapy'), 'accept'),
)
