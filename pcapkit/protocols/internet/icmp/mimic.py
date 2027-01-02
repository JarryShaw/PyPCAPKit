# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ICMP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ICMP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
from pcapkit.const.icmp.type import Type as Enum_ICMPv4Type
from pcapkit.const.icmpv6.type import Type as Enum_ICMPv6Type
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['MIMIC_RULES']

#: Messages, as ``(alias, type)``, whose extension structure Scapy 2.8.0 reads
#: (``ICMP`` in :file:`scapy/layers/inet.py`, ``ICMPv6DestUnreach`` and
#: ``ICMPv6TimeExceeded`` in :file:`scapy/layers/inet6.py`).
_SCAPY_EXTENSIONS = frozenset({
    ('ICMPv4', Enum_ICMPv4Type.Destination_Unreachable), ('ICMPv4', Enum_ICMPv4Type.Time_Exceeded),
    ('ICMPv4', Enum_ICMPv4Type.Parameter_Problem),
    ('ICMPv6', Enum_ICMPv6Type.Destination_Unreachable), ('ICMPv6', Enum_ICMPv6Type.Time_Exceeded),
})


def _scapy_extension(alias: str, message: int) -> bool:
    """Whether Scapy 2.8.0 accepts an extension structure, or the original datagram before it, breaking a rule.

    Args:
        alias: The protocol's alias.
        message: The message's type.

    Returns:
        :data:`True` for a message of :data:`_SCAPY_EXTENSIONS`, whose structure
        Scapy reads checking no rule; :data:`False` for any other, as unset.

    """
    return (alias, message) in _SCAPY_EXTENSIONS


def _wireshark_pieces(class_num: int) -> bool:
    """Whether Wireshark accepts an object whose C-Type lays out pieces past its length.

    Args:
        class_num: The object's Class-Num.

    Returns:
        :data:`True` for the MPLS Label Stack and Interface Information Objects,
        whose pieces that fit Wireshark reads unflagged; :data:`False` for any
        other, as unset.

    """
    return class_num in (Enum_ExtensionClass.MPLS_Label_Stack_Class,
                                     Enum_ExtensionClass.Interface_Information_Object)


def _sub_object(class_num: int, length: Optional[int] = None) -> bool:
    """Whether Wireshark and Scapy 2.8.0 accept a sub-object breaking a rule.

    Args:
        class_num: The Class-Num of the object holding it.
        length: The Name Sub-Object's length, which it does not turn on.

    Returns:
        :data:`True` in the Interface Information Object, the only one whose
        sub-objects they read; :data:`False` in any other, as unset.

    """
    return class_num == Enum_ExtensionClass.Interface_Information_Object


def _wireshark_name_length(class_num: int, length: int) -> bool:
    """Whether Wireshark accepts a Name Sub-Object length breaking a rule.

    Args:
        class_num: The Class-Num of the object holding it.
        length: The Name Sub-Object's length.

    Returns:
        As :func:`_sub_object`, but :data:`False` for a zero length, which
        Wireshark flags.

    """
    return bool(length) and _sub_object(class_num)


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmp` (:issue:`4198`).
MIMIC_RULES = RuleSet(
    # An Interface Identification Object breaking a rule, and an Extended Echo Request with no
    # extension structure.
    Rule('interface_identification', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('interface_probe', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A length attribute short of the 128 octets an extension follows, or one leaving fewer octets
    # than an extension header past it.
    Rule('original_datagram_short', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('original_datagram_short', MimicEngine.SCAPY, Verdict.ACCEPT, when=_scapy_extension),
    Rule('original_datagram_tail', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # Octets past the original datagram short of an extension header, a structural refusal, and a
    # header of a version or reserved bits breaking a rule.
    Rule('extension_header_short', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('extension_header', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('extension_header', MimicEngine.SCAPY, Verdict.ACCEPT, when=_scapy_extension),
    # How an extension header's version lays out the octets past it: Wireshark decodes no object
    # past a version other than 1 or 2, and keeps the octets as ``data`` (dissect_icmp_extension).
    Rule('extension_version', MimicEngine.WIRESHARK, Verdict.UNDECODED, when=lambda version: version not in (1, 2)),
    # Octets past the objects short of an object header, a structural refusal.
    Rule('extension_excess', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An object whose pieces run past its length, and its sub-objects.
    Rule('object_pieces', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_pieces),
    Rule('sub_object_afi', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_sub_object),
    Rule('sub_object_family', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_sub_object),
    Rule('sub_object_family', MimicEngine.SCAPY, Verdict.ACCEPT, when=_sub_object),
    Rule('sub_object_name_length', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_name_length),
    Rule('sub_object_name_length', MimicEngine.SCAPY, Verdict.ACCEPT, when=_sub_object),
)
