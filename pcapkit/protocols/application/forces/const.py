# -*- coding: utf-8 -*-
"""constants for ForCES protocol

.. versionadded:: 1.12.0

"""
from pcapkit.utilities.conformance import Rule, RuleSet

__all__ = [
    'FORCES_VERSION', 'FORCES_HEADER_LENGTH', 'FORCES_TLV_LENGTH', 'FORCES_ALIGN', 'FORCES_TYPES',
    'FORCES_TEARDOWN', 'FORCES_LFBSELECT', 'FORCES_FLAGS',
]

#: The Version of the common header :rfc:`5810#section-6.1` defines; another names
#: another format.
FORCES_VERSION = 1

#: Octets of the common header every message opens with (:rfc:`5810#section-6.1`).
FORCES_HEADER_LENGTH = 24

#: Octets of the Type and Length a TLV opens with (:rfc:`5810#section-6.2`).
FORCES_TLV_LENGTH = 4

#: The boundary a message and a TLV end on, a TLV padded to it with zeros its
#: Length does not count (:rfc:`5810#section-6.2`, :rfc:`5810#section-7.1.8`),
#: and the unit of the common header's Length (:rfc:`5810#section-6.1`).
FORCES_ALIGN = 4

#: The Message Types :rfc:`5810#appendix-A.1` assigns, AssociationSetup to
#: QueryResponse; the value of another has no format to read.
FORCES_TYPES = (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x11, 0x13, 0x14)

#: The Message Type whose Correlator must be zero, AssociationTeardown
#: (:rfc:`5810#section-7.5.3`).
FORCES_TEARDOWN = 0x02

#: The TLV Type of the LFBselect-TLV, which holds an LFB Class ID, an LFB Instance
#: ID and OPER-TLVs (:rfc:`5810#section-7.1.5`).
FORCES_LFBSELECT = 0x1000

#: The fields of the common header's Flags, by name, as their shift and width in
#: bits: ACK, Pri, Rsrvd., EM, AT, TP and Reserved (:rfc:`5810#section-6.1`).
FORCES_FLAGS = {
    'ack': (30, 2),
    'priority': (27, 3),
    'rsvd': (24, 3),
    'execution_mode': (22, 2),
    'atomic': (21, 1),
    'phase': (19, 2),
    'reserved': (0, 19),
}

#: The TLV Types ``dissect_forces`` of Wireshark's :file:`dissectors/packet-forces.c`
#: reads at a message's top level, REDIRECT-TLV, ASResult-TLV, ASTreason-TLV and
#: LFBselect-TLV; it flags another as unknown (``forces.tlv.type.unknown``).
_WIRESHARK_TLVS = (0x0001, 0x0010, 0x0011, FORCES_LFBSELECT)

#: The OPER-TLV Types ``operation_type_vals`` of Wireshark's
#: :file:`dissectors/packet-forces.c` names, Reserved to TRCOMP;
#: ``dissect_operation_tlv`` flags another as not supported
#: (``forces.lfbselect.tlv.type.operation.type.unsupported``).
_WIRESHARK_OPER_TLVS = range(0x0000, 0x000F)

#: Each site's verdicts, by engine (:ref:`mimic-mode-forces`). Wireshark's
#: ``dissect_forces`` (:file:`dissectors/packet-forces.c`) reads silently a
#: message breaking a rule, and flags a TLV or an OPER-TLV of a type it does not
#: name. DPKT and Scapy do not dissect ForCES.
_MIMIC_RULES = RuleSet(
    Rule('forces', 'wireshark', 'accept'),
    # A type RFC 5810 allows and Wireshark flags, warned of and built (#3359).
    Rule('tlv_type', 'wireshark', 'flag', when=lambda code: code not in _WIRESHARK_TLVS),
    Rule('oper_tlv_type', 'wireshark', 'flag', when=lambda oper: oper not in _WIRESHARK_OPER_TLVS),
)
