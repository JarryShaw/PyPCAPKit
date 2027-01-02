# -*- coding: utf-8 -*-
"""ForCES OPER-TLV Types
===========================

.. module:: pcapkit.vendor.forces.oper_tlv_type

This module contains the vendor crawler for **ForCES OPER-TLV Types**,
which is automatically generating
:class:`pcapkit.const.forces.oper_tlv_type.OperTLVType`.

The registry is IANA's ``Operation Selection (OPER-TLV) Types`` table, which
:rfc:`5810#appendix-A.2` established for the TLV Type of an OPER-TLV inside an
LFBselect-TLV (:rfc:`5810#section-7.1.6`), a name scope of its own
(:rfc:`5810#section-6.2.2`).

"""
from __future__ import annotations

from pcapkit.vendor.forces.message_type import MessageType

__all__ = ['OperTLVType']


class OperTLVType(MessageType):
    """ForCES OPER-TLV Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/forces/oper-tlv-types.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 4
    #: Whether a code no row covers resolves to an ``Unassigned`` member, which it
    #: does not, as the registry's rows cover every code.
    GAPS = False


if __name__ == '__main__':
    OperTLVType()
