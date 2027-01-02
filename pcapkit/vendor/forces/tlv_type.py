# -*- coding: utf-8 -*-
"""ForCES TLV Types
======================

.. module:: pcapkit.vendor.forces.tlv_type

This module contains the vendor crawler for **ForCES TLV Types**,
which is automatically generating
:class:`pcapkit.const.forces.tlv_type.TLVType`.

The registry is IANA's ``TLV Types`` table, which :rfc:`5810#appendix-A.4`
established for the TLV Type, two octets, of a TLV outside an OPER-TLV
(:rfc:`5810#section-6.2.2`).

"""
from __future__ import annotations

from pcapkit.vendor.forces.message_type import MessageType

__all__ = ['TLVType']


class TLVType(MessageType):
    """ForCES TLV Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x0000 <= value <= 0xFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/forces/tlv-types.csv'
    #: Hexadecimal digits a code is written with, the width of its field.
    DIGITS = 4
    #: Whether a code no row covers resolves to an ``Unassigned`` member, which it
    #: does not, as the registry's rows cover every code.
    GAPS = False


if __name__ == '__main__':
    TLVType()
