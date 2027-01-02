# -*- coding: utf-8 -*-
"""NGAP Protocol IE Identifiers
==================================

.. module:: pcapkit.vendor.ngap.protocol_ie

This module contains the vendor crawler for **NGAP Protocol IE Identifiers**,
which is automatically generating
:class:`pcapkit.const.ngap.protocol_ie.ProtocolIE`.

See :mod:`pcapkit.vendor.ngap.procedure_code`'s module docstring for why this
crawler's source is |pycrate|_'s already-installed, compiled NGAP
specification rather than a network registry, and why an in-range value it has
not seen answers through
:meth:`~pcapkit.corekit.enum.EnumRegistry._unregistered_member`
rather than raising or minting a permanent, shared-value
member -- the same :issue:`880` ruling, applied to the sibling registry.
It reads the assignment as that module's crawler does, claiming the other type.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode

__all__ = ['ProtocolIE']


class ProtocolIE(ProcedureCode):
    """NGAP protocol IE identifiers, 3GPP TS 38.413."""

    #: Value limit checker, matching every member's own
    #: ``ProtocolIE_ID._const_val`` (``ASN1RangeInt(lb=0, ub=65535)``): a
    #: ``ProtocolIE-ID`` is encoded as one aligned-PER 16-bit field.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'

    #: The ``<ASN1>-CommonDataTypes`` type this crawler claims.
    TYPE = 'ProtocolIE-ID'


if __name__ == '__main__':
    ProtocolIE()
