# -*- coding: utf-8 -*-
"""RUA Elementary Procedure Codes
====================================

.. module:: pcapkit.vendor.rua.procedure_code

This module contains the vendor crawler for **RUA Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.rua.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled RUA specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """RUA elementary procedure codes, 3GPP TS 25.468."""

    ASN1 = 'RUA'


if __name__ == '__main__':
    ProcedureCode()
