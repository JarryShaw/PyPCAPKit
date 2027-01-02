# -*- coding: utf-8 -*-
"""NBAP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.nbap.procedure_code

This module contains the vendor crawler for **NBAP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.nbap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled NBAP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """NBAP elementary procedure codes, 3GPP TS 25.433."""

    ASN1 = 'NBAP'


if __name__ == '__main__':
    ProcedureCode()
