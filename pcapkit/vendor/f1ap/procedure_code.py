# -*- coding: utf-8 -*-
"""F1AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.f1ap.procedure_code

This module contains the vendor crawler for **F1AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.f1ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled F1AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """F1AP elementary procedure codes, 3GPP TS 38.473."""

    ASN1 = 'F1AP'


if __name__ == '__main__':
    ProcedureCode()
