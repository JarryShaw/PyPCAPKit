# -*- coding: utf-8 -*-
"""S1AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.s1ap.procedure_code

This module contains the vendor crawler for **S1AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.s1ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled S1AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """S1AP elementary procedure codes, 3GPP TS 36.413."""

    ASN1 = 'S1AP'


if __name__ == '__main__':
    ProcedureCode()
