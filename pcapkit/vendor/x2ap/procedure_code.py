# -*- coding: utf-8 -*-
"""X2AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.x2ap.procedure_code

This module contains the vendor crawler for **X2AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.x2ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled X2AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """X2AP elementary procedure codes, 3GPP TS 36.423."""

    ASN1 = 'X2AP'


if __name__ == '__main__':
    ProcedureCode()
