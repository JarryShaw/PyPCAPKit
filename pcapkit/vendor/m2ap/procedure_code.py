# -*- coding: utf-8 -*-
"""M2AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.m2ap.procedure_code

This module contains the vendor crawler for **M2AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.m2ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled M2AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """M2AP elementary procedure codes, 3GPP TS 36.443."""

    ASN1 = 'M2AP'


if __name__ == '__main__':
    ProcedureCode()
