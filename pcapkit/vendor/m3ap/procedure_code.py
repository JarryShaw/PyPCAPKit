# -*- coding: utf-8 -*-
"""M3AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.m3ap.procedure_code

This module contains the vendor crawler for **M3AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.m3ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled M3AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """M3AP elementary procedure codes, 3GPP TS 36.444."""

    ASN1 = 'M3AP'


if __name__ == '__main__':
    ProcedureCode()
