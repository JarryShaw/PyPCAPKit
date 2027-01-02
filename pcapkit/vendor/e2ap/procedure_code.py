# -*- coding: utf-8 -*-
"""E2AP Elementary Procedure Codes
=====================================

.. module:: pcapkit.vendor.e2ap.procedure_code

This module contains the vendor crawler for **E2AP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.e2ap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled E2AP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """E2AP elementary procedure codes, O-RAN.WG3.E2AP."""

    ASN1 = 'E2AP'


if __name__ == '__main__':
    ProcedureCode()
