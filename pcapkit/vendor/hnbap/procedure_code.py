# -*- coding: utf-8 -*-
"""HNBAP Elementary Procedure Codes
======================================

.. module:: pcapkit.vendor.hnbap.procedure_code

This module contains the vendor crawler for **HNBAP Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.hnbap.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled HNBAP specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """HNBAP elementary procedure codes, 3GPP TS 25.469."""

    ASN1 = 'HNBAP'


if __name__ == '__main__':
    ProcedureCode()
