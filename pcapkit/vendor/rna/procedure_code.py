# -*- coding: utf-8 -*-
"""RNA Elementary Procedure Codes
====================================

.. module:: pcapkit.vendor.rna.procedure_code

This module contains the vendor crawler for **RNA Elementary Procedure Codes**,
which is automatically generating
:class:`pcapkit.const.rna.procedure_code.ProcedureCode`. It reads the assignment from
|pycrate|_'s compiled RNA specification, as
:mod:`pcapkit.vendor.ngap.procedure_code` reads NGAP's.

"""
from __future__ import annotations

from pcapkit.vendor.ngap.procedure_code import ProcedureCode as NGAP_ProcedureCode

__all__ = ['ProcedureCode']


class ProcedureCode(NGAP_ProcedureCode):
    """RNA elementary procedure codes, 3GPP TS 25.471."""

    ASN1 = 'RNA'


if __name__ == '__main__':
    ProcedureCode()
