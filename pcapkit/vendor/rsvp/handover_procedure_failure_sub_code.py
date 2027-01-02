# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 35 Handover Procedure Failure
====================================================

.. module:: pcapkit.vendor.rsvp.handover_procedure_failure_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 35 Handover Procedure
Failure**, which is automatically generating
:class:`pcapkit.const.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['HandoverProcedureFailureSubCode']


class HandoverProcedureFailureSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 35 Handover Procedure Failure"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-112.csv'


if __name__ == '__main__':
    HandoverProcedureFailureSubCode()
