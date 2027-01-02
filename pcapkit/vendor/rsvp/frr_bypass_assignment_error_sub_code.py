# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 44 FRR Bypass Assignment Error
=====================================================

.. module:: pcapkit.vendor.rsvp.frr_bypass_assignment_error_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 44 FRR Bypass
Assignment Error**, which is automatically generating
:class:`pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['FRRBypassAssignmentErrorSubCode']


class FRRBypassAssignmentErrorSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 44 FRR Bypass Assignment Error"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/error-code-44.csv'


if __name__ == '__main__':
    FRRBypassAssignmentErrorSubCode()
