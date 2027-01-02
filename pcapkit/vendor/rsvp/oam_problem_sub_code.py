# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 40 OAM Problem
=====================================

.. module:: pcapkit.vendor.rsvp.oam_problem_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 40 OAM Problem**,
which is automatically generating
:class:`pcapkit.const.rsvp.oam_problem_sub_code.OAMProblemSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['OAMProblemSubCode']


class OAMProblemSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 40 OAM Problem"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/error-code-40.csv'


if __name__ == '__main__':
    OAMProblemSubCode()
