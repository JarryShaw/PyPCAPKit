# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 37 RSVP over MPLS Problem
================================================

.. module:: pcapkit.vendor.rsvp.rsvp_over_mpls_problem_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 37 RSVP over MPLS
Problem**, which is automatically generating
:class:`pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['RSVPOverMPLSProblemSubCode']


class RSVPOverMPLSProblemSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 37 RSVP over MPLS Problem"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-114.csv'


if __name__ == '__main__':
    RSVPOverMPLSProblemSubCode()
