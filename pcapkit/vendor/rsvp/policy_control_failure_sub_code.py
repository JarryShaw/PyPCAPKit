# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 2 Policy Control Failure
===============================================

.. module:: pcapkit.vendor.rsvp.policy_control_failure_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 2 Policy Control
Failure**, which is automatically generating
:class:`pcapkit.const.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['PolicyControlFailureSubCode']


class PolicyControlFailureSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 2 Policy Control Failure"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-101.csv'


if __name__ == '__main__':
    PolicyControlFailureSubCode()
