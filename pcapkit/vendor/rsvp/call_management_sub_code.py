# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 32 Call Management
=========================================

.. module:: pcapkit.vendor.rsvp.call_management_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 32 Call Management**,
which is automatically generating
:class:`pcapkit.const.rsvp.call_management_sub_code.CallManagementSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['CallManagementSubCode']


class CallManagementSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 32 Call Management"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-109.csv'


if __name__ == '__main__':
    CallManagementSubCode()
