# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 33 User Error Spec
=========================================

.. module:: pcapkit.vendor.rsvp.user_error_spec_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 33 User Error Spec**,
which is automatically generating
:class:`pcapkit.const.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['UserErrorSpecSubCode']


class UserErrorSpecSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 33 User Error Spec"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-110.csv'


if __name__ == '__main__':
    UserErrorSpecSubCode()
