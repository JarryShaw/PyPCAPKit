# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 39 VCAT Call Management
==============================================

.. module:: pcapkit.vendor.rsvp.vcat_call_management_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 39 VCAT Call
Management**, which is automatically generating
:class:`pcapkit.const.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['VCATCallManagementSubCode']


class VCATCallManagementSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 39 VCAT Call Management"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/errorsubcode39.csv'


if __name__ == '__main__':
    VCATCallManagementSubCode()
