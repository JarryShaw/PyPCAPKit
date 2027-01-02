# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 21 Traffic Control Error
===============================================

.. module:: pcapkit.vendor.rsvp.traffic_control_error_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 21 Traffic Control
Error**, which is automatically generating
:class:`pcapkit.const.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['TrafficControlErrorSubCode']


class TrafficControlErrorSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 21 Traffic Control Error"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-103.csv'


if __name__ == '__main__':
    TrafficControlErrorSubCode()
