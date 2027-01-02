# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 25 Notify Error
======================================

.. module:: pcapkit.vendor.rsvp.notify_error_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 25 Notify Error**,
which is automatically generating
:class:`pcapkit.const.rsvp.notify_error_sub_code.NotifyErrorSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['NotifyErrorSubCode']


class NotifyErrorSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 25 Notify Error"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-105.csv'


if __name__ == '__main__':
    NotifyErrorSubCode()
