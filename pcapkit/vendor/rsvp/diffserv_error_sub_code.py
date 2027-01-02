# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 27 Diffserv Error
========================================

.. module:: pcapkit.vendor.rsvp.diffserv_error_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 27 Diffserv Error**,
which is automatically generating
:class:`pcapkit.const.rsvp.diffserv_error_sub_code.DiffservErrorSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['DiffservErrorSubCode']


class DiffservErrorSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 27 Diffserv Error"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-106.csv'


if __name__ == '__main__':
    DiffservErrorSubCode()
