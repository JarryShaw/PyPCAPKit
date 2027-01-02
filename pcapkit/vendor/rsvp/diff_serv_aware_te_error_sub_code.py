# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 28 Diff-Serv-aware TE Error
==================================================

.. module:: pcapkit.vendor.rsvp.diff_serv_aware_te_error_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 28 Diff-Serv-aware TE
Error**, which is automatically generating
:class:`pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['DiffServAwareTEErrorSubCode']


class DiffServAwareTEErrorSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 28 Diff-Serv-aware TE Error"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-107.csv'


if __name__ == '__main__':
    DiffServAwareTEErrorSubCode()
