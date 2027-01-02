# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 34 Reroute
=================================

.. module:: pcapkit.vendor.rsvp.reroute_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 34 Reroute**, which
is automatically generating
:class:`pcapkit.const.rsvp.reroute_sub_code.RerouteSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['RerouteSubCode']


class RerouteSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 34 Reroute"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-111.csv'


if __name__ == '__main__':
    RerouteSubCode()
