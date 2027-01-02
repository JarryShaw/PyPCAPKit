# -*- coding: utf-8 -*-
"""RSVP Sub-Codes - 24 Routing Problem
=========================================

.. module:: pcapkit.vendor.rsvp.routing_problem_sub_code

This module contains the vendor crawler for **RSVP Sub-Codes - 24 Routing Problem**,
which is automatically generating
:class:`pcapkit.const.rsvp.routing_problem_sub_code.RoutingProblemSubCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode

__all__ = ['RoutingProblemSubCode']


class RoutingProblemSubCode(AdmissionControlFailureSubCode):
    """RSVP Sub-Codes - 24 Routing Problem"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-104.csv'


if __name__ == '__main__':
    RoutingProblemSubCode()
