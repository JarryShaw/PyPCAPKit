# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 14 POLICY_DATA
==================================================

.. module:: pcapkit.vendor.rsvp.policy_data_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 14
POLICY_DATA**, which is automatically generating
:class:`pcapkit.const.rsvp.policy_data_c_type.PolicyDataCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['PolicyDataCType']


class PolicyDataCType(SessionCType):
    """RSVP Class Types or C-Types - 14 POLICY_DATA"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-18.csv'


if __name__ == '__main__':
    PolicyDataCType()
