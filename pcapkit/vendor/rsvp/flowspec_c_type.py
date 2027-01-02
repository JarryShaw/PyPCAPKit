# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 9 FLOWSPEC
==============================================

.. module:: pcapkit.vendor.rsvp.flowspec_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 9
FLOWSPEC**, which is automatically generating
:class:`pcapkit.const.rsvp.flowspec_c_type.FlowspecCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['FlowspecCType']


class FlowspecCType(SessionCType):
    """RSVP Class Types or C-Types - 9 FLOWSPEC"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-13.csv'


if __name__ == '__main__':
    FlowspecCType()
