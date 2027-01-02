# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 10 FILTER_SPEC
==================================================

.. module:: pcapkit.vendor.rsvp.filter_spec_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 10
FILTER_SPEC**, which is automatically generating
:class:`pcapkit.const.rsvp.filter_spec_c_type.FilterSpecCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['FilterSpecCType']


class FilterSpecCType(SessionCType):
    """RSVP Class Types or C-Types - 10 FILTER_SPEC"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-14.csv'


if __name__ == '__main__':
    FilterSpecCType()
