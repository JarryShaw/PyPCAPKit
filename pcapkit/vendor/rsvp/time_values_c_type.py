# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 5 TIME_VALUES
=================================================

.. module:: pcapkit.vendor.rsvp.time_values_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 5
TIME_VALUES**, which is automatically generating
:class:`pcapkit.const.rsvp.time_values_c_type.TimeValuesCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['TimeValuesCType']


class TimeValuesCType(SessionCType):
    """RSVP Class Types or C-Types - 5 TIME_VALUES"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-9.csv'


if __name__ == '__main__':
    TimeValuesCType()
