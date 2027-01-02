# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 13 ADSPEC
=============================================

.. module:: pcapkit.vendor.rsvp.adspec_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 13
ADSPEC**, which is automatically generating
:class:`pcapkit.const.rsvp.adspec_c_type.AdspecCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['AdspecCType']


class AdspecCType(SessionCType):
    """RSVP Class Types or C-Types - 13 ADSPEC"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-17.csv'


if __name__ == '__main__':
    AdspecCType()
