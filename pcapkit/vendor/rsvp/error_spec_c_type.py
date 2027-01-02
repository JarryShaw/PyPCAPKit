# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 6 ERROR_SPEC
================================================

.. module:: pcapkit.vendor.rsvp.error_spec_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 6
ERROR_SPEC**, which is automatically generating
:class:`pcapkit.const.rsvp.error_spec_c_type.ErrorSpecCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['ErrorSpecCType']


class ErrorSpecCType(SessionCType):
    """RSVP Class Types or C-Types - 6 ERROR_SPEC"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-10.csv'


if __name__ == '__main__':
    ErrorSpecCType()
