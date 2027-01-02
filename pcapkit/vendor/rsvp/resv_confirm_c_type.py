# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 15 RESV_CONFIRM
===================================================

.. module:: pcapkit.vendor.rsvp.resv_confirm_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 15
RESV_CONFIRM**, which is automatically generating
:class:`pcapkit.const.rsvp.resv_confirm_c_type.ResvConfirmCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['ResvConfirmCType']


class ResvConfirmCType(SessionCType):
    """RSVP Class Types or C-Types - 15 RESV_CONFIRM"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-19.csv'


if __name__ == '__main__':
    ResvConfirmCType()
