# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 12 SENDER_TSPEC
===================================================

.. module:: pcapkit.vendor.rsvp.sender_tspec_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 12
SENDER_TSPEC**, which is automatically generating
:class:`pcapkit.const.rsvp.sender_tspec_c_type.SenderTspecCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['SenderTspecCType']


class SenderTspecCType(SessionCType):
    """RSVP Class Types or C-Types - 12 SENDER_TSPEC"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-16.csv'


if __name__ == '__main__':
    SenderTspecCType()
