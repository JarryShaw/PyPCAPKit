# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 7 SCOPE
===========================================

.. module:: pcapkit.vendor.rsvp.scope_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 7
SCOPE**, which is automatically generating
:class:`pcapkit.const.rsvp.scope_c_type.ScopeCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['ScopeCType']


class ScopeCType(SessionCType):
    """RSVP Class Types or C-Types - 7 SCOPE"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-11.csv'


if __name__ == '__main__':
    ScopeCType()
