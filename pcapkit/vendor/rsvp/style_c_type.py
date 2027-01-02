# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 8 STYLE
===========================================

.. module:: pcapkit.vendor.rsvp.style_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 8
STYLE**, which is automatically generating
:class:`pcapkit.const.rsvp.style_c_type.StyleCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['StyleCType']


class StyleCType(SessionCType):
    """RSVP Class Types or C-Types - 8 STYLE"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-12.csv'


if __name__ == '__main__':
    StyleCType()
