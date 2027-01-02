# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 4 INTEGRITY
===============================================

.. module:: pcapkit.vendor.rsvp.integrity_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 4
INTEGRITY**, which is automatically generating
:class:`pcapkit.const.rsvp.integrity_c_type.IntegrityCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['IntegrityCType']


class IntegrityCType(SessionCType):
    """RSVP Class Types or C-Types - 4 INTEGRITY"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-8.csv'


if __name__ == '__main__':
    IntegrityCType()
