# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 64 CHALLENGE
================================================

.. module:: pcapkit.vendor.rsvp.challenge_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 64
CHALLENGE**, which is automatically generating
:class:`pcapkit.const.rsvp.challenge_c_type.ChallengeCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['ChallengeCType']


class ChallengeCType(SessionCType):
    """RSVP Class Types or C-Types - 64 CHALLENGE"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-47.csv'


if __name__ == '__main__':
    ChallengeCType()
