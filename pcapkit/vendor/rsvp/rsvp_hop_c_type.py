# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 3 RSVP_HOP
==============================================

.. module:: pcapkit.vendor.rsvp.rsvp_hop_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 3
RSVP_HOP**, which is automatically generating
:class:`pcapkit.const.rsvp.rsvp_hop_c_type.RSVPHopCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['RSVPHopCType']


class RSVPHopCType(SessionCType):
    """RSVP Class Types or C-Types - 3 RSVP_HOP"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-7.csv'


if __name__ == '__main__':
    RSVPHopCType()
