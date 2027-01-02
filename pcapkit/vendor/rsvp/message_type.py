# -*- coding: utf-8 -*-
"""RSVP Message Types
========================

.. module:: pcapkit.vendor.rsvp.message_type

This module contains the vendor crawler for **RSVP Message Types**, which is
automatically generating :class:`pcapkit.const.rsvp.message_type.MessageType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['MessageType']


class MessageType(Vendor):
    """RSVP Message Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-2.csv'


if __name__ == '__main__':
    MessageType()
