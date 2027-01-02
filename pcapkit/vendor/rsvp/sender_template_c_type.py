# -*- coding: utf-8 -*-
"""RSVP Class Types or C-Types - 11 SENDER_TEMPLATE
======================================================

.. module:: pcapkit.vendor.rsvp.sender_template_c_type

This module contains the vendor crawler for **RSVP Class Types or C-Types - 11
SENDER_TEMPLATE**, which is automatically generating
:class:`pcapkit.const.rsvp.sender_template_c_type.SenderTemplateCType`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.rsvp.session_c_type import SessionCType

__all__ = ['SenderTemplateCType']


class SenderTemplateCType(SessionCType):
    """RSVP Class Types or C-Types - 11 SENDER_TEMPLATE"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-15.csv'


if __name__ == '__main__':
    SenderTemplateCType()
