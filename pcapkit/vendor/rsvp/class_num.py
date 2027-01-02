# -*- coding: utf-8 -*-
"""RSVP Class Names, Class Numbers, and Class Types
======================================================

.. module:: pcapkit.vendor.rsvp.class_num

This module contains the vendor crawler for **RSVP Class Names, Class Numbers, and
Class Types**, which is automatically generating
:class:`pcapkit.const.rsvp.class_num.ClassNum`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ClassNum']


class ClassNum(Vendor):
    """RSVP Class Names, Class Numbers, and Class Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-4.csv'


if __name__ == '__main__':
    ClassNum()
