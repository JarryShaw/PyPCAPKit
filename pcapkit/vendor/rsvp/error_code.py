# -*- coding: utf-8 -*-
"""RSVP Error Codes and Globally-Defined Error Value Sub-Codes
=================================================================

.. module:: pcapkit.vendor.rsvp.error_code

This module contains the vendor crawler for **RSVP Error Codes and Globally-Defined
Error Value Sub-Codes**, which is automatically generating
:class:`pcapkit.const.rsvp.error_code.ErrorCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['ErrorCode']


class ErrorCode(Vendor):
    """RSVP Error Codes and Globally-Defined Error Value Sub-Codes"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters-99.csv'


if __name__ == '__main__':
    ErrorCode()
