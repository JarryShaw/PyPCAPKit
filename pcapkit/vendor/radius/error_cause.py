# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 101, Error-Cause Attribute
============================================================

.. module:: pcapkit.vendor.radius.error_cause

This module contains the vendor crawler for **Values for RADIUS Attribute 101,
Error-Cause Attribute**, which is automatically generating
:class:`pcapkit.const.radius.error_cause.ErrorCause`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['ErrorCause']


class ErrorCause(ServiceType):
    """Values for RADIUS Attribute 101, Error-Cause Attribute"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-18.csv'


if __name__ == '__main__':
    ErrorCause()
