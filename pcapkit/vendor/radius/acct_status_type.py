# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 40, Acct-Status-Type
======================================================

.. module:: pcapkit.vendor.radius.acct_status_type

This module contains the vendor crawler for **Values for RADIUS Attribute 40,
Acct-Status-Type**, which is automatically generating
:class:`pcapkit.const.radius.acct_status_type.AcctStatusType`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['AcctStatusType']


class AcctStatusType(ServiceType):
    """Values for RADIUS Attribute 40, Acct-Status-Type"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-10.csv'


if __name__ == '__main__':
    AcctStatusType()
