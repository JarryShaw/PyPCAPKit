# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 45, Acct-Authentic
====================================================

.. module:: pcapkit.vendor.radius.acct_authentic

This module contains the vendor crawler for **Values for RADIUS Attribute 45,
Acct-Authentic**, which is automatically generating
:class:`pcapkit.const.radius.acct_authentic.AcctAuthentic`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['AcctAuthentic']


class AcctAuthentic(ServiceType):
    """Values for RADIUS Attribute 45, Acct-Authentic"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-11.csv'


if __name__ == '__main__':
    AcctAuthentic()
