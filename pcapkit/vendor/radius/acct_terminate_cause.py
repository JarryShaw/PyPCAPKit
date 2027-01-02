# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 49, Acct-Terminate-Cause
==========================================================

.. module:: pcapkit.vendor.radius.acct_terminate_cause

This module contains the vendor crawler for **Values for RADIUS Attribute 49,
Acct-Terminate-Cause**, which is automatically generating
:class:`pcapkit.const.radius.acct_terminate_cause.AcctTerminateCause`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['AcctTerminateCause']


class AcctTerminateCause(ServiceType):
    """Values for RADIUS Attribute 49, Acct-Terminate-Cause"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-12.csv'


if __name__ == '__main__':
    AcctTerminateCause()
