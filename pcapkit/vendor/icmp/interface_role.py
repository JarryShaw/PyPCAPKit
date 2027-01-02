# -*- coding: utf-8 -*-
"""Interface Information Object Interface Roles
==================================================

.. module:: pcapkit.vendor.icmp.interface_role

This module contains the vendor crawler for **Interface Information Object Interface
Roles**, which is automatically generating
:class:`pcapkit.const.icmp.interface_role.InterfaceRole`.

A value is the two-bit Interface Role field at the top of the C-Type
(:rfc:`5837#section-4.1`).

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['InterfaceRole']


class InterfaceRole(Vendor):
    """Interface Information Object Interface Roles [:rfc:`5837`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 3'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-ext-class-2-if-roles.csv'


if __name__ == '__main__':
    InterfaceRole()
