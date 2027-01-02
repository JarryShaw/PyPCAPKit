# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 29, Termination-Action
========================================================

.. module:: pcapkit.vendor.radius.termination_action

This module contains the vendor crawler for **Values for RADIUS Attribute 29,
Termination-Action**, which is automatically generating
:class:`pcapkit.const.radius.termination_action.TerminationAction`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['TerminationAction']


class TerminationAction(ServiceType):
    """Values for RADIUS Attribute 29, Termination-Action"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-9.csv'


if __name__ == '__main__':
    TerminationAction()
