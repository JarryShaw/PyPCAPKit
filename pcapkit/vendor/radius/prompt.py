# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 76, Prompt
============================================

.. module:: pcapkit.vendor.radius.prompt

This module contains the vendor crawler for **Values for RADIUS Attribute 76,
Prompt**, which is automatically generating
:class:`pcapkit.const.radius.prompt.Prompt`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['Prompt']


class Prompt(ServiceType):
    """Values for RADIUS Attribute 76, Prompt"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-17.csv'


if __name__ == '__main__':
    Prompt()
