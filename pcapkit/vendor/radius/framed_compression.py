# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 13, Framed-Compression
========================================================

.. module:: pcapkit.vendor.radius.framed_compression

This module contains the vendor crawler for **Values for RADIUS Attribute 13,
Framed-Compression**, which is automatically generating
:class:`pcapkit.const.radius.framed_compression.FramedCompression`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['FramedCompression']


class FramedCompression(ServiceType):
    """Values for RADIUS Attribute 13, Framed-Compression"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-7.csv'


if __name__ == '__main__':
    FramedCompression()
