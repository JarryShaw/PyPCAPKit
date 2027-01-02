# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 7, Framed-Protocol
====================================================

.. module:: pcapkit.vendor.radius.framed_protocol

This module contains the vendor crawler for **Values for RADIUS Attribute 7,
Framed-Protocol**, which is automatically generating
:class:`pcapkit.const.radius.framed_protocol.FramedProtocol`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['FramedProtocol']


class FramedProtocol(ServiceType):
    """Values for RADIUS Attribute 7, Framed-Protocol"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-5.csv'


if __name__ == '__main__':
    FramedProtocol()
