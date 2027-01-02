# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute
===========================================================================

.. module:: pcapkit.vendor.radius.framed_management_protocol

This module contains the vendor crawler for **Values for RADIUS Attribute 133,
Framed-Management-Protocol Attribute**, which is automatically generating
:class:`pcapkit.const.radius.framed_management_protocol.FramedManagementProtocol`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['FramedManagementProtocol']


class FramedManagementProtocol(ServiceType):
    """Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-25.csv'


if __name__ == '__main__':
    FramedManagementProtocol()
