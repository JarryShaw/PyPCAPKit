# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 15, Login-Service
===================================================

.. module:: pcapkit.vendor.radius.login_service

This module contains the vendor crawler for **Values for RADIUS Attribute 15,
Login-Service**, which is automatically generating
:class:`pcapkit.const.radius.login_service.LoginService`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['LoginService']


class LoginService(ServiceType):
    """Values for RADIUS Attribute 15, Login-Service"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-8.csv'


if __name__ == '__main__':
    LoginService()
