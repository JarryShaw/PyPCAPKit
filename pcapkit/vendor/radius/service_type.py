# -*- coding: utf-8 -*-
"""Values for RADIUS Attribute 6, Service-Type
=================================================

.. module:: pcapkit.vendor.radius.service_type

This module contains the vendor crawler for **Values for RADIUS Attribute 6,
Service-Type**, which is automatically generating
:class:`pcapkit.const.radius.service_type.ServiceType`.

IANA keeps a value registry for each of several RADIUS attributes,
``radius-types-4`` to ``radius-types-26``, titled with the attribute it belongs to,
which the docstring of each crawler built from one repeats. Those crawlers inherit
this one, and with it the fallback resolving a value its registry does not list as
``Unassigned``.

"""
from __future__ import annotations

import keyword

from pcapkit.vendor.default import Vendor

__all__ = ['ServiceType']


class ServiceType(Vendor):
    """Values for RADIUS Attribute 6, Service-Type"""

    #: Value limit checker, of the four octets of an ``enum`` (:rfc:`8044#section-3.2`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 0xFFFFFFFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-4.csv'

    def process(self, data: list[str]) -> tuple[list[str], list[str]]:
        """Process CSV data.

        Args:
            data: CSV data.

        Returns:
            Enumeration fields and missing fields, the latter resolving each
            value the registry does not list as unassigned.

        """
        enum, miss = super().process(data)
        miss.append("return cls._unregistered_member(value, 'Unassigned')")
        return enum, miss

    def safe_name(self, name: str) -> str:
        """Convert enumeration name to :class:`enum.Enum` friendly.

        Args:
            name: original enumeration name

        Returns:
            Converted enumeration name, a reserved word, as the ``None`` of
            Framed-Routing, with a trailing underscore, as
            :class:`~pcapkit.vendor.reg.apptype.apptype.AppType` gives it.

        """
        temp = super().safe_name(name)
        return f'{temp}_' if keyword.iskeyword(temp) else temp


if __name__ == '__main__':
    ServiceType()
