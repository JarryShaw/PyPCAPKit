# -*- coding: utf-8 -*-
"""RADIUS Data Types
=======================

.. module:: pcapkit.vendor.radius.data_type

This module contains the vendor crawler for **RADIUS Data Types**,
which is automatically generating :class:`pcapkit.const.radius.data_type.DataType`.

A value is an artifact of the registry, with no meaning on the wire
(:rfc:`8044#section-4.1`); the name of each is the method name
:attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
reads an attribute of the type by, its hyphen an underscore.

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['DataType']


class DataType(Vendor):
    """RADIUS Data Types"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and value >= 0'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/data-type.csv'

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


if __name__ == '__main__':
    DataType()
