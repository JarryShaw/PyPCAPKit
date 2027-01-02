# -*- coding: utf-8 -*-
"""ICMPv6 Node Information Query Codes
=========================================

.. module:: pcapkit.vendor.icmpv6.node_information_query_code

This module contains the vendor crawler for **ICMPv6 Node Information
Query Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.node_information_query_code.NodeInformationQueryCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['NodeInformationQueryCode']


class NodeInformationQueryCode(Type):
    """ICMPv6 Node Information Query Codes [:rfc:`4620`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-17.csv'


if __name__ == '__main__':
    NodeInformationQueryCode()
