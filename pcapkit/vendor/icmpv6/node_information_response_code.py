# -*- coding: utf-8 -*-
"""ICMPv6 Node Information Response Codes
============================================

.. module:: pcapkit.vendor.icmpv6.node_information_response_code

This module contains the vendor crawler for **ICMPv6 Node Information
Response Codes**, which is automatically generating
:class:`pcapkit.const.icmpv6.node_information_response_code.NodeInformationResponseCode`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.icmpv6.type import Type

__all__ = ['NodeInformationResponseCode']


class NodeInformationResponseCode(Type):
    """ICMPv6 Node Information Response Codes [:rfc:`4620`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 255'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-18.csv'


if __name__ == '__main__':
    NodeInformationResponseCode()
