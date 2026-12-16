# -*- coding: utf-8 -*-
"""ICMPv6 Node Information Qtypes
====================================

.. module:: pcapkit.vendor.icmpv6.qtype

This module contains the vendor crawler for **ICMPv6 Node Information Qtypes**,
which is automatically generating :class:`pcapkit.const.icmpv6.qtype.Qtype`.

"""

from pcapkit.vendor.default import Vendor

__all__ = ['Qtype']


class Qtype(Vendor):
    """ICMPv6 Node Information Qtypes [:rfc:`4620`]"""

    #: Value limit checker. Qtype is a 16-bit field (:rfc:`4620#section-4`),
    #: though IANA lists values up to 255 only.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-10.csv'


if __name__ == '__main__':
    Qtype()
