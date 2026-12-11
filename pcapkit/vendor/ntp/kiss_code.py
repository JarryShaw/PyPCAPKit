# -*- coding: utf-8 -*-
"""NTP Kiss-o'-Death Codes
=============================

.. module:: pcapkit.vendor.ntp.kiss_code

This module contains the vendor crawler for **NTP Kiss-o'-Death Codes**,
which is automatically generating :class:`pcapkit.const.ntp.kiss_code.KissCode`.

A code is four octets of ASCII padded on the right with zeros
(:rfc:`9748#section-4.2`), as a reference identifier is, so the crawler reads its
registry as :class:`~pcapkit.vendor.ntp.reference_id.ReferenceID` reads that one.

"""

import sys

from pcapkit.vendor.ntp.reference_id import ReferenceID

__all__ = ['KissCode']


class KissCode(ReferenceID):
    """NTP Kiss-o'-Death Codes"""

    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/ntp-parameters/ntp-parameters-2.csv'


if __name__ == '__main__':
    sys.exit(KissCode())  # type: ignore[arg-type]
