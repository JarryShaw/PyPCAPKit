# -*- coding: utf-8 -*-
"""ICMPv6 Duplicate Address Confirmation Code Suffixes
=========================================================

.. module:: pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix

This module contains the vendor crawler for **ICMPv6 Duplicate Address
Confirmation Code Suffixes**, which is automatically generating
:class:`pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix.DuplicateAddressConfirmationCodeSuffix`.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.default import Vendor

__all__ = ['DuplicateAddressConfirmationCodeSuffix']


class DuplicateAddressConfirmationCodeSuffix(Vendor):
    """ICMPv6 Duplicate Address Confirmation Code Suffixes [:rfc:`8505`]"""

    #: Value limit checker. The suffix is the Code's four low bits
    #: (:rfc:`8505#section-4.2`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 15'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters-codes-type-158-code-suffix.csv'


if __name__ == '__main__':
    DuplicateAddressConfirmationCodeSuffix()
