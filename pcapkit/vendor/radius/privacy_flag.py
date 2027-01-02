# -*- coding: utf-8 -*-
"""Privacy Flags (Attribute 129, Basic-Location-Policy-Rules)
================================================================

.. module:: pcapkit.vendor.radius.privacy_flag

This module contains the vendor crawler for **Privacy Flags (Attribute 129,
Basic-Location-Policy-Rules)**, which is automatically generating
:class:`pcapkit.const.radius.privacy_flag.PrivacyFlag`.

"""
from __future__ import annotations

from pcapkit.vendor.radius.service_type import ServiceType

__all__ = ['PrivacyFlag']


class PrivacyFlag(ServiceType):
    """Privacy Flags (Attribute 129, Basic-Location-Policy-Rules)"""

    #: Value limit checker, of a bit of the 16-bit Flags field (:rfc:`5580#section-4.4`).
    FLAG = 'isinstance(value, int) and 0 <= value <= 15'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/radius-types/radius-types-22.csv'


if __name__ == '__main__':
    PrivacyFlag()
