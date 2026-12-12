# -*- coding: utf-8 -*-
"""TLS Supplemental Data Formats
===================================

.. module:: pcapkit.vendor.tls.supplemental_data_type

This module contains the vendor crawler for **TLS Supplemental Data Formats**,
which is automatically generating
:class:`pcapkit.const.tls.supplemental_data_type.SupplementalDataType`.

The registry is IANA's ``TLS Supplemental Data Formats (SupplementalDataType)``
table, a five-column CSV -- ``Value, Description, DTLS-OK, Reference, Comment``.
Its rows are the ``supp_data_type`` a ``SupplementalDataEntry`` carries
(:rfc:`4680#section-2`); see :mod:`pcapkit.vendor.tls.ec_point_format` for how a
row becomes a member.

"""

import sys

from pcapkit.vendor.tls.ec_point_format import ECPointFormat

__all__ = ['SupplementalDataType']


class SupplementalDataType(ECPointFormat):
    """TLS Supplemental Data Formats"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0 <= value <= 65535'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/tls-parameters/tls-parameters-12.csv'


if __name__ == '__main__':
    sys.exit(SupplementalDataType())  # type: ignore[arg-type]
