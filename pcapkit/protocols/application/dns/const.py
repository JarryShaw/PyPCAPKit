# -*- coding: utf-8 -*-
"""constants for DNS protocol

.. versionadded:: 1.7.0

.. versionremoved:: 1.9.0

   ``pcapkit.protocols.application.dns.const.POINTER_LIMIT``, now
   :data:`pcapkit.corekit.const.domain_name.POINTER_LIMIT` (:issue:`2934`).

"""

__all__ = ['HEADER_LENGTH', 'NAME_LIMIT']

#: Length of the fixed header, before the sections (:rfc:`1035#section-4.1.1`).
HEADER_LENGTH = 12

#: Longest domain name, in octets, its label octets and label length octets
#: counted, the root's included (:rfc:`1035#section-2.3.4`, :rfc:`1035#section-3.1`).
NAME_LIMIT = 255
