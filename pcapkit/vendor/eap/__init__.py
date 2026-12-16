# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.link.eap.protocol.EAP` Vendor Crawlers
=======================================================================

.. module:: pcapkit.vendor.eap

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.link.eap.protocol.EAP` implementations. Available
enumerations include:

.. list-table::

   * - :class:`EAP_Code <pcapkit.vendor.eap.code.Code>`
     - EAP Packet Codes [*]_
   * - :class:`EAP_MethodType <pcapkit.vendor.eap.method_type.MethodType>`
     - EAP Method Types [*]_

.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-1
.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-4

"""

from pcapkit.vendor.eap.code import Code as EAP_Code
from pcapkit.vendor.eap.method_type import MethodType as EAP_MethodType

__all__ = ['EAP_Code', 'EAP_MethodType']
