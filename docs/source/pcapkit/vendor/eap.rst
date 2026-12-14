===============================================================================
:class:`~pcapkit.protocols.link.eap.protocol.EAP` Vendor Crawlers
===============================================================================

.. module:: pcapkit.vendor.eap

.. list-table::

   * - :class:`EAP_Code <pcapkit.vendor.eap.code.Code>`
     - EAP Packet Codes [*]_
   * - :class:`EAP_MethodType <pcapkit.vendor.eap.method_type.MethodType>`
     - EAP Method Types [*]_

.. versionadded:: 1.12.0

EAP Packet Codes
================

.. module:: pcapkit.vendor.eap.code

Generates :class:`pcapkit.const.eap.code.Code`.

.. autoclass:: pcapkit.vendor.eap.code.Code
   :members: FLAG, LINK
   :show-inheritance:

EAP Method Types
================

.. module:: pcapkit.vendor.eap.method_type

Generates :class:`pcapkit.const.eap.method_type.MethodType`.

.. autoclass:: pcapkit.vendor.eap.method_type.MethodType
   :members: FLAG, LINK, rename
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-1
.. [*] https://www.iana.org/assignments/eap-numbers/eap-numbers.xhtml#eap-numbers-4
