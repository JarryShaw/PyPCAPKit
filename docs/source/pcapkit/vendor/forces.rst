==============================================================================
:class:`~pcapkit.protocols.application.forces.protocol.ForCES` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.forces

.. list-table::

   * - :class:`ForCES_MessageType <pcapkit.vendor.forces.message_type.MessageType>`
     - ForCES Message Types [*]_
   * - :class:`ForCES_TLVType <pcapkit.vendor.forces.tlv_type.TLVType>`
     - ForCES TLV Types [*]_
   * - :class:`ForCES_OperTLVType <pcapkit.vendor.forces.oper_tlv_type.OperTLVType>`
     - ForCES OPER-TLV Types [*]_

.. versionadded:: 1.12.0

ForCES Message Type
===================

.. module:: pcapkit.vendor.forces.message_type

Generates :class:`pcapkit.const.forces.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.forces.message_type.MessageType
   :members: FLAG, LINK, DIGITS, GAPS, hexlify, process
   :show-inheritance:

ForCES TLV Type
===============

.. module:: pcapkit.vendor.forces.tlv_type

Generates :class:`pcapkit.const.forces.tlv_type.TLVType`.

.. autoclass:: pcapkit.vendor.forces.tlv_type.TLVType
   :members: FLAG, LINK, DIGITS, GAPS
   :show-inheritance:

ForCES OPER-TLV Type
====================

.. module:: pcapkit.vendor.forces.oper_tlv_type

Generates :class:`pcapkit.const.forces.oper_tlv_type.OperTLVType`.

.. autoclass:: pcapkit.vendor.forces.oper_tlv_type.OperTLVType
   :members: FLAG, LINK, DIGITS, GAPS
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/forces/forces.xhtml#message-types
.. [*] https://www.iana.org/assignments/forces/forces.xhtml#tlv-types
.. [*] https://www.iana.org/assignments/forces/forces.xhtml#oper-tlv-types
