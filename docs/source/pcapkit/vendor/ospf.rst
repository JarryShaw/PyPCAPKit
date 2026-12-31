==========================================================================
:class:`~pcapkit.protocols.application.ospf.protocol.OSPF` Vendor Crawlers
==========================================================================

.. module:: pcapkit.vendor.ospf

.. list-table::

   * - :class:`OSPF_Authentication <pcapkit.vendor.ospf.authentication.Authentication>`
     - Authentication Codes [*]_
   * - :class:`OSPF_InstanceID <pcapkit.vendor.ospf.instance_id.InstanceID>`
     - OSPFv2 Instance IDs [*]_
   * - :class:`OSPF_Packet <pcapkit.vendor.ospf.packet.Packet>`
     - OSPF Packet Types [*]_
   * - :class:`OSPF_V3InstanceID <pcapkit.vendor.ospf.v3_instance_id.V3InstanceID>`
     - OSPFv3 Instance ID Address Family Values [*]_

Authentication Types
====================

.. module:: pcapkit.vendor.ospf.authentication

Generates :class:`pcapkit.const.ospf.authentication.Authentication`.

.. autoclass:: pcapkit.vendor.ospf.authentication.Authentication
   :members: FLAG, LINK
   :show-inheritance:

OSPFv2 Instance IDs
===================

.. module:: pcapkit.vendor.ospf.instance_id

Generates :class:`pcapkit.const.ospf.instance_id.InstanceID`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.ospf.instance_id.InstanceID
   :members: FLAG, LINK
   :show-inheritance:

OSPF Packet Types
=================

.. module:: pcapkit.vendor.ospf.packet

Generates :class:`pcapkit.const.ospf.packet.Packet`.

.. autoclass:: pcapkit.vendor.ospf.packet.Packet
   :members: FLAG, LINK
   :show-inheritance:

OSPFv3 Instance ID Address Family Values
========================================

.. module:: pcapkit.vendor.ospf.v3_instance_id

Generates :class:`pcapkit.const.ospf.v3_instance_id.V3InstanceID`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.ospf.v3_instance_id.V3InstanceID
   :members: FLAG, LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/ospf-authentication-codes/ospf-authentication-codes.xhtml#authentication-codes
.. [*] https://www.iana.org/assignments/ospfv2-parameters/ospfv2-parameters.xhtml#instance-ids
.. [*] https://www.iana.org/assignments/ospfv2-parameters/ospfv2-parameters.xhtml#ospfv2-parameters-3
.. [*] https://www.iana.org/assignments/ospfv3-parameters/ospfv3-parameters.xhtml#ospfv3-parameters-9
