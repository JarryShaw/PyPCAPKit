===========================
BGP-1 Constant Enumerations
===========================

.. module:: pcapkit.const.bgpv1

.. list-table::

   * - :class:`BGPv1_MessageType <pcapkit.const.bgpv1.message_type.MessageType>`
     - BGP-1 Message Types [*]_
   * - :class:`BGPv1_Opcode <pcapkit.const.bgpv1.opcode.Opcode>`
     - BGP-1 NOTIFICATION Opcodes [*]_
   * - :class:`BGPv1_UpdateError <pcapkit.const.bgpv1.update_error.UpdateError>`
     - BGP-1 Update Error Subcodes [*]_

.. versionadded:: 1.13.0

BGP-1 Message Types
===================

.. module:: pcapkit.const.bgpv1.message_type

Generated from :class:`pcapkit.vendor.bgpv1.message_type.MessageType`, from the
``DATA`` mapping of its module, as are the others of this page.

.. autoclass:: pcapkit.const.bgpv1.message_type.MessageType
   :members:
   :undoc-members:
   :show-inheritance:

BGP-1 NOTIFICATION Opcodes
==========================

.. module:: pcapkit.const.bgpv1.opcode

Generated from :class:`pcapkit.vendor.bgpv1.opcode.Opcode`.

.. autoclass:: pcapkit.const.bgpv1.opcode.Opcode
   :members:
   :undoc-members:
   :show-inheritance:

BGP-1 Update Error Subcodes
===========================

.. module:: pcapkit.const.bgpv1.update_error

Generated from :class:`pcapkit.vendor.bgpv1.update_error.UpdateError`.

.. autoclass:: pcapkit.const.bgpv1.update_error.UpdateError
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1105#section-3.5
