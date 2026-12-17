==================================================================================
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` Constant Enumerations
==================================================================================

.. module:: pcapkit.const.bgpv2

.. list-table::

   * - :class:`BGPv2_MessageType <pcapkit.const.bgpv2.message_type.MessageType>`
     - BGP-2 Message Types [*]_
   * - :class:`BGPv2_PathAttribute <pcapkit.const.bgpv2.path_attribute.PathAttribute>`
     - BGP-2 Path Attributes [*]_
   * - :class:`BGPv2_ErrorCode <pcapkit.const.bgpv2.error_code.ErrorCode>`
     - BGP-2 Error Codes [*]_
   * - :class:`BGPv2_OpenMessageError <pcapkit.const.bgpv2.open_message_error.OpenMessageError>`
     - BGP-2 OPEN Message Error Subcodes [*]_
   * - :class:`BGPv2_UpdateMessageError <pcapkit.const.bgpv2.update_message_error.UpdateMessageError>`
     - BGP-2 UPDATE Message Error Subcodes [*]_

:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` reads them too, but for
its OPEN Message Error Subcodes, :mod:`pcapkit.const.bgpv3`.

.. versionadded:: 1.13.0

BGP-2 Message Types
===================

.. module:: pcapkit.const.bgpv2.message_type

Generated from :class:`pcapkit.vendor.bgpv2.message_type.MessageType`, from the
``DATA`` mapping of its module, as are the others of this page.

.. autoclass:: pcapkit.const.bgpv2.message_type.MessageType
   :members:
   :undoc-members:
   :show-inheritance:

BGP-2 Path Attributes
=====================

.. module:: pcapkit.const.bgpv2.path_attribute

Generated from :class:`pcapkit.vendor.bgpv2.path_attribute.PathAttribute`.

.. autoclass:: pcapkit.const.bgpv2.path_attribute.PathAttribute
   :members:
   :undoc-members:
   :show-inheritance:

BGP-2 Error Codes
=================

.. module:: pcapkit.const.bgpv2.error_code

Generated from :class:`pcapkit.vendor.bgpv2.error_code.ErrorCode`.

.. autoclass:: pcapkit.const.bgpv2.error_code.ErrorCode
   :members:
   :undoc-members:
   :show-inheritance:

BGP-2 OPEN Message Error Subcodes
=================================

.. module:: pcapkit.const.bgpv2.open_message_error

Generated from :class:`pcapkit.vendor.bgpv2.open_message_error.OpenMessageError`.

.. autoclass:: pcapkit.const.bgpv2.open_message_error.OpenMessageError
   :members:
   :undoc-members:
   :show-inheritance:

BGP-2 UPDATE Message Error Subcodes
===================================

.. module:: pcapkit.const.bgpv2.update_message_error

Generated from :class:`pcapkit.vendor.bgpv2.update_message_error.UpdateMessageError`.

.. autoclass:: pcapkit.const.bgpv2.update_message_error.UpdateMessageError
   :members:
   :undoc-members:
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
