========================================================================
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` Vendor Crawlers
========================================================================

.. module:: pcapkit.vendor.bgp

.. list-table::

   * - :class:`BGP_MessageType <pcapkit.vendor.bgp.message_type.MessageType>`
     - BGP Message Types [*]_
   * - :class:`BGP_PathAttribute <pcapkit.vendor.bgp.path_attribute.PathAttribute>`
     - BGP Path Attributes [*]_
   * - :class:`BGP_ErrorCode <pcapkit.vendor.bgp.error_code.ErrorCode>`
     - BGP Error (Notification) Codes [*]_
   * - :class:`BGP_MessageHeaderError <pcapkit.vendor.bgp.message_header_error.MessageHeaderError>`
     - BGP Message Header Error Subcodes [*]_
   * - :class:`BGP_OpenMessageError <pcapkit.vendor.bgp.open_message_error.OpenMessageError>`
     - BGP OPEN Message Error Subcodes [*]_
   * - :class:`BGP_UpdateMessageError <pcapkit.vendor.bgp.update_message_error.UpdateMessageError>`
     - BGP UPDATE Message Error Subcodes [*]_
   * - :class:`BGP_FSMError <pcapkit.vendor.bgp.fsm_error.FSMError>`
     - BGP Finite State Machine Error Subcodes [*]_
   * - :class:`BGP_Cease <pcapkit.vendor.bgp.cease.Cease>`
     - BGP Cease NOTIFICATION Message Subcodes [*]_
   * - :class:`BGP_RouteRefreshError <pcapkit.vendor.bgp.route_refresh_error.RouteRefreshError>`
     - BGP ROUTE-REFRESH Message Error Subcodes [*]_
   * - :class:`BGP_OptionalParameter <pcapkit.vendor.bgp.optional_parameter.OptionalParameter>`
     - BGP OPEN Optional Parameter Types [*]_
   * - :class:`BGP_Capability <pcapkit.vendor.bgp.capability.Capability>`
     - BGP Capability Codes [*]_
   * - :class:`BGP_RouteRefreshSubtype <pcapkit.vendor.bgp.route_refresh_subtype.RouteRefreshSubtype>`
     - BGP Route Refresh Subcodes [*]_
   * - :class:`BGP_AFI <pcapkit.vendor.bgp.afi.AFI>`
     - Address Family Numbers [*]_
   * - :class:`BGP_SAFI <pcapkit.vendor.bgp.safi.SAFI>`
     - Subsequent Address Family Identifiers (SAFI) [*]_
   * - :class:`BGP_Origin <pcapkit.vendor.bgp.origin.Origin>`
     - BGP ORIGIN Attribute Values (:rfc:`4271#section-4.3`)
   * - :class:`BGP_ASPathSegment <pcapkit.vendor.bgp.as_path_segment.ASPathSegment>`
     - BGP AS_PATH Segment Types (:rfc:`4271#section-4.3` and :rfc:`5065#section-3`)

.. versionadded:: 1.13.0

BGP Message Types
=================

.. module:: pcapkit.vendor.bgp.message_type

Generates :class:`pcapkit.const.bgp.message_type.MessageType`.

.. autoclass:: pcapkit.vendor.bgp.message_type.MessageType
   :members: FLAG, LINK
   :show-inheritance:

BGP Path Attributes
===================

.. module:: pcapkit.vendor.bgp.path_attribute

Generates :class:`pcapkit.const.bgp.path_attribute.PathAttribute`.

.. autoclass:: pcapkit.vendor.bgp.path_attribute.PathAttribute
   :members: FLAG, LINK
   :show-inheritance:

BGP Error (Notification) Codes
==============================

.. module:: pcapkit.vendor.bgp.error_code

Generates :class:`pcapkit.const.bgp.error_code.ErrorCode`.

.. autoclass:: pcapkit.vendor.bgp.error_code.ErrorCode
   :members: FLAG, LINK
   :show-inheritance:

BGP Message Header Error Subcodes
=================================

.. module:: pcapkit.vendor.bgp.message_header_error

Generates :class:`pcapkit.const.bgp.message_header_error.MessageHeaderError`.

.. autoclass:: pcapkit.vendor.bgp.message_header_error.MessageHeaderError
   :members: FLAG, LINK
   :show-inheritance:

BGP OPEN Message Error Subcodes
===============================

.. module:: pcapkit.vendor.bgp.open_message_error

Generates :class:`pcapkit.const.bgp.open_message_error.OpenMessageError`.

.. autoclass:: pcapkit.vendor.bgp.open_message_error.OpenMessageError
   :members: FLAG, LINK
   :show-inheritance:

BGP UPDATE Message Error Subcodes
=================================

.. module:: pcapkit.vendor.bgp.update_message_error

Generates :class:`pcapkit.const.bgp.update_message_error.UpdateMessageError`.

.. autoclass:: pcapkit.vendor.bgp.update_message_error.UpdateMessageError
   :members: FLAG, LINK
   :show-inheritance:

BGP Finite State Machine Error Subcodes
=======================================

.. module:: pcapkit.vendor.bgp.fsm_error

Generates :class:`pcapkit.const.bgp.fsm_error.FSMError`.

.. autoclass:: pcapkit.vendor.bgp.fsm_error.FSMError
   :members: FLAG, LINK
   :show-inheritance:

BGP Cease NOTIFICATION Message Subcodes
=======================================

.. module:: pcapkit.vendor.bgp.cease

Generates :class:`pcapkit.const.bgp.cease.Cease`.

.. autoclass:: pcapkit.vendor.bgp.cease.Cease
   :members: FLAG, LINK
   :show-inheritance:

BGP ROUTE-REFRESH Message Error Subcodes
========================================

.. module:: pcapkit.vendor.bgp.route_refresh_error

Generates :class:`pcapkit.const.bgp.route_refresh_error.RouteRefreshError`.

.. autoclass:: pcapkit.vendor.bgp.route_refresh_error.RouteRefreshError
   :members: FLAG, LINK
   :show-inheritance:

BGP OPEN Optional Parameter Types
=================================

.. module:: pcapkit.vendor.bgp.optional_parameter

Generates :class:`pcapkit.const.bgp.optional_parameter.OptionalParameter`.

.. autoclass:: pcapkit.vendor.bgp.optional_parameter.OptionalParameter
   :members: FLAG, LINK
   :show-inheritance:

BGP Capability Codes
====================

.. module:: pcapkit.vendor.bgp.capability

Generates :class:`pcapkit.const.bgp.capability.Capability`.

.. autoclass:: pcapkit.vendor.bgp.capability.Capability
   :members: FLAG, LINK
   :show-inheritance:

BGP Route Refresh Subcodes
==========================

.. module:: pcapkit.vendor.bgp.route_refresh_subtype

Generates :class:`pcapkit.const.bgp.route_refresh_subtype.RouteRefreshSubtype`.

.. autoclass:: pcapkit.vendor.bgp.route_refresh_subtype.RouteRefreshSubtype
   :members: FLAG, LINK
   :show-inheritance:

Address Family Numbers
======================

.. module:: pcapkit.vendor.bgp.afi

Generates :class:`pcapkit.const.bgp.afi.AFI`.

.. autoclass:: pcapkit.vendor.bgp.afi.AFI
   :members: FLAG, LINK
   :show-inheritance:

Subsequent Address Family Identifiers (SAFI)
============================================

.. module:: pcapkit.vendor.bgp.safi

Generates :class:`pcapkit.const.bgp.safi.SAFI`.

.. autoclass:: pcapkit.vendor.bgp.safi.SAFI
   :members: FLAG, LINK
   :show-inheritance:

BGP ORIGIN Attribute Values
===========================

.. module:: pcapkit.vendor.bgp.origin

Generates :class:`pcapkit.const.bgp.origin.Origin`.

.. autoclass:: pcapkit.vendor.bgp.origin.Origin
   :members: FLAG, request, count, process
   :show-inheritance:

.. autodata:: pcapkit.vendor.bgp.origin.DATA
   :no-value:

BGP AS_PATH Segment Types
=========================

.. module:: pcapkit.vendor.bgp.as_path_segment

Generates :class:`pcapkit.const.bgp.as_path_segment.ASPathSegment`.

.. autoclass:: pcapkit.vendor.bgp.as_path_segment.ASPathSegment
   :members: FLAG, request, count, process
   :show-inheritance:

.. autodata:: pcapkit.vendor.bgp.as_path_segment.DATA
   :no-value:

.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-1
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-2
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-3
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-5
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-6
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-7
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-finite-state-machine-error-subcodes
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-8
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#route-refresh-error-subcodes
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-11
.. [*] https://www.iana.org/assignments/capability-codes/capability-codes.xhtml#capability-codes-2
.. [*] https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#route-refresh-subcodes
.. [*] https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml#address-family-numbers-2
.. [*] https://www.iana.org/assignments/safi-namespace/safi-namespace.xhtml#safi-namespace-2
