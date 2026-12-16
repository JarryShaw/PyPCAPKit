==============================================================================
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` Constant Enumerations
==============================================================================

.. module:: pcapkit.const.bgp

.. list-table::

   * - :class:`BGP_MessageType <pcapkit.const.bgp.message_type.MessageType>`
     - BGP Message Types [*]_
   * - :class:`BGP_PathAttribute <pcapkit.const.bgp.path_attribute.PathAttribute>`
     - BGP Path Attributes [*]_
   * - :class:`BGP_ErrorCode <pcapkit.const.bgp.error_code.ErrorCode>`
     - BGP Error (Notification) Codes [*]_
   * - :class:`BGP_MessageHeaderError <pcapkit.const.bgp.message_header_error.MessageHeaderError>`
     - BGP Message Header Error Subcodes [*]_
   * - :class:`BGP_OpenMessageError <pcapkit.const.bgp.open_message_error.OpenMessageError>`
     - BGP OPEN Message Error Subcodes [*]_
   * - :class:`BGP_UpdateMessageError <pcapkit.const.bgp.update_message_error.UpdateMessageError>`
     - BGP UPDATE Message Error Subcodes [*]_
   * - :class:`BGP_FSMError <pcapkit.const.bgp.fsm_error.FSMError>`
     - BGP Finite State Machine Error Subcodes [*]_
   * - :class:`BGP_Cease <pcapkit.const.bgp.cease.Cease>`
     - BGP Cease NOTIFICATION Message Subcodes [*]_
   * - :class:`BGP_RouteRefreshError <pcapkit.const.bgp.route_refresh_error.RouteRefreshError>`
     - BGP ROUTE-REFRESH Message Error Subcodes [*]_
   * - :class:`BGP_OptionalParameter <pcapkit.const.bgp.optional_parameter.OptionalParameter>`
     - BGP OPEN Optional Parameter Types [*]_
   * - :class:`BGP_Capability <pcapkit.const.bgp.capability.Capability>`
     - BGP Capability Codes [*]_
   * - :class:`BGP_RouteRefreshSubtype <pcapkit.const.bgp.route_refresh_subtype.RouteRefreshSubtype>`
     - BGP Route Refresh Subcodes [*]_
   * - :class:`BGP_AFI <pcapkit.const.bgp.afi.AFI>`
     - Address Family Numbers [*]_
   * - :class:`BGP_SAFI <pcapkit.const.bgp.safi.SAFI>`
     - Subsequent Address Family Identifiers (SAFI) [*]_
   * - :class:`BGP_Origin <pcapkit.const.bgp.origin.Origin>`
     - BGP ORIGIN Attribute Values (:rfc:`4271#section-4.3`)
   * - :class:`BGP_ASPathSegment <pcapkit.const.bgp.as_path_segment.ASPathSegment>`
     - BGP AS_PATH Segment Types (:rfc:`4271#section-4.3` and :rfc:`5065#section-3`)

.. versionadded:: 1.13.0

BGP Message Types
=================

.. module:: pcapkit.const.bgp.message_type

Generated from :class:`pcapkit.vendor.bgp.message_type.MessageType`.

.. autoclass:: pcapkit.const.bgp.message_type.MessageType
   :members:
   :undoc-members:
   :show-inheritance:

BGP Path Attributes
===================

.. module:: pcapkit.const.bgp.path_attribute

Generated from :class:`pcapkit.vendor.bgp.path_attribute.PathAttribute`.

.. autoclass:: pcapkit.const.bgp.path_attribute.PathAttribute
   :members:
   :undoc-members:
   :show-inheritance:

BGP Error (Notification) Codes
==============================

.. module:: pcapkit.const.bgp.error_code

Generated from :class:`pcapkit.vendor.bgp.error_code.ErrorCode`.

.. autoclass:: pcapkit.const.bgp.error_code.ErrorCode
   :members:
   :undoc-members:
   :show-inheritance:

BGP Message Header Error Subcodes
=================================

.. module:: pcapkit.const.bgp.message_header_error

Generated from :class:`pcapkit.vendor.bgp.message_header_error.MessageHeaderError`.

.. autoclass:: pcapkit.const.bgp.message_header_error.MessageHeaderError
   :members:
   :undoc-members:
   :show-inheritance:

BGP OPEN Message Error Subcodes
===============================

.. module:: pcapkit.const.bgp.open_message_error

Generated from :class:`pcapkit.vendor.bgp.open_message_error.OpenMessageError`.

.. autoclass:: pcapkit.const.bgp.open_message_error.OpenMessageError
   :members:
   :undoc-members:
   :show-inheritance:

BGP UPDATE Message Error Subcodes
=================================

.. module:: pcapkit.const.bgp.update_message_error

Generated from :class:`pcapkit.vendor.bgp.update_message_error.UpdateMessageError`.

.. autoclass:: pcapkit.const.bgp.update_message_error.UpdateMessageError
   :members:
   :undoc-members:
   :show-inheritance:

BGP Finite State Machine Error Subcodes
=======================================

.. module:: pcapkit.const.bgp.fsm_error

Generated from :class:`pcapkit.vendor.bgp.fsm_error.FSMError`.

.. autoclass:: pcapkit.const.bgp.fsm_error.FSMError
   :members:
   :undoc-members:
   :show-inheritance:

BGP Cease NOTIFICATION Message Subcodes
=======================================

.. module:: pcapkit.const.bgp.cease

Generated from :class:`pcapkit.vendor.bgp.cease.Cease`.

.. autoclass:: pcapkit.const.bgp.cease.Cease
   :members:
   :undoc-members:
   :show-inheritance:

BGP ROUTE-REFRESH Message Error Subcodes
========================================

.. module:: pcapkit.const.bgp.route_refresh_error

Generated from :class:`pcapkit.vendor.bgp.route_refresh_error.RouteRefreshError`.

.. autoclass:: pcapkit.const.bgp.route_refresh_error.RouteRefreshError
   :members:
   :undoc-members:
   :show-inheritance:

BGP OPEN Optional Parameter Types
=================================

.. module:: pcapkit.const.bgp.optional_parameter

Generated from :class:`pcapkit.vendor.bgp.optional_parameter.OptionalParameter`.

.. autoclass:: pcapkit.const.bgp.optional_parameter.OptionalParameter
   :members:
   :undoc-members:
   :show-inheritance:

BGP Capability Codes
====================

.. module:: pcapkit.const.bgp.capability

Generated from :class:`pcapkit.vendor.bgp.capability.Capability`.

.. autoclass:: pcapkit.const.bgp.capability.Capability
   :members:
   :undoc-members:
   :show-inheritance:

BGP Route Refresh Subcodes
==========================

.. module:: pcapkit.const.bgp.route_refresh_subtype

Generated from :class:`pcapkit.vendor.bgp.route_refresh_subtype.RouteRefreshSubtype`.

.. autoclass:: pcapkit.const.bgp.route_refresh_subtype.RouteRefreshSubtype
   :members:
   :undoc-members:
   :show-inheritance:

Address Family Numbers
======================

.. module:: pcapkit.const.bgp.afi

Generated from :class:`pcapkit.vendor.bgp.afi.AFI`.

.. autoclass:: pcapkit.const.bgp.afi.AFI
   :members:
   :undoc-members:
   :show-inheritance:

Subsequent Address Family Identifiers (SAFI)
============================================

.. module:: pcapkit.const.bgp.safi

Generated from :class:`pcapkit.vendor.bgp.safi.SAFI`.

.. autoclass:: pcapkit.const.bgp.safi.SAFI
   :members:
   :undoc-members:
   :show-inheritance:

BGP ORIGIN Attribute Values
===========================

.. module:: pcapkit.const.bgp.origin

Generated from :class:`pcapkit.vendor.bgp.origin.Origin`.

.. autoclass:: pcapkit.const.bgp.origin.Origin
   :members:
   :undoc-members:
   :show-inheritance:

BGP AS_PATH Segment Types
=========================

.. module:: pcapkit.const.bgp.as_path_segment

Generated from :class:`pcapkit.vendor.bgp.as_path_segment.ASPathSegment`.

.. autoclass:: pcapkit.const.bgp.as_path_segment.ASPathSegment
   :members:
   :undoc-members:
   :show-inheritance:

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
