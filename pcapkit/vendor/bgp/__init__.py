# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.bgp.protocol.BGP` Vendor Crawlers
==============================================================================

.. module:: pcapkit.vendor.bgp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` implementations. Available
enumerations include:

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

.. versionadded:: 1.13.0

"""

from pcapkit.vendor.bgp.afi import AFI as BGP_AFI
from pcapkit.vendor.bgp.as_path_segment import ASPathSegment as BGP_ASPathSegment
from pcapkit.vendor.bgp.capability import Capability as BGP_Capability
from pcapkit.vendor.bgp.cease import Cease as BGP_Cease
from pcapkit.vendor.bgp.error_code import ErrorCode as BGP_ErrorCode
from pcapkit.vendor.bgp.fsm_error import FSMError as BGP_FSMError
from pcapkit.vendor.bgp.message_header_error import MessageHeaderError as BGP_MessageHeaderError
from pcapkit.vendor.bgp.message_type import MessageType as BGP_MessageType
from pcapkit.vendor.bgp.open_message_error import OpenMessageError as BGP_OpenMessageError
from pcapkit.vendor.bgp.optional_parameter import OptionalParameter as BGP_OptionalParameter
from pcapkit.vendor.bgp.origin import Origin as BGP_Origin
from pcapkit.vendor.bgp.path_attribute import PathAttribute as BGP_PathAttribute
from pcapkit.vendor.bgp.route_refresh_error import RouteRefreshError as BGP_RouteRefreshError
from pcapkit.vendor.bgp.route_refresh_subtype import RouteRefreshSubtype as BGP_RouteRefreshSubtype
from pcapkit.vendor.bgp.safi import SAFI as BGP_SAFI
from pcapkit.vendor.bgp.update_message_error import UpdateMessageError as BGP_UpdateMessageError

__all__ = ['BGP_MessageType', 'BGP_PathAttribute', 'BGP_ErrorCode', 'BGP_MessageHeaderError',
           'BGP_OpenMessageError', 'BGP_UpdateMessageError', 'BGP_FSMError', 'BGP_Cease',
           'BGP_RouteRefreshError', 'BGP_OptionalParameter', 'BGP_Capability', 'BGP_RouteRefreshSubtype',
           'BGP_AFI', 'BGP_SAFI', 'BGP_Origin', 'BGP_ASPathSegment']
