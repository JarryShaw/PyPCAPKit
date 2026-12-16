# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.bgp.protocol.BGP` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.bgp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` implementations.
Available enumerations include:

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

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.bgp.afi import AFI as BGP_AFI
    from pcapkit.const.bgp.as_path_segment import ASPathSegment as BGP_ASPathSegment
    from pcapkit.const.bgp.capability import Capability as BGP_Capability
    from pcapkit.const.bgp.cease import Cease as BGP_Cease
    from pcapkit.const.bgp.error_code import ErrorCode as BGP_ErrorCode
    from pcapkit.const.bgp.fsm_error import FSMError as BGP_FSMError
    from pcapkit.const.bgp.message_header_error import MessageHeaderError as BGP_MessageHeaderError
    from pcapkit.const.bgp.message_type import MessageType as BGP_MessageType
    from pcapkit.const.bgp.open_message_error import OpenMessageError as BGP_OpenMessageError
    from pcapkit.const.bgp.optional_parameter import OptionalParameter as BGP_OptionalParameter
    from pcapkit.const.bgp.origin import Origin as BGP_Origin
    from pcapkit.const.bgp.path_attribute import PathAttribute as BGP_PathAttribute
    from pcapkit.const.bgp.route_refresh_error import RouteRefreshError as BGP_RouteRefreshError
    from pcapkit.const.bgp.route_refresh_subtype import \
        RouteRefreshSubtype as BGP_RouteRefreshSubtype
    from pcapkit.const.bgp.safi import SAFI as BGP_SAFI
    from pcapkit.const.bgp.update_message_error import UpdateMessageError as BGP_UpdateMessageError

__all__ = ['BGP_MessageType', 'BGP_PathAttribute', 'BGP_ErrorCode', 'BGP_MessageHeaderError',
           'BGP_OpenMessageError', 'BGP_UpdateMessageError', 'BGP_FSMError', 'BGP_Cease',
           'BGP_RouteRefreshError', 'BGP_OptionalParameter', 'BGP_Capability', 'BGP_RouteRefreshSubtype',
           'BGP_AFI', 'BGP_SAFI', 'BGP_Origin', 'BGP_ASPathSegment']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'BGP_MessageType': ('message_type', 'MessageType'),
    'BGP_PathAttribute': ('path_attribute', 'PathAttribute'),
    'BGP_ErrorCode': ('error_code', 'ErrorCode'),
    'BGP_MessageHeaderError': ('message_header_error', 'MessageHeaderError'),
    'BGP_OpenMessageError': ('open_message_error', 'OpenMessageError'),
    'BGP_UpdateMessageError': ('update_message_error', 'UpdateMessageError'),
    'BGP_FSMError': ('fsm_error', 'FSMError'),
    'BGP_Cease': ('cease', 'Cease'),
    'BGP_RouteRefreshError': ('route_refresh_error', 'RouteRefreshError'),
    'BGP_OptionalParameter': ('optional_parameter', 'OptionalParameter'),
    'BGP_Capability': ('capability', 'Capability'),
    'BGP_RouteRefreshSubtype': ('route_refresh_subtype', 'RouteRefreshSubtype'),
    'BGP_AFI': ('afi', 'AFI'),
    'BGP_SAFI': ('safi', 'SAFI'),
    'BGP_Origin': ('origin', 'Origin'),
    'BGP_ASPathSegment': ('as_path_segment', 'ASPathSegment'),
})
