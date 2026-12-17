# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` Constant Enumerations
========================================================================================

.. module:: pcapkit.const.bgpv2

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` implementations, which
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3` reads too, but for its
OPEN Message Error Subcodes. Available enumerations include:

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

.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.1
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5
.. [*] https://datatracker.ietf.org/doc/html/rfc1163#section-4.5

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.bgpv2.error_code import ErrorCode as BGPv2_ErrorCode
    from pcapkit.const.bgpv2.message_type import MessageType as BGPv2_MessageType
    from pcapkit.const.bgpv2.open_message_error import OpenMessageError as BGPv2_OpenMessageError
    from pcapkit.const.bgpv2.path_attribute import PathAttribute as BGPv2_PathAttribute
    from pcapkit.const.bgpv2.update_message_error import \
        UpdateMessageError as BGPv2_UpdateMessageError

__all__ = ['BGPv2_MessageType', 'BGPv2_PathAttribute', 'BGPv2_ErrorCode', 'BGPv2_OpenMessageError',
           'BGPv2_UpdateMessageError']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'BGPv2_MessageType': ('message_type', 'MessageType'),
    'BGPv2_PathAttribute': ('path_attribute', 'PathAttribute'),
    'BGPv2_ErrorCode': ('error_code', 'ErrorCode'),
    'BGPv2_OpenMessageError': ('open_message_error', 'OpenMessageError'),
    'BGPv2_UpdateMessageError': ('update_message_error', 'UpdateMessageError'),
})
