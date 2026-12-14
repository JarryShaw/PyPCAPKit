# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool` Constant Enumerations
==============================================================================================

.. module:: pcapkit.const.rserpool

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool` implementations,
:class:`~pcapkit.protocols.application.asap.protocol.ASAP` and
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`. Available enumerations
include:

.. list-table::

   * - :class:`RSerPool_ASAPMessageType <pcapkit.const.rserpool.asap_message_type.ASAPMessageType>`
     - ASAP Message Types [*]_
   * - :class:`RSerPool_ENRPMessageType <pcapkit.const.rserpool.enrp_message_type.ENRPMessageType>`
     - ENRP Message Types [*]_
   * - :class:`RSerPool_UpdateAction <pcapkit.const.rserpool.update_action.UpdateAction>`
     - Update Action Types [*]_
   * - :class:`RSerPool_ParameterType <pcapkit.const.rserpool.parameter_type.ParameterType>`
     - RSerPool Parameter Types [*]_
   * - :class:`RSerPool_ErrorCause <pcapkit.const.rserpool.error_cause.ErrorCause>`
     - RSerPool Error Causes [*]_
   * - :class:`RSerPool_PolicyType <pcapkit.const.rserpool.policy_type.PolicyType>`
     - RSerPool Policy Types [*]_

.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-1
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-2
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-3
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-4
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-5
.. [*] https://www.iana.org/assignments/rserpool-parameters/rserpool-parameters.xhtml#rserpool-parameters-6

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.rserpool.asap_message_type import ASAPMessageType as RSerPool_ASAPMessageType
    from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType as RSerPool_ENRPMessageType
    from pcapkit.const.rserpool.error_cause import ErrorCause as RSerPool_ErrorCause
    from pcapkit.const.rserpool.parameter_type import ParameterType as RSerPool_ParameterType
    from pcapkit.const.rserpool.policy_type import PolicyType as RSerPool_PolicyType
    from pcapkit.const.rserpool.update_action import UpdateAction as RSerPool_UpdateAction

__all__ = ['RSerPool_ASAPMessageType', 'RSerPool_ENRPMessageType', 'RSerPool_UpdateAction',
           'RSerPool_ParameterType', 'RSerPool_ErrorCause', 'RSerPool_PolicyType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'RSerPool_ASAPMessageType': ('asap_message_type', 'ASAPMessageType'),
    'RSerPool_ENRPMessageType': ('enrp_message_type', 'ENRPMessageType'),
    'RSerPool_UpdateAction': ('update_action', 'UpdateAction'),
    'RSerPool_ParameterType': ('parameter_type', 'ParameterType'),
    'RSerPool_ErrorCause': ('error_cause', 'ErrorCause'),
    'RSerPool_PolicyType': ('policy_type', 'PolicyType'),
})
