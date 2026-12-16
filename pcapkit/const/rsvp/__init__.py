# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` Constant Enumerations
======================================================================================

.. module:: pcapkit.const.rsvp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` implementations.
Available enumerations include:

.. list-table::

   * - :class:`RSVP_MessageType <pcapkit.const.rsvp.message_type.MessageType>`
     - RSVP Message Types [*]_
   * - :class:`RSVP_ClassNum <pcapkit.const.rsvp.class_num.ClassNum>`
     - RSVP Class Names, Class Numbers, and Class Types [*]_
   * - :class:`RSVP_SessionCType <pcapkit.const.rsvp.session_c_type.SessionCType>`
     - RSVP Class Types or C-Types - 1 SESSION [*]_
   * - :class:`RSVP_RSVPHopCType <pcapkit.const.rsvp.rsvp_hop_c_type.RSVPHopCType>`
     - RSVP Class Types or C-Types - 3 RSVP_HOP [*]_
   * - :class:`RSVP_IntegrityCType <pcapkit.const.rsvp.integrity_c_type.IntegrityCType>`
     - RSVP Class Types or C-Types - 4 INTEGRITY [*]_
   * - :class:`RSVP_TimeValuesCType <pcapkit.const.rsvp.time_values_c_type.TimeValuesCType>`
     - RSVP Class Types or C-Types - 5 TIME_VALUES [*]_
   * - :class:`RSVP_ErrorSpecCType <pcapkit.const.rsvp.error_spec_c_type.ErrorSpecCType>`
     - RSVP Class Types or C-Types - 6 ERROR_SPEC [*]_
   * - :class:`RSVP_ScopeCType <pcapkit.const.rsvp.scope_c_type.ScopeCType>`
     - RSVP Class Types or C-Types - 7 SCOPE [*]_
   * - :class:`RSVP_StyleCType <pcapkit.const.rsvp.style_c_type.StyleCType>`
     - RSVP Class Types or C-Types - 8 STYLE [*]_
   * - :class:`RSVP_FlowspecCType <pcapkit.const.rsvp.flowspec_c_type.FlowspecCType>`
     - RSVP Class Types or C-Types - 9 FLOWSPEC [*]_
   * - :class:`RSVP_FilterSpecCType <pcapkit.const.rsvp.filter_spec_c_type.FilterSpecCType>`
     - RSVP Class Types or C-Types - 10 FILTER_SPEC [*]_
   * - :class:`RSVP_SenderTemplateCType <pcapkit.const.rsvp.sender_template_c_type.SenderTemplateCType>`
     - RSVP Class Types or C-Types - 11 SENDER_TEMPLATE [*]_
   * - :class:`RSVP_SenderTspecCType <pcapkit.const.rsvp.sender_tspec_c_type.SenderTspecCType>`
     - RSVP Class Types or C-Types - 12 SENDER_TSPEC [*]_
   * - :class:`RSVP_AdspecCType <pcapkit.const.rsvp.adspec_c_type.AdspecCType>`
     - RSVP Class Types or C-Types - 13 ADSPEC [*]_
   * - :class:`RSVP_PolicyDataCType <pcapkit.const.rsvp.policy_data_c_type.PolicyDataCType>`
     - RSVP Class Types or C-Types - 14 POLICY_DATA [*]_
   * - :class:`RSVP_ResvConfirmCType <pcapkit.const.rsvp.resv_confirm_c_type.ResvConfirmCType>`
     - RSVP Class Types or C-Types - 15 RESV_CONFIRM [*]_

.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-2
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-4
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-6
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-7
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-8
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-9
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-10
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-11
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-12
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-13
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-14
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-15
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-16
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-17
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-18
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-19

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.rsvp.adspec_c_type import AdspecCType as RSVP_AdspecCType
    from pcapkit.const.rsvp.class_num import ClassNum as RSVP_ClassNum
    from pcapkit.const.rsvp.error_spec_c_type import ErrorSpecCType as RSVP_ErrorSpecCType
    from pcapkit.const.rsvp.filter_spec_c_type import FilterSpecCType as RSVP_FilterSpecCType
    from pcapkit.const.rsvp.flowspec_c_type import FlowspecCType as RSVP_FlowspecCType
    from pcapkit.const.rsvp.integrity_c_type import IntegrityCType as RSVP_IntegrityCType
    from pcapkit.const.rsvp.message_type import MessageType as RSVP_MessageType
    from pcapkit.const.rsvp.policy_data_c_type import PolicyDataCType as RSVP_PolicyDataCType
    from pcapkit.const.rsvp.resv_confirm_c_type import ResvConfirmCType as RSVP_ResvConfirmCType
    from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType as RSVP_RSVPHopCType
    from pcapkit.const.rsvp.scope_c_type import ScopeCType as RSVP_ScopeCType
    from pcapkit.const.rsvp.sender_template_c_type import \
        SenderTemplateCType as RSVP_SenderTemplateCType
    from pcapkit.const.rsvp.sender_tspec_c_type import SenderTspecCType as RSVP_SenderTspecCType
    from pcapkit.const.rsvp.session_c_type import SessionCType as RSVP_SessionCType
    from pcapkit.const.rsvp.style_c_type import StyleCType as RSVP_StyleCType
    from pcapkit.const.rsvp.time_values_c_type import TimeValuesCType as RSVP_TimeValuesCType

__all__ = ['RSVP_MessageType', 'RSVP_ClassNum', 'RSVP_SessionCType', 'RSVP_RSVPHopCType',
           'RSVP_IntegrityCType', 'RSVP_TimeValuesCType', 'RSVP_ErrorSpecCType', 'RSVP_ScopeCType',
           'RSVP_StyleCType', 'RSVP_FlowspecCType', 'RSVP_FilterSpecCType', 'RSVP_SenderTemplateCType',
           'RSVP_SenderTspecCType', 'RSVP_AdspecCType', 'RSVP_PolicyDataCType', 'RSVP_ResvConfirmCType']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'RSVP_MessageType': ('message_type', 'MessageType'),
    'RSVP_ClassNum': ('class_num', 'ClassNum'),
    'RSVP_SessionCType': ('session_c_type', 'SessionCType'),
    'RSVP_RSVPHopCType': ('rsvp_hop_c_type', 'RSVPHopCType'),
    'RSVP_IntegrityCType': ('integrity_c_type', 'IntegrityCType'),
    'RSVP_TimeValuesCType': ('time_values_c_type', 'TimeValuesCType'),
    'RSVP_ErrorSpecCType': ('error_spec_c_type', 'ErrorSpecCType'),
    'RSVP_ScopeCType': ('scope_c_type', 'ScopeCType'),
    'RSVP_StyleCType': ('style_c_type', 'StyleCType'),
    'RSVP_FlowspecCType': ('flowspec_c_type', 'FlowspecCType'),
    'RSVP_FilterSpecCType': ('filter_spec_c_type', 'FilterSpecCType'),
    'RSVP_SenderTemplateCType': ('sender_template_c_type', 'SenderTemplateCType'),
    'RSVP_SenderTspecCType': ('sender_tspec_c_type', 'SenderTspecCType'),
    'RSVP_AdspecCType': ('adspec_c_type', 'AdspecCType'),
    'RSVP_PolicyDataCType': ('policy_data_c_type', 'PolicyDataCType'),
    'RSVP_ResvConfirmCType': ('resv_confirm_c_type', 'ResvConfirmCType'),
})
