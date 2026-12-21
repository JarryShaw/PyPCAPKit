# -*- coding: utf-8 -*-
# pylint: disable=unused-import
"""RSVP Constant Enumerations
================================

.. module:: pcapkit.const.rsvp

This module contains all constant enumerations of the Resource ReSerVation
Protocol (RSVP) of :rfc:`2205`. Available enumerations include:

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
   * - :class:`RSVP_ChallengeCType <pcapkit.const.rsvp.challenge_c_type.ChallengeCType>`
     - RSVP Class Types or C-Types - 64 CHALLENGE [*]_
   * - :class:`RSVP_ErrorCode <pcapkit.const.rsvp.error_code.ErrorCode>`
     - RSVP Error Codes and Globally-Defined Error Value Sub-Codes [*]_
   * - :class:`RSVP_AdmissionControlFailureSubCode <pcapkit.const.rsvp.admission_control_failure_sub_code.AdmissionControlFailureSubCode>`
     - RSVP Sub-Codes - 1 Admission Control Failure [*]_
   * - :class:`RSVP_PolicyControlFailureSubCode <pcapkit.const.rsvp.policy_control_failure_sub_code.PolicyControlFailureSubCode>`
     - RSVP Sub-Codes - 2 Policy Control Failure [*]_
   * - :class:`RSVP_TrafficControlErrorSubCode <pcapkit.const.rsvp.traffic_control_error_sub_code.TrafficControlErrorSubCode>`
     - RSVP Sub-Codes - 21 Traffic Control Error [*]_
   * - :class:`RSVP_RoutingProblemSubCode <pcapkit.const.rsvp.routing_problem_sub_code.RoutingProblemSubCode>`
     - RSVP Sub-Codes - 24 Routing Problem [*]_
   * - :class:`RSVP_NotifyErrorSubCode <pcapkit.const.rsvp.notify_error_sub_code.NotifyErrorSubCode>`
     - RSVP Sub-Codes - 25 Notify Error [*]_
   * - :class:`RSVP_DiffservErrorSubCode <pcapkit.const.rsvp.diffserv_error_sub_code.DiffservErrorSubCode>`
     - RSVP Sub-Codes - 27 Diffserv Error [*]_
   * - :class:`RSVP_DiffServAwareTEErrorSubCode <pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code.DiffServAwareTEErrorSubCode>`
     - RSVP Sub-Codes - 28 Diff-Serv-aware TE Error [*]_
   * - :class:`RSVP_AlarmsSubCode <pcapkit.const.rsvp.alarms_sub_code.AlarmsSubCode>`
     - RSVP Sub-Codes - 31 Alarms [*]_
   * - :class:`RSVP_CallManagementSubCode <pcapkit.const.rsvp.call_management_sub_code.CallManagementSubCode>`
     - RSVP Sub-Codes - 32 Call Management [*]_
   * - :class:`RSVP_UserErrorSpecSubCode <pcapkit.const.rsvp.user_error_spec_sub_code.UserErrorSpecSubCode>`
     - RSVP Sub-Codes - 33 User Error Spec [*]_
   * - :class:`RSVP_RerouteSubCode <pcapkit.const.rsvp.reroute_sub_code.RerouteSubCode>`
     - RSVP Sub-Codes - 34 Reroute [*]_
   * - :class:`RSVP_HandoverProcedureFailureSubCode <pcapkit.const.rsvp.handover_procedure_failure_sub_code.HandoverProcedureFailureSubCode>`
     - RSVP Sub-Codes - 35 Handover Procedure Failure [*]_
   * - :class:`RSVP_RSVPOverMPLSProblemSubCode <pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code.RSVPOverMPLSProblemSubCode>`
     - RSVP Sub-Codes - 37 RSVP over MPLS Problem [*]_
   * - :class:`RSVP_LSPHierarchyIssueSubCode <pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code.LSPHierarchyIssueSubCode>`
     - RSVP Sub-Codes - 38 LSP Hierarchy Issue [*]_
   * - :class:`RSVP_VCATCallManagementSubCode <pcapkit.const.rsvp.vcat_call_management_sub_code.VCATCallManagementSubCode>`
     - RSVP Sub-Codes - 39 VCAT Call Management [*]_
   * - :class:`RSVP_OAMProblemSubCode <pcapkit.const.rsvp.oam_problem_sub_code.OAMProblemSubCode>`
     - RSVP Sub-Codes - 40 OAM Problem [*]_
   * - :class:`RSVP_FRRBypassAssignmentErrorSubCode <pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code.FRRBypassAssignmentErrorSubCode>`
     - RSVP Sub-Codes - 44 FRR Bypass Assignment Error [*]_
   * - :class:`RSVP_IntServService <pcapkit.const.rsvp.intserv_service.IntServService>`
     - Integrated Services Service Names [*]_
   * - :class:`RSVP_IntServParameter <pcapkit.const.rsvp.intserv_parameter.IntServParameter>`
     - Integrated Services Parameter Names [*]_
   * - :class:`RSVP_PType <pcapkit.const.rsvp.p_type.PType>`
     - RSVP Policy Elements (P-Types) [*]_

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
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-47
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-99
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-100
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-101
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-103
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-104
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-105
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-106
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-107
.. [*] https://www.iana.org/assignments/ianaitualarmtc-mib/ianaitualarmtc-mib
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-109
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-110
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-111
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-112
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-114
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#rsvp-parameters-115
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#errorsubcode39
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#error-code-40
.. [*] https://www.iana.org/assignments/rsvp-parameters/rsvp-parameters.xhtml#error-code-44
.. [*] https://www.iana.org/assignments/integ-serv/integ-serv.xhtml#integ-serv-2
.. [*] https://www.iana.org/assignments/integ-serv/integ-serv.xhtml#integ-serv-4
.. [*] https://www.iana.org/assignments/cops-parameters/cops-parameters.xhtml#cops-parameters-19

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.rsvp.admission_control_failure_sub_code import \
        AdmissionControlFailureSubCode as RSVP_AdmissionControlFailureSubCode
    from pcapkit.const.rsvp.adspec_c_type import AdspecCType as RSVP_AdspecCType
    from pcapkit.const.rsvp.alarms_sub_code import AlarmsSubCode as RSVP_AlarmsSubCode
    from pcapkit.const.rsvp.call_management_sub_code import \
        CallManagementSubCode as RSVP_CallManagementSubCode
    from pcapkit.const.rsvp.challenge_c_type import ChallengeCType as RSVP_ChallengeCType
    from pcapkit.const.rsvp.class_num import ClassNum as RSVP_ClassNum
    from pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code import \
        DiffServAwareTEErrorSubCode as RSVP_DiffServAwareTEErrorSubCode
    from pcapkit.const.rsvp.diffserv_error_sub_code import \
        DiffservErrorSubCode as RSVP_DiffservErrorSubCode
    from pcapkit.const.rsvp.error_code import ErrorCode as RSVP_ErrorCode
    from pcapkit.const.rsvp.error_spec_c_type import ErrorSpecCType as RSVP_ErrorSpecCType
    from pcapkit.const.rsvp.filter_spec_c_type import FilterSpecCType as RSVP_FilterSpecCType
    from pcapkit.const.rsvp.flowspec_c_type import FlowspecCType as RSVP_FlowspecCType
    from pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code import \
        FRRBypassAssignmentErrorSubCode as RSVP_FRRBypassAssignmentErrorSubCode
    from pcapkit.const.rsvp.handover_procedure_failure_sub_code import \
        HandoverProcedureFailureSubCode as RSVP_HandoverProcedureFailureSubCode
    from pcapkit.const.rsvp.integrity_c_type import IntegrityCType as RSVP_IntegrityCType
    from pcapkit.const.rsvp.intserv_parameter import IntServParameter as RSVP_IntServParameter
    from pcapkit.const.rsvp.intserv_service import IntServService as RSVP_IntServService
    from pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code import \
        LSPHierarchyIssueSubCode as RSVP_LSPHierarchyIssueSubCode
    from pcapkit.const.rsvp.message_type import MessageType as RSVP_MessageType
    from pcapkit.const.rsvp.notify_error_sub_code import \
        NotifyErrorSubCode as RSVP_NotifyErrorSubCode
    from pcapkit.const.rsvp.oam_problem_sub_code import OAMProblemSubCode as RSVP_OAMProblemSubCode
    from pcapkit.const.rsvp.p_type import PType as RSVP_PType
    from pcapkit.const.rsvp.policy_control_failure_sub_code import \
        PolicyControlFailureSubCode as RSVP_PolicyControlFailureSubCode
    from pcapkit.const.rsvp.policy_data_c_type import PolicyDataCType as RSVP_PolicyDataCType
    from pcapkit.const.rsvp.reroute_sub_code import RerouteSubCode as RSVP_RerouteSubCode
    from pcapkit.const.rsvp.resv_confirm_c_type import ResvConfirmCType as RSVP_ResvConfirmCType
    from pcapkit.const.rsvp.routing_problem_sub_code import \
        RoutingProblemSubCode as RSVP_RoutingProblemSubCode
    from pcapkit.const.rsvp.rsvp_hop_c_type import RSVPHopCType as RSVP_RSVPHopCType
    from pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code import \
        RSVPOverMPLSProblemSubCode as RSVP_RSVPOverMPLSProblemSubCode
    from pcapkit.const.rsvp.scope_c_type import ScopeCType as RSVP_ScopeCType
    from pcapkit.const.rsvp.sender_template_c_type import \
        SenderTemplateCType as RSVP_SenderTemplateCType
    from pcapkit.const.rsvp.sender_tspec_c_type import SenderTspecCType as RSVP_SenderTspecCType
    from pcapkit.const.rsvp.session_c_type import SessionCType as RSVP_SessionCType
    from pcapkit.const.rsvp.style_c_type import StyleCType as RSVP_StyleCType
    from pcapkit.const.rsvp.time_values_c_type import TimeValuesCType as RSVP_TimeValuesCType
    from pcapkit.const.rsvp.traffic_control_error_sub_code import \
        TrafficControlErrorSubCode as RSVP_TrafficControlErrorSubCode
    from pcapkit.const.rsvp.user_error_spec_sub_code import \
        UserErrorSpecSubCode as RSVP_UserErrorSpecSubCode
    from pcapkit.const.rsvp.vcat_call_management_sub_code import \
        VCATCallManagementSubCode as RSVP_VCATCallManagementSubCode

__all__ = ['RSVP_MessageType', 'RSVP_ClassNum', 'RSVP_SessionCType', 'RSVP_RSVPHopCType',
           'RSVP_IntegrityCType', 'RSVP_TimeValuesCType', 'RSVP_ErrorSpecCType', 'RSVP_ScopeCType',
           'RSVP_StyleCType', 'RSVP_FlowspecCType', 'RSVP_FilterSpecCType', 'RSVP_SenderTemplateCType',
           'RSVP_SenderTspecCType', 'RSVP_AdspecCType', 'RSVP_PolicyDataCType', 'RSVP_ResvConfirmCType',
           'RSVP_ChallengeCType', 'RSVP_ErrorCode', 'RSVP_AdmissionControlFailureSubCode',
           'RSVP_PolicyControlFailureSubCode', 'RSVP_TrafficControlErrorSubCode',
           'RSVP_RoutingProblemSubCode', 'RSVP_NotifyErrorSubCode', 'RSVP_DiffservErrorSubCode',
           'RSVP_DiffServAwareTEErrorSubCode', 'RSVP_AlarmsSubCode', 'RSVP_CallManagementSubCode',
           'RSVP_UserErrorSpecSubCode', 'RSVP_RerouteSubCode', 'RSVP_HandoverProcedureFailureSubCode',
           'RSVP_RSVPOverMPLSProblemSubCode', 'RSVP_LSPHierarchyIssueSubCode',
           'RSVP_VCATCallManagementSubCode', 'RSVP_OAMProblemSubCode',
           'RSVP_FRRBypassAssignmentErrorSubCode', 'RSVP_IntServService', 'RSVP_IntServParameter',
           'RSVP_PType']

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
    'RSVP_ChallengeCType': ('challenge_c_type', 'ChallengeCType'),
    'RSVP_ErrorCode': ('error_code', 'ErrorCode'),
    'RSVP_AdmissionControlFailureSubCode': ('admission_control_failure_sub_code', 'AdmissionControlFailureSubCode'),
    'RSVP_PolicyControlFailureSubCode': ('policy_control_failure_sub_code', 'PolicyControlFailureSubCode'),
    'RSVP_TrafficControlErrorSubCode': ('traffic_control_error_sub_code', 'TrafficControlErrorSubCode'),
    'RSVP_RoutingProblemSubCode': ('routing_problem_sub_code', 'RoutingProblemSubCode'),
    'RSVP_NotifyErrorSubCode': ('notify_error_sub_code', 'NotifyErrorSubCode'),
    'RSVP_DiffservErrorSubCode': ('diffserv_error_sub_code', 'DiffservErrorSubCode'),
    'RSVP_DiffServAwareTEErrorSubCode': ('diff_serv_aware_te_error_sub_code', 'DiffServAwareTEErrorSubCode'),
    'RSVP_AlarmsSubCode': ('alarms_sub_code', 'AlarmsSubCode'),
    'RSVP_CallManagementSubCode': ('call_management_sub_code', 'CallManagementSubCode'),
    'RSVP_UserErrorSpecSubCode': ('user_error_spec_sub_code', 'UserErrorSpecSubCode'),
    'RSVP_RerouteSubCode': ('reroute_sub_code', 'RerouteSubCode'),
    'RSVP_HandoverProcedureFailureSubCode': ('handover_procedure_failure_sub_code', 'HandoverProcedureFailureSubCode'),
    'RSVP_RSVPOverMPLSProblemSubCode': ('rsvp_over_mpls_problem_sub_code', 'RSVPOverMPLSProblemSubCode'),
    'RSVP_LSPHierarchyIssueSubCode': ('lsp_hierarchy_issue_sub_code', 'LSPHierarchyIssueSubCode'),
    'RSVP_VCATCallManagementSubCode': ('vcat_call_management_sub_code', 'VCATCallManagementSubCode'),
    'RSVP_OAMProblemSubCode': ('oam_problem_sub_code', 'OAMProblemSubCode'),
    'RSVP_FRRBypassAssignmentErrorSubCode': ('frr_bypass_assignment_error_sub_code', 'FRRBypassAssignmentErrorSubCode'),
    'RSVP_IntServService': ('intserv_service', 'IntServService'),
    'RSVP_IntServParameter': ('intserv_parameter', 'IntServParameter'),
    'RSVP_PType': ('p_type', 'PType'),
})
