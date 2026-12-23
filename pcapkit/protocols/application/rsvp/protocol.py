# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""RSVP - Resource ReSerVation Protocol
==========================================

.. module:: pcapkit.protocols.application.rsvp.protocol

:mod:`pcapkit.protocols.application.rsvp.protocol` contains
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` only, which
implements the extractor for the Resource ReSerVation Protocol (RSVP) [*]_
message of :rfc:`2205`, whose structure is described as below:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``rsvp.version``           Version
   0          4 ``rsvp.flags``             Flags
   1          8 ``rsvp.type``              Message Type
   2         16 ``rsvp.checksum``          Checksum
   4         32 ``rsvp.ttl``               Send_TTL
   5         40 ``rsvp.reserved``          Reserved
   6         48 ``rsvp.length``            RSVP Length
   8         64 ``rsvp.body``              Objects
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/Resource_Reservation_Protocol

"""
import collections
import ipaddress
import math
import struct
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, cast

from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
from pcapkit.const.rsvp.error_code import ErrorCode as Enum_ErrorCode
from pcapkit.const.rsvp.intserv_parameter import IntServParameter as Enum_IntServParameter
from pcapkit.const.rsvp.intserv_service import IntServService as Enum_IntServService
from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
from pcapkit.const.rsvp.p_type import PType as Enum_PType
from pcapkit.corekit.checksum.spec import Checksum, Cover, compute_declared, verify_declared
from pcapkit.corekit.infoclass import Info
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.padding import check_padding
from pcapkit.corekit.schema.short_read import _frame_missing, cut_at
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.rsvp.const import (_ADSPEC_GENERAL, _AS_SUBOBJECT,
                                                      _EXPLICIT_READS, _EXPLICIT_SIZES,
                                                      _GUARANTEED_RSPEC, _GUARANTEED_TERMS,
                                                      _INTSERV_NEEDS, _INTSERV_READS,
                                                      _INTSERV_WORDS, _RECORD_READS, _RECORD_SIZES,
                                                      _SUB_CODED, RSVP_HEADER_LENGTH,
                                                      RSVP_INTSERV_VERSION, RSVP_MAX_PRIORITY,
                                                      RSVP_OBJECT_HEADER_LENGTH, RSVP_VERSION)
from pcapkit.protocols.application.rsvp.data import RSVP as Data_RSVP
from pcapkit.protocols.application.rsvp.data import ASSubobject as Data_ASSubobject
from pcapkit.protocols.application.rsvp.data import ATMLabelRequest as Data_ATMLabelRequest
from pcapkit.protocols.application.rsvp.data import Challenge as Data_Challenge
from pcapkit.protocols.application.rsvp.data import ErrorSpec as Data_ErrorSpec
from pcapkit.protocols.application.rsvp.data import ExplicitSubobject as Data_ExplicitSubobject
from pcapkit.protocols.application.rsvp.data import FilterSpec as Data_FilterSpec
from pcapkit.protocols.application.rsvp.data import FloatParameter as Data_FloatParameter
from pcapkit.protocols.application.rsvp.data import FlowLabelFilterSpec as Data_FlowLabelFilterSpec
from pcapkit.protocols.application.rsvp.data import \
    FrameRelayLabelRequest as Data_FrameRelayLabelRequest
from pcapkit.protocols.application.rsvp.data import GuaranteedRSpec as Data_GuaranteedRSpec
from pcapkit.protocols.application.rsvp.data import Hello as Data_Hello
from pcapkit.protocols.application.rsvp.data import Hop as Data_Hop
from pcapkit.protocols.application.rsvp.data import IntegerParameter as Data_IntegerParameter
from pcapkit.protocols.application.rsvp.data import Integrity as Data_Integrity
from pcapkit.protocols.application.rsvp.data import IntServ as Data_IntServ
from pcapkit.protocols.application.rsvp.data import IntServFragment as Data_IntServFragment
from pcapkit.protocols.application.rsvp.data import IntServParameter as Data_IntServParameter
from pcapkit.protocols.application.rsvp.data import IPAddressSubobject as Data_IPAddressSubobject
from pcapkit.protocols.application.rsvp.data import IPPrefixSubobject as Data_IPPrefixSubobject
from pcapkit.protocols.application.rsvp.data import Label as Data_Label
from pcapkit.protocols.application.rsvp.data import LabelRequest as Data_LabelRequest
from pcapkit.protocols.application.rsvp.data import LabelSubobject as Data_LabelSubobject
from pcapkit.protocols.application.rsvp.data import Object as Data_Object
from pcapkit.protocols.application.rsvp.data import PolicyData as Data_PolicyData
from pcapkit.protocols.application.rsvp.data import PolicyElement as Data_PolicyElement
from pcapkit.protocols.application.rsvp.data import RASessionAttribute as Data_RASessionAttribute
from pcapkit.protocols.application.rsvp.data import RawParameter as Data_RawParameter
from pcapkit.protocols.application.rsvp.data import RecordSubobject as Data_RecordSubobject
from pcapkit.protocols.application.rsvp.data import ResvConfirm as Data_ResvConfirm
from pcapkit.protocols.application.rsvp.data import Route as Data_Route
from pcapkit.protocols.application.rsvp.data import Scope as Data_Scope
from pcapkit.protocols.application.rsvp.data import Session as Data_Session
from pcapkit.protocols.application.rsvp.data import SessionAttribute as Data_SessionAttribute
from pcapkit.protocols.application.rsvp.data import Style as Data_Style
from pcapkit.protocols.application.rsvp.data import SubCodeErrorSpec as Data_SubCodeErrorSpec
from pcapkit.protocols.application.rsvp.data import Subobject as Data_Subobject
from pcapkit.protocols.application.rsvp.data import TimeValues as Data_TimeValues
from pcapkit.protocols.application.rsvp.data import TokenBucketTSpec as Data_TokenBucketTSpec
from pcapkit.protocols.application.rsvp.schema import RSVP as Schema_RSVP
from pcapkit.protocols.protocol import _layout, _replayed_cut
from pcapkit.utilities import config
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.contextvars import constructing, frame_depth
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Optional, Union

    from aenum import IntEnum
    from typing_extensions import Literal

    from pcapkit.corekit.checksum.spec import Context
    from pcapkit.protocols.application.rsvp.data import ObjectContents as Data_ObjectContents
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema
    from pcapkit.utilities.conformance import Verdict

    #: Parser of a message body registered as a callable -- the Message Type and
    #: the body's octets, to the body as the format reads it.
    MessageParser = Callable[[Enum_MessageType, bytes], Any]
    #: Constructor of a message body registered as a callable -- the Message
    #: Type and the body as :meth:`RSVP.make` takes it, to the body's octets.
    MessageConstructor = Callable[[Enum_MessageType, Any], bytes]
    #: Parser of object contents registered as a callable -- the Class-Num, the
    #: C-Type and the contents' octets, to their data model or their octets.
    ObjectParser = Callable[[Enum_ClassNum, Union[IntEnum, int], bytes], Union[Data_ObjectContents, bytes]]
    #: Constructor of object contents registered as a callable -- the Class-Num,
    #: the C-Type and a data model or a mapping of its fields, to the octets.
    ObjectConstructor = Callable[[Enum_ClassNum, Union[IntEnum, int],
                                  Union[Data_ObjectContents, 'Mapping[str, Any]']], bytes]

__all__ = ['RSVP']

#: The C-Type registry IANA keeps for each class (``rsvp-parameters-6`` to
#: ``rsvp-parameters-19``, and ``rsvp-parameters-47`` for CHALLENGE), resolved at
#: the parse, as RADIUS resolves its value registries (:issue:`3706`).
_C_TYPES = {
    Enum_ClassNum.SESSION: ModuleDescriptor('pcapkit.const.rsvp.session_c_type', 'SessionCType'),
    Enum_ClassNum.RSVP_HOP: ModuleDescriptor('pcapkit.const.rsvp.rsvp_hop_c_type', 'RSVPHopCType'),
    Enum_ClassNum.INTEGRITY: ModuleDescriptor('pcapkit.const.rsvp.integrity_c_type', 'IntegrityCType'),
    Enum_ClassNum.TIME_VALUES: ModuleDescriptor('pcapkit.const.rsvp.time_values_c_type', 'TimeValuesCType'),
    Enum_ClassNum.ERROR_SPEC: ModuleDescriptor('pcapkit.const.rsvp.error_spec_c_type', 'ErrorSpecCType'),
    Enum_ClassNum.SCOPE: ModuleDescriptor('pcapkit.const.rsvp.scope_c_type', 'ScopeCType'),
    Enum_ClassNum.STYLE: ModuleDescriptor('pcapkit.const.rsvp.style_c_type', 'StyleCType'),
    Enum_ClassNum.FLOWSPEC: ModuleDescriptor('pcapkit.const.rsvp.flowspec_c_type', 'FlowspecCType'),
    Enum_ClassNum.FILTER_SPEC: ModuleDescriptor('pcapkit.const.rsvp.filter_spec_c_type', 'FilterSpecCType'),
    Enum_ClassNum.SENDER_TEMPLATE: ModuleDescriptor('pcapkit.const.rsvp.sender_template_c_type',
                                                    'SenderTemplateCType'),
    Enum_ClassNum.SENDER_TSPEC: ModuleDescriptor('pcapkit.const.rsvp.sender_tspec_c_type', 'SenderTspecCType'),
    Enum_ClassNum.ADSPEC: ModuleDescriptor('pcapkit.const.rsvp.adspec_c_type', 'AdspecCType'),
    Enum_ClassNum.POLICY_DATA: ModuleDescriptor('pcapkit.const.rsvp.policy_data_c_type', 'PolicyDataCType'),
    Enum_ClassNum.RESV_CONFIRM: ModuleDescriptor('pcapkit.const.rsvp.resv_confirm_c_type', 'ResvConfirmCType'),
    Enum_ClassNum.CHALLENGE: ModuleDescriptor('pcapkit.const.rsvp.challenge_c_type', 'ChallengeCType'),
}  # type: dict[Enum_ClassNum, ModuleDescriptor[IntEnum]]

#: The registry of Error Value sub-codes IANA keeps for an Error Code, resolved at the
#: parse, as :data:`_C_TYPES` is: for code 31, IANAItuProbableCause (:rfc:`4783`).
#: Error Codes 12 and 36 are left out, as their registries list none.
_ERROR_VALUES = {
    Enum_ErrorCode.Admission_Control_Failure: ModuleDescriptor(
        'pcapkit.const.rsvp.admission_control_failure_sub_code', 'AdmissionControlFailureSubCode'),
    Enum_ErrorCode.Policy_Control_Failure: ModuleDescriptor(
        'pcapkit.const.rsvp.policy_control_failure_sub_code', 'PolicyControlFailureSubCode'),
    Enum_ErrorCode.Traffic_Control_Error: ModuleDescriptor(
        'pcapkit.const.rsvp.traffic_control_error_sub_code', 'TrafficControlErrorSubCode'),
    Enum_ErrorCode.Routing_Problem: ModuleDescriptor(
        'pcapkit.const.rsvp.routing_problem_sub_code', 'RoutingProblemSubCode'),
    Enum_ErrorCode.Notify_Error: ModuleDescriptor('pcapkit.const.rsvp.notify_error_sub_code', 'NotifyErrorSubCode'),
    Enum_ErrorCode.Diffserv_Error: ModuleDescriptor(
        'pcapkit.const.rsvp.diffserv_error_sub_code', 'DiffservErrorSubCode'),
    Enum_ErrorCode.Diff_Serv_aware_TE_Error: ModuleDescriptor(
        'pcapkit.const.rsvp.diff_serv_aware_te_error_sub_code', 'DiffServAwareTEErrorSubCode'),
    Enum_ErrorCode.Alarms: ModuleDescriptor('pcapkit.const.rsvp.alarms_sub_code', 'AlarmsSubCode'),
    Enum_ErrorCode.Call_Management: ModuleDescriptor(
        'pcapkit.const.rsvp.call_management_sub_code', 'CallManagementSubCode'),
    Enum_ErrorCode.User_Error_Spec: ModuleDescriptor(
        'pcapkit.const.rsvp.user_error_spec_sub_code', 'UserErrorSpecSubCode'),
    Enum_ErrorCode.Reroute: ModuleDescriptor('pcapkit.const.rsvp.reroute_sub_code', 'RerouteSubCode'),
    Enum_ErrorCode.Handover_Procedure_Failure: ModuleDescriptor(
        'pcapkit.const.rsvp.handover_procedure_failure_sub_code', 'HandoverProcedureFailureSubCode'),
    Enum_ErrorCode.RSVP_over_MPLS_Problem: ModuleDescriptor(
        'pcapkit.const.rsvp.rsvp_over_mpls_problem_sub_code', 'RSVPOverMPLSProblemSubCode'),
    Enum_ErrorCode.LSP_Hierarchy_Issue: ModuleDescriptor(
        'pcapkit.const.rsvp.lsp_hierarchy_issue_sub_code', 'LSPHierarchyIssueSubCode'),
    Enum_ErrorCode.VCAT_Call_Management: ModuleDescriptor(
        'pcapkit.const.rsvp.vcat_call_management_sub_code', 'VCATCallManagementSubCode'),
    Enum_ErrorCode.OAM_Problem: ModuleDescriptor('pcapkit.const.rsvp.oam_problem_sub_code', 'OAMProblemSubCode'),
    Enum_ErrorCode.FRR_Bypass_Assignment_Error: ModuleDescriptor(
        'pcapkit.const.rsvp.frr_bypass_assignment_error_sub_code', 'FRRBypassAssignmentErrorSubCode'),
}  # type: dict[Enum_ErrorCode, ModuleDescriptor[IntEnum]]


def _read_cover(layer: 'RSVP', octets: 'bytes', schema: 'Schema_RSVP',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets a parse verifies the checksum over.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The message to its RSVP Length, the header at least, which
        :func:`~pcapkit.corekit.checksum.internet.verify_checksum` finds
        truncated where the octets end short of it.

    """
    return Cover(octets, {'length': max(schema.length, RSVP_HEADER_LENGTH)})


def _make_cover(layer: 'RSVP', octets: 'bytes', schema: 'Schema_RSVP',  # pylint: disable=unused-argument
                context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets a construction computes the checksum over.

    Args:
        layer: Layer being constructed.
        octets: Octets of the header built.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The message built to its RSVP Length, the header at least, without the
        payload after it.

    """
    return Cover(octets[:max(schema.length, RSVP_HEADER_LENGTH)])


class RSVP(Application[Data_RSVP, Schema_RSVP],
           schema=Schema_RSVP, data=Data_RSVP):
    """This class implements Resource ReSerVation Protocol.

    An IP datagram of protocol 46 carries one message (:rfc:`2205#section-3`):
    the common header, then the objects to the end its RSVP Length gives
    (:rfc:`2205#section-3.1.1`), each its own header and contents to the end
    its Length gives (:rfc:`2205#section-3.1.2`). A message of a version
    other than 1, a capture cut inside the header, a message shorter on the
    wire than its RSVP Length or one below its header, and an object below its
    header or past the message, leave no layout to read the message by, so it
    is refused. A capture cut inside the body is the short read's, and the
    body ends with it: an object it ends inside keeps the contents captured as
    raw octets, and one it ends inside the header of is kept as the octets
    captured. The body of a Message Type :attr:`self.__message__
    <pcapkit.protocols.application.rsvp.protocol.RSVP.__message__>` registers
    no format for is kept as raw octets.

    The contents of each object are decoded by the format :attr:`self.__object__
    <pcapkit.protocols.application.rsvp.protocol.RSVP.__object__>` registers for
    its Class-Num and the C-Type its class gives a format
    (:rfc:`2205#appendix-A`, :rfc:`3209#section-4`, :rfc:`3209#section-5.2`,
    :rfc:`2210#section-3`, :rfc:`2747#section-2.1`, :rfc:`2747#section-4.3`,
    :rfc:`2750#section-3.1`),
    and kept as raw octets otherwise, as is an EXPLICIT_ROUTE or RECORD_ROUTE
    subobject of a Type :rfc:`3209#section-4.3.3` or :rfc:`3209#section-4.4.1`
    gives no format. The checksum covers the message, and all
    zeros means none was sent (:rfc:`2205#section-3.1.1`); an INTEGRITY's
    Keyed Message Digest is not verified.

    A message breaking one of these format and value rules warns on a parse
    and is refused on a construction, as :ref:`rfc-conformance` has it:

    * an object Length not a multiple of 4 (:rfc:`2205#section-3.1.2`);
    * contents not of the size their C-Type gives, which are kept as raw
      octets (:rfc:`2205#appendix-A`), as is a SCOPE of no address, which
      is never sent (:rfc:`2205#section-3.4`), an EXPLICIT_ROUTE or
      RECORD_ROUTE of no subobject (:rfc:`3209#section-4.3.4.1`,
      :rfc:`3209#section-4.4.1`) or with a subobject past it or of a Length
      below 2, a SESSION_ATTRIBUTE its Name Length runs past, and a FLOWSPEC,
      SENDER_TSPEC or ADSPEC of C-Type 2 below its message header, whose
      overall length is not that of the contents, or with a fragment or
      parameter past the one holding it (:rfc:`2210`, appendix 1), an
      INTEGRITY below the 16 octets ahead of its Keyed Message Digest
      (:rfc:`2747#section-2.1`), and a POLICY_DATA below the 4 ahead of its
      Option List, whose Data Offset is below 8 or past the object, or with
      an option below its header or past the Data Offset, or a policy element
      below 4 octets or past the object (:rfc:`2750#section-3.1`,
      :rfc:`2750#section-3.3`);
    * a SESSION whose DestAddress or Protocol Id is zero
      (:rfc:`2205#appendix-A.1`);
    * an ERROR_SPEC Error Value of Error Code 1, 12 or 21 whose ss is ``0b01``,
      which has no meaning, or which sets the r bit, reserved, or for code 21
      either bit after ss, both zero (:rfc:`2205#appendix-B`);
    * a SCOPE address lower than the one before it, as the addresses are in
      ascending numerical order (:rfc:`2205#appendix-A.6`);
    * a FILTER_SPEC or SENDER_TEMPLATE whose SrcAddress is zero
      (:rfc:`2205#appendix-A.9`);
    * a LABEL_REQUEST of a Frame Relay label range whose DLI is neither 0 nor
      2, or is 0 under a DLCI setting a bit past the 10 it gives
      (:rfc:`3209#section-4.2.3`);
    * an EXPLICIT_ROUTE or RECORD_ROUTE subobject whose Length is below 4,
      not a multiple of 4, or not its Type's, which is kept as raw octets
      (:rfc:`3209#section-4.3.3`, :rfc:`3209#section-4.4.1`);
    * a HELLO whose Src_Instance is zero (:rfc:`3209#section-5.2`);
    * an INTEGRITY whose Flags set a bit other than the Handshake Flag, or
      whose Reserved octet is not zero (:rfc:`2747#section-4.1`), or a
      CHALLENGE whose Reserved field is not zero (:rfc:`2747#section-4.3`);
    * a POLICY_DATA whose Reserved field is not zero (:rfc:`2750#section-3.1`),
      with an option other than a FILTER_SPEC, a SCOPE, an RSVP_HOP, an
      INTEGRITY or a TIME_VALUES, the set :rfc:`2750#section-3.2` describes, a
      POLICY_DATA one's contents kept as octets, as they would hold options in
      turn, or with both a FILTER_SPEC and a SCOPE, which that section bars
      mixing;
    * a SESSION_ATTRIBUTE Setup or Holding Priority past 7
      (:rfc:`3209#section-4.7.1`), or Session Name padding of octets other
      than NULL (:rfc:`3209#section-4.7.1`, :issue:`3945`);
    * an Integrated Services parameter whose length is not its format's,
      which is kept as raw octets (:rfc:`2210#section-3.1`,
      :rfc:`2210#section-3.2.2`);
    * a TOKEN_BUCKET_TSPEC rate or bucket size that is not positive and
      finite, a peak rate that is negative or NaN, or a minimum policed unit
      or maximum packet size of zero, or the first above the second
      (:rfc:`2215#section-3.6`), or for the Guaranteed service a rate, bucket
      size or peak rate below 1, or a peak rate below the rate (:rfc:`2212`);
    * a Guaranteed service RSpec rate below 1, negative or NaN, or below the
      TOKEN_BUCKET_TSPEC rate of its fragment (:rfc:`2212`);
    * a SENDER_TSPEC of no TOKEN_BUCKET_TSPEC in a fragment of service 1
      (:rfc:`2210#section-3.1`), or a FLOWSPEC's Controlled-Load or Guaranteed
      service fragment of none, or the second of no RSpec
      (:rfc:`2210#section-3.2.1`, :rfc:`2210#section-3.2.2`);
    * an ADSPEC whose first fragment is not the default general parameters
      one, of service 1, or whose fragments are not in service number order,
      whose default fragment lacks a general characterization parameter or
      non-empty Guaranteed service fragment a composed C or D term, or with a
      fragment whose service-specific data is not first, or other parameters
      not by number (:rfc:`2210#section-3.3`);
    * an ADSPEC's composed IS hop count outside 1 to 255
      (:rfc:`2215#section-3.2`), or path bandwidth that is negative, infinite
      or NaN (:rfc:`2215#section-3.3`);
    * contents a format registered with :meth:`register_object` refuses,
      which are kept as raw octets.

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
    :ref:`mimic-mode-rsvp` tabulates.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the message declares, the Internet checksum of the message to its
    #: RSVP Length with no pseudo-header, all zeros meaning none was sent, so a
    #: computed zero goes as all ones (:rfc:`2205#section-3.1.1`).
    __checksum__ = Checksum(field='checksum', absent=True, read=_read_cover, make=_make_cover)

    #: Message Type to body method mapping, see :meth:`read` and :meth:`make`.
    #: A :obj:`str` value names the methods ``_read_msg_${name}`` and
    #: ``_make_msg_${name}``; any other value is a ``(parser, constructor)``
    #: pair; a type with no entry is read by :meth:`_read_msg_unknown`. An entry
    #: is registered with :meth:`register_message` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_rsvp_message`.
    __message__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_MessageType.Path: 'objects',       # [RFC 2205]
            Enum_MessageType.Resv: 'objects',       # [RFC 2205]
            Enum_MessageType.PathErr: 'objects',    # [RFC 2205]
            Enum_MessageType.ResvErr: 'objects',    # [RFC 2205]
            Enum_MessageType.PathTear: 'objects',   # [RFC 2205]
            Enum_MessageType.ResvTear: 'objects',   # [RFC 2205]
            Enum_MessageType.ResvConf: 'objects',   # [RFC 2205]
            Enum_MessageType.Hello: 'objects',      # [RFC 3209]
            Enum_MessageType.Integrity_Challenge: 'objects',  # [RFC 2747][RFC 3097]
            Enum_MessageType.Integrity_Response: 'objects',   # [RFC 2747][RFC 3097]
        },
    )  # type: DefaultDict[Enum_MessageType | int, str | tuple[MessageParser, MessageConstructor]]

    #: Class-Num to contents method mapping, see :meth:`read` and :meth:`make`.
    #: A :obj:`str` value names the methods ``_read_obj_${name}`` and
    #: ``_make_obj_${name}``; any other value is a ``(parser, constructor)``
    #: pair; a class with no entry is read by :meth:`_read_obj_unknown`. An entry
    #: is registered with :meth:`register_object` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_rsvp_object`.
    __object__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_ClassNum.SESSION: 'session',               # [RFC 2205]
            Enum_ClassNum.RSVP_HOP: 'hop',                  # [RFC 2205]
            Enum_ClassNum.INTEGRITY: 'integrity',           # [RFC 2747]
            Enum_ClassNum.TIME_VALUES: 'time_values',       # [RFC 2205]
            Enum_ClassNum.ERROR_SPEC: 'error_spec',         # [RFC 2205]
            Enum_ClassNum.SCOPE: 'scope',                   # [RFC 2205]
            Enum_ClassNum.STYLE: 'style',                   # [RFC 2205]
            Enum_ClassNum.FLOWSPEC: 'intserv',              # [RFC 2210]
            Enum_ClassNum.FILTER_SPEC: 'filter_spec',       # [RFC 2205]
            Enum_ClassNum.SENDER_TEMPLATE: 'filter_spec',   # [RFC 2205]
            Enum_ClassNum.SENDER_TSPEC: 'intserv',          # [RFC 2210]
            Enum_ClassNum.ADSPEC: 'intserv',                # [RFC 2210]
            Enum_ClassNum.POLICY_DATA: 'policy_data',       # [RFC 2750]
            Enum_ClassNum.RESV_CONFIRM: 'resv_confirm',     # [RFC 2205]
            Enum_ClassNum.RSVP_LABEL: 'label',              # [RFC 3209]
            Enum_ClassNum.LABEL_REQUEST: 'label_request',   # [RFC 3209]
            Enum_ClassNum.EXPLICIT_ROUTE: 'route',          # [RFC 3209]
            Enum_ClassNum.ROUTE_RECORD: 'route',            # [RFC 3209]
            Enum_ClassNum.HELLO: 'hello',                   # [RFC 3209]
            Enum_ClassNum.CHALLENGE: 'challenge',           # [RFC 2747]
            Enum_ClassNum.SESSION_ATTRIBUTE: 'session_attribute',  # [RFC 3209]
        },
    )  # type: DefaultDict[Enum_ClassNum | int, str | tuple[ObjectParser, ObjectConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Resource ReSerVation Protocol"]':
        """Name of current protocol."""
        return 'Resource ReSerVation Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole message."""
        return max(self._info.length, RSVP_HEADER_LENGTH)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RSVP':  # pylint: disable=unused-argument
        """Read Resource ReSerVation Protocol.

        Structure of RSVP common header [:rfc:`2205`]:

        .. code-block:: text

            0             1              2             3
            +-------------+-------------+-------------+-------------+
            | Vers | Flags|  Msg Type   |       RSVP Checksum       |
            +-------------+-------------+-------------+-------------+
            |  Send_TTL   | (Reserved)  |        RSVP Length        |
            +-------------+-------------+-------------+-------------+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is one the class docstring refuses; on
                a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse, for a rule the class
                docstring lists.
            ChecksumWarning: If the checksum is verified and wrong, unless a
                payload is being rebuilt.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: A cut inside the header leaves no RSVP Length to read the message by, so it is
        # refused; one inside the body is the short read's, and the body ends with it.
        cut = cut_at(schema)
        if (cut is not None and cut.field != 'body') or length < RSVP_HEADER_LENGTH:
            raise ProtocolError(f'{self.alias}: invalid format: {min(length, len(self))} octet(s) for the header')
        version = schema.vers_flags['version']
        if version != RSVP_VERSION:
            report(f'{self.alias}: unsupported version: {version}', verdict=engine_verdict(_MIMIC_RULES, 'version'),
                   structural=True)
        if schema.length < RSVP_HEADER_LENGTH:
            report(f'{self.alias}: invalid length: {schema.length}', verdict=engine_verdict(_MIMIC_RULES, 'length'),
                   structural=True)
        wire = length
        if frame_depth.get() and not constructing.get():
            # NOTE: Inside a frame the layers before, or the frame's lengths where none bounds it
            # (#2689), say how many octets were on the wire, so a Length past them is an overrun.
            wire += _frame_missing()
            # NOTE: A rebuild of the frame has no frame's lengths, but replays the cut its parse read,
            # which an RSVP Length past the wire would have refused (#4101).
            if schema.length > wire and _replayed_cut(type(self)) is None:
                raise ProtocolError(f'{self.alias}: length {schema.length} past the {wire} octet(s) on the wire')
        # NOTE: Wireshark reads a short object's fields on past the RSVP Length (#3296), and the wire
        # runs at least to it, as on its own a cut may end the data short of it (#2880).
        self._rsvp_wire = max(wire, schema.length)  # pylint: disable=attribute-defined-outside-init
        self._rsvp_after = (0, 0)  # pylint: disable=attribute-defined-outside-init
        self._rsvp_policy = False  # pylint: disable=attribute-defined-outside-init

        body = schema.body if cut is None else schema.body[:cut.count]
        rsvp = Data_RSVP(
            version=version,
            flags=schema.vers_flags['flags'],
            type=schema.type,
            checksum=schema.checksum,
            ttl=schema.ttl,
            reserved=schema.reserved,
            length=schema.length,
            body=self._lookup_rsvp('message', schema.type)[0](schema.type, body),
        )
        size = max(schema.length, RSVP_HEADER_LENGTH)
        verify_declared(self, rsvp)
        return self._decode_next_layer(rsvp, -1, length - size)

    def make(self, *,
             version: 'int' = RSVP_VERSION,
             flags: 'int' = 0,
             type: 'Enum_MessageType | int' = Enum_MessageType.Path,  # pylint: disable=redefined-builtin
             checksum: 'Optional[bytes]' = None,
             ttl: 'int' = 0,
             reserved: 'int' = 0,
             total_length: 'Optional[int]' = None,
             body: 'Any' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_RSVP':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            version: Version.
            flags: Flags.
            type: Message Type.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, computed
                over the message, else zeros.
            ttl: Send_TTL.
            reserved: Reserved.
            total_length: RSVP Length, the header included; the length of the
                message when :data:`None`, which it has to be when given, but
                for one below the header of a message with no body, and one past
                the body :meth:`~pcapkit.protocols.protocol.Protocol.from_data`
                rebuilds from a cut.
            body: Raw octets, or the body as the format :attr:`__message__`
                registers for ``type`` takes it: for a Message Type of objects,
                the objects, each its data model or a mapping of the model's
                fields: ``class_num``, ``c_type`` (``1`` when not given),
                ``contents`` and optionally ``length``, computed when not given.
                ``contents`` is raw octets, or the data model of the contents or
                a mapping of its fields. The last object of a body rebuilt from a
                cut may end short of its ``length``, or be the octets of a header
                the cut ends inside, as :meth:`read` reads them.
            payload: Octets after the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type``, a Class-Num or a C-Type is a name, or a
                value its field cannot carry; if ``checksum`` is not two octets;
                if ``body`` is not raw octets and no format is registered for
                ``type``; if an object or its contents are none of the forms
                above, a field of them does not fit, or an object's ``length`` is
                not its own, but as above; or if ``total_length`` is not the
                length of the message.
            FieldValueError: If an address is none of its C-Type's family.
            UnexpectedKeyword: If an object or its contents hold a key its
                builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a message breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        if isinstance(body, (bytes, bytearray)):
            octets = bytes(body)
        else:
            octets = self._lookup_rsvp('message', type_)[1](type_, () if body is None else body)
        size = RSVP_HEADER_LENGTH + len(octets)
        if total_length is None:
            total_length = size
        total_length = self._make_uint(total_length, bits=16, name='length')
        # NOTE: Another Length would read back with octets moved between the body and the payload,
        # unless it is below the header of a message with no body, or past the body a cut ended.
        if (total_length != size and (octets or total_length >= RSVP_HEADER_LENGTH)
                and (cut_at(self) is None or total_length < size)):
            raise ProtocolError(f'{self.alias}: length {total_length} is not the {size} octet(s) of the message')

        schema = Schema_RSVP(
            vers_flags={
                'version': self._make_uint(version, bits=4, name='version'),
                'flags': self._make_uint(flags, bits=4, name='flags'),
            },
            type=type_,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            ttl=self._make_uint(ttl, bits=8, name='ttl'),
            reserved=self._make_uint(reserved, bits=8, name='reserved'),
            length=total_length,
            body=octets,
            payload=payload,
        )
        compute_declared(self, schema, checksum)
        return schema

    @classmethod
    def register_message(cls, code: 'Enum_MessageType',
                         meth: 'str | tuple[MessageParser, MessageConstructor]') -> 'None':
        """Register a message body parser.

        Args:
            code: Message Type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its body; see
                :attr:`__message__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__message__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'RSVP message {code} already registered, overwriting', RegistryWarning)
        cls.__message__[code] = meth

    @classmethod
    def register_object(cls, code: 'Enum_ClassNum',
                        meth: 'str | tuple[ObjectParser, ObjectConstructor]') -> 'None':
        """Register an object contents parser.

        Args:
            code: Class-Num.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its contents; see
                :attr:`__object__`.

        Warns:
            RegistryWarning: As :meth:`register_message` warns.

        """
        incumbent = cls.__object__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'RSVP object {code} already registered, overwriting', RegistryWarning)
        cls.__object__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ protocol numbers.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.RSVP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the header's."""
        return RSVP_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RSVP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'version': data.version,
            'flags': data.flags,
            'type': data.type,
            'checksum': data.checksum,
            'ttl': data.ttl,
            'reserved': data.reserved,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.get('length'),
            'body': data.body,
            'payload': cls._make_payload(data),
        }

    def _lookup_rsvp(self, kind: 'Literal["message", "object"]',
                     code: 'Any') -> 'tuple[Callable[..., Any], Callable[..., Any]]':
        """Look up the parser and constructor of a message body or of object contents.

        Args:
            kind: The registry: :attr:`__message__` or :attr:`__object__`.
            code: Message Type or Class-Num.

        Returns:
            What the registry holds for ``code``, as callables.

        Raises:
            ProtocolError: If the registry names a method the class does not
                have.

        """
        if kind == 'message':
            entry = self._lookup_registry(self.__message__, code)  # type: Any
        else:
            entry = self._lookup_registry(self.__object__, code)
        if not isinstance(entry, str):
            return entry[0], entry[1]
        if kind == 'message':
            parser, constructor = getattr(self, f'_read_msg_{entry}', None), getattr(self, f'_make_msg_{entry}', None)
        else:
            parser, constructor = getattr(self, f'_read_obj_{entry}', None), getattr(self, f'_make_obj_{entry}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no {kind} methods named {entry!r}')
        return parser, constructor

    def _read_msg_unknown(self, type_: 'Enum_MessageType', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a body with no format registered: its raw octets.

        Args:
            type_: Message Type.
            data: The octets past the header.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_msg_objects(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                          data: 'bytes') -> 'tuple[Data_Object | bytes, ...]':
        """Read a body of objects (:rfc:`2205#section-3.1`).

        Args:
            type_: Message Type.
            data: The octets past the header, to the end of the body or of a
                capture cut inside it.

        Returns:
            Parsed objects, and last, where a capture cut ends inside an
            object's header, the octets of it captured.

        Raises:
            ProtocolError: If an object is short of its header, or its Length is
                below the header or runs past the message
                (:rfc:`2205#section-3.1.2`); as :meth:`_read_rsvp_object` raises.

        """
        objects = []  # type: list[Data_Object | bytes]
        # NOTE: A cut ends ``data`` short of the body, which still bounds each object, as the
        # RSVP Length gives it; one whose Length the cut left out is checked at the least it can be.
        end = self.__header__.length - RSVP_HEADER_LENGTH
        wire = self._rsvp_wire - RSVP_HEADER_LENGTH
        # NOTE: Data past the length given is not on the wire, so the capture holds none of it.
        captured = min(len(self), self._rsvp_wire) - RSVP_HEADER_LENGTH
        offset = 0
        while offset < len(data):
            held = len(data) - offset
            length = int.from_bytes(data[offset:offset + 2], 'big') if held >= 2 else RSVP_OBJECT_HEADER_LENGTH
            if not RSVP_OBJECT_HEADER_LENGTH <= length <= end - offset:
                raise ProtocolError(f'{self.alias}: invalid object length at octet {RSVP_HEADER_LENGTH + offset}')
            if held < RSVP_OBJECT_HEADER_LENGTH:
                objects.append(data[offset:])
                break
            objects.append(self._read_rsvp_object(data[offset:offset + length], captured - offset - length,
                                                  wire - offset - length, data[offset + length:]))
            offset += length
        return tuple(objects)

    def _read_obj_unknown(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',  # pylint: disable=unused-argument
                          data: 'bytes') -> 'bytes':
        """Read contents with no format registered: their raw octets.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_obj_session(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                          data: 'bytes') -> 'Data_Session | bytes':
        """Read a SESSION object of C-Type 1 or 2 (:rfc:`2205#appendix-A.1`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a zero DestAddress or
                Protocol Id.

        """
        if c_type not in (1, 2):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        address, rest = self._read_rsvp_address(name, c_type, data, 4)
        if not int(address) or not rest[0]:
            report(f'{self.alias}: {name} zero DestAddress or Protocol Id',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_Session(address=address, protocol=Enum_TransType.get(rest[0]), police=bool(rest[1] & 0x01),
                            reserved=rest[1] >> 1, port=int.from_bytes(rest[2:4], 'big'))

    def _read_obj_hop(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                      data: 'bytes') -> 'Data_Hop | bytes':
        """Read an RSVP_HOP object of C-Type 1 or 2 (:rfc:`2205#appendix-A.2`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        """
        if c_type not in (1, 2):
            return data
        address, rest = self._read_rsvp_address(self._rsvp_name('Class-Num', class_num), c_type, data, 4)
        return Data_Hop(address=address, lih=int.from_bytes(rest, 'big'))

    def _read_obj_integrity(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                            data: 'bytes') -> 'Data_Integrity | bytes':
        """Read an INTEGRITY object of C-Type 1 (:rfc:`2747#section-2.1`).

        The Keyed Message Digest is kept as read, not verified, as that needs
        the key its Key Identifier names.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is below the 16 octets ahead of the
                Keyed Message Digest.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Flags bit other
                than the Handshake Flag, and for a Reserved octet, that is not
                zero.

        """
        if c_type != 1:
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) < 16:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        # NOTE: The digest is a multiple of 4 octets exactly where the object Length is, which is checked already.
        if data[0] & 0x7F:
            report(f'{self.alias}: {name} reserved Flags not zero: {data[0] & 0x7F:#04x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        if data[1]:
            report(f'{self.alias}: {name} Reserved not zero: {data[1]:#04x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_Integrity(handshake=bool(data[0] & 0x80), flags=data[0] & 0x7F, reserved=data[1],
                              key_identifier=int.from_bytes(data[2:8], 'big'),
                              sequence_number=int.from_bytes(data[8:16], 'big'), digest=data[16:])

    def _read_obj_time_values(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'bytes') -> 'Data_TimeValues | bytes':
        """Read a TIME_VALUES object of C-Type 1 (:rfc:`2205#appendix-A.4`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        if c_type != 1:
            return data
        if len(data) != 4:
            raise ProtocolError(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: '
                                f'{RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        return Data_TimeValues(refresh_period=int.from_bytes(data, 'big'))

    def _read_obj_error_spec(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                             data: 'bytes') -> 'Data_ErrorSpec | Data_SubCodeErrorSpec | bytes':
        """Read an ERROR_SPEC object of C-Type 1 or 2 (:rfc:`2205#appendix-A.5`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents, those of Error Code 1, 12 or 21 with the ss, u and r
            bits of the Error Value apart; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an Error Value of
                Error Code 1, 12 or 21 whose ss is ``0b01``, or which sets the
                r bit, or for code 21 the u bit.

        """
        if c_type not in (1, 2):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        address, rest = self._read_rsvp_address(name, c_type, data, 4)
        code, value = Enum_ErrorCode.get(rest[1]), int.from_bytes(rest[2:], 'big')
        registry = _ERROR_VALUES.get(code)
        fields = {'address': address, 'in_place': bool(rest[0] & 0x01), 'not_guilty': bool(rest[0] & 0x02),
                  'path_state_removed': bool(rest[0] & 0x04), 'reserved': rest[0] >> 3,
                  'code': code}  # type: dict[str, Any]
        if code not in _SUB_CODED:
            return Data_ErrorSpec(**fields, value=value if registry is None else registry.klass.get(value))
        ss, u, r, sub_code = value >> 14, bool(value & 0x2000), bool(value & 0x1000), value & 0xFFF
        if ss == 0b01 or r or u and not _SUB_CODED[code]:
            report(f'{self.alias}: {name} Error Value {value:#06x} of Error Code {int(code)} has an ss of '
                   '0b01 or sets a bit that is zero', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        # NOTE: The RFC lists the sub-codes of codes 1 and 12 where ssur is 0000, and of code 21 where ss is 00,
        #       so no other value is looked up (#2874).
        if registry is not None and not value >> (12 if _SUB_CODED[code] else 14):
            return Data_SubCodeErrorSpec(**fields, ss=ss, u=u, r=r, value=registry.klass.get(sub_code))
        return Data_SubCodeErrorSpec(**fields, ss=ss, u=u, r=r, value=sub_code)

    def _read_obj_scope(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'bytes') -> 'Data_Scope | bytes':
        """Read a SCOPE object of C-Type 1 or 2 (:rfc:`2205#appendix-A.6`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not one address or more of its
                C-Type's family.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an address lower
                than the one before it; a repeated one is in order.

        """
        if c_type not in (1, 2):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        width = 4 if c_type == 1 else 16
        if not data or len(data) % width:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        octets = [data[offset:offset + width] for offset in range(0, len(data), width)]
        # NOTE: Octets of one width compare as the addresses they hold do.
        if any(later < earlier for earlier, later in zip(octets, octets[1:])):
            report(f'{self.alias}: {name} address lower than the one before it',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_Scope(addresses=tuple(ipaddress.ip_address(item) for item in octets))

    def _read_obj_style(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'bytes') -> 'Data_Style | bytes':
        """Read a STYLE object of C-Type 1 (:rfc:`2205#appendix-A.7`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        if c_type != 1:
            return data
        if len(data) != 4:
            raise ProtocolError(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: '
                                f'{RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        vector = int.from_bytes(data[1:], 'big')
        return Data_Style(flags=data[0], reserved=vector >> 5, sharing=vector >> 3 & 0b11, selection=vector & 0b111)

    def _read_obj_intserv(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                          data: 'bytes') -> 'Data_IntServ | bytes':
        """Read an Integrated Services FLOWSPEC, SENDER_TSPEC or ADSPEC object of C-Type 2 (:rfc:`2210#section-3`).

        The contents are a message header, then per-service data fragments to
        the overall length, each a header and parameters to its length, each a
        header and data to its length, every length in 32-bit words past its
        header, as :rfc:`2210` lays out in its appendix 1. A TOKEN_BUCKET_TSPEC
        is decoded in any fragment of a FLOWSPEC or SENDER_TSPEC, as RFC 2215
        defines it for every service (:rfc:`2215#section-2`), and the
        Guaranteed service's RSpec in that service's fragment of a FLOWSPEC,
        which alone carries it (:rfc:`2210#section-3.2`); an ADSPEC's general
        characterization parameters in any of its fragments, and the Guaranteed
        service's composed C and D terms in that service's fragment
        (:rfc:`2210#section-3.3`); another parameter is kept as raw octets.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type, or a message
            format version other than 0, which names another layout, but
            under :envvar:`PCAPKIT_MIMIC` ``wireshark``, which reads it by
            version 0's.

        Raises:
            ProtocolError: If ``data`` holds no message header, the overall
                length is not that of ``data``, or a fragment or a parameter
                runs past the one holding it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :meth:`_read_intserv_parameter` warns, and for an RSpec rate
                below the TOKEN_BUCKET_TSPEC rate of its fragment, as
                :rfc:`2212` has it be at least that rate; for a SENDER_TSPEC
                of no TOKEN_BUCKET_TSPEC in a fragment of service 1
                (:rfc:`2210#section-3.1`), or a FLOWSPEC's Controlled-Load or
                Guaranteed service fragment of none, or the second of no RSpec
                (:rfc:`2210#section-3.2.1`, :rfc:`2210#section-3.2.2`); for an
                ADSPEC whose first fragment is not of service 1, whose fragments
                are not in service number order, whose default fragment lacks
                a general characterization parameter or non-empty Guaranteed
                service fragment a composed C or D term, or with a fragment
                whose service-specific data is not first, or other parameters
                not by number (:rfc:`2210#section-3.3`); under
                :envvar:`PCAPKIT_MIMIC` ``wireshark``, on a rebuild, for a
                parameter kept as octets whose fields Wireshark reads past the
                message, which a parse and a construction refuse.

        """
        if c_type != 2:
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) < 4:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        # NOTE: ``dissect_rsvp_flowspec`` and ``dissect_rsvp_tspec`` check no version, reading another as 0's.
        if data[0] >> 4 != RSVP_INTSERV_VERSION and config.MIMIC != 'wireshark':
            return data
        length = int.from_bytes(data[2:4], 'big')
        if 4 + length * 4 != len(data):
            raise ProtocolError(f'{self.alias}: {name} invalid overall length: {length}')
        # NOTE: Wireshark's verdict on a parameter breaking its length is the one on the contents as a whole.
        mimic = engine_verdict(_MIMIC_RULES, 'contents', class_num, c_type, len(data), *self._rsvp_after,
                               data)  # type: Optional[Verdict]
        fragments, groups, offset = [], [], 4  # type: list[Data_IntServFragment], list[tuple[int, list[int]]], int
        while offset < len(data):
            service, words = Enum_IntServService.get(data[offset]), int.from_bytes(data[offset + 2:offset + 4], 'big')
            end = offset + 4 + words * 4
            if end > len(data):
                raise ProtocolError(f'{self.alias}: {name} service {int(service)} invalid length: {words}')
            parameters, numbers, start = [], [], offset + 4  # type: list[Data_IntServParameter], list[int], int
            while start < end:
                size = int.from_bytes(data[start + 2:start + 4], 'big')
                if start + 4 + size * 4 > end:
                    raise ProtocolError(f'{self.alias}: {name} parameter {data[start]} invalid length: {size}')
                parameters.append(self._read_intserv_parameter(name, class_num, service,
                                                               data[start:start + 4 + size * 4], mimic))
                numbers.append(data[start])
                start += 4 + size * 4
            groups.append((data[offset], numbers))
            tspec = next((item for item in parameters if isinstance(item, Data_TokenBucketTSpec)), None)
            for item in parameters:
                if isinstance(item, Data_GuaranteedRSpec) and tspec is not None and 1.0 <= item.rate < tspec.rate:
                    report(f'{self.alias}: {name} RSpec rate {item.rate!r} below the TSpec rate {tspec.rate!r}',
                           verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            fragments.append(Data_IntServFragment(service=service, break_bit=bool(data[offset + 1] >> 7),
                                                  reserved=data[offset + 1] & 0x7F, length=words,
                                                  parameters=tuple(parameters)))
            offset = end
        codes = [code for code, _ in groups]
        if class_num == Enum_ClassNum.SENDER_TSPEC:
            # NOTE: The global TOKEN_BUCKET_TSPEC may sit in any fragment of service 1.
            groups = [(1, [number for code, numbers in groups if code == 1 for number in numbers])]
        elif class_num == Enum_ClassNum.ADSPEC and codes[:1] != [1]:
            report(f'{self.alias}: {name} has no default general parameters fragment first',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        elif class_num == Enum_ClassNum.ADSPEC and codes != sorted(codes):
            report(f'{self.alias}: {name} fragments out of service number order',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        for code, numbers in groups:
            # NOTE: An ADSPEC's Guaranteed fragment may be its header alone (RFC 2210 s3.3.3).
            needs = () if class_num == Enum_ClassNum.ADSPEC and code == 2 and not numbers else \
                _INTSERV_NEEDS[class_num].get(code, ())
            missing = [number for number in needs if number not in numbers]
            for number in missing:
                report(f'{self.alias}: {name} service {code} has no parameter {number}',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            # NOTE: An ADSPEC fragment's service-specific data comes first, the rest by number (RFC 2210 s3.3).
            head = list(_GUARANTEED_TERMS) if code == 2 else []
            if class_num == Enum_ClassNum.ADSPEC and numbers and not missing and \
                    numbers != head + sorted(number for number in numbers if number not in head):
                report(f'{self.alias}: {name} service {code} parameters out of order',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        # NOTE: Wireshark reads a parameter kept as octets at its number's offsets, and throws past the message.
        if mimic == 'refuse' and not any(
                isinstance(item, Data_RawParameter) and self._intserv_formatted(class_num, fragment.service,
                                                                                int(item.number))
                for fragment in fragments for item in fragment.parameters):
            report(f'{self.alias}: {name} read past the message by Wireshark', refused=None, verdict=mimic)
        return Data_IntServ(version=data[0] >> 4, reserved=int.from_bytes(data[:2], 'big') & 0xFFF, length=length,
                            fragments=tuple(fragments))

    def _read_obj_filter_spec(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'bytes') -> 'Data_FilterSpec | Data_FlowLabelFilterSpec | bytes':
        """Read a FILTER_SPEC or SENDER_TEMPLATE object of C-Type 1, 2 or 3 (:rfc:`2205#appendix-A.9`).

        A SENDER_TEMPLATE is defined as a FILTER_SPEC is (:rfc:`2205#appendix-A.10`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a zero SrcAddress.

        """
        if c_type not in (1, 2, 3):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        address, rest = self._read_rsvp_address(name, c_type, data, 4)
        if not int(address):
            report(f'{self.alias}: {name} zero SrcAddress', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        if c_type == 3:
            # NOTE: The address of C-Type 3 is IPv6 (see ``_read_rsvp_address``).
            return Data_FlowLabelFilterSpec(address=cast('ipaddress.IPv6Address', address), reserved=rest[0],
                                            flow_label=int.from_bytes(rest[1:], 'big'))
        return Data_FilterSpec(address=address, reserved=int.from_bytes(rest[:2], 'big'),
                               port=int.from_bytes(rest[2:], 'big'))

    def _read_obj_policy_data(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'bytes') -> 'Data_PolicyData | bytes':
        """Read a POLICY_DATA object of C-Type 1 (:rfc:`2750#section-3.1`).

        The Option List's objects are read as any object is, and each policy
        element as its Length, P-Type and policy information
        (:rfc:`2750#section-3.3`). An option is one of the objects
        :rfc:`2750#section-3.2` describes: a FILTER_SPEC, a SCOPE, an RSVP_HOP,
        an INTEGRITY or a TIME_VALUES, a FILTER_SPEC and a SCOPE not mixed. A
        POLICY_DATA option's contents are kept as octets, as they would hold
        options in turn.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type, or for an
            option of another POLICY_DATA.

        Raises:
            ProtocolError: If ``data`` is below the Data Offset and Reserved
                fields, the Data Offset is below the object header and those
                fields or past the object, or an option or a policy element is
                below its header or runs past its list; as
                :meth:`_read_rsvp_object` raises.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Reserved field that
                is not zero, for an option of another object, and for options
                holding both a FILTER_SPEC and a SCOPE.

        """
        if c_type != 1 or self._rsvp_policy:
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) < 4:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        offset, reserved = int.from_bytes(data[:2], 'big'), int.from_bytes(data[2:4], 'big')
        if not RSVP_OBJECT_HEADER_LENGTH + 4 <= offset <= RSVP_OBJECT_HEADER_LENGTH + len(data):
            raise ProtocolError(f'{self.alias}: {name} invalid Data Offset: {offset}')
        if reserved:
            report(f'{self.alias}: {name} Reserved not zero: {reserved:#06x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        options, elements = [], []  # type: list[Data_Object], list[Data_PolicyElement]
        start, end, (captured, wire) = 4, offset - RSVP_OBJECT_HEADER_LENGTH, self._rsvp_after
        while start < end:
            length = int.from_bytes(data[start:start + 2], 'big') if end - start >= 2 else 0
            if not RSVP_OBJECT_HEADER_LENGTH <= length <= end - start:
                raise ProtocolError(f'{self.alias}: {name} invalid option length at octet '
                                    f'{RSVP_OBJECT_HEADER_LENGTH + start}')
            if data[start + 2] not in (Enum_ClassNum.FILTER_SPEC, Enum_ClassNum.SCOPE, Enum_ClassNum.RSVP_HOP,
                                       Enum_ClassNum.INTEGRITY, Enum_ClassNum.TIME_VALUES):
                report(f'{self.alias}: {name} invalid option at octet {RSVP_OBJECT_HEADER_LENGTH + start}: '
                       f'{self._rsvp_name("Class-Num", data[start + 2])}', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            after = len(data) - start - length
            # NOTE: A POLICY_DATA option would hold options in turn, without end, so its contents stay octets.
            self._rsvp_policy = True  # pylint: disable=attribute-defined-outside-init
            try:
                options.append(self._read_rsvp_object(data[start:start + length], captured + after, wire + after,
                                                      data[start + length:]))
            finally:
                self._rsvp_policy = False  # pylint: disable=attribute-defined-outside-init
            start += length
        if {Enum_ClassNum.FILTER_SPEC, Enum_ClassNum.SCOPE} <= {option.class_num for option in options}:
            report(f'{self.alias}: {name} invalid options: a FILTER_SPEC and a SCOPE',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        while start < len(data):
            length = int.from_bytes(data[start:start + 2], 'big') if len(data) - start >= 4 else 0
            if not 4 <= length <= len(data) - start:
                raise ProtocolError(f'{self.alias}: {name} invalid policy element length at octet '
                                    f'{RSVP_OBJECT_HEADER_LENGTH + start}')
            elements.append(Data_PolicyElement(length=length, p_type=Enum_PType.get(int.from_bytes(
                data[start + 2:start + 4], 'big')), information=data[start + 4:start + length]))
            start += length
        return Data_PolicyData(data_offset=offset, reserved=reserved, options=tuple(options),
                               elements=tuple(elements))

    def _read_obj_resv_confirm(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                               data: 'bytes') -> 'Data_ResvConfirm | bytes':
        """Read a RESV_CONFIRM object of C-Type 1 or 2 (:rfc:`2205#appendix-A.14`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        """
        if c_type not in (1, 2):
            return data
        address, _ = self._read_rsvp_address(self._rsvp_name('Class-Num', class_num), c_type, data, 0)
        return Data_ResvConfirm(address=address)

    def _read_obj_label(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'bytes') -> 'Data_Label | bytes':
        """Read an RSVP_LABEL object of C-Type 1 (:rfc:`3209#section-4.1`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        if c_type != 1:
            return data
        if len(data) != 4:
            raise ProtocolError(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: '
                                f'{RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        return Data_Label(label=int.from_bytes(data, 'big'))

    def _read_obj_label_request(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int', data: 'bytes'
                                ) -> 'Data_LabelRequest | Data_ATMLabelRequest | Data_FrameRelayLabelRequest | bytes':
        """Read a LABEL_REQUEST object of C-Type 1, 2 or 3 (:rfc:`3209#section-4.2`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of its C-Type's size.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Frame Relay label
                range whose DLI is neither 0 nor 2, and for each DLCI setting a
                bit past the 10 a DLI of 0 gives.

        """
        if c_type not in (1, 2, 3):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) != (4 if c_type == 1 else 12):
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        # NOTE: Each Reserved field "MUST be ignored on receipt" (RFC 3209 s4.2), so it is kept as read.
        reserved, l3pid = int.from_bytes(data[:2], 'big'), Enum_EtherType.get(int.from_bytes(data[2:4], 'big'))
        if c_type == 1:
            return Data_LabelRequest(reserved=reserved, l3pid=l3pid)
        if c_type == 2:
            low, high = int.from_bytes(data[4:6], 'big'), int.from_bytes(data[8:10], 'big')
            return Data_ATMLabelRequest(reserved=reserved, l3pid=l3pid, merge=bool(low >> 15),
                                        min_reserved=low >> 12 & 0b111, min_vpi=low & 0xFFF,
                                        min_vci=int.from_bytes(data[6:8], 'big'), max_reserved=high >> 12,
                                        max_vpi=high & 0xFFF, max_vci=int.from_bytes(data[10:], 'big'))
        low, high = int.from_bytes(data[4:8], 'big'), int.from_bytes(data[8:], 'big')
        dli = low >> 23 & 0b11
        if dli not in (0, 2):
            report(f'{self.alias}: {name} invalid DLI: {dli}', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        for bound, dlci in (('Minimum', low & 0x7FFFFF), ('Maximum', high & 0x7FFFFF)):
            if not dli and dlci >> 10:
                report(f'{self.alias}: {name} {bound} DLCI {dlci} past the 10 bits of DLI 0',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_FrameRelayLabelRequest(reserved=reserved, l3pid=l3pid, min_reserved=low >> 25, dli=dli,
                                           min_dlci=low & 0x7FFFFF, max_reserved=high >> 23, max_dlci=high & 0x7FFFFF)

    def _read_obj_route(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'bytes') -> 'Data_Route | bytes':
        """Read an EXPLICIT_ROUTE or RECORD_ROUTE object of C-Type 1 (:rfc:`3209#section-4.3`, :rfc:`3209#section-4.4`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` holds no subobject, which is an error
                (:rfc:`3209#section-4.3.4.1`, :rfc:`3209#section-4.4.1`), or a
                subobject runs past it or has a Length below 2, which leaves the
                next none to start at.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :meth:`_read_rsvp_subobject` warns.

        """
        if c_type != 1:
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if not data:
            raise ProtocolError(f'{self.alias}: {name} no subobject')
        # NOTE: Wireshark's verdict on a subobject breaking its Length is the one on the route as a whole.
        mimic = engine_verdict(_MIMIC_RULES, 'contents', class_num, c_type, len(data), *self._rsvp_after,
                               data)  # type: Optional[Verdict]
        subobjects, offset = [], 0  # type: list[Data_Subobject], int
        while offset < len(data):
            length = data[offset + 1] if len(data) - offset >= 2 else 0
            if length < 2 or offset + length > len(data):
                raise ProtocolError(f'{self.alias}: {name} invalid subobject length at octet {offset}')
            subobjects.append(self._read_rsvp_subobject(name, class_num == Enum_ClassNum.EXPLICIT_ROUTE,
                                                        data[offset:offset + length], mimic))
            offset += length
        return Data_Route(subobjects=tuple(subobjects))

    def _read_obj_hello(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'bytes') -> 'Data_Hello | bytes':
        """Read a HELLO REQUEST or ACK object, of C-Type 1 or 2 (:rfc:`3209#section-5.2`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of 8 octets.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a zero Src_Instance.

        """
        if c_type not in (1, 2):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) != 8:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        instance = int.from_bytes(data[:4], 'big')
        if not instance:
            report(f'{self.alias}: {name} zero Src_Instance', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_Hello(src_instance=instance, dst_instance=int.from_bytes(data[4:], 'big'))

    def _read_obj_challenge(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                            data: 'bytes') -> 'Data_Challenge | bytes':
        """Read a CHALLENGE object of C-Type 1 (:rfc:`2747#section-4.3`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` is not of 16 octets.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Reserved field that
                is not zero.

        """
        if c_type != 1:
            return data
        name = self._rsvp_name('Class-Num', class_num)
        if len(data) != 16:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        reserved = int.from_bytes(data[:2], 'big')
        if reserved:
            report(f'{self.alias}: {name} Reserved not zero: {reserved:#06x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_Challenge(reserved=reserved, key_identifier=int.from_bytes(data[2:8], 'big'), cookie=data[8:])

    def _read_obj_session_attribute(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                                    data: 'bytes') -> 'Data_SessionAttribute | Data_RASessionAttribute | bytes':
        """Read a SESSION_ATTRIBUTE object of C-Type 7, or 1 with resource affinities (:rfc:`3209#section-4.7`).

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            Parsed contents; ``data`` itself for another C-Type.

        Raises:
            ProtocolError: If ``data`` does not hold the fields ahead of the
                Session Name and the Name Length octets of it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Setup or Holding
                Priority past 7, or padding of octets other than NULL; under
                :envvar:`PCAPKIT_MIMIC` ``wireshark``, on a construction too,
                for a NUL ahead of another octet of the Session Name.

        """
        if c_type not in (1, 7):
            return data
        name = self._rsvp_name('Class-Num', class_num)
        fixed = 16 if c_type == 1 else 4
        if len(data) < fixed or len(data) < fixed + data[fixed - 1]:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        setup, holding, flags, end = data[fixed - 4], data[fixed - 3], data[fixed - 2], fixed + data[fixed - 1]
        if max(setup, holding) > RSVP_MAX_PRIORITY:
            report(f'{self.alias}: {name} priority past {RSVP_MAX_PRIORITY}: {setup}, {holding}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        # NOTE: ``dissect_rsvp_session_attribute`` flags a NUL ahead of another octet of the name (#3316).
        if data[fixed:end].rstrip(b'\x00').count(0):
            report(f'{self.alias}: {name} Session Name holds a NUL: {data[fixed:end]!r}', refused=None,
                   verdict=engine_verdict(_MIMIC_RULES, 'name'))
        check_padding(data[end:], name=f'{self.alias}: {name} Session Name',
                      verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        fields = {'setup_priority': setup, 'holding_priority': holding, 'local_protection': bool(flags & 0x01),
                  'label_recording': bool(flags & 0x02), 'se_style': bool(flags & 0x04), 'reserved': flags >> 3,
                  'name': data[fixed:end], 'padding': data[end:]}  # type: dict[str, Any]
        if c_type == 7:
            return Data_SessionAttribute(**fields)
        return Data_RASessionAttribute(exclude_any=int.from_bytes(data[:4], 'big'),
                                       include_any=int.from_bytes(data[4:8], 'big'),
                                       include_all=int.from_bytes(data[8:12], 'big'), **fields)

    def _make_msg_unknown(self, type_: 'Enum_MessageType', data: 'Any') -> 'bytes':
        """Make a body with no format registered.

        Args:
            type_: Message Type.
            data: The body, which has no format to make but no octets by.

        Returns:
            No octets.

        Raises:
            ProtocolError: If ``data`` is not empty.

        """
        if data:
            raise ProtocolError(f'{self.alias}: {self._rsvp_name("Type", type_)} invalid body: {data!r}')
        return b''

    def _make_msg_objects(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                          data: 'Iterable[Data_Object | Mapping[str, Any] | bytes]') -> 'bytes':
        """Make a body of objects.

        Args:
            type_: Message Type.
            data: The objects, as :meth:`make` takes them.

        Returns:
            The objects' octets.

        Raises:
            ProtocolError: As :meth:`make` raises for an object.

        """
        items = list(data)
        return b''.join(self._make_rsvp_object(item, cut=index == len(items) - 1 and cut_at(self) is not None)
                        for index, item in enumerate(items))

    def _make_obj_unknown(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',  # pylint: disable=unused-argument
                          data: 'Mapping[str, Any]') -> 'bytes':
        """Make contents with no format registered.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, of which there are none.

        Raises:
            ProtocolError: Always, as there is no format to make them by.

        """
        raise ProtocolError(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} has no format for '
                            f'contents {dict(data)!r}')

    def _make_obj_session(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                          data: 'Data_Session | Mapping[str, Any]') -> 'bytes':
        """Make a SESSION object of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``address``, ``protocol``, ``police``,
                ``reserved`` and ``port``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, or a field does not fit.
            FieldValueError: If ``address`` is not of its C-Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        flags = self._make_uint(data.get('police', False), bits=1, name=f'{name} police') | \
            self._make_uint(data.get('reserved', 0), bits=7, name=f'{name} reserved') << 1
        return self._make_rsvp_address(name, c_type, data.get('address', 0)) + bytes((
            self._make_index(data.get('protocol', Enum_TransType.UDP), Enum_TransType, bits=8, name=f'{name} protocol'),
            flags,
        )) + self._make_pack(self._make_uint(data.get('port', 0), bits=16, name=f'{name} port'), size=2)

    def _make_obj_hop(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                      data: 'Data_Hop | Mapping[str, Any]') -> 'bytes':
        """Make an RSVP_HOP object of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``address`` and ``lih``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, or ``lih`` does not fit.
            FieldValueError: If ``address`` is not of its C-Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        return self._make_rsvp_address(name, c_type, data.get('address', 0)) + \
            self._make_pack(self._make_uint(data.get('lih', 0), bits=32, name=f'{name} lih'), size=4)

    def _make_obj_integrity(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                            data: 'Data_Integrity | Mapping[str, Any]') -> 'bytes':
        """Make an INTEGRITY object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``handshake``, ``flags``, ``reserved``,
                ``key_identifier``, ``sequence_number`` and ``digest``, written
                as given, not computed, and 16 zero octets when not given, an
                HMAC-MD5 digest's size (:rfc:`2747#section-2.1`).

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, a field does not fit, or
                ``digest`` is not octets.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        digest = data.get('digest', bytes(16))
        if not isinstance(digest, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {name} invalid digest: {digest!r}')
        flags = self._make_uint(data.get('handshake', False), bits=1, name=f'{name} handshake') << 7 | \
            self._make_uint(data.get('flags', 0), bits=7, name=f'{name} flags')
        return bytes((flags, self._make_uint(data.get('reserved', 0), bits=8, name=f'{name} reserved'))) + \
            self._make_pack(self._make_uint(data.get('key_identifier', 0), bits=48, name=f'{name} key_identifier'),
                            size=6) + \
            self._make_pack(self._make_uint(data.get('sequence_number', 0), bits=64, name=f'{name} sequence_number'),
                            size=8) + bytes(digest)

    def _make_obj_time_values(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'Data_TimeValues | Mapping[str, Any]') -> 'bytes':
        """Make a TIME_VALUES object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``refresh_period``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, or ``refresh_period`` does
                not fit.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        return self._make_pack(self._make_uint(data.get('refresh_period', 0), bits=32, name=f'{name} refresh_period'),
                               size=4)

    @_layout(lambda data: Data_SubCodeErrorSpec if data.get('code', 0) in _SUB_CODED else Data_ErrorSpec)
    def _make_obj_error_spec(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                             data: 'Data_ErrorSpec | Data_SubCodeErrorSpec | Mapping[str, Any]') -> 'bytes':
        """Make an ERROR_SPEC object of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``address``, ``in_place``,
                ``not_guilty``, ``path_state_removed``, ``reserved``, ``code``,
                an :class:`~pcapkit.const.rsvp.error_code.ErrorCode` member or
                its :class:`int`, and ``value``, a member of the registry of
                sub-codes IANA keeps for ``code`` or its :class:`int`, an
                :class:`int` for a code it keeps none for. For Error Code 1, 12
                or 21, also ``ss``, ``u`` and ``r``, and ``value`` is the
                sub-code of the low 12 bits, a member packing as its
                :class:`int` even where those bits leave the registry out.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, or a field does not fit.
            FieldValueError: If ``address`` is not of its C-Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        flags = self._make_uint(data.get('in_place', False), bits=1, name=f'{name} in_place') | \
            self._make_uint(data.get('not_guilty', False), bits=1, name=f'{name} not_guilty') << 1 | \
            self._make_uint(data.get('path_state_removed', False), bits=1, name=f'{name} path_state_removed') << 2 | \
            self._make_uint(data.get('reserved', 0), bits=5, name=f'{name} reserved') << 3
        address = self._make_rsvp_address(name, c_type, data.get('address', 0))
        code = self._make_index(data.get('code', Enum_ErrorCode.Confirmation), Enum_ErrorCode, bits=8,
                                name=f'{name} code')
        registry = _ERROR_VALUES.get(code)
        bits, high = 16, 0
        if code in _SUB_CODED:
            # NOTE: ss, u and r head the Error Value, the sub-code its low 12 bits (RFC 2205 appendix B); a member
            #       packs as its int even where they leave its registry out, as the width alone decides refusals.
            bits = 12
            high = self._make_uint(data.get('ss', 0), bits=2, name=f'{name} ss') << 14 | \
                self._make_uint(data.get('u', False), bits=1, name=f'{name} u') << 13 | \
                self._make_uint(data.get('r', False), bits=1, name=f'{name} r') << 12
        value = (self._make_uint(data.get('value', 0), bits=bits, name=f'{name} value') if registry is None
                 else self._make_index(data.get('value', 0), registry.klass, bits=bits, name=f'{name} value'))
        return address + bytes((flags, code)) + self._make_pack(high | value, size=2)

    def _make_obj_scope(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'Data_Scope | Mapping[str, Any]') -> 'bytes':
        """Make a SCOPE object of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``addresses``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, or ``addresses`` is no
                sequence of addresses.
            FieldValueError: If an address is not of its C-Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1, 2))
        addresses = data.get('addresses', ())
        if isinstance(addresses, (str, bytes, bytearray, Mapping)) or not isinstance(addresses, Iterable):
            raise ProtocolError(f'{self.alias}: invalid {name} addresses: {addresses!r}')
        return b''.join(self._make_rsvp_address(name, c_type, address) for address in addresses)

    def _make_obj_style(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'Data_Style | Mapping[str, Any]') -> 'bytes':
        """Make a STYLE object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``flags``, ``reserved``, ``sharing``
                and ``selection``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, or a field does not fit.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        vector = self._make_uint(data.get('reserved', 0), bits=19, name=f'{name} reserved') << 5 | \
            self._make_uint(data.get('sharing', 0), bits=2, name=f'{name} sharing') << 3 | \
            self._make_uint(data.get('selection', 0), bits=3, name=f'{name} selection')
        return bytes((self._make_uint(data.get('flags', 0), bits=8, name=f'{name} flags'),)) + \
            self._make_pack(vector, size=3)

    def _make_obj_intserv(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                          data: 'Data_IntServ | Mapping[str, Any]') -> 'bytes':
        """Make an Integrated Services FLOWSPEC, SENDER_TSPEC or ADSPEC object of C-Type 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``version`` (``0``), ``reserved``,
                ``length`` (computed when not given) and ``fragments``, each a
                fragment's data model or a mapping of its fields: ``service``,
                ``break_bit``, ``reserved``, ``length`` and ``parameters``,
                each a parameter's data model or a mapping of its fields:
                ``number``, ``invalid``, ``flags``, ``length`` and ``data``,
                raw octets, or the fields of the format of its number.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 2, ``version`` is not 0 but under
                :envvar:`PCAPKIT_MIMIC` ``wireshark``, a
                sequence holds no fragments or parameters, a parameter is a
                data model its number or fragment gives no format, its data is
                not of whole 32-bit words, or a field does not fit.
            UnexpectedKeyword: If a mapping holds a key besides its format's
                fields (:issue:`3572`).

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (2,))
        if isinstance(data, Info):
            if not isinstance(data, Data_IntServ):
                raise ProtocolError(f'{self.alias}: {name} invalid contents: {type(data).__name__}')
        else:
            self._check_keywords(data, ('version', 'reserved', 'length', 'fragments'), name=name)
        version = self._make_uint(data.get('version', RSVP_INTSERV_VERSION), bits=4, name=f'{name} version')
        if version != RSVP_INTSERV_VERSION:
            report(f'{self.alias}: {name} no format for version {version}',
                   verdict=engine_verdict(_MIMIC_RULES, 'intserv_version'), structural=True)
        body = b''.join(self._make_intserv_fragment(name, class_num, item)
                        for item in self._make_rsvp_items(name, 'fragments', data.get('fragments', ())))
        return self._make_pack(version << 12 | self._make_uint(data.get('reserved', 0), bits=12,
                                                               name=f'{name} reserved'), size=2) + \
            self._make_pack(self._make_intserv_length(name, data.get('length'), body), size=2) + body

    def _make_obj_filter_spec(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'Data_FilterSpec | Data_FlowLabelFilterSpec | Mapping[str, Any]') -> 'bytes':
        """Make a FILTER_SPEC or SENDER_TEMPLATE object of C-Type 1, 2 or 3.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``address``, ``reserved`` and, for
                C-Type 1 or 2, ``port``, or for C-Type 3, ``flow_label``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is none of them, ``data`` is a data
                model of another C-Type's layout, or a field does not fit.
            UnexpectedKeyword: If ``data`` holds a key besides its C-Type's
                fields, as ``port`` for C-Type 3 (:issue:`3572`).
            FieldValueError: If ``address`` is not of its C-Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1, 2, 3))
        # NOTE: A field of the other layout would be dropped from the octets, so that they read back
        # otherwise (#3572), and a model of it holds one.
        if isinstance(data, Info):
            if not isinstance(data, Data_FlowLabelFilterSpec if c_type == 3 else Data_FilterSpec):
                raise ProtocolError(f'{self.alias}: {name} invalid contents for C-Type '
                                    f'{int(c_type)}: {type(data).__name__}')
        else:
            fields = ('address', 'reserved', 'flow_label' if c_type == 3 else 'port')
            self._check_keywords(data, fields, name=name)
        address = self._make_rsvp_address(name, 1 if c_type == 1 else 2, data.get('address', 0))
        if c_type == 3:
            return address + bytes((self._make_uint(data.get('reserved', 0), bits=8, name=f'{name} reserved'),)) + \
                self._make_pack(self._make_uint(data.get('flow_label', 0), bits=24, name=f'{name} flow_label'), size=3)
        return address + self._make_pack(self._make_uint(data.get('reserved', 0), bits=16, name=f'{name} reserved'),
                                         size=2) + \
            self._make_pack(self._make_uint(data.get('port', 0), bits=16, name=f'{name} port'), size=2)

    def _make_obj_policy_data(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                              data: 'Data_PolicyData | Mapping[str, Any]') -> 'bytes':
        """Make a POLICY_DATA object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``data_offset``, by default that of the
                Policy Element List, ``reserved``, ``options``, objects as
                :meth:`make` takes them, and ``elements``, each a policy
                element's ``length``, by default that of its octets, ``p_type``
                and ``information``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, ``options`` or ``elements``
                is no sequence, an option is a POLICY_DATA whose contents are
                not octets, or, on a fresh construction under unset or
                |dpkt|_, whose contents are octets, a field does not fit, or
                ``data_offset`` or a ``length`` is not that of what it frames;
                as :meth:`make` raises for an option.
            UnexpectedKeyword: If an element holds a key besides its fields
                (:issue:`3572`).

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        items = self._make_rsvp_items(name, 'options', data.get('options', ()))
        for item in items:
            # NOTE: A POLICY_DATA option would hold options in turn, without end, so only its octets
            # are made, and those on a rebuild, or where the engine mimicked reads them silently.
            if isinstance(item, Mapping) and 'class_num' in item and self._make_index(
                    item['class_num'], Enum_ClassNum, bits=8, name='class_num') == Enum_ClassNum.POLICY_DATA and (
                        not isinstance(item.get('contents', b''), (bytes, bytearray))
                        or constructing.get() == 'fields' and engine_verdict(_MIMIC_RULES, 'rsvp') is None):
                raise ProtocolError(f'{self.alias}: {name} invalid option: '
                                    f'{self._rsvp_name("Class-Num", Enum_ClassNum.POLICY_DATA)}')
        options = b''.join(map(self._make_rsvp_object, items))
        elements = b''
        for element in self._make_rsvp_items(name, 'elements', data.get('elements', ())):
            if not isinstance(element, Mapping):
                raise ProtocolError(f'{self.alias}: {name} invalid policy element: {element!r}')
            if not isinstance(element, Info):
                self._check_keywords(element, ('length', 'p_type', 'information'), name=f'{name} policy element')
            information = element.get('information', b'')
            if not isinstance(information, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: {name} invalid policy information: {information!r}')
            length = element.get('length', 4 + len(information))
            if length != 4 + len(information):
                raise ProtocolError(f'{self.alias}: {name} invalid policy element length: {length}, '
                                    f'where the element is {4 + len(information)} octets')
            elements += self._make_pack(self._make_uint(length, bits=16, name=f'{name} policy element length'),
                                        size=2) + \
                self._make_pack(self._make_index(element.get('p_type', 0), Enum_PType, bits=16,
                                                 name=f'{name} p_type'), size=2) + bytes(information)
        offset = data.get('data_offset', RSVP_OBJECT_HEADER_LENGTH + 4 + len(options))
        if offset != RSVP_OBJECT_HEADER_LENGTH + 4 + len(options):
            raise ProtocolError(f'{self.alias}: {name} invalid Data Offset: {offset}, where the Policy Element '
                                f'List is at octet {RSVP_OBJECT_HEADER_LENGTH + 4 + len(options)}')
        return self._make_pack(self._make_uint(offset, bits=16, name=f'{name} data_offset'), size=2) + \
            self._make_pack(self._make_uint(data.get('reserved', 0), bits=16, name=f'{name} reserved'), size=2) + \
            options + elements

    def _make_obj_resv_confirm(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                               data: 'Data_ResvConfirm | Mapping[str, Any]') -> 'bytes':
        """Make a RESV_CONFIRM object of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``address``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither.
            FieldValueError: If ``address`` is not of its C-Type's family.

        """
        return self._make_rsvp_address(self._rsvp_name('Class-Num', class_num), c_type, data.get('address', 0))

    def _make_obj_label(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'Data_Label | Mapping[str, Any]') -> 'bytes':
        """Make an RSVP_LABEL object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``label``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, or ``label`` does not fit.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        return self._make_pack(self._make_uint(data.get('label', 0), bits=32, name=f'{name} label'), size=4)

    def _make_obj_label_request(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                                data: 'Data_LabelRequest | Data_ATMLabelRequest | Data_FrameRelayLabelRequest | '
                                      'Mapping[str, Any]') -> 'bytes':
        """Make a LABEL_REQUEST object of C-Type 1, 2 or 3.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``reserved`` and ``l3pid`` (IPv4 when
                not given), then for C-Type 2 ``merge``, ``min_reserved``,
                ``min_vpi``, ``min_vci``, ``max_reserved``, ``max_vpi`` and
                ``max_vci``, or for C-Type 3 ``min_reserved``, ``dli`` (``2``
                when not given), ``min_dlci``, ``max_reserved`` and
                ``max_dlci``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is none of them, ``data`` is a data
                model of another C-Type's layout, or a field does not fit.
            UnexpectedKeyword: If ``data`` holds a key besides its C-Type's
                fields (:issue:`3572`).

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1, 2, 3))
        layout = int(c_type)
        # NOTE: A field of another layout would be dropped from the octets, so that they read back
        # otherwise (#3572), and a model of it holds one.
        if isinstance(data, Info):
            if not isinstance(data, (Data_LabelRequest, Data_ATMLabelRequest, Data_FrameRelayLabelRequest)[layout - 1]):
                raise ProtocolError(f'{self.alias}: {name} invalid contents for C-Type {layout}: '
                                    f'{type(data).__name__}')
        else:
            self._check_keywords(data, ('reserved', 'l3pid') + (
                (), ('merge', 'min_reserved', 'min_vpi', 'min_vci', 'max_reserved', 'max_vpi', 'max_vci'),
                ('min_reserved', 'dli', 'min_dlci', 'max_reserved', 'max_dlci'),
            )[layout - 1], name=name)
        octets = self._make_pack(self._make_uint(data.get('reserved', 0), bits=16, name=f'{name} reserved'),
                                 size=2) + \
            self._make_pack(self._make_index(data.get('l3pid', Enum_EtherType.Internet_Protocol_version_4),
                                             Enum_EtherType, bits=16, name=f'{name} l3pid'), size=2)
        if layout == 1:
            return octets
        if layout == 2:
            low = self._make_uint(data.get('merge', False), bits=1, name=f'{name} merge') << 15 | \
                self._make_uint(data.get('min_reserved', 0), bits=3, name=f'{name} min_reserved') << 12 | \
                self._make_uint(data.get('min_vpi', 0), bits=12, name=f'{name} min_vpi')
            high = self._make_uint(data.get('max_reserved', 0), bits=4, name=f'{name} max_reserved') << 12 | \
                self._make_uint(data.get('max_vpi', 0), bits=12, name=f'{name} max_vpi')
            return octets + self._make_pack(low, size=2) + \
                self._make_pack(self._make_uint(data.get('min_vci', 0), bits=16, name=f'{name} min_vci'), size=2) + \
                self._make_pack(high, size=2) + \
                self._make_pack(self._make_uint(data.get('max_vci', 0), bits=16, name=f'{name} max_vci'), size=2)
        low = self._make_uint(data.get('min_reserved', 0), bits=7, name=f'{name} min_reserved') << 25 | \
            self._make_uint(data.get('dli', 2), bits=2, name=f'{name} dli') << 23 | \
            self._make_uint(data.get('min_dlci', 0), bits=23, name=f'{name} min_dlci')
        high = self._make_uint(data.get('max_reserved', 0), bits=9, name=f'{name} max_reserved') << 23 | \
            self._make_uint(data.get('max_dlci', 0), bits=23, name=f'{name} max_dlci')
        return octets + self._make_pack(low, size=4) + self._make_pack(high, size=4)

    def _make_obj_route(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'Data_Route | Mapping[str, Any]') -> 'bytes':
        """Make an EXPLICIT_ROUTE or RECORD_ROUTE object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``subobjects``, each a subobject's data
                model or a mapping of its fields: ``type``, ``loose`` for an
                EXPLICIT_ROUTE's, ``length`` (computed when not given), and
                ``contents``, raw octets, or the fields of the format of its
                Type, ``prefix_length`` 32 or 128 when not given.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, ``subobjects`` is no
                sequence of subobjects, a subobject is a data model of the other
                object's, or a field does not fit.
            UnexpectedKeyword: If a subobject holds a key besides its format's
                fields (:issue:`3572`).
            FieldValueError: If an address is not of its Type's family.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        subobjects = data.get('subobjects', ())
        if isinstance(subobjects, (str, bytes, bytearray, Mapping)) or not isinstance(subobjects, Iterable):
            raise ProtocolError(f'{self.alias}: invalid {name} subobjects: {subobjects!r}')
        explicit = class_num == Enum_ClassNum.EXPLICIT_ROUTE
        return b''.join(self._make_rsvp_subobject(name, explicit, item) for item in subobjects)

    def _make_obj_hello(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                        data: 'Data_Hello | Mapping[str, Any]') -> 'bytes':
        """Make a HELLO REQUEST or ACK object, of C-Type 1 or 2.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``src_instance`` and ``dst_instance``.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, or a field does not fit.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1, 2))
        return self._make_pack(self._make_uint(data.get('src_instance', 0), bits=32, name=f'{name} src_instance'),
                               size=4) + \
            self._make_pack(self._make_uint(data.get('dst_instance', 0), bits=32, name=f'{name} dst_instance'), size=4)

    def _make_obj_challenge(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                            data: 'Data_Challenge | Mapping[str, Any]') -> 'bytes':
        """Make a CHALLENGE object of C-Type 1.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. ``reserved``, ``key_identifier`` and
                ``cookie``, 8 zero octets when not given.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is not 1, a field does not fit, or
                ``cookie`` is not 8 octets.

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1,))
        return self._make_pack(self._make_uint(data.get('reserved', 0), bits=16, name=f'{name} reserved'), size=2) + \
            self._make_pack(self._make_uint(data.get('key_identifier', 0), bits=48, name=f'{name} key_identifier'),
                            size=6) + \
            self._make_octets(data.get('cookie', bytes(8)), size=8, name=f'{name} cookie')

    def _make_obj_session_attribute(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',
                                    data: 'Data_SessionAttribute | Data_RASessionAttribute | Mapping[str, Any]'
                                    ) -> 'bytes':
        """Make a SESSION_ATTRIBUTE object of C-Type 7, or 1 with resource affinities.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, i.e. for C-Type 1 ``exclude_any``,
                ``include_any`` and ``include_all``, then ``setup_priority``,
                ``holding_priority``, ``local_protection``,
                ``label_recording``, ``se_style``, ``reserved`` and ``name``,
                the octets of the Session Name, NULL padded when built.

        Returns:
            Contents.

        Raises:
            ProtocolError: If ``c_type`` is neither, ``data`` is a data model
                of the other C-Type's layout, or a field does not fit.
            UnexpectedKeyword: If ``data`` holds a key besides its C-Type's
                fields (:issue:`3572`).

        """
        name = self._rsvp_name('Class-Num', class_num)
        self._check_rsvp_c_type(name, c_type, (1, 7))
        affinities = ('exclude_any', 'include_any', 'include_all') if c_type == 1 else ()
        if isinstance(data, Info):
            if not isinstance(data, Data_RASessionAttribute if affinities else Data_SessionAttribute):
                raise ProtocolError(f'{self.alias}: {name} invalid contents for C-Type {int(c_type)}: '
                                    f'{type(data).__name__}')
        else:
            self._check_keywords(data, affinities + ('setup_priority', 'holding_priority', 'local_protection',
                                                     'label_recording', 'se_style', 'reserved', 'name', 'padding'),
                                name=name)
        session = data.get('name', b'')
        if not isinstance(session, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {name} invalid name: {session!r}')
        padding = data.get('padding', bytes(-len(session) % 4))
        if not isinstance(padding, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {name} invalid padding: {padding!r}')
        flags = self._make_uint(data.get('local_protection', False), bits=1, name=f'{name} local_protection') | \
            self._make_uint(data.get('label_recording', False), bits=1, name=f'{name} label_recording') << 1 | \
            self._make_uint(data.get('se_style', False), bits=1, name=f'{name} se_style') << 2 | \
            self._make_uint(data.get('reserved', 0), bits=5, name=f'{name} reserved') << 3
        return b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=32, name=f'{name} {key}'), size=4)
                        for key in affinities) + bytes((
            self._make_uint(data.get('setup_priority', 0), bits=8, name=f'{name} setup_priority'),
            self._make_uint(data.get('holding_priority', 0), bits=8, name=f'{name} holding_priority'),
            flags,
            self._make_uint(len(session), bits=8, name=f'{name} name length'),
        )) + bytes(session) + bytes(padding)

    @staticmethod
    def _mimic_rsvp_contents(class_num: 'Enum_ClassNum', c_type: 'IntEnum | int', size: 'int', captured: 'int',
                             wire: 'int', octets: 'bytes' = b'') -> 'Optional[Literal["accept", "refuse"]]':
        """What Wireshark does with contents breaking their format.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            size: Octets of the contents, as the Length gives them.
            captured: Octets the capture holds after the object, or, negated,
                those of it a cut leaves out.
            wire: Octets on the wire after the object.
            octets: The contents and the octets the capture holds after
                them, through which an EXPLICIT_ROUTE's or RECORD_ROUTE's
                subobject Lengths step.

        Returns:
            ``dissect_rsvp_session``, ``dissect_rsvp_hop``,
            ``dissect_rsvp_error``, ``dissect_rsvp_scope``,
            ``dissect_rsvp_template_filter``, ``dissect_rsvp_confirm`` and
            ``dissect_rsvp_hello`` read the fields of a SESSION, an RSVP_HOP,
            an ERROR_SPEC, a SCOPE, a FILTER_SPEC, a SENDER_TEMPLATE, a
            RESV_CONFIRM or a HELLO of C-Type 1 or 2,
            ``dissect_rsvp_label_request`` those of a LABEL_REQUEST of C-Type
            1, 2 or 3, and ``dissect_rsvp_integrity``,
            ``dissect_rsvp_time_values``, ``dissect_rsvp_style`` and
            ``dissect_rsvp_label`` those of an INTEGRITY, a TIME_VALUES, a
            STYLE or an RSVP_LABEL of C-Type 1, and
            ``dissect_rsvp_session_attribute`` those of a SESSION_ATTRIBUTE of
            C-Type 1 or 7 ahead of its Session Name, at their offsets whatever
            the Length, those of a short object out of the octets after it, and
            throw at the first the capture does not hold: ``'refuse'`` where it
            runs past the octets on the wire too (:issue:`3296`), and
            :obj:`None` where not, as a capture cut stays a short read
            (:issue:`2880`). ``'accept'`` where the capture holds them, and for
            other contents. ``dissect_rsvp_error`` reads no field of an
            ERROR_SPEC of no contents, ``dissect_rsvp_scope`` reads a SCOPE's
            addresses while the Length leaves octets, the last one whole, and
            ``dissect_rsvp_template_filter`` reads a FILTER_SPEC or
            SENDER_TEMPLATE of C-Type 3 as data, to the Length, as
            ``dissect_rsvp_policy`` reads a POLICY_DATA and
            ``dissect_rsvp_unknown`` a CHALLENGE, so only a cut inside it is
            :obj:`None`. ``dissect_rsvp_integrity`` reads an INTEGRITY's
            Keyed Message Digest by the Length less 20, and throws past the
            octets on the wire where that is negative but -1, which reads to
            the end of those captured. ``dissect_rsvp_ro_subobjects`` reads
            each subobject of an EXPLICIT_ROUTE or RECORD_ROUTE of C-Type 1 at
            its Type's offsets, stepping by its Length while inside the
            contents, the same way, and stops at a Length below 1, which it
            flags, :obj:`None` where the capture holds the fields before it.
            ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` and
            ``dissect_rsvp_adspec`` read a FLOWSPEC's, SENDER_TSPEC's or
            ADSPEC's Integrated Services contents of C-Type 2 the same way, as
            :meth:`_mimic_intserv_reads` steps through them, :obj:`None` where
            they flag them.

        """
        address, flagged = 4 if c_type == 1 else 16, False
        if class_num == Enum_ClassNum.SESSION and c_type in (1, 2):
            # NOTE: The Info column's summary of an IPv4 SESSION reads its Port ahead of its other fields.
            ends = [address + 4] if c_type == 1 else [address, address + 1, address + 2, address + 4]
        elif class_num == Enum_ClassNum.RSVP_HOP and c_type in (1, 2):
            ends = [address, address + 4]
        elif class_num == Enum_ClassNum.INTEGRITY and c_type == 1:
            # NOTE: The digest's negative length, at a Length below 19, throws past the octets on the wire.
            ends = [1, 8, 16] if size >= 15 else [1, 8, 16, size + wire + 1]
        elif class_num == Enum_ClassNum.TIME_VALUES and c_type == 1:
            ends = [4]
        elif class_num == Enum_ClassNum.ERROR_SPEC and c_type in (1, 2):
            ends = [address, address + 1, address + 2, address + 4] if size else []
        elif class_num == Enum_ClassNum.SCOPE and c_type in (1, 2):
            # NOTE: ``dissect_rsvp_scope`` reads an address at each multiple of its width below the Length.
            ends = list(range(address, size + address, address))
        elif class_num == Enum_ClassNum.STYLE and c_type == 1:
            ends = [1, 4]
        elif class_num in (Enum_ClassNum.FILTER_SPEC, Enum_ClassNum.SENDER_TEMPLATE) and c_type in (1, 2, 3):
            # NOTE: ``summary_template`` reads an IPv4 one's SrcPort ahead of its SrcAddress, and
            # ``dissect_rsvp_template_filter`` a Flow-label one's contents as data, to the Length.
            ends = [address + 4] if c_type == 1 else [address, address + 4] if c_type == 2 else [size]
        elif class_num == Enum_ClassNum.RESV_CONFIRM and c_type in (1, 2):
            ends = [address]
        elif class_num == Enum_ClassNum.RSVP_LABEL and c_type == 1:
            ends = [4]
        elif class_num == Enum_ClassNum.LABEL_REQUEST and c_type in (1, 2, 3):
            # NOTE: ``dissect_rsvp_label_request`` reads the L3PID first, then an ATM range's M bit
            # ahead of the 2 octets holding it, and a Frame Relay range's DLI ahead of its DLCIs.
            ends = [4] if c_type == 1 else [4, 5, 6, 8, 10, 12] if c_type == 2 else [4, 6, 8, 12]
        elif class_num == Enum_ClassNum.HELLO and c_type in (1, 2):
            ends = [4, 8]
        elif class_num in (Enum_ClassNum.POLICY_DATA, Enum_ClassNum.CHALLENGE) and c_type == 1:
            ends = [size]
        elif class_num in (Enum_ClassNum.EXPLICIT_ROUTE, Enum_ClassNum.ROUTE_RECORD) and c_type == 1:
            explicit, ends, offset = class_num == Enum_ClassNum.EXPLICIT_ROUTE, [], 0
            while offset < size:
                type_ = octets[offset] & 0x7F if explicit else octets[offset]
                ends.extend(offset + end for end in (_EXPLICIT_READS if explicit else _RECORD_READS).get(type_, (3,)))
                if offset + 1 >= len(octets) or octets[offset + 1] < 1:
                    flagged = offset + 1 < len(octets)
                    break
                offset += octets[offset + 1]
        elif class_num in (Enum_ClassNum.FLOWSPEC, Enum_ClassNum.SENDER_TSPEC, Enum_ClassNum.ADSPEC) and c_type == 2:
            ends, flagged = RSVP._mimic_intserv_reads(class_num, size, octets)
        elif class_num == Enum_ClassNum.SESSION_ATTRIBUTE and c_type in (1, 7):
            # NOTE: ``dissect_rsvp_session_attribute`` reads an LSP_TUNNEL_RA one's affinities ahead of the rest,
            # then the Session Name by its Name Length, flagging a NUL ahead of another octet of it.
            ends = [4, 8, 12, 13, 14, 15, 16] if c_type == 1 else [1, 2, 3, 4]
            if len(octets) >= ends[-1]:
                ends.append(ends[-1] + octets[ends[-1] - 1])
                flagged = bool(octets[ends[-2]:ends[-1]].rstrip(b'\x00').count(0))
        else:
            return 'accept'
        end = next((end for end in ends if end > size + captured), None)
        if end is None:
            return None if flagged else 'accept'
        return 'refuse' if end > size + wire else None

    def _read_rsvp_object(self, data: 'bytes', captured: 'int', wire: 'int', after: 'bytes' = b'') -> 'Data_Object':
        """Read an object.

        Args:
            data: The object's octets, to the end its Length gives, or to a
                capture cut inside its contents.
            captured: Octets the capture holds after the object, or, negated,
                those of it a cut leaves out.
            wire: Octets on the wire after the object.
            after: The octets the capture holds after the object.

        Returns:
            Parsed object; its contents as raw octets where they break their
            format, or a cut ends inside them.

        Raises:
            ProtocolError: If :attr:`__object__` names a method the class does
                not have; under :envvar:`PCAPKIT_MIMIC` ``wireshark``, for
                contents breaking their format, those a cut ends inside by
                their Length, that :meth:`_mimic_rsvp_contents` refuses.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        length = int.from_bytes(data[:2], 'big')
        class_num = Enum_ClassNum.get(data[2])
        c_type = self._read_rsvp_c_type(class_num, data[3])
        if length % 4:
            report(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: {length}, '
                   'not a multiple of 4', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        contents = data[RSVP_OBJECT_HEADER_LENGTH:]  # type: Data_ObjectContents | bytes
        size = length - RSVP_OBJECT_HEADER_LENGTH
        error = None  # type: Optional[str]
        # NOTE: A route's subobject rule takes Wireshark's verdict on the route, read on past it (#3296).
        self._rsvp_after = (captured, wire)  # pylint: disable=attribute-defined-outside-init
        if len(data) == length:
            parser, _ = self._lookup_rsvp('object', class_num)
            try:
                with CaughtByCaller(ProtocolError):
                    contents = parser(class_num, c_type, contents)
            except ProtocolError as exc:
                error = str(exc)
        elif not self._rsvp_fits(class_num, c_type, size):
            # NOTE: The Length and C-Type a cut leaves give the size as a whole object's do; only
            # the contents octets it lacks are the short read's (#2680, #2880).
            error = f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: {length}'
        if error is not None:
            # NOTE: Wireshark reads a short object's fields on out of the octets after it (#3296).
            report(error, verdict=engine_verdict(_MIMIC_RULES, 'contents', class_num, c_type, size, captured, wire,
                                                 data[RSVP_OBJECT_HEADER_LENGTH:] + after))
        return Data_Object(length=length, class_num=class_num, c_type=c_type, contents=contents)

    def _make_rsvp_object(self, data: 'Data_Object | Mapping[str, Any] | bytes', *, cut: 'bool' = False) -> 'bytes':
        """Make an object.

        Args:
            data: The object, as :meth:`make` takes it.
            cut: If ``data`` is the last object of a body
                :meth:`~pcapkit.protocols.protocol.Protocol.from_data` rebuilds
                from a capture cut, which may then end short of its ``length``,
                or be the octets of its header :meth:`read` read.

        Returns:
            The object's octets.

        Raises:
            ProtocolError: As :meth:`make` raises for an object.
            UnexpectedKeyword: If the object, or its contents, hold a key its
                builder never reads (:issue:`3572`).

        """
        if cut and isinstance(data, (bytes, bytearray)) and len(data) < RSVP_OBJECT_HEADER_LENGTH:
            return bytes(data)
        if not isinstance(data, Mapping) or 'class_num' not in data:
            raise ProtocolError(f'{self.alias}: invalid object: {data!r}')
        class_num = self._make_index(data['class_num'], Enum_ClassNum, bits=8, name='class_num')
        name = self._rsvp_name('Class-Num', class_num)
        with self._read_fields(data, self._make_rsvp_object, name=name) as fields:
            c_type, contents, length = fields.get('c_type', 1), fields.get('contents', b''), fields.get('length')
        registry = _C_TYPES.get(class_num)
        c_type = (self._make_uint(c_type, bits=8, name=f'{name} c_type') if registry is None
                  else self._make_index(c_type, registry.klass, bits=8, name=f'{name} c_type'))
        if isinstance(contents, (bytes, bytearray)):
            octets = bytes(contents)
        elif isinstance(contents, Mapping):
            _, constructor = self._lookup_rsvp('object', class_num)
            with self._read_fields(contents, constructor, name=name) as fields:
                octets = constructor(class_num, c_type, fields)
        else:
            raise ProtocolError(f'{self.alias}: {name} invalid contents: {contents!r}')
        size = RSVP_OBJECT_HEADER_LENGTH + len(octets)
        if length is None:
            length = size
        elif length != size and not (cut and isinstance(length, int) and length > size):
            raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the object is {size} octets')
        return self._make_pack(self._make_uint(length, bits=16, name=f'{name} length'), size=2) + \
            bytes((class_num, c_type)) + octets

    def _read_rsvp_subobject(self, name: 'str', explicit: 'bool', data: 'bytes',
                             mimic: 'Optional[Verdict]') -> 'Data_Subobject':
        """Read a subobject of an EXPLICIT_ROUTE (:rfc:`3209#section-4.3.3`) or RECORD_ROUTE (:rfc:`3209#section-4.4.1`).

        Args:
            name: The object, for the warning.
            explicit: If the object is an EXPLICIT_ROUTE, whose subobjects lead with an L bit.
            data: The subobject, to the end its Length gives.
            mimic: What the engine mimicked does with the route, as
                :func:`~pcapkit.utilities.conformance.engine_verdict` gives it,
                through :meth:`_mimic_rsvp_contents` under Wireshark.

        Returns:
            Parsed subobject; its contents as raw octets for a Type with no format.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a Length below 4, not
                a multiple of 4, or not its Type's; the subobject is kept as raw
                octets.

        """
        loose, type_ = (bool(data[0] >> 7), data[0] & 0x7F) if explicit else (False, data[0])
        length, size = len(data), (_EXPLICIT_SIZES if explicit else _RECORD_SIZES).get(type_)
        # NOTE: A Label is its header and the contents of the RSVP_LABEL it copies, 4 octets of C-Type 1.
        if size is not None and type_ == 3 and length >= size:
            size = size + 4 if data[3] == 1 else length
        if length % 4 or size not in (None, length):
            report(f'{self.alias}: {name} subobject {type_} invalid length: {length}', verdict=mimic)
            size = None
        if size is None:
            if explicit:
                return Data_ExplicitSubobject(loose=loose, type=type_, length=length, contents=data[2:])
            return Data_RecordSubobject(type=type_, length=length, contents=data[2:])
        if type_ == _AS_SUBOBJECT:
            return Data_ASSubobject(loose=loose, type=type_, length=length, as_number=int.from_bytes(data[2:], 'big'))
        if type_ == 3:
            contents = Data_Label(label=int.from_bytes(data[4:], 'big')) if data[3] == 1 else data[4:]
            return Data_LabelSubobject(type=type_, length=length, global_label=bool(data[2] & 0x01),
                                       reserved=data[2] >> 1, c_type=data[3], contents=contents)
        address = ipaddress.ip_address(data[2:-2])
        if explicit:
            return Data_IPPrefixSubobject(loose=loose, type=type_, length=length, address=address,
                                          prefix_length=data[-2], reserved=data[-1])
        return Data_IPAddressSubobject(type=type_, length=length, address=address, prefix_length=data[-2],
                                       local_protection_available=bool(data[-1] & 0x01),
                                       local_protection_in_use=bool(data[-1] & 0x02), reserved=data[-1] >> 2)

    def _make_rsvp_subobject(self, name: 'str', explicit: 'bool', data: 'Data_Subobject | Mapping[str, Any]') -> 'bytes':
        """Make a subobject of an EXPLICIT_ROUTE or RECORD_ROUTE.

        Args:
            name: The object, for the error message.
            explicit: If the object is an EXPLICIT_ROUTE.
            data: The subobject, as :meth:`_make_obj_route` takes it.

        Returns:
            The subobject's octets.

        Raises:
            ProtocolError: As :meth:`_make_obj_route` raises.
            UnexpectedKeyword: As :meth:`_make_obj_route` raises.
            FieldValueError: As :meth:`_make_obj_route` raises.

        """
        if not isinstance(data, Mapping):
            raise ProtocolError(f'{self.alias}: {name} invalid subobject: {data!r}')
        type_ = self._make_uint(data.get('type', 1), bits=7 if explicit else 8, name=f'{name} subobject type')
        sub = f'{name} subobject {type_}'
        layouts = ((Data_RecordSubobject, Data_IPAddressSubobject, None, Data_LabelSubobject),
                   (Data_ExplicitSubobject, Data_IPPrefixSubobject, Data_ASSubobject, None))[explicit]
        # NOTE: A Type with a format is built by it, but from raw ``contents`` as one kept as octets.
        layout = (0 if type_ not in (_EXPLICIT_SIZES if explicit else _RECORD_SIZES)
                  else 3 if type_ == 3 else 2 if type_ == _AS_SUBOBJECT else 1)
        if isinstance(data, Info):
            layout = 0 if isinstance(data, layouts[0]) else layout
            if not isinstance(data, layouts[layout] or ()):
                raise ProtocolError(f'{self.alias}: {sub} invalid subobject: {type(data).__name__}')
        else:
            layout = 0 if 'contents' in data and layout != 3 else layout
            self._check_keywords(data, ('loose',) * explicit + ('type', 'length') + (
                ('contents',),
                ('address', 'prefix_length', 'reserved') if explicit else
                ('address', 'prefix_length', 'local_protection_available', 'local_protection_in_use', 'reserved'),
                ('as_number',),
                ('global_label', 'reserved', 'c_type', 'contents'),
            )[layout], name=sub)
        head = bytes(((self._make_uint(data.get('loose', False), bits=1, name=f'{sub} loose') << 7 if explicit else 0)
                      | type_,))
        if layout == 0:
            octets = data.get('contents', b'')
            if not isinstance(octets, (bytes, bytearray)):
                raise ProtocolError(f'{self.alias}: {sub} invalid contents: {octets!r}')
            octets = bytes(octets)
        elif layout == 1:
            address = parse_ip_address(data.get('address', 0), f'{self.alias}: {sub} address',
                                       version=4 if type_ == 1 else 6).packed
            last = self._make_uint(data.get('reserved', 0), bits=8 if explicit else 6, name=f'{sub} reserved')
            if not explicit:
                last = last << 2 | self._make_uint(data.get('local_protection_in_use', False), bits=1,
                                                   name=f'{sub} local_protection_in_use') << 1 | \
                    self._make_uint(data.get('local_protection_available', False), bits=1,
                                    name=f'{sub} local_protection_available')
            octets = address + bytes((self._make_uint(data.get('prefix_length', len(address) * 8), bits=8,
                                                      name=f'{sub} prefix_length'), last))
        elif layout == 2:
            octets = self._make_pack(self._make_uint(data.get('as_number', 0), bits=16, name=f'{sub} as_number'),
                                     size=2)
        else:
            c_type, label = self._make_uint(data.get('c_type', 1), bits=8, name=f'{sub} c_type'), data.get('contents', 0)
            if isinstance(label, (bytes, bytearray)):
                label = bytes(label)
            elif isinstance(label, (int, Mapping)) and c_type == 1:
                value = label if isinstance(label, int) else label.get('label', 0)
                label = self._make_pack(self._make_uint(value, bits=32, name=f'{sub} label'), size=4)
            else:
                raise ProtocolError(f'{self.alias}: {sub} invalid contents: {label!r}')
            octets = bytes((self._make_uint(data.get('global_label', False), bits=1, name=f'{sub} global_label') |
                            self._make_uint(data.get('reserved', 0), bits=7, name=f'{sub} reserved') << 1,
                            c_type)) + label
        length = data.get('length')
        if length is not None and length != 2 + len(octets):
            raise ProtocolError(f'{self.alias}: {sub} invalid length: {length}, where it is {2 + len(octets)} octets')
        return head + bytes((self._make_uint(2 + len(octets), bits=8, name=f'{sub} length'),)) + octets

    def _read_intserv_parameter(self, name: 'str', class_num: 'Enum_ClassNum', service: 'Enum_IntServService',
                                data: 'bytes', mimic: 'Optional[Verdict]') -> 'Data_IntServParameter':
        """Read a parameter of an Integrated Services fragment.

        Args:
            name: The object, for the warning.
            class_num: Class-Num of the object, of which a FLOWSPEC alone
                carries an RSpec, and an ADSPEC alone the general
                characterization parameters and composed C and D terms.
            service: The service of the fragment.
            data: The parameter, to the end its length gives.
            mimic: What the engine mimicked does with the contents, as
                :func:`~pcapkit.utilities.conformance.engine_verdict` gives it,
                through :meth:`_mimic_rsvp_contents` under Wireshark.

        Returns:
            Parsed parameter; its data as raw octets for a number given no
            format there.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a length not that of
                its format, which keeps the parameter as raw octets; for a
                TOKEN_BUCKET_TSPEC rate or bucket size that is not positive and
                finite, a peak rate that is negative or NaN, or a minimum
                policed unit or maximum packet size of zero, or the first above
                the second (:rfc:`2215#section-3.6`), or for the Guaranteed
                service a rate, bucket size or peak rate below 1, or a peak
                rate below the rate (:rfc:`2212`); for an RSpec rate below 1,
                negative or NaN (:rfc:`2212`); for an ADSPEC's composed IS hop
                count outside 1 to 255 (:rfc:`2215#section-3.2`), or path
                bandwidth that is negative, infinite or NaN
                (:rfc:`2215#section-3.3`); under :envvar:`PCAPKIT_MIMIC`
                ``wireshark``, on a construction too, for a number Wireshark
                gives no format.

        """
        number, words = data[0], int.from_bytes(data[2:4], 'big')
        guaranteed = service == Enum_IntServService.Guaranteed_service
        fields = {'number': Enum_IntServParameter.get(number) if number < 128 else number,
                  'invalid': bool(data[1] >> 7), 'flags': data[1] & 0x7F, 'length': words}  # type: dict[str, Any]
        # NOTE: ``dissect_rsvp_tspec`` and ``dissect_rsvp_flowspec`` flag a number they give no format (#3359).
        if number not in _INTSERV_READS[class_num]:
            report(f'{self.alias}: {name} parameter {number} unknown to Wireshark', refused=None,
                   verdict=engine_verdict(_MIMIC_RULES, 'parameter'))
        formatted = self._intserv_formatted(class_num, service, number)
        if formatted and words != _INTSERV_WORDS[number]:
            report(f'{self.alias}: {name} parameter {number} invalid length: {words}', verdict=mimic)
            formatted = False
        if not formatted:
            return Data_RawParameter(data=data[4:], **fields)
        if formatted == 3:
            count = int.from_bytes(data[4:8], 'big')
            # NOTE: The composed IS hop count runs from 1 to 255, the bound on IP hop count (RFC 2215 s3.2).
            if number == Enum_IntServParameter.NUMBER_OF_IS_HOPS_composed and not 1 <= count <= 255:
                report(f'{self.alias}: {name} invalid IS hop count: {count}',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            return Data_IntegerParameter(value=count, **fields)
        if formatted == 4:
            bandwidth = self._read_intserv_float(data[4:8])
            if not 0.0 <= bandwidth < math.inf or math.copysign(1.0, bandwidth) < 0:
                report(f'{self.alias}: {name} invalid path bandwidth: {bandwidth!r}',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            return Data_FloatParameter(value=bandwidth, **fields)
        least = 1.0 if guaranteed else 0.0
        if number == _GUARANTEED_RSPEC:
            rate = self._read_intserv_float(data[4:8])
            if not rate >= 1.0 or math.copysign(1.0, rate) < 0:
                report(f'{self.alias}: {name} RSpec invalid rate: {rate!r}',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
            return Data_GuaranteedRSpec(rate=rate, slack=int.from_bytes(data[8:12], 'big'), **fields)
        rate, size, peak = (self._read_intserv_float(data[index:index + 4]) for index in (4, 8, 12))
        low, high = int.from_bytes(data[16:20], 'big'), int.from_bytes(data[20:24], 'big')
        ruled_out = []  # type: list[str]
        for term, value in (('rate', rate), ('bucket size', size), ('peak rate', peak)):
            # NOTE: The peak rate alone may be zero or infinite (RFC 2215 s3.6), and no sign negative.
            valid = value >= least if term == 'peak rate' else least <= value < math.inf and value > 0
            if not valid or math.copysign(1.0, value) < 0:
                ruled_out.append(term)
                report(f'{self.alias}: {name} TSpec invalid {term}: {value!r}',
                       verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        # NOTE: A Guaranteed peak rate is at least the rate (RFC 2212); one its own check rules out is not compared.
        if guaranteed and 'peak rate' not in ruled_out and peak < rate:
            report(f'{self.alias}: {name} TSpec invalid peak rate: {peak!r}, below the rate {rate!r}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        if not 0 < low <= high:
            report(f'{self.alias}: {name} TSpec invalid minimum policed unit and maximum packet size: '
                   f'{low}, {high}', verdict=engine_verdict(_MIMIC_RULES, 'rsvp'))
        return Data_TokenBucketTSpec(rate=rate, bucket_size=size, peak_rate=peak, min_policed_unit=low,
                                     max_packet_size=high, **fields)

    def _make_intserv_fragment(self, name: 'str', class_num: 'Enum_ClassNum',
                               data: 'Data_IntServFragment | Mapping[str, Any]') -> 'bytes':
        """Make a per-service data fragment of Integrated Services contents.

        Args:
            name: The object, for the error message.
            class_num: Class-Num of the object.
            data: The fragment, as :meth:`_make_obj_intserv` takes it.

        Returns:
            The fragment's octets.

        Raises:
            ProtocolError: As :meth:`_make_obj_intserv` raises.
            UnexpectedKeyword: As :meth:`_make_obj_intserv` raises.

        """
        if not isinstance(data, Mapping) or isinstance(data, Info) and not isinstance(data, Data_IntServFragment):
            raise ProtocolError(f'{self.alias}: {name} invalid fragment: {data!r}')
        if not isinstance(data, Info):
            self._check_keywords(data, ('service', 'break_bit', 'reserved', 'length', 'parameters'), name=name)
        service = self._make_index(data.get('service', Enum_IntServService.Generic), Enum_IntServService, bits=8,
                                   name=f'{name} service')
        body = b''.join(self._make_intserv_parameter(f'{name} service {int(service)}', class_num, service, item)
                        for item in self._make_rsvp_items(name, 'parameters', data.get('parameters', ())))
        return bytes((service, self._make_uint(data.get('break_bit', False), bits=1, name=f'{name} break_bit') << 7 |
                      self._make_uint(data.get('reserved', 0), bits=7, name=f'{name} service reserved'))) + \
            self._make_pack(self._make_intserv_length(name, data.get('length'), body), size=2) + body

    def _make_intserv_parameter(self, name: 'str', class_num: 'Enum_ClassNum', service: 'int',
                                data: 'Data_IntServParameter | Mapping[str, Any]') -> 'bytes':
        """Make a parameter of an Integrated Services fragment.

        Args:
            name: The fragment, for the error message.
            class_num: Class-Num of the object.
            service: The service of the fragment.
            data: The parameter, as :meth:`_make_obj_intserv` takes it.

        Returns:
            The parameter's octets.

        Raises:
            ProtocolError: As :meth:`_make_obj_intserv` raises.
            UnexpectedKeyword: As :meth:`_make_obj_intserv` raises.

        """
        if not isinstance(data, Mapping):
            raise ProtocolError(f'{self.alias}: {name} invalid parameter: {data!r}')
        number = self._make_uint(data.get('number', 127), bits=8, name=f'{name} parameter number')
        sub = f'{name} parameter {number}'
        layout = self._intserv_formatted(class_num, service, number)
        if isinstance(data, Info):
            layout = 0 if isinstance(data, Data_RawParameter) else layout
            if not isinstance(data, (Data_RawParameter, Data_TokenBucketTSpec, Data_GuaranteedRSpec,
                                     Data_IntegerParameter, Data_FloatParameter)[layout]):
                raise ProtocolError(f'{self.alias}: {sub} invalid parameter: {type(data).__name__}')
        else:
            layout = 0 if 'data' in data else layout
            self._check_keywords(data, ('number', 'invalid', 'flags', 'length') + (
                ('data',), ('rate', 'bucket_size', 'peak_rate', 'min_policed_unit', 'max_packet_size'),
                ('rate', 'slack'), ('value',), ('value',),
            )[layout], name=sub)
        if not layout:
            octets = data.get('data', b'')
            if not isinstance(octets, (bytes, bytearray)) or len(octets) % 4:
                raise ProtocolError(f'{self.alias}: {sub} invalid data: {octets!r}')
            octets = bytes(octets)
        elif layout == 1:
            octets = b''.join(self._make_intserv_float(sub, key, data.get(key, 0.0))
                              for key in ('rate', 'bucket_size', 'peak_rate')) + \
                b''.join(self._make_pack(self._make_uint(data.get(key, 0), bits=32, name=f'{sub} {key}'), size=4)
                         for key in ('min_policed_unit', 'max_packet_size'))
        elif layout == 2:
            octets = self._make_intserv_float(sub, 'rate', data.get('rate', 0.0)) + \
                self._make_pack(self._make_uint(data.get('slack', 0), bits=32, name=f'{sub} slack'), size=4)
        elif layout == 3:
            octets = self._make_pack(self._make_uint(data.get('value', 0), bits=32, name=f'{sub} value'), size=4)
        else:
            octets = self._make_intserv_float(sub, 'value', data.get('value', 0.0))
        return bytes((number, self._make_uint(data.get('invalid', False), bits=1, name=f'{sub} invalid') << 7 |
                      self._make_uint(data.get('flags', 0), bits=7, name=f'{sub} flags'))) + \
            self._make_pack(self._make_intserv_length(sub, data.get('length'), octets), size=2) + octets

    def _make_rsvp_items(self, name: 'str', key: 'str', items: 'Any') -> 'tuple[Any, ...]':
        """Check the fragments or parameters given for Integrated Services contents, or the options or
        policy elements for a POLICY_DATA, are a sequence.

        Args:
            name: The object or fragment, for the error message.
            key: ``fragments``, ``parameters``, ``options`` or ``elements``.
            items: What was given.

        Returns:
            ``items``, as a tuple.

        Raises:
            ProtocolError: If ``items`` is a string, octets, a mapping or no
                iterable.

        """
        if isinstance(items, (str, bytes, bytearray, Mapping)) or not isinstance(items, Iterable):
            raise ProtocolError(f'{self.alias}: invalid {name} {key}: {items!r}')
        return tuple(items)

    def _make_intserv_length(self, name: 'str', length: 'Any', body: 'bytes') -> 'int':
        """Check a length given for Integrated Services contents against the octets it counts.

        Args:
            name: The object, fragment or parameter, for the error message.
            length: The length given, in 32-bit words; :obj:`None` to compute it.
            body: The octets it counts.

        Returns:
            The length, in 32-bit words past the header.

        Raises:
            ProtocolError: If ``length`` is not that of ``body``, or ``body``
                does not fit a 16-bit length.

        """
        words = self._make_uint(len(body) // 4, bits=16, name=f'{name} length')
        if length is not None and length != words:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where it is {words} words')
        return words

    @staticmethod
    def _intserv_formatted(class_num: 'int', service: 'int', number: 'int') -> 'int':
        """Tell which format :mod:`pcapkit` gives a parameter number in a fragment.

        Args:
            class_num: Class-Num of the object.
            service: The service of the fragment.
            number: The parameter number.

        Returns:
            ``1`` for the TOKEN_BUCKET_TSPEC, in any fragment of a FLOWSPEC or
            SENDER_TSPEC; ``2`` for the Guaranteed service's RSpec, in that
            service's fragment of a FLOWSPEC; ``3`` for a 32-bit unsigned
            integer, an ADSPEC's composed IS hop count, minimum path latency or
            path MTU in any fragment, or composed C or D term in its Guaranteed
            service fragment; ``4`` for a single-precision floating point
            number, an ADSPEC's path bandwidth in any fragment; ``0`` for none.

        """
        guaranteed = service == Enum_IntServService.Guaranteed_service
        if class_num == Enum_ClassNum.ADSPEC:
            if number in _GUARANTEED_TERMS and guaranteed or number in _ADSPEC_GENERAL:
                return 4 if number == Enum_IntServParameter.AVAILABLE_PATH_BANDWIDTH_composed else 3
            return 0
        if number == 127:
            return 1
        return 2 if number == _GUARANTEED_RSPEC and class_num == Enum_ClassNum.FLOWSPEC and guaranteed else 0

    @staticmethod
    def _read_intserv_float(data: 'bytes') -> 'float':
        """Read a single-precision IEEE floating point number (:rfc:`2210`, appendix 1).

        Args:
            data: Its 4 octets.

        Returns:
            The number; a NaN with its payload, which a conversion through C
            ``float`` quiets before Python 3.14.

        """
        bits = int.from_bytes(data, 'big')
        if bits & 0x7F800000 == 0x7F800000 and bits & 0x7FFFFF:
            double = bits >> 31 << 63 | 0x7FF << 52 | (bits & 0x7FFFFF) << 29
            return cast('float', struct.unpack('>d', double.to_bytes(8, 'big'))[0])
        return cast('float', struct.unpack('>f', data)[0])

    def _make_intserv_float(self, name: 'str', key: 'str', value: 'Any') -> 'bytes':
        """Make a single-precision IEEE floating point number.

        Args:
            name: The parameter, for the error message.
            key: The field.
            value: The number, a NaN's payload kept, as
                :meth:`_read_intserv_float` reads it.

        Returns:
            Its 4 octets.

        Raises:
            ProtocolError: If ``value`` is no real number, or past the range of
                a single-precision one.

        """
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ProtocolError(f'{self.alias}: {name} invalid {key}: {value!r}')
        if math.isnan(value):
            bits = int.from_bytes(struct.pack('>d', value), 'big')
            return (bits >> 63 << 31 | 0xFF << 23 | ((bits >> 29) & 0x7FFFFF or 0x400000)).to_bytes(4, 'big')
        try:
            return struct.pack('>f', value)
        except OverflowError:
            raise ProtocolError(f'{self.alias}: {name} invalid {key}: {value!r}') from None

    @staticmethod
    def _mimic_intserv_reads(class_num: 'int', size: 'int', octets: 'bytes') -> 'tuple[list[int], bool]':
        """Where ``dissect_rsvp_flowspec``, ``dissect_rsvp_tspec`` or ``dissect_rsvp_adspec`` reads Integrated
        Services contents.

        Args:
            class_num: Class-Num of the object.
            size: Octets of the contents, as the Length gives them.
            octets: The contents and the octets the capture holds after them.

        Returns:
            The octets past each field it reads, in its order, and whether it
            flags the contents. It reads the message header, then while the
            Length leaves octets each fragment's header and, to the fragment's
            length, each parameter's header and the fields it reads of the
            parameter's number whatever its length, flagging a number it
            reads none of. For
            a FLOWSPEC, it flags contents below a message header, or leaving
            below a fragment header, reading no field of them. For an ADSPEC,
            it counts the octets left by each parameter's length rather than
            by the fragment's.

        """
        flowspec, adspec = class_num == Enum_ClassNum.FLOWSPEC, class_num == Enum_ClassNum.ADSPEC
        ends, flagged, left, offset = [], False, size - 4, 4  # type: list[int], bool, int, int
        if flowspec and size < 4:
            return ends, True
        ends.extend((1, 4))
        while left > 0:
            if flowspec and left < 4:
                return ends, True
            ends.extend((offset + 1, offset + 4))
            if len(octets) < offset + 4:
                return ends, flagged
            words, done, left, offset = int.from_bytes(octets[offset + 2:offset + 4], 'big'), 0, left - 4, offset + 4
            while done < words:
                ends.extend((offset + 1, offset + 4))
                if len(octets) < offset + 4:
                    return ends, flagged
                reads = _INTSERV_READS[class_num].get(octets[offset])
                flagged = flagged or reads is None
                ends.extend(offset + end for end in reads or ())
                step = int.from_bytes(octets[offset + 2:offset + 4], 'big') + 1
                done, offset = done + step, offset + step * 4
                left -= step * 4 if adspec else 0
            left -= 0 if adspec else words * 4
        return ends, flagged

    @staticmethod
    def _read_rsvp_c_type(class_num: 'Enum_ClassNum', c_type: 'int') -> 'IntEnum | int':
        """Resolve a C-Type by its class's registry.

        Args:
            class_num: Class-Num.
            c_type: C-Type.

        Returns:
            The member of the C-Type registry IANA keeps for ``class_num``;
            ``c_type`` itself for a class it keeps none for.

        """
        registry = _C_TYPES.get(class_num)
        return c_type if registry is None else registry.klass.get(c_type)

    def _rsvp_fits(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int', size: 'int') -> 'bool':
        """Tell whether contents are of a size the format :attr:`__object__` registers for a class reads.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            size: Octets of the contents, as the Length gives them.

        Returns:
            Whether ``size`` is that of the address and the 4 octets after it,
            which :meth:`_read_obj_session`, :meth:`_read_obj_hop` and
            :meth:`_read_obj_error_spec` read for C-Type 1 or 2 and
            :meth:`_read_obj_filter_spec` for C-Type 1, 2 or 3; of the address
            alone, which :meth:`_read_obj_resv_confirm` reads for C-Type 1 or 2;
            of one address or more, which :meth:`_read_obj_scope` reads for
            C-Type 1 or 2; of the 4 octets :meth:`_read_obj_time_values`,
            :meth:`_read_obj_style` and :meth:`_read_obj_label` read for
            C-Type 1; of the 4, or with a label range 12, octets
            :meth:`_read_obj_label_request` reads for C-Type 1, or 2 or 3; and
            of the 8 :meth:`_read_obj_hello` reads for C-Type 1 or 2; of the 16
            :meth:`_read_obj_challenge` reads, and of the 16 ahead of the Keyed
            Message Digest, or the 4 ahead of the Option List, at least, which
            :meth:`_read_obj_integrity` and :meth:`_read_obj_policy_data` read,
            for C-Type 1; of one subobject or more, which
            :meth:`_read_obj_route` reads for C-Type 1; of the fields ahead of
            the Session Name, at least, which
            :meth:`_read_obj_session_attribute` reads for C-Type 1 or 7; and of
            the message header, at least, which :meth:`_read_obj_intserv` reads
            for C-Type 2.
            :data:`True` for another format or C-Type, whose size no header
            gives.

        """
        entry = self._lookup_registry(self.__object__, class_num)  # type: Any
        address = 4 if c_type == 1 else 16
        if entry in ('session', 'hop', 'error_spec') and c_type in (1, 2) or \
                entry == 'filter_spec' and c_type in (1, 2, 3):
            return size == address + 4
        if entry == 'scope' and c_type in (1, 2):
            return size > 0 and not size % address
        if entry == 'resv_confirm' and c_type in (1, 2):
            return size == address
        if entry in ('time_values', 'style', 'label') and c_type == 1:
            return size == 4
        if entry == 'label_request' and c_type in (1, 2, 3):
            return size == (4 if c_type == 1 else 12)
        if entry == 'hello' and c_type in (1, 2):
            return size == 8
        if entry == 'integrity' and c_type == 1:
            return size >= 16
        if entry == 'challenge' and c_type == 1:
            return size == 16
        if entry == 'policy_data' and c_type == 1:
            return size >= 4
        if entry == 'route' and c_type == 1:
            return size > 0
        if entry == 'session_attribute' and c_type in (1, 7):
            return size >= (16 if c_type == 1 else 4)
        if entry == 'intserv' and c_type == 2:
            return size >= 4
        return True

    def _read_rsvp_address(self, name: 'str', c_type: 'IntEnum | int', data: 'bytes',
                           size: 'int') -> 'tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, bytes]':
        """Read the address contents open with, of the family their C-Type gives: 1 IPv4, another IPv6.

        Args:
            name: The object, for the error message.
            c_type: C-Type.
            data: Contents.
            size: Octets of the contents past the address.

        Returns:
            The address, and the octets past it.

        Raises:
            ProtocolError: If ``data`` is not of the address and ``size``
                octets.

        """
        width = 4 if c_type == 1 else 16
        if len(data) != width + size:
            raise ProtocolError(f'{self.alias}: {name} invalid length: {RSVP_OBJECT_HEADER_LENGTH + len(data)}')
        return ipaddress.ip_address(data[:width]), data[width:]

    def _make_rsvp_address(self, name: 'str', c_type: 'IntEnum | int', value: 'Any') -> 'bytes':
        """Make an address of the family a C-Type gives: 1 IPv4, 2 IPv6.

        Args:
            name: The object, for the error message.
            c_type: C-Type.
            value: Address.

        Returns:
            The address's octets.

        Raises:
            ProtocolError: If ``c_type`` is neither.
            FieldValueError: If ``value`` is not of its family.

        """
        self._check_rsvp_c_type(name, c_type, (1, 2))
        return parse_ip_address(value, f'{self.alias}: {name} address', version=4 if c_type == 1 else 6).packed

    def _check_rsvp_c_type(self, name: 'str', c_type: 'IntEnum | int', c_types: 'tuple[int, ...]') -> 'None':
        """Check contents are made for a C-Type their class gives a format.

        Args:
            name: The object, for the error message.
            c_type: C-Type.
            c_types: The C-Types of a format.

        Raises:
            ProtocolError: If ``c_type`` is none of ``c_types``.

        """
        if c_type not in c_types:
            raise ProtocolError(f'{self.alias}: {name} no format for C-Type {int(c_type)}')

    @staticmethod
    def _rsvp_name(kind: 'str', code: 'Any') -> 'str':
        """Name a message or an object in a message.

        Args:
            kind: ``Type`` or ``Class-Num``.
            code: Its code.

        Returns:
            ``[${kind} ${code}]``.

        """
        return f'[{kind} {int(code)}]'


#: Each site's verdicts, ``{site: {engine: verdict}}``, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them: Wireshark's
#: ``dissect_rsvp_msg_tree`` (:file:`epan/dissectors/packet-rsvp.c`) and Scapy 2.8.0's
#: ``RSVP`` (:file:`scapy/contrib/rsvp.py`), as DPKT has no RSVP (:ref:`mimic-mode-rsvp`).
_MIMIC_RULES = {
    # A Vers other than 1, which both engines read as 1's.
    'version': {'wireshark': 'accept', 'scapy': 'accept'},
    # An RSVP Length below the header's, which Wireshark reads as the header alone.
    'length': {'wireshark': 'accept'},
    # Integrated Services contents of a version other than 0, which Wireshark makes as 0's.
    'intserv_version': {'wireshark': 'accept'},
    # A message breaking a rule, which Wireshark flags none of, and Scapy checks none of.
    'rsvp': {'wireshark': 'accept', 'scapy': 'accept'},
    # Contents breaking their format, where Wireshark reads silently, or throws at a field past
    # the octets captured, given what RSVP._mimic_rsvp_contents takes.
    'contents': {'wireshark': RSVP._mimic_rsvp_contents, 'scapy': 'accept'},  # pylint: disable=protected-access
    # A NUL ahead of another octet of a Session Name, and an Integrated Services parameter number
    # given no format, which Wireshark flags.
    'name': {'wireshark': 'flag'},
    'parameter': {'wireshark': 'flag'},
}  # type: dict[str, dict[str, Union[Verdict, Callable[..., Optional[Verdict]]]]]
