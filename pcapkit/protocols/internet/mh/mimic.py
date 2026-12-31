# -*- coding: utf-8 -*-
"""Mimic Mode Tables for MH
==============================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for MH, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.mh.ani_suboption import ANISuboption as Enum_ANISuboption
from pcapkit.const.mh.option import Option as Enum_Option
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES']

#: The options ``moboptcls`` in Scapy 2.8.0 maps to classes of fixed fields, the others to ones sized by
#: ``olen`` or to ``MIP6OptUnknown``.
_SCAPY_FIXED_OPTIONS = (
    Enum_Option.Binding_Refresh_Advice, Enum_Option.Alternate_Care_of_Address, Enum_Option.Nonce_Indices,
    Enum_Option.Authorization_Data, Enum_Option.Mobile_Network_Prefix_Option,
    Enum_Option.Mobility_Header_Link_Layer_Address_option, Enum_Option.MESG_ID_OPTION_TYPE,
    Enum_Option.CGA_Parameters_Request, Enum_Option.Care_of_Test_Init,
)


def _wireshark_undissected(option: 'Schema', mismatch: 'LengthMismatch') -> 'bool':  # pylint: disable=unused-argument
    """Whether Wireshark marks a mobility option as not dissected.

    ``proto_reg_handoff_mip6`` registers a ``mip6.option`` dissector for the
    types this leaves out alone.

    """
    code = option['type']
    return not (Enum_Option.PadN <= code <= Enum_Option.Local_Mobility_Anchor_Address_Option
                or Enum_Option.Redirect_Capability_Mobility_Option <= code <= Enum_Option.Access_Network_Identifier
                or code == Enum_Option.Delegated_Mobile_Network_Prefix)


#: Each site's verdicts, by engine, on an option value or a code its RFC refuses
#: or is silent on (:ref:`mimic-mode-mh`). Wireshark's :file:`packet-mip6.c`
#: reads each silently, and Scapy's :file:`scapy/layers/inet6.py` the MH-LLA
#: Option-Code and the CGA Parameters.
MIMIC_RULES = RuleSet(
    Rule('lla_code', ('wireshark', 'scapy'), 'accept'),
    Rule('cga_collision_count', ('wireshark', 'scapy'), 'accept'),
    Rule('cga_public_key', ('wireshark', 'scapy'), 'accept'),
    Rule('ipv4_hoa_prefix_zero', 'wireshark', 'accept'),
    Rule('ipv4_hoa_prefix_length', 'wireshark', 'accept'),
    Rule('ipv6_ap_prefix_length', 'wireshark', 'accept'),
    Rule('redirect_flags', 'wireshark', 'accept'),
    Rule('closed', 'wireshark', 'accept'),
    # A mobility option whose Option Length disagrees with its fields, as ``OptionField`` asks of it:
    # Wireshark flags a long one and refuses a short one, but for a few types, and Scapy frames one its
    # classes fix the fields of by them, but where they run past the list (#3296).
    Rule('option_length', 'wireshark', None, when=_wireshark_undissected),
    Rule('option_length', 'wireshark', 'accept', when=lambda option, mismatch: (
        mismatch.declared > mismatch.fields and option['type'] in (
            Enum_Option.MN_ID_OPTION_TYPE, Enum_Option.GRE_Key_Option, Enum_Option.Redirect_Mobility_Option))),
    Rule('option_length', 'wireshark', None, when=lambda option, mismatch: mismatch.declared > mismatch.fields),
    Rule('option_length', 'wireshark', 'accept',
         when=lambda option, mismatch: option['type'] == Enum_Option.MN_ID_OPTION_TYPE),
    Rule('option_length', 'wireshark', None, when=lambda option, mismatch: option['type'] in (
        Enum_Option.Care_of_Test, Enum_Option.Delegated_Mobile_Network_Prefix)),
    Rule('option_length', 'wireshark', 'refuse'),
    Rule('option_length', 'scapy', 'fields',
         when=lambda option, mismatch: mismatch.fields <= mismatch.left and option['type'] in _SCAPY_FIXED_OPTIONS),
    Rule('option_length', 'scapy', 'accept'),
    # An ANI sub-option whose length disagrees with its fields: ``dissect_pmip6_opt_acc_net_id`` reads a
    # Network-Identifier or Geo-Location one by its fields; any other is as unset (#3296).
    Rule('ani_suboption_length', 'wireshark', 'fields', when=lambda suboption, mismatch: suboption['type'] in (
        Enum_ANISuboption.Network_Identifier, Enum_ANISuboption.Geo_Location)),
)
