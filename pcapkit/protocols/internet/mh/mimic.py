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
    from typing import Literal, Optional

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES', 'ani_suboption_length_mimic', 'option_length_mimic']


def option_length_mimic(engine: 'str', option: 'Schema', mismatch: 'LengthMismatch',
                        ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a mobility option whose ``Option Length`` disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        option: Option unpacked schema, by its fields.
        mismatch: How its ``Option Length`` disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-mh` lists for each engine: Wireshark
        flags a long one and refuses a short one, but for a few types, and
        Scapy frames an option its classes fix the fields of by them
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.mh.schema` (:issue:`4338`).

    """
    code = option['type']
    if engine == 'wireshark':
        # NOTE: ``proto_reg_handoff_mip6`` registers a ``mip6.option`` dissector for these types; the
        # others are marked as not dissected, as unset.
        if not (Enum_Option.PadN <= code <= Enum_Option.Local_Mobility_Anchor_Address_Option
                or Enum_Option.Redirect_Capability_Mobility_Option <= code <= Enum_Option.Access_Network_Identifier
                or code == Enum_Option.Delegated_Mobile_Network_Prefix):
            return None
        if mismatch.declared > mismatch.fields:
            return 'accept' if code in (Enum_Option.MN_ID_OPTION_TYPE, Enum_Option.GRE_Key_Option,
                                        Enum_Option.Redirect_Mobility_Option) else None
        if code == Enum_Option.MN_ID_OPTION_TYPE:
            return 'accept'
        return None if code in (Enum_Option.Care_of_Test, Enum_Option.Delegated_Mobile_Network_Prefix) else 'refuse'
    # NOTE: ``moboptcls`` maps these types to classes of fixed fields, the others to ones sized by
    # ``olen`` or to ``MIP6OptUnknown``.
    if engine == 'scapy':
        return 'fields' if mismatch.fields <= mismatch.left and code in (
            Enum_Option.Binding_Refresh_Advice, Enum_Option.Alternate_Care_of_Address, Enum_Option.Nonce_Indices,
            Enum_Option.Authorization_Data, Enum_Option.Mobile_Network_Prefix_Option,
            Enum_Option.Mobility_Header_Link_Layer_Address_option, Enum_Option.MESG_ID_OPTION_TYPE,
            Enum_Option.CGA_Parameters_Request, Enum_Option.Care_of_Test_Init,
        ) else 'accept'
    return None


def ani_suboption_length_mimic(engine: 'str', suboption: 'Schema',
                               mismatch: 'LengthMismatch',  # pylint: disable=unused-argument
                               ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an ANI sub-option whose length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        suboption: Sub-option unpacked schema, by its fields.
        mismatch: How its length disagrees with them.

    Returns:
        ``'fields'`` for a Network-Identifier or Geo-Location sub-option under
        Wireshark, as ``dissect_pmip6_opt_acc_net_id`` reads them by their
        fields, otherwise :data:`None`, as unset, as :ref:`mimic-mode-mh` lists
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.mh.schema` (:issue:`4338`).

    """
    if engine == 'wireshark' and suboption['type'] in (Enum_ANISuboption.Network_Identifier,
                                                       Enum_ANISuboption.Geo_Location):
        return 'fields'
    return None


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
)
