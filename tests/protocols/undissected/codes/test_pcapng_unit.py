# -*- coding: utf-8 -*-
"""The PCAP-NG block types and options with no per-entry handler (#3008).

The families of :file:`examples/generators/option_families/pcapng.py`. Each code reaches
the generic reader, :meth:`PCAPNG._read_block_unknown
<pcapkit.protocols.misc.pcapng.protocol.PCAPNG._read_block_unknown>` and its siblings.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class PCAPNGCodesTests(_ledger.CodesLedger):
    """PCAP-NG block, option, record and secrets types."""

    FAMILY_MODULE = 'pcapng'

    UNDISSECTED = {
        'pcapng-block': (),
        'pcapng-option': (),
        'pcapng-record': (),
        'pcapng-secrets': (),
    }
    FORMATLESS = {
        'pcapng-block': {
            'Reserved_0x00000000': 'draft-tuexen-opsawg-pcapng-03 section 11.1: Reserved',
        },
    }
    WONTFIX = {
        'pcapng-block': {
            'IRIG_Timestamp_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'ARINC_429_in_AFDX_Encapsulation_Information_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Hone_Project_Machine_Info_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Hone_Project_Connection_Event_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Machine_Info_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_1':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_FD_List_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Event_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Interface_List_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_User_List_Block':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_2':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Event_Block_with_flags':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_3':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_4':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_5':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_6':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
            'Sysdig_Process_Info_Block_version_7':
                '#3026: no published format: registered without one, or defined only in its project\'s code',
        },
    }

    def codes(self, label: 'str') -> 'dict[str, Any]':
        """Options as the registry keys them: one option code means one thing per block type."""
        if label != 'pcapng-option':
            return super().codes(label)
        from pcapkit.const.pcapng.option_type import OptionType
        from pcapkit.protocols.misc.pcapng.protocol import _option_key

        code_name = _ledger.generator(self, 'options').code_name
        return {code_name(_option_key(member)): _option_key(member) for member in OptionType}
