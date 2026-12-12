# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.ntp`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.ntp.control_opcode:ControlOpcode': 'int',
    'pcapkit.const.ntp.extension_field:ExtensionField': 'int',
    'pcapkit.const.ntp.kiss_code:KissCode': 'str',
    'pcapkit.const.ntp.leap_indicator:LeapIndicator': 'int',
    'pcapkit.const.ntp.mode:Mode': 'int',
    'pcapkit.const.ntp.reference_id:ReferenceID': 'str',
}
