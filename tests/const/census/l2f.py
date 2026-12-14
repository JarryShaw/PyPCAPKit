# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.l2f`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.l2f.auth_type:AuthType': 'int',
    'pcapkit.const.l2f.close_reason:CloseReason': 'flag',
    'pcapkit.const.l2f.close_suboption:CloseSuboption': 'int',
    'pcapkit.const.l2f.conf_suboption:ConfSuboption': 'int',
    'pcapkit.const.l2f.message_type:MessageType': 'int',
    'pcapkit.const.l2f.open_suboption:OpenSuboption': 'int',
    'pcapkit.const.l2f.protocol:Protocol': 'int',
}
