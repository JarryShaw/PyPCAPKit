# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.bgpv2`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.bgpv2.error_code:ErrorCode': 'int',
    'pcapkit.const.bgpv2.message_type:MessageType': 'int',
    'pcapkit.const.bgpv2.open_message_error:OpenMessageError': 'int',
    'pcapkit.const.bgpv2.path_attribute:PathAttribute': 'int',
    'pcapkit.const.bgpv2.update_message_error:UpdateMessageError': 'int',
}
