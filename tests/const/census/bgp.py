# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.bgp`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.bgp.afi:AFI': 'int',
    'pcapkit.const.bgp.as_path_segment:ASPathSegment': 'int',
    'pcapkit.const.bgp.capability:Capability': 'int',
    'pcapkit.const.bgp.cease:Cease': 'int',
    'pcapkit.const.bgp.error_code:ErrorCode': 'int',
    'pcapkit.const.bgp.fsm_error:FSMError': 'int',
    'pcapkit.const.bgp.message_header_error:MessageHeaderError': 'int',
    'pcapkit.const.bgp.message_type:MessageType': 'int',
    'pcapkit.const.bgp.open_message_error:OpenMessageError': 'int',
    'pcapkit.const.bgp.optional_parameter:OptionalParameter': 'int',
    'pcapkit.const.bgp.origin:Origin': 'int',
    'pcapkit.const.bgp.path_attribute:PathAttribute': 'int',
    'pcapkit.const.bgp.route_refresh_error:RouteRefreshError': 'int',
    'pcapkit.const.bgp.route_refresh_subtype:RouteRefreshSubtype': 'int',
    'pcapkit.const.bgp.safi:SAFI': 'int',
    'pcapkit.const.bgp.update_message_error:UpdateMessageError': 'int',
}
