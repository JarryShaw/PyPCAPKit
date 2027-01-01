# -*- coding: utf-8 -*-
"""The data model of a generator case's own item, and its rebuilds, for the #3602 tests.

:file:`examples/generators/options.py` builds each case inside a carrier, and a
family's ``build`` takes the item's keywords, or a mapping in their place. A
rebuild "from the model" hands it the parsed item's data model, and one "from
:meth:`~pcapkit.corekit.infoclass.Info.to_dict`" the model's dictionary, so that
each reaches the item's builder as its keywords under the model's names.
:data:`ITEMS` says where in the carrier's parse each family's item is.

:func:`parsed_model`, :func:`find_item`, :func:`item_at` and :func:`replace_item` walk a
parsed collection to an item's data model and swap one in, for the #4046, #4056 and #4074
tests.

"""
from __future__ import annotations

import inspect
from typing import TYPE_CHECKING

from tests._support import load_source
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable


def generator() -> 'Any':
    """:file:`examples/generators/options.py`, loaded by path."""
    return load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                       register=True)


def _first(items: 'Any', key: 'Any') -> 'Any':
    """The first item of ``items`` under ``key``."""
    return items.getlist(key)[0]


def _mptcp(info: 'Any', code: 'Any') -> 'Any':
    from pcapkit.const.tcp.option import Option as Enum_Option
    return _first(info.options, Enum_Option.Multipath_TCP)


def _cga_extension(info: 'Any', code: 'Any') -> 'Any':
    from pcapkit.const.mh.option import Option as Enum_Option
    return _first(_first(info.options, Enum_Option.CGA_Parameters).parameters[0].extensions, code)


def _pcapng_option(info: 'Any', code: 'Any') -> 'Any':
    return _first(info.options, generator().FAMILY_MODULES['pcapng']._pcapng_option_enum(code))


def _sctp_cause(info: 'Any', code: 'Any') -> 'Any':
    from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
    return _first(_first(info.chunks, Enum_Chunk.Operation_Error).error, code)


def _sctp_parameter(info: 'Any', code: 'Any') -> 'Any':
    from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
    return _first(_first(info.chunks, Enum_Chunk.Heartbeat_Request).parameters, code)


#: Where each family's item is in the parse of its carrier: ``(info, code)`` to the
#: item's data model, ``info`` being the carrier's parsed data model.
ITEMS = {
    'tcp-option': lambda info, code: _first(info.options, code),
    'tcp-mptcp': _mptcp,
    'ipv4-option': lambda info, code: _first(info.options, code),
    'hopopt-option': lambda info, code: _first(info.options, code),
    'ipv6-opts-option': lambda info, code: _first(info.options, code),
    'dccp-option': lambda info, code: _first(info.options, code),
    'hip-parameter': lambda info, code: _first(info.parameters, code),
    'httpv2-frame': lambda info, code: info,
    'icmpv4-type': lambda info, code: info,
    'icmpv6-type': lambda info, code: info,
    'ipv6-route-type': lambda info, code: info,
    'ipv6-route-srh-tlv': lambda info, code: _first(info.tlvs, code),
    'icmpv6-nd-option': lambda info, code: _first(info.options, code),
    'icmp-extension-object': lambda info, code: info.extension.objects[0],
    'icmp-mobility-subtype': lambda info, code: info.body,
    'icmp-card-option': lambda info, code: info.body.options[0],
    'icmp-cxtp-message': lambda info, code: info.body,
    'icmp-fmipv4-option': lambda info, code: info.body.options[0],
    'mh-option': lambda info, code: _first(info.options, code),
    'mh-multicast': lambda info, code: _first(info.options, code[0]),
    'mh-extension': _cga_extension,
    'pcapng-option': _pcapng_option,
    'pcapng-record': lambda info, code: _first(info.records, code),
    'pcapng-secrets': lambda info, code: info.secrets_data,
    'sctp-chunk': lambda info, code: _first(info.chunks, code),
    'sctp-parameter': _sctp_parameter,
    'sctp-cause': _sctp_cause,
}  # type: dict[str, Callable[[Any, Any], Any]]


def item(family: 'Any', code: 'Any', octets: bytes) -> 'Any':
    """The data model of the item of ``code`` that ``octets``, built by ``family``, carry."""
    return ITEMS[family.label](family.parse(octets).info, code)


def rebuilds(family: 'Any', code: 'Any', octets: bytes) -> 'tuple[bytes, bytes]':
    """``octets`` rebuilt by ``family`` from its item's data model, and from that model's dictionary."""
    model = item(family, code, octets)
    return bytes(family.build(code, model)), bytes(family.build(code, model.to_dict()))


def parsed_model(collection: 'Any', code: 'Any') -> 'Any':
    """The data model of the item of ``code`` in a parsed collection, or its value's where it holds one."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    if isinstance(collection, OrderedMultiDict):
        found = next(value for key, value in collection.items(multi=True) if key == code)
    elif isinstance(collection, (list, tuple)):
        found = next(value[1] if isinstance(value, tuple) else value for value in collection
                     if isinstance(value, Info) or (isinstance(value, tuple) and isinstance(value[-1], Info)))
    else:
        found = collection
    for key in ('data', 'value', 'rdata'):
        if isinstance(found.get(key), Info):
            return found[key]
    return found


def find_item(value: 'Any', code: 'Any', path: 'tuple[Any, ...]' = ()) -> 'Any':
    """The path to the item of ``code`` in the innermost parsed collection holding one, or :obj:`None`."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    if isinstance(value, OrderedMultiDict):
        entries = list(value.items(multi=True))  # type: list[tuple[Any, Any]]
    elif isinstance(value, Info):
        entries = list(value.items())
    elif isinstance(value, (list, tuple)):
        entries = list(enumerate(value))
    else:
        return None
    for index, (_, inner) in enumerate(entries):
        found = find_item(inner, code, (*path, index))
        if found is not None:
            return found
    if isinstance(value, OrderedMultiDict):
        return next(((*path, index) for index, (key, _) in enumerate(entries) if key == code), None)
    return None


def item_at(value: 'Any', path: 'tuple[Any, ...]') -> 'Any':
    """What ``path``, as :func:`find_item` gives it, leads to in ``value``."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    for index in path:
        if isinstance(value, OrderedMultiDict):
            value = list(value.items(multi=True))[index][1]
        elif isinstance(value, Info):
            value = list(value.items())[index][1]
        else:
            value = value[index]
    return value


def replace_item(value: 'Any', path: 'tuple[Any, ...]', item: 'Any') -> 'Any':
    """``value`` with ``item`` in place of what ``path`` leads to, each data model along it remade."""
    from pcapkit.corekit.multidict import OrderedMultiDict

    if not path:
        return item
    head, *rest = path
    if isinstance(value, OrderedMultiDict):
        return OrderedMultiDict([(key, replace_item(inner, tuple(rest), item) if index == head else inner)
                                 for index, (key, inner) in enumerate(value.items(multi=True))])
    if isinstance(value, (list, tuple)):
        return type(value)(replace_item(inner, tuple(rest), item) if index == head else inner
                           for index, inner in enumerate(value))
    # NOTE: A PCAP-NG block holds its packet as no field its constructor takes.
    taken = inspect.signature(type(value)).parameters
    return type(value)(**{name: replace_item(inner, tuple(rest), item) if index == head else inner
                          for index, (name, inner) in enumerate(value.items()) if name in taken})
