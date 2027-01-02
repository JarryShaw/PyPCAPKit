# -*- coding: utf-8 -*-
"""CGA Extension Fields Reader
=================================

.. module:: pcapkit.corekit.cga.reader

:mod:`pcapkit.corekit.cga.reader` reads the Extension Fields of CGA Parameters
[:rfc:`4581#section-3`] into their data models, for both protocols carrying
them: the Mobility Header's CGA Parameters option, and ICMPv6's CGA option
[:rfc:`3971#section-5.1`].

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING, cast

from pcapkit.corekit.cga.data import ExperimentalExtension as Data_ExperimentalExtension
from pcapkit.corekit.cga.data import MultiPrefixExtension as Data_MultiPrefixExtension
from pcapkit.corekit.cga.data import UnknownExtension as Data_UnknownExtension
from pcapkit.corekit.cga.schema import ExperimentalExtension as Schema_ExperimentalExtension
from pcapkit.corekit.cga.schema import ExtensionFields as Schema_ExtensionFields
from pcapkit.corekit.cga.schema import MultiPrefixExtension as Schema_MultiPrefixExtension
from pcapkit.corekit.cga.schema import extension_length
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.corekit.schema.declared_length import declared_octets, keep_declared

__all__ = [
    'read_unknown_extension', 'read_multiprefix_extension', 'read_experimental_extension',
    'read_extension', 'read_extensions', 'read_extension_fields',
]

if TYPE_CHECKING:
    from typing import Callable, Iterable, Optional

    from pcapkit.const.mh.cga_extension import CGAExtension as Enum_CGAExtension
    from pcapkit.corekit.cga.data import CGAExtension as Data_CGAExtension
    from pcapkit.corekit.cga.schema import CGAExtension as Schema_CGAExtension
    from pcapkit.corekit.cga.schema import UnknownExtension as Schema_UnknownExtension


def read_unknown_extension(schema: Schema_UnknownExtension) -> Data_UnknownExtension:
    """Read a CGA extension of a type whose Extension Data has no structure here.

    Args:
        schema: Parsed extension schema.

    Returns:
        The extension, its Extension Data as captured.

    """
    return Data_UnknownExtension(
        type=schema.type,
        length=extension_length(schema),
        data=schema.data,
    )


def read_multiprefix_extension(schema: Schema_MultiPrefixExtension) -> Data_MultiPrefixExtension:
    """Read a Multi-Prefix CGA extension [:rfc:`5535#section-5`].

    Args:
        schema: Parsed extension schema.

    Returns:
        The extension, with its ``P`` flag, the 31 reserved bits after it, and
        its prefixes.

    """
    return Data_MultiPrefixExtension(
        type=schema.type,
        length=extension_length(schema),
        flag=bool(schema.flags['P']),
        reserved=schema.flags['reserved'],
        prefixes=tuple(schema.prefixes),
    )


def read_experimental_extension(schema: Schema_ExperimentalExtension) -> Data_ExperimentalExtension:
    """Read an experimental CGA extension, whose Extension Data no RFC structures
    [:rfc:`4581#section-3`].

    Args:
        schema: Parsed extension schema.

    Returns:
        The extension, its Extension Data as captured.

    """
    return Data_ExperimentalExtension(
        type=schema.type,
        length=extension_length(schema),
        data=schema.data,
    )


def read_extension(schema: Schema_CGAExtension) -> Data_CGAExtension:
    """Read a CGA extension as the class of its schema has it read.

    Args:
        schema: Parsed extension schema.

    Returns:
        The extension, as :func:`read_multiprefix_extension`,
        :func:`read_experimental_extension` or, for any other type,
        :func:`read_unknown_extension` reads it.

    """
    if isinstance(schema, Schema_MultiPrefixExtension):
        return read_multiprefix_extension(schema)
    if isinstance(schema, Schema_ExperimentalExtension):
        return read_experimental_extension(schema)
    return read_unknown_extension(cast('Schema_UnknownExtension', schema))


def read_extensions(schemas: Iterable[Schema_CGAExtension],
                    read: Optional[Callable[[Schema_CGAExtension, OrderedMultiDict[Enum_CGAExtension, Data_CGAExtension]], Data_CGAExtension]] = None,  # pylint: disable=line-too-long
                    ) -> OrderedMultiDict[Enum_CGAExtension, Data_CGAExtension]:
    """Read CGA extensions.

    Args:
        schemas: Parsed extension schemas, as the
            :class:`~pcapkit.corekit.fields.collections.OptionField` of their
            list unpacks them.
        read: Reader of one extension, given its schema and the extensions
            read before it; :func:`read_extension` if :data:`None`.

    Returns:
        The extensions by type, each holding as ``__declared__`` the octets
        its ``Extension Data Length`` declares, where its fields disagree with
        them, as :func:`~pcapkit.corekit.schema.declared_length.declared_octets`
        gives them (:issue:`3259`).

    """
    extensions = OrderedMultiDict()  # type: OrderedMultiDict[Enum_CGAExtension, Data_CGAExtension]
    for schema in schemas:
        data = read_extension(schema) if read is None else read(schema, extensions)
        extensions.add(schema.type, keep_declared(data, declared_octets(schema, extension_length)))
    return extensions


def read_extension_fields(octets: bytes, alias: str) -> OrderedMultiDict[Enum_CGAExtension, Data_CGAExtension]:
    """Read Extension Fields standing alone, as a protocol reading the fields
    before them itself reads them.

    Args:
        octets: Octets of the Extension Fields, and no more.
        alias: Alias of the protocol reading them, which leads the message of
            a refusal.

    Returns:
        The extensions, as :func:`read_extensions` reads them.

    Raises:
        ProtocolError: Where the Mobility Header's reader refuses them, as for
            a Multi-Prefix extension whose ``Ext Len`` leaves part of a prefix
            [:rfc:`5535#section-5`], or an extension whose fields run past
            ``octets``.

    """
    fields = Schema_ExtensionFields.unpack(octets, len(octets), {'__alias__': alias})
    return read_extensions(fields.extensions)
