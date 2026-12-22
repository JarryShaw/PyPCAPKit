# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""CGA Parameters Schemas
============================

.. module:: pcapkit.corekit.cga.schema

:mod:`pcapkit.corekit.cga.schema` contains the header schemas of the CGA
Parameters data structure [:rfc:`3972#section-3`] and of its extension fields
[:rfc:`4581`].

.. versionadded:: 1.13.0

   Moved here from :mod:`pcapkit.protocols.internet.mh.schema`, with
   :func:`cga_public_key_length` and :func:`extension_length` (:issue:`4111`).

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.mh.cga_extension import CGAExtension as Enum_CGAExtension
from pcapkit.const.mh.option import Option as Enum_Option
from pcapkit.corekit.fields.collections import ListField, OptionField
from pcapkit.corekit.fields.misc import ForwardMatchField
from pcapkit.corekit.fields.numbers import (EnumField, NumberField, UInt8Field, UInt16Field,
                                            UInt64Field)
from pcapkit.corekit.fields.strings import BitField, BytesField
from pcapkit.corekit.schema.der import der_size
from pcapkit.corekit.schema.entries import item_list_length
from pcapkit.protocols.schema import EnumSchema, Schema, schema_final
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.logging import SPHINX_TYPE_CHECKING

__all__ = [
    'CGAParameter', 'ExtensionFields',

    'CGAExtension',
    'UnknownExtension', 'MultiPrefixExtension', 'ExperimentalExtension',

    'cga_public_key_length', 'extension_length',
]

if TYPE_CHECKING:
    from typing import Any

if SPHINX_TYPE_CHECKING:  # pragma: no cover
    from typing_extensions import NotRequired, TypedDict

    class ANSIKeyLengthTest(TypedDict):
        """Length test for ASN.1 encoded data, see
        :attr:`CGAParameter.public_key_test`.

        .. versionchanged:: 1.6.0

           New key ``long`` (:issue:`2684`).

        """

        #: First length octet -- the length itself, or ``0x80`` plus the number of
        #: length octets that follow.
        len: int
        #: The two octets after it, which hold a long-form length; absent from a
        #: test the maker sets.
        long: 'NotRequired[int]'

    class MultiPrefixExtensionFlags(TypedDict):
        """Flags for :attr:`MultiPrefixExtension.flags`."""

        P: int
        reserved: int


def cga_public_key_length(pkt: 'dict[str, Any]') -> 'int':
    """Return the length of :attr:`CGAParameter.public_key`.

    Args:
        pkt: Packet data.

    Returns:
        The octets of the key's ASN.1 type, length and value, as
        :func:`~pcapkit.corekit.schema.der.der_size` sizes them from
        :attr:`CGAParameter.public_key_ahead`. The key is a DER
        ``SubjectPublicKeyInfo`` [:rfc:`3972#section-3`], but one of a BER
        length DER bars, non-minimal or indefinite, is read whole too, as
        ICMPv6 reads it; the protocol reading it warns of it
        (:issue:`4153`). Parameters packed but never read have no octets
        ahead, and their key test's length octets size the key.

    Raises:
        ProtocolError: If the key runs past the CGA Parameters option it is read
            from. :rfc:`4866#section-5.1` lets the parameters span several
            options, which are not joined here, so such a key is refused rather
            than read from the octets after the option (:issue:`2684`). Or if
            parameters packed but never read have a key test of an indefinite
            length, or a length of more than two octets.

    Note:
        A key test set by
        :meth:`MH._make_opt_cga_param <pcapkit.protocols.internet.mh.protocol.MH._make_opt_cga_param>`
        carries no ``long``, and its ``len`` is the key's length less two, which
        sizes the key a pack writes, with no check.

    """
    test = pkt['public_key_test']
    if 'long' not in test:
        return test['len'] + 2
    ahead = pkt.get('public_key_ahead', b'')
    length = der_size(ahead)[0] if len(ahead) > 1 else None
    if length is not None:
        return length
    remaining, size = pkt.get('__length__'), test['len']
    if isinstance(remaining, int) and remaining >= 0:
        raise ProtocolError(f'MH: [OptNo {Enum_Option.CGA_Parameters}] CGA public key runs past '
                            f'the option, with {len(ahead)} octet(s) left')
    # NOTE: Parameters packed but never read have no octets ahead, so the key test sizes the key (#4153).
    if size < 0x80:
        return size + 2
    if size in (0x81, 0x82):
        return 2 + (size & 0x7F) + (test['long'] >> 8 if size == 0x81 else test['long'])
    raise ProtocolError(f'MH: [OptNo {Enum_Option.CGA_Parameters}] invalid CGA public key length octet: '
                        f'{size:#04x}')


def extension_length(extension: 'Schema') -> 'int':
    """Return the octets a CGA extension takes, as its ``Extension Data Length`` declares them.

    Args:
        extension: Extension unpacked schema.

    Returns:
        ``Extension Data Length`` and the four octets of the 16-bit
        ``Extension Type`` and itself [:rfc:`4581#section-2`]; the
        :class:`~pcapkit.corekit.fields.collections.OptionField` of the
        extension list ends each extension there (:issue:`3259`).

    .. versionadded:: 1.10.0

    """
    return cast('int', extension['length']) + 4


class CGAExtension(EnumSchema[Enum_CGAExtension]):
    """Header schema for CGA extensions."""

    __default__ = lambda: UnknownExtension

    #: Extension type.
    type: 'Enum_CGAExtension' = EnumField(length=2, namespace=Enum_CGAExtension)
    #: Extension data length.
    length: 'int' = UInt16Field()


@schema_final
class UnknownExtension(CGAExtension):
    """Header schema for unknown CGA extensions."""

    #: Extension data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class MultiPrefixExtension(CGAExtension, code=Enum_CGAExtension.Multi_Prefix):
    """Header schema for Multi-Prefix CGA extensions."""

    #: Flags.
    flags: 'MultiPrefixExtensionFlags' = BitField(length=4, namespace={
        'P': (0, 1),
        'reserved': (1, 31),
    })
    #: Prefixes.
    prefixes: 'list[int]' = ListField(
        length=item_list_length(8, 'CGA Ext', offset=4),
        item_type=UInt64Field(),
    )

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', flags: 'MultiPrefixExtensionFlags', prefixes: 'list[int]') -> 'None': ...


@schema_final
class ExperimentalExtension(CGAExtension, code=[Enum_CGAExtension.Exp_FFFD,
                                                Enum_CGAExtension.Exp_FFFE,
                                                Enum_CGAExtension.Exp_FFFF]):
    """Header schema for experimental CGA extensions.

    :rfc:`4581#section-3` assigns extension types ``0xFFFD``, ``0xFFFE`` and
    ``0xFFFF`` for experimental use as :rfc:`3692` recommends, and defines **no**
    structure for their extension data -- neither it nor :rfc:`5535` gives those
    three a layout, and the IANA registry records only their names. So the data
    is genuinely opaque rather than merely undecoded here, and a parser cannot do
    better than the extension header and a byte string.

    The three share one schema because they share one shape; they are told apart
    by :attr:`CGAExtension.type`.

    """

    #: Extension data.
    data: 'bytes' = BytesField(length=lambda pkt: pkt['length'])

    if TYPE_CHECKING:
        def __init__(self, type: 'Enum_CGAExtension', length: 'int', data: 'bytes') -> 'None': ...


@schema_final
class CGAParameter(Schema):
    """Header schema for CGA Parameters.

    .. versionchanged:: 1.6.0

       The public key takes the long form of a DER length, and parameters whose
       fixed fields or public key run past the CGA Parameters option are refused,
       rather than read from the octets after it (:issue:`2684`).

    .. versionchanged:: 1.13.0

       ``modifier`` is read as the 128-bit unsigned integer of :rfc:`3972#section-3`,
       rather than as a :class:`~pcapkit.const.mh.cga_type.CGAType` message type tag
       (:issue:`4112`). A public key of a BER length DER bars is read whole
       through :attr:`public_key_ahead`, rather than refused (:issue:`4153`).

    """

    #: Modifier, a 128-bit unsigned integer.
    modifier: 'int' = NumberField(length=16, signed=False)
    #: Subnet prefix.
    prefix: 'int' = UInt64Field()
    #: Collision count.
    collision_count: 'int' = UInt8Field()
    #: Public key length test.
    public_key_test: 'ANSIKeyLengthTest' = ForwardMatchField(BitField(length=4, namespace={
        'len': (8, 8),
        'long': (16, 16),
    }))
    #: The octets left, which size a public key of any BER length.
    public_key_ahead: 'bytes' = ForwardMatchField(BytesField(length=lambda pkt: max(pkt['__length__'], 0)))
    #: Public key (ASN.1 encoded).
    public_key: 'bytes' = BytesField(length=cga_public_key_length)
    #: Extension fields.
    extensions: 'list[CGAExtension]' = OptionField(
        length=lambda pkt: pkt['length'] - 25 - len(pkt['public_key']),
        base_schema=CGAExtension,
        type_name='type',
        registry=CGAExtension.registry,
        eool=None,
        option_length=extension_length,
    )

    @classmethod
    def pre_unpack(cls, packet: 'dict[str, Any]') -> 'None':
        """Refuse parameters whose fixed fields do not fit in what is left.

        Args:
            packet: Packet data.

        Raises:
            ProtocolError: If fewer octets are left than the 25 of the modifier,
                subnet prefix and collision count [:rfc:`3972#section-3`], which
                :func:`cga_public_key_length` gives its reason for refusing.

        """
        remaining = packet.get('__length__')
        if isinstance(remaining, int) and 0 <= remaining < 25:
            raise ProtocolError(f'MH: [OptNo {Enum_Option.CGA_Parameters}] CGA parameters of '
                                f'{remaining} octet(s) cannot hold their fixed fields')

    if TYPE_CHECKING:
        def __init__(self, modifier: 'int', prefix: 'int', collision_count: 'int', public_key: 'bytes',
                     extensions: 'list[CGAExtension | bytes]') -> 'None': ...


@schema_final
class ExtensionFields(Schema):
    """Header schema for the Extension Fields of CGA Parameters standing alone
    [:rfc:`4581#section-3`], read as :class:`CGAParameter` reads them, for a
    protocol reading the fields before them itself.

    .. versionadded:: 1.13.0

    """

    #: Extension fields.
    extensions: 'list[CGAExtension]' = OptionField(
        length=lambda pkt: pkt['__length__'],
        base_schema=CGAExtension,
        type_name='type',
        registry=CGAExtension.registry,
        eool=None,
        option_length=extension_length,
    )

    if TYPE_CHECKING:
        def __init__(self, extensions: 'list[CGAExtension | bytes]') -> 'None': ...
