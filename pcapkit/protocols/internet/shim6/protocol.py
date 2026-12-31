# -*- coding: utf-8 -*-
"""Shim6 - Level 3 Multihoming Shim Protocol for IPv6
========================================================

.. module:: pcapkit.protocols.internet.shim6.protocol

:mod:`pcapkit.protocols.internet.shim6.protocol` contains
:class:`~pcapkit.protocols.internet.shim6.protocol.Shim6` only, which implements
the extractor for the Shim6 header [:rfc:`5533`], whose payload extension header
(:rfc:`5533#section-5.2`) is described as below:

======= ========= ========================= ===================================
Octets      Bits        Name                    Description
======= ========= ========================= ===================================
  0           0   ``shim6.next``              Next Header
  1           8   ``shim6.len``               Hdr Ext Len, ``0``
  2          16   ``shim6.p``                 P bit, set
  2          17   ``shim6.context_tag``       Receiver Context Tag
======= ========= ========================= ===================================

and whose control messages (:rfc:`5533#section-5.3`) as below:

======= ========= ========================= ===================================
Octets      Bits        Name                    Description
======= ========= ========================= ===================================
  0           0   ``shim6.next``              Next Header
  1           8   ``shim6.len``               Hdr Ext Len
  2          16   ``shim6.p``                 P bit, clear
  2          17   ``shim6.type``              Type
  3          24   ``shim6.specific``          Type-specific
  3          31   ``shim6.s``                 S bit
  4          32   ``shim6.checksum``          Checksum
  6          48   ``shim6.r``                 R bit, where the type has a context tag
  6          49   ``shim6.context_tag``       Context tag, where the type has one
  ?           ?   ``shim6.fields``            Rest of the fixed part
  ?           ?   ``shim6.options``           Options
======= ========= ========================= ===================================

The fixed part of each type :rfc:`5533` defines, I1 to Update Acknowledgement, is
followed by options (:rfc:`5533#section-5.15`), each read as its Type, C bit and
Length with its contents kept as octets; the rest of another type's header, as
Keepalive, Probe and Error, is kept as :attr:`~pcapkit.protocols.internet.shim6.data.Shim6.fields`.

"""
from typing import TYPE_CHECKING, overload

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (INTERNET, Checksum, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.schema.ext_len import ext_len_to_octets, octets_to_ext_len
from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext
from pcapkit.protocols.internet.shim6.const import (SHIM6_CONTEXT_TAG_TYPES, SHIM6_FIXED_LENGTH,
                                                    SHIM6_OPTION_HEADER_LENGTH)
from pcapkit.protocols.internet.shim6.data import Option as Data_Option
from pcapkit.protocols.internet.shim6.data import Shim6 as Data_Shim6
from pcapkit.protocols.internet.shim6.mimic import MIMIC_RULES
from pcapkit.protocols.internet.shim6.schema import Shim6 as Schema_Shim6
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.protocols.schema import Schema
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.exceptions import ProtocolError, UnsupportedCall, stacklevel
from pcapkit.utilities.warnings import SchemaWarning, warn

if TYPE_CHECKING:
    from typing import IO, Any, Iterable, Literal, NoReturn, Optional

    from pcapkit.corekit.checksum.spec import Context
    from pcapkit.corekit.protochain import ProtoChain

__all__ = ['Shim6']


def _cover(layer: 'Any', octets: 'bytes', schema: 'Any', context: 'Context') -> 'Cover | ChecksumStatus':  # pylint: disable=unused-argument
    """Give the octets the checksum covers: the header alone, with no pseudo-header
    and no payload (:rfc:`5533#section-5.3`).

    Args:
        layer: Layer being parsed or constructed.
        octets: Octets of the layer, the header first.
        schema: What holds the checksum.
        context: What the enclosing layer handed on.

    Returns:
        The octets the Hdr Ext Len gives, or
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` where
        fewer were read.

    """
    size = ext_len_to_octets(octets[1]) if len(octets) > 1 else 8
    if len(octets) < size:
        return ChecksumStatus.TRUNCATED
    return Cover(octets[:size])


class _Built:
    """The header a construction built, as :func:`~pcapkit.corekit.checksum.spec.compute_declared` fills its checksum in."""

    def pack(self) -> 'bytes':
        """Octets of the header, with :attr:`checksum` in place."""
        return self.octets[:4] + self.checksum + self.octets[6:]

    def __init__(self, octets: 'bytes') -> 'None':
        #: Octets of the header.
        self.octets = octets
        #: Checksum field.
        self.checksum = octets[4:6]


class Shim6(IPv6_Ext[Data_Shim6, Schema_Shim6],
            schema=Schema_Shim6, data=Data_Shim6):
    """This class implements the Shim6 header, the payload extension header and
    the control messages of :rfc:`5533#section-5`: each one's fixed part, and its
    options' Type, C bit and Length. An option's contents, and the rest of a
    Keepalive, Probe or Error message, are kept as octets.

    A control message's checksum covers its header alone (:rfc:`5533#section-5.3`),
    and is verified and computed as :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`
    and :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` say, so one given to a
    construction is written as given (:ref:`mimic-mode-shim6`). A Shim6 header is read
    over IPv6 alone, and over IPv4 too under the ``wireshark`` mimic.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum a control message declares, over its header alone.
    __checksum__ = Checksum(field='checksum', algorithm=INTERNET, read=_cover, make=_cover)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Shim6 Protocol"]':
        """Name of current protocol."""
        return 'Shim6 Protocol'

    @property
    def alias(self) -> 'Literal["Shim6"]':
        """Acronym of corresponding protocol."""
        return 'Shim6'

    @property
    def length(self) -> 'int':
        """Header length of current protocol."""
        return self._info.length

    @property
    def payload(self) -> 'ProtocolBase | NoReturn':
        """Payload of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'payload'")
        return super().payload

    @property
    def protocol(self) -> 'Optional[str] | NoReturn':
        """Name of next layer protocol (if any).

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protocol'")
        return super().protocol  # type: ignore[return-value]

    @property
    def protochain(self) -> 'ProtoChain | NoReturn':
        """Protocol chain of current instance.

        Raises:
            UnsupportedCall: if the protocol is used as an IPv6 extension header

        """
        if self._extf:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object has no attribute 'protochain'")
        return super().protochain

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, extension: 'bool' = False,  # pylint: disable=arguments-differ
             **kwargs: 'Any') -> 'Data_Shim6':
        """Read a Shim6 header.

        Structure of a Shim6 header [:rfc:`5533#section-5`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |       0       |1|                             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                             |
           |                      Receiver Context Tag                     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Next Header  |  Hdr Ext Len  |P|     Type    |Type-specific|S|
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            Checksum           |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
           |                    Type-specific format                       |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            extension: If the protocol is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the fixed part of a control message's type, or an
                option, runs past the header its Hdr Ext Len gives.

        Warns:
            ProtocolWarning: For a payload extension header whose Hdr Ext Len is
                not ``0``, unless the engine mimicked accepts it.
            ChecksumWarning: For a wrong checksum, under
                :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        nominal = ext_len_to_octets(schema.len)
        if nominal > length:
            # NOTE: Warns and stops the walk, as IPv6_Ext does with an overrun.
            warn(f'IPv6: extension header declares a length of {nominal} octet(s) with '
                 f'{length} octet(s) left in the chain; stopping the walk instead of '
                 f'skipping past it', SchemaWarning, stacklevel=stacklevel())
            ext_len = length
            next_header = None  # type: Optional[Enum_TransType]
        else:
            ext_len = nominal
            next_header = schema.next

        rest = schema.get_payload()
        body = rest[:max(ext_len - 2, 0)]
        complete = len(body) == nominal - 2
        shim6 = Data_Shim6(
            next=next_header,
            declared_next=schema.next,
            len=schema.len,
            length=ext_len,
            data=body,
            **self._read_body(body, complete),
        )

        if shim6.p:
            if schema.len:
                report(f'{self.alias}: Hdr Ext Len {schema.len} of a payload extension header, '
                       'where RFC 5533 has 0', verdict=engine_verdict(MIMIC_RULES.payload))
        elif complete:
            header = bytes((int(schema.next), schema.len)) + body
            verify_declared(self, shim6, octets=header, schema=shim6)

        if extension:
            # NOTE: As an IPv6 extension header the upper layer belongs to the enclosing
            # IPv6 header, so hold NoPayload here so that membership does not raise (#2487).
            self._next = NoPayload.from_fields()  # pylint: disable=attribute-defined-outside-init
            return shim6
        # NOTE: The packet info goes on, so a UDP knows its IP layer by its ``src`` (#3947).
        return self._decode_next_layer(shim6, next_header, length - ext_len,  # type: ignore[arg-type]
                                       payload=rest[max(ext_len - 2, 0):], packet=kwargs.get('packet'))

    def make(self, *,  # type: ignore[override] # pylint: disable=arguments-differ
             next: 'Enum_TransType | int' = Enum_TransType.IPv6_NoNxt,  # pylint: disable=redefined-builtin
             len: 'Optional[int]' = None,  # pylint: disable=redefined-builtin
             p: 'bool' = False,
             context_tag: 'int' = 0,
             r: 'bool' = False,
             type: 'int' = 1,  # pylint: disable=redefined-builtin
             specific: 'int' = 0,
             s: 'bool' = False,
             checksum: 'Optional[bytes]' = None,
             fields: 'Optional[bytes]' = None,
             options: 'Iterable[Data_Option | tuple[int, bool, bytes]]' = (),
             data: 'Optional[bytes]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_Shim6':
        """Make (construct) packet data.

        Args:
            next: Next header, a member or an :class:`int` code.
            len: Hdr Ext Len; from the octets built where :data:`None`.
            p: P bit: a payload extension header rather than a control message.
            context_tag: Receiver Context Tag of a payload extension header, or the
                context tag of a control message whose type carries one.
            r: R bit ahead of a control message's context tag.
            type: Control message Type, ``0`` to ``127``.
            specific: Type-specific bits of a control message, ``0`` to ``127``.
            s: S bit of a control message.
            checksum: Checksum of a control message, two octets; computed where
                :data:`None` and :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE`
                is on.
            fields: Octets of the fixed part past the context tag, or past the
                Checksum where the type has none, or past the 8 octets of a
                payload extension header; zeros of the size the type gives where
                :data:`None`.
            options: Options of a control message, each a
                :class:`~pcapkit.protocols.internet.shim6.data.Option` or a
                ``(type, critical, contents)`` tuple, padded with zeros.
            data: Octets after the two fixed ones, written as given in place of
                the fields above, as a rebuild writes them.
            payload: Payload of current instance.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``next`` is a name, a :obj:`bool`, or a code that does
                not fit in one octet; if a field does not fit its bits; if the
                header is not a multiple of 8 octets; or if a wrong checksum is
                given, as :ref:`mimic-mode-shim6` has it.

        .. versionchanged:: 1.13.0

           A ``declared_next`` absent from the data model given to
           :meth:`~pcapkit.protocols.protocol.Protocol.from_data` leaves ``next`` to its
           default here (:issue:`4407`).

        """
        if data is None:
            if p:
                head = (0x80 | self._make_uint(context_tag, bits=47, name='context tag') >> 40,)
                body = bytes(head) + (context_tag & 0xFF_FFFF_FFFF).to_bytes(5, 'big') + (fields or b'')
            else:
                code = self._make_uint(type, bits=7, name='type')
                octet = self._make_uint(specific, bits=7, name='type-specific') << 1 | bool(s)
                body = bytes((code, octet)) + (bytes(2) if checksum is None else
                                               self._make_octets(checksum, size=2, name='checksum'))
                if code in SHIM6_CONTEXT_TAG_TYPES:
                    tag = self._make_uint(context_tag, bits=47, name='context tag')
                    body += (bool(r) << 47 | tag).to_bytes(6, 'big')
                if fields is None:
                    fields = bytes(SHIM6_FIXED_LENGTH.get(code, 0) - (6 if code in SHIM6_CONTEXT_TAG_TYPES else 0))
                body += fields + b''.join(self._make_option(option) for option in options)
            if (2 + body.__len__()) % 8:
                raise ProtocolError(f'{self.alias}: invalid length: {2 + body.__len__()} octet(s), '
                                    'not a multiple of 8')
            if len is None:
                len = octets_to_ext_len(2 + body.__len__())  # pylint: disable=redefined-builtin
        else:
            body = data
            if len is None:
                len = octets_to_ext_len(2 + body.__len__() + 7)  # pylint: disable=redefined-builtin

        next_value = self._make_index(next, Enum_TransType, bits=8, name='next header')
        if data is None and not p:
            built = _Built(bytes((int(next_value), len)) + body)
            compute_declared(self, built, checksum)
            body = built.pack()[2:]

        if isinstance(payload, ProtocolBase):
            payload = bytes(payload)
        elif isinstance(payload, Schema):
            payload = payload.pack()
        return Schema_Shim6(
            next=next_value,
            len=len,
            payload=body + payload,
        )

    @classmethod
    def id(cls) -> 'tuple[Literal["Shim6"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('Shim6',)

    @classmethod
    def index_member(cls) -> 'Enum_TransType':  # type: ignore[override]
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.Shim6  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        # NOTE: ``data`` keeps the octets after the Hdr Ext Len as they were read, so a rebuild is byte-exact,
        # and stands for every field read from them, so none of those is given.
        'checksum': None,
        'context_tag': None,
        'declared_next': 'next',
        'fields': None,
        'next': None,
        'options': None,
        'p': None,
        'r': None,
        's': None,
        'specific': None,
        'type': None,
    }

    @overload  # type: ignore[override]
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., *,  # pylint: disable=arguments-differ
                      version: 'Literal[4, 6]' = ..., extension: 'bool' = ...,
                      **kwargs: 'Any') -> 'None': ...
    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...  # pylint: disable=arguments-differ

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None, length: 'Optional[int]' = None, *,  # pylint: disable=arguments-differ
                      version: 'Literal[4, 6]' = 6, extension: 'bool' = False,
                      **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            version: IP protocol version.
            extension: If the protocol is used as an IPv6 extension header.
            **kwargs: Arbitrary keyword arguments.

        Raises:
            ProtocolError: If ``version`` is not ``6``, unless
                :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``, since
                :rfc:`5533` defines Shim6 for IPv6 alone (:ref:`mimic-mode-shim6`).

        See Also:
            For construction arguments, please refer to :meth:`make`.

        """
        if version != 6:
            report(f'{self.__class__.__name__}: invalid version: must be 6, not {version!r}',
                   verdict=engine_verdict(MIMIC_RULES.shim6), structural=True)

        #: bool: If the protocol is used as an IPv6 extension header.
        self._extf = extension

        # call super __post_init__
        super().__post_init__(file, length, version=version, extension=extension, **kwargs)  # type: ignore[arg-type]

    def __length_hint__(self) -> 'Literal[8]':
        """Return an estimated length for the object."""
        return 8

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_body(self, body: 'bytes', complete: 'bool') -> 'dict[str, Any]':
        """Read the octets after the two fixed ones.

        Args:
            body: The octets, as consumed.
            complete: Whether every octet the Hdr Ext Len gives is in ``body``,
                rather than cut off.

        Returns:
            The fields of the data model these octets give, where present.

        Raises:
            ProtocolError: If the fixed part of a control message's type, or an
                option, runs past a complete header.

        """
        if body[:1] and body[0] & 0x80:
            tag = body[:6]
            return {
                'p': True, 'context_tag': int.from_bytes(bytes((tag[0] & 0x7F,)) + tag[1:], 'big') if tag.__len__() == 6 else None,
                'r': None, 'type': None, 'specific': None, 's': None, 'checksum': None,
                'fields': body[6:], 'options': (),
            }

        code = body[0] & 0x7F if body else None
        fields = {
            'p': False, 'type': code,
            'specific': body[1] >> 1 if body.__len__() > 1 else None,
            's': bool(body[1] & 0x01) if body.__len__() > 1 else None,
            'checksum': body[2:4] if body.__len__() >= 4 else None,
            'context_tag': None, 'r': None,
        }
        rest = body[4:]
        if code in SHIM6_FIXED_LENGTH:
            size = SHIM6_FIXED_LENGTH[code]
            if complete and rest.__len__() < size:
                raise ProtocolError(f'{self.alias}: invalid format: {body.__len__() + 2} octet(s) for a type '
                                    f'{code} message, whose fixed part needs {size + 6}')
            if code in SHIM6_CONTEXT_TAG_TYPES and rest.__len__() >= 6:
                fields['r'] = bool(rest[0] & 0x80)
                fields['context_tag'] = int.from_bytes(bytes((rest[0] & 0x7F,)) + rest[1:6], 'big')
                rest, size = rest[6:], size - 6
            fields['fields'], rest = rest[:size], rest[size:]
        else:
            fields['fields'], rest = rest, b''

        options = []  # type: list[Data_Option]
        while rest:
            if rest.__len__() < SHIM6_OPTION_HEADER_LENGTH:
                if complete:
                    raise ProtocolError(f'{self.alias}: invalid format: {rest.__len__()} octet(s) for an option header')
                break
            size = int.from_bytes(rest[2:4], 'big')
            total = SHIM6_OPTION_HEADER_LENGTH + size + 7 - (size + 3) % 8
            if rest.__len__() < total and complete:
                raise ProtocolError(f'{self.alias}: invalid format: option of {total} octet(s) with '
                                    f'{rest.__len__()} left in the header')
            options.append(Data_Option(
                type=int.from_bytes(rest[:2], 'big') >> 1,
                critical=bool(rest[1] & 0x01),
                length=size,
                data=rest[4:4 + size],
                padding=rest[4 + size:total],
            ))
            rest = rest[total:]
        fields['options'] = tuple(options)
        return fields

    def _make_option(self, option: 'Data_Option | tuple[int, bool, bytes]') -> 'bytes':
        """Pack an option.

        Args:
            option: The option, or its type, C bit and contents.

        Returns:
            Octets of the option, padded to an 8-octet boundary.

        """
        if isinstance(option, Data_Option):
            code, critical, contents, padding = option.type, option.critical, option.data, option.padding
            size = option.length
        else:
            code, critical, contents = option
            size = contents.__len__()
            padding = bytes(7 - (size + 3) % 8)
        head = (self._make_uint(code, bits=15, name='option type') << 1 | bool(critical)).to_bytes(2, 'big')
        return head + self._make_uint(size, bits=16, name='option length').to_bytes(2, 'big') + contents + padding
