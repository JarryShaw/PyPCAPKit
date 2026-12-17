# -*- coding: utf-8 -*-
"""RSVP - Resource ReSerVation Protocol
==========================================

.. module:: pcapkit.protocols.application.rsvp.protocol

:mod:`pcapkit.protocols.application.rsvp.protocol` contains
:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` only, which
implements the extractor for the Resource ReSerVation Protocol (RSVP) [*]_
message of :rfc:`2205`, whose structure is described as below:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``rsvp.version``           Version
   0          4 ``rsvp.flags``             Flags
   1          8 ``rsvp.type``              Message Type
   2         16 ``rsvp.checksum``          Checksum
   4         32 ``rsvp.ttl``               Send_TTL
   5         40 ``rsvp.reserved``          Reserved
   6         48 ``rsvp.length``            RSVP Length
   8         64 ``rsvp.body``              Objects
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/Resource_Reservation_Protocol

"""
import collections
from typing import TYPE_CHECKING

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.rsvp.const import RSVP_HEADER_LENGTH, RSVP_VERSION
from pcapkit.protocols.application.rsvp.data import RSVP as Data_RSVP
from pcapkit.protocols.application.rsvp.schema import RSVP as Schema_RSVP
from pcapkit.utilities import config
from pcapkit.utilities.contextvars import constructing, frame_depth, frame_length
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    #: Parser of a message body registered as a callable -- the Message Type and
    #: the body's octets, to the body as the format reads it.
    MessageParser = Callable[[Enum_MessageType, bytes], Any]
    #: Constructor of a message body registered as a callable -- the Message
    #: Type and the body as :meth:`RSVP.make` takes it, to the body's octets.
    MessageConstructor = Callable[[Enum_MessageType, Any], bytes]

__all__ = ['RSVP']


class RSVP(Application[Data_RSVP, Schema_RSVP],
           schema=Schema_RSVP, data=Data_RSVP):
    """This class implements Resource ReSerVation Protocol.

    An IP datagram of protocol 46 carries one message (:rfc:`2205#section-3`):
    the common header, then the objects to the end its RSVP Length gives
    (:rfc:`2205#section-3.1.1`). A message of a version other than 1, a capture
    cut inside the header, and a message shorter on the wire than its RSVP
    Length or one below its header, leave no layout to read the message by, so
    it is refused. A capture cut inside the body is the short read's, and the
    body ends with it. The body is kept as raw octets, unless a format is
    registered for its Message Type in :attr:`self.__message__
    <pcapkit.protocols.application.rsvp.protocol.RSVP.__message__>`. The
    checksum covers the message, and all zeros means none was sent
    (:rfc:`2205#section-3.1.1`).

    Under :envvar:`PCAPKIT_MIMIC`, each refusal follows the engine it names, as
    :ref:`mimic-mode-rsvp` tabulates.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Message Type to body method mapping, see :meth:`read` and :meth:`make`.
    #: A :obj:`str` value names the methods ``_read_msg_${name}`` and
    #: ``_make_msg_${name}``; any other value is a ``(parser, constructor)``
    #: pair; a type with no entry is read by :meth:`_read_msg_unknown`. An entry
    #: is registered with :meth:`register_message` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_rsvp_message`.
    __message__ = collections.defaultdict(
        lambda: 'unknown',
        {},
    )  # type: DefaultDict[Enum_MessageType | int, str | tuple[MessageParser, MessageConstructor]]

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Resource ReSerVation Protocol"]':
        """Name of current protocol."""
        return 'Resource ReSerVation Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole message."""
        return max(self._info.length, RSVP_HEADER_LENGTH)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RSVP':  # pylint: disable=unused-argument
        """Read Resource ReSerVation Protocol.

        Structure of RSVP common header [:rfc:`2205`]:

        .. code-block:: text

            0             1              2             3
            +-------------+-------------+-------------+-------------+
            | Vers | Flags|  Msg Type   |       RSVP Checksum       |
            +-------------+-------------+-------------+-------------+
            |  Send_TTL   | (Reserved)  |        RSVP Length        |
            +-------------+-------------+-------------+-------------+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is one the class docstring refuses.

        Warns:
            ChecksumWarning: If the checksum is verified and wrong, unless a
                payload is being rebuilt.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        # NOTE: A cut inside the header leaves no RSVP Length to read the message by, so it is
        # refused; one inside the body is the short read's, and the body ends with it.
        cut = schema.__dict__.get('__short_read__')
        if (cut is not None and cut[0] != 'body') or length < RSVP_HEADER_LENGTH:
            raise ProtocolError(f'{self.alias}: invalid format: {min(length, len(self))} octet(s) for the header')
        # NOTE: Wireshark and Scapy read any version as version 1, and Wireshark a Length below
        # the header's as the header alone.
        version = schema.vers_flags['version']
        if version != RSVP_VERSION and config.MIMIC not in ('wireshark', 'scapy'):
            raise ProtocolError(f'{self.alias}: unsupported version: {version}')
        if schema.length < RSVP_HEADER_LENGTH and config.MIMIC != 'wireshark':
            raise ProtocolError(f'{self.alias}: invalid length: {schema.length}')
        if frame_depth.get() and not constructing.get():
            # NOTE: Inside a frame the layers before, or the frame's lengths where none bounds it
            # (#2689), say how many octets were on the wire, so a Length past them is an overrun.
            lengths = frame_length.get()
            wire = length + (0 if lengths is None else max(lengths[1] - lengths[0], 0))
            if schema.length > wire:
                raise ProtocolError(f'{self.alias}: length {schema.length} past the {wire} octet(s) on the wire')

        body = schema.body if cut is None else schema.body[:cut[1]]
        rsvp = Data_RSVP(
            version=version,
            flags=schema.vers_flags['flags'],
            type=schema.type,
            checksum=schema.checksum,
            ttl=schema.ttl,
            reserved=schema.reserved,
            length=schema.length,
            body=self._lookup_rsvp(schema.type)[0](schema.type, body),
        )
        size = max(schema.length, RSVP_HEADER_LENGTH)
        if config.CHECKSUM_VERIFY:
            from pcapkit.corekit.checksum.internet import verify_checksum  # isort: skip # pylint: disable=import-outside-toplevel
            rsvp.__update__([
                ('checksum_status', verify_checksum(self.alias, self._data, schema.checksum,
                                                    length=size, absent=b'\x00\x00')),
            ])
        return self._decode_next_layer(rsvp, -1, length - size)

    def make(self, *,
             version: 'int' = RSVP_VERSION,
             flags: 'int' = 0,
             type: 'Enum_MessageType | int' = Enum_MessageType.Path,  # pylint: disable=redefined-builtin
             checksum: 'Optional[bytes]' = None,
             ttl: 'int' = 0,
             reserved: 'int' = 0,
             total_length: 'Optional[int]' = None,
             body: 'Any' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_RSVP':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            version: Version.
            flags: Flags.
            type: Message Type.
            checksum: Checksum; if :data:`None` and
                :data:`~pcapkit.utilities.config.CHECKSUM_COMPUTE` is on, computed
                over the message, else zeros.
            ttl: Send_TTL.
            reserved: Reserved.
            total_length: RSVP Length, the header included; the length of the
                message when :data:`None`, which it has to be when given, but
                for one below the header of a message with no body, and one past
                the body :meth:`~pcapkit.protocols.protocol.Protocol.from_data`
                rebuilds from a cut.
            body: Raw octets, or the body as the format :attr:`__message__`
                registers for ``type`` takes it.
            payload: Octets after the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name, or a value its field cannot
                carry; if ``checksum`` is not two octets; if ``body`` is not raw
                octets and no format is registered for ``type``; or if
                ``total_length`` is not the length of the message.

        Note:
            A message the class docstring refuses is refused by :meth:`read`,
            not here, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse it, while a direct call of this
            method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`, which
            reads nothing back, makes it.

        """
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        if isinstance(body, (bytes, bytearray)):
            octets = bytes(body)
        else:
            octets = self._lookup_rsvp(type_)[1](type_, () if body is None else body)
        size = RSVP_HEADER_LENGTH + len(octets)
        if total_length is None:
            total_length = size
        total_length = self._make_uint(total_length, bits=16, name='length')
        # NOTE: Another Length would read back with octets moved between the body and the payload,
        # unless it is below the header of a message with no body, or past the body a cut ended.
        if (total_length != size and (octets or total_length >= RSVP_HEADER_LENGTH)
                and (self.__short_read__ is None or total_length < size)):
            raise ProtocolError(f'{self.alias}: length {total_length} is not the {size} octet(s) of the message')

        schema = Schema_RSVP(
            vers_flags={
                'version': self._make_uint(version, bits=4, name='version'),
                'flags': self._make_uint(flags, bits=4, name='flags'),
            },
            type=type_,
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            ttl=self._make_uint(ttl, bits=8, name='ttl'),
            reserved=self._make_uint(reserved, bits=8, name='reserved'),
            length=total_length,
            body=octets,
            payload=payload,
        )
        if checksum is None and config.CHECKSUM_COMPUTE:
            from pcapkit.corekit.checksum.internet import compute_checksum  # isort: skip # pylint: disable=import-outside-toplevel
            # NOTE: All zeros means no checksum was sent (RFC 2205 s3.1.1), so a zero sum goes as ones.
            schema.checksum = compute_checksum(schema.pack()[:max(total_length, RSVP_HEADER_LENGTH)], nonzero=True)
        return schema

    @classmethod
    def register_message(cls, code: 'Enum_MessageType',
                         meth: 'str | tuple[MessageParser, MessageConstructor]') -> 'None':
        """Register a message body parser.

        Args:
            code: Message Type.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its body; see
                :attr:`__message__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__message__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'RSVP message {code} already registered, overwriting', RegistryWarning)
        cls.__message__[code] = meth

    @classmethod
    def index_member(cls) -> 'Enum_TransType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ protocol numbers.

        .. _IANA: https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

        """
        return Enum_TransType.RSVP  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the header's."""
        return RSVP_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RSVP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'version': data.version,
            'flags': data.flags,
            'type': data.type,
            'checksum': data.checksum,
            'ttl': data.ttl,
            'reserved': data.reserved,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.length,
            'body': data.body,
            'payload': cls._make_payload(data),
        }

    def _lookup_rsvp(self, code: 'Enum_MessageType | int') -> 'tuple[Callable[..., Any], Callable[..., Any]]':
        """Look up the parser and constructor of a message body.

        Args:
            code: Message Type.

        Returns:
            What :attr:`__message__` holds for ``code``, as callables.

        Raises:
            ProtocolError: If :attr:`__message__` names a method the class does
                not have.

        """
        entry = self._lookup_registry(self.__message__, code)  # type: Any
        if not isinstance(entry, str):
            return entry[0], entry[1]
        parser, constructor = getattr(self, f'_read_msg_{entry}', None), getattr(self, f'_make_msg_{entry}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no message methods named {entry!r}')
        return parser, constructor

    def _read_msg_unknown(self, type_: 'Enum_MessageType', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a body with no format registered: its raw octets.

        Args:
            type_: Message Type.
            data: The octets past the header.

        Returns:
            ``data`` itself.

        """
        return data

    def _make_msg_unknown(self, type_: 'Enum_MessageType', data: 'Any') -> 'bytes':
        """Make a body with no format registered.

        Args:
            type_: Message Type.
            data: The body, which has no format to make but no octets by.

        Returns:
            No octets.

        Raises:
            ProtocolError: If ``data`` is not empty.

        """
        if data:
            raise ProtocolError(f'{self.alias}: [Type {int(type_)}] invalid body: {data!r}')
        return b''
