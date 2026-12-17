# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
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
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.const.rsvp.class_num import ClassNum as Enum_ClassNum
from pcapkit.const.rsvp.message_type import MessageType as Enum_MessageType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.rsvp.const import (RSVP_HEADER_LENGTH, RSVP_OBJECT_HEADER_LENGTH,
                                                      RSVP_VERSION)
from pcapkit.protocols.application.rsvp.data import RSVP as Data_RSVP
from pcapkit.protocols.application.rsvp.data import Object as Data_Object
from pcapkit.protocols.application.rsvp.schema import RSVP as Schema_RSVP
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.contextvars import constructing, frame_depth, frame_length
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Iterable, Optional, Union

    from aenum import IntEnum
    from typing_extensions import Literal

    from pcapkit.protocols.application.rsvp.data import ObjectContents as Data_ObjectContents
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

    #: Parser of a message body registered as a callable -- the Message Type and
    #: the body's octets, to the body as the format reads it.
    MessageParser = Callable[[Enum_MessageType, bytes], Any]
    #: Constructor of a message body registered as a callable -- the Message
    #: Type and the body as :meth:`RSVP.make` takes it, to the body's octets.
    MessageConstructor = Callable[[Enum_MessageType, Any], bytes]
    #: Parser of object contents registered as a callable -- the Class-Num, the
    #: C-Type and the contents' octets, to their data model or their octets.
    ObjectParser = Callable[[Enum_ClassNum, Union[IntEnum, int], bytes], Union[Data_ObjectContents, bytes]]
    #: Constructor of object contents registered as a callable -- the Class-Num,
    #: the C-Type and a data model or a mapping of its fields, to the octets.
    ObjectConstructor = Callable[[Enum_ClassNum, Union[IntEnum, int],
                                  Union[Data_ObjectContents, 'Mapping[str, Any]']], bytes]

__all__ = ['RSVP']

#: The C-Type registry IANA keeps for each class (``rsvp-parameters-6`` to
#: ``rsvp-parameters-19``), resolved at the parse, as RADIUS resolves its value
#: registries (:issue:`3706`).
_C_TYPES = {
    Enum_ClassNum.SESSION: ModuleDescriptor('pcapkit.const.rsvp.session_c_type', 'SessionCType'),
    Enum_ClassNum.RSVP_HOP: ModuleDescriptor('pcapkit.const.rsvp.rsvp_hop_c_type', 'RSVPHopCType'),
    Enum_ClassNum.INTEGRITY: ModuleDescriptor('pcapkit.const.rsvp.integrity_c_type', 'IntegrityCType'),
    Enum_ClassNum.TIME_VALUES: ModuleDescriptor('pcapkit.const.rsvp.time_values_c_type', 'TimeValuesCType'),
    Enum_ClassNum.ERROR_SPEC: ModuleDescriptor('pcapkit.const.rsvp.error_spec_c_type', 'ErrorSpecCType'),
    Enum_ClassNum.SCOPE: ModuleDescriptor('pcapkit.const.rsvp.scope_c_type', 'ScopeCType'),
    Enum_ClassNum.STYLE: ModuleDescriptor('pcapkit.const.rsvp.style_c_type', 'StyleCType'),
    Enum_ClassNum.FLOWSPEC: ModuleDescriptor('pcapkit.const.rsvp.flowspec_c_type', 'FlowspecCType'),
    Enum_ClassNum.FILTER_SPEC: ModuleDescriptor('pcapkit.const.rsvp.filter_spec_c_type', 'FilterSpecCType'),
    Enum_ClassNum.SENDER_TEMPLATE: ModuleDescriptor('pcapkit.const.rsvp.sender_template_c_type',
                                                    'SenderTemplateCType'),
    Enum_ClassNum.SENDER_TSPEC: ModuleDescriptor('pcapkit.const.rsvp.sender_tspec_c_type', 'SenderTspecCType'),
    Enum_ClassNum.ADSPEC: ModuleDescriptor('pcapkit.const.rsvp.adspec_c_type', 'AdspecCType'),
    Enum_ClassNum.POLICY_DATA: ModuleDescriptor('pcapkit.const.rsvp.policy_data_c_type', 'PolicyDataCType'),
    Enum_ClassNum.RESV_CONFIRM: ModuleDescriptor('pcapkit.const.rsvp.resv_confirm_c_type', 'ResvConfirmCType'),
}  # type: dict[Enum_ClassNum, ModuleDescriptor[IntEnum]]


class RSVP(Application[Data_RSVP, Schema_RSVP],
           schema=Schema_RSVP, data=Data_RSVP):
    """This class implements Resource ReSerVation Protocol.

    An IP datagram of protocol 46 carries one message (:rfc:`2205#section-3`):
    the common header, then the objects to the end its RSVP Length gives
    (:rfc:`2205#section-3.1.1`), each its own header and contents to the end
    its Length gives (:rfc:`2205#section-3.1.2`). A message of a version
    other than 1, a capture cut inside the header, a message shorter on the
    wire than its RSVP Length or one below its header, and an object below its
    header or past the message, leave no layout to read the message by, so it
    is refused. A capture cut inside the body is the short read's, and the
    body ends with it: an object it ends inside keeps the contents captured as
    raw octets, and one it ends inside the header of is kept as the octets
    captured. The body of a Message Type :attr:`self.__message__
    <pcapkit.protocols.application.rsvp.protocol.RSVP.__message__>` registers
    no format for is kept as raw octets.

    The contents of an object are kept as raw octets, unless a format is
    registered for its Class-Num in :attr:`self.__object__
    <pcapkit.protocols.application.rsvp.protocol.RSVP.__object__>`. The checksum
    covers the message, and all zeros means none was sent
    (:rfc:`2205#section-3.1.1`).

    A message breaking one of these format rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * an object Length not a multiple of 4 (:rfc:`2205#section-3.1.2`);
    * contents a format registered with :meth:`register_object` refuses,
      which are kept as raw octets.

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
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
        {
            Enum_MessageType.Path: 'objects',       # [RFC 2205]
            Enum_MessageType.Resv: 'objects',       # [RFC 2205]
            Enum_MessageType.PathErr: 'objects',    # [RFC 2205]
            Enum_MessageType.ResvErr: 'objects',    # [RFC 2205]
            Enum_MessageType.PathTear: 'objects',   # [RFC 2205]
            Enum_MessageType.ResvTear: 'objects',   # [RFC 2205]
            Enum_MessageType.ResvConf: 'objects',   # [RFC 2205]
        },
    )  # type: DefaultDict[Enum_MessageType | int, str | tuple[MessageParser, MessageConstructor]]

    #: Class-Num to contents method mapping, see :meth:`read` and :meth:`make`.
    #: A :obj:`str` value names the methods ``_read_obj_${name}`` and
    #: ``_make_obj_${name}``; any other value is a ``(parser, constructor)``
    #: pair; a class with no entry is read by :meth:`_read_obj_unknown`. An entry
    #: is registered with :meth:`register_object` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_rsvp_object`.
    __object__ = collections.defaultdict(
        lambda: 'unknown',
        {},
    )  # type: DefaultDict[Enum_ClassNum | int, str | tuple[ObjectParser, ObjectConstructor]]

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
            ProtocolError: If the message is one the class docstring refuses; on
                a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse, for a rule the class
                docstring lists.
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
            body=self._lookup_rsvp('message', schema.type)[0](schema.type, body),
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
                registers for ``type`` takes it: for a Message Type of objects,
                the objects, each its data model or a mapping of the model's
                fields: ``class_num``, ``c_type`` (``1`` when not given),
                ``contents`` and optionally ``length``, computed when not given.
                ``contents`` is raw octets, or the data model of the contents or
                a mapping of its fields. The last object of a body rebuilt from a
                cut may end short of its ``length``, or be the octets of a header
                the cut ends inside, as :meth:`read` reads them.
            payload: Octets after the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type``, a Class-Num or a C-Type is a name, or a
                value its field cannot carry; if ``checksum`` is not two octets;
                if ``body`` is not raw octets and no format is registered for
                ``type``; if an object or its contents are none of the forms
                above, a field of them does not fit, or an object's ``length`` is
                not its own, but as above; or if ``total_length`` is not the
                length of the message.
            UnexpectedKeyword: If an object or its contents hold a key its
                builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a message breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        if isinstance(body, (bytes, bytearray)):
            octets = bytes(body)
        else:
            octets = self._lookup_rsvp('message', type_)[1](type_, () if body is None else body)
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
    def register_object(cls, code: 'Enum_ClassNum',
                        meth: 'str | tuple[ObjectParser, ObjectConstructor]') -> 'None':
        """Register an object contents parser.

        Args:
            code: Class-Num.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its contents; see
                :attr:`__object__`.

        Warns:
            RegistryWarning: As :meth:`register_message` warns.

        """
        incumbent = cls.__object__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'RSVP object {code} already registered, overwriting', RegistryWarning)
        cls.__object__[code] = meth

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

    def _lookup_rsvp(self, kind: 'Literal["message", "object"]',
                     code: 'Any') -> 'tuple[Callable[..., Any], Callable[..., Any]]':
        """Look up the parser and constructor of a message body or of object contents.

        Args:
            kind: The registry: :attr:`__message__` or :attr:`__object__`.
            code: Message Type or Class-Num.

        Returns:
            What the registry holds for ``code``, as callables.

        Raises:
            ProtocolError: If the registry names a method the class does not
                have.

        """
        if kind == 'message':
            entry = self._lookup_registry(self.__message__, code)  # type: Any
        else:
            entry = self._lookup_registry(self.__object__, code)
        if not isinstance(entry, str):
            return entry[0], entry[1]
        if kind == 'message':
            parser, constructor = getattr(self, f'_read_msg_{entry}', None), getattr(self, f'_make_msg_{entry}', None)
        else:
            parser, constructor = getattr(self, f'_read_obj_{entry}', None), getattr(self, f'_make_obj_{entry}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no {kind} methods named {entry!r}')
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

    def _read_msg_objects(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                          data: 'bytes') -> 'tuple[Data_Object | bytes, ...]':
        """Read a body of objects (:rfc:`2205#section-3.1`).

        Args:
            type_: Message Type.
            data: The octets past the header, to the end of the body or of a
                capture cut inside it.

        Returns:
            Parsed objects, and last, where a capture cut ends inside an
            object's header, the octets of it captured.

        Raises:
            ProtocolError: If an object is short of its header, or its Length is
                below the header or runs past the message
                (:rfc:`2205#section-3.1.2`).

        """
        objects = []  # type: list[Data_Object | bytes]
        # NOTE: A cut ends ``data`` short of the body, which still bounds each object, as the
        # RSVP Length gives it; one whose Length the cut left out is checked at the least it can be.
        end = self.__header__.length - RSVP_HEADER_LENGTH
        offset = 0
        while offset < len(data):
            held = len(data) - offset
            length = int.from_bytes(data[offset:offset + 2], 'big') if held >= 2 else RSVP_OBJECT_HEADER_LENGTH
            if not RSVP_OBJECT_HEADER_LENGTH <= length <= end - offset:
                raise ProtocolError(f'{self.alias}: invalid object length at octet {RSVP_HEADER_LENGTH + offset}')
            if held < RSVP_OBJECT_HEADER_LENGTH:
                objects.append(data[offset:])
                break
            objects.append(self._read_rsvp_object(data[offset:offset + length]))
            offset += length
        return tuple(objects)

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
            raise ProtocolError(f'{self.alias}: {self._rsvp_name("Type", type_)} invalid body: {data!r}')
        return b''

    def _make_msg_objects(self, type_: 'Enum_MessageType',  # pylint: disable=unused-argument
                          data: 'Iterable[Data_Object | Mapping[str, Any] | bytes]') -> 'bytes':
        """Make a body of objects.

        Args:
            type_: Message Type.
            data: The objects, as :meth:`make` takes them.

        Returns:
            The objects' octets.

        Raises:
            ProtocolError: As :meth:`make` raises for an object.

        """
        items = list(data)
        return b''.join(self._make_rsvp_object(item, cut=index == len(items) - 1 and self.__short_read__ is not None)
                        for index, item in enumerate(items))

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'`` and ``'scapy'``, as
            ``dissect_rsvp_msg_tree`` in :file:`epan/dissectors/packet-rsvp.c`
            and Scapy 2.8.0's ``RSVP`` in :file:`scapy/contrib/rsvp.py` check
            none of the rules; :obj:`None` under ``'dpkt'``, which has no RSVP,
            and unset.

        """
        return 'accept' if config.MIMIC in ('wireshark', 'scapy') else None

    def _read_rsvp_object(self, data: 'bytes') -> 'Data_Object':
        """Read an object.

        Args:
            data: The object's octets, to the end its Length gives, or to a
                capture cut inside its contents.

        Returns:
            Parsed object; its contents as raw octets where they break their
            format, or a cut ends inside them.

        Raises:
            ProtocolError: If :attr:`__object__` names a method the class does
                not have.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as the class docstring
                lists.

        """
        length = int.from_bytes(data[:2], 'big')
        class_num = Enum_ClassNum.get(data[2])
        c_type = self._read_rsvp_c_type(class_num, data[3])
        if length % 4:
            nonconforming(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} invalid length: {length}, '
                          'not a multiple of 4', mimic=self._mimic())
        contents = data[RSVP_OBJECT_HEADER_LENGTH:]  # type: Data_ObjectContents | bytes
        if len(data) == length:
            parser, _ = self._lookup_rsvp('object', class_num)
            try:
                with CaughtByCaller(ProtocolError):
                    contents = parser(class_num, c_type, contents)
            except ProtocolError as exc:
                nonconforming(str(exc), mimic=self._mimic())
        return Data_Object(length=length, class_num=class_num, c_type=c_type, contents=contents)

    def _make_rsvp_object(self, data: 'Data_Object | Mapping[str, Any] | bytes', *, cut: 'bool' = False) -> 'bytes':
        """Make an object.

        Args:
            data: The object, as :meth:`make` takes it.
            cut: If ``data`` is the last object of a body
                :meth:`~pcapkit.protocols.protocol.Protocol.from_data` rebuilds
                from a capture cut, which may then end short of its ``length``,
                or be the octets of its header :meth:`read` read.

        Returns:
            The object's octets.

        Raises:
            ProtocolError: As :meth:`make` raises for an object.
            UnexpectedKeyword: If the object, or its contents, hold a key its
                builder never reads (:issue:`3572`).

        """
        if cut and isinstance(data, (bytes, bytearray)) and len(data) < RSVP_OBJECT_HEADER_LENGTH:
            return bytes(data)
        if not isinstance(data, Mapping) or 'class_num' not in data:
            raise ProtocolError(f'{self.alias}: invalid object: {data!r}')
        class_num = self._make_index(data['class_num'], Enum_ClassNum, bits=8, name='class_num')
        name = self._rsvp_name('Class-Num', class_num)
        with self._read_fields(data, self._make_rsvp_object, name=name) as fields:
            c_type, contents, length = fields.get('c_type', 1), fields.get('contents', b''), fields.get('length')
        registry = _C_TYPES.get(class_num)
        c_type = (self._make_uint(c_type, bits=8, name=f'{name} c_type') if registry is None
                  else self._make_index(c_type, registry.klass, bits=8, name=f'{name} c_type'))
        if isinstance(contents, (bytes, bytearray)):
            octets = bytes(contents)
        elif isinstance(contents, Mapping):
            _, constructor = self._lookup_rsvp('object', class_num)
            with self._read_fields(contents, constructor, name=name) as fields:
                octets = constructor(class_num, c_type, fields)
        else:
            raise ProtocolError(f'{self.alias}: {name} invalid contents: {contents!r}')
        size = RSVP_OBJECT_HEADER_LENGTH + len(octets)
        if length is None:
            length = size
        elif length != size and not (cut and isinstance(length, int) and length > size):
            raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the object is {size} octets')
        return self._make_pack(self._make_uint(length, bits=16, name=f'{name} length'), size=2) + \
            bytes((class_num, c_type)) + octets

    @staticmethod
    def _read_rsvp_c_type(class_num: 'Enum_ClassNum', c_type: 'int') -> 'IntEnum | int':
        """Resolve a C-Type by its class's registry.

        Args:
            class_num: Class-Num.
            c_type: C-Type.

        Returns:
            The member of the C-Type registry IANA keeps for ``class_num``;
            ``c_type`` itself for a class it keeps none for.

        """
        registry = _C_TYPES.get(class_num)
        return c_type if registry is None else registry.klass.get(c_type)

    @staticmethod
    def _rsvp_name(kind: 'str', code: 'Any') -> 'str':
        """Name a message or an object in a message.

        Args:
            kind: ``Type`` or ``Class-Num``.
            code: Its code.

        Returns:
            ``[${kind} ${code}]``.

        """
        return f'[{kind} {int(code)}]'

    def _read_obj_unknown(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',  # pylint: disable=unused-argument
                          data: 'bytes') -> 'bytes':
        """Read contents with no format registered: their raw octets.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents.

        Returns:
            ``data`` itself.

        """
        return data

    def _make_obj_unknown(self, class_num: 'Enum_ClassNum', c_type: 'IntEnum | int',  # pylint: disable=unused-argument
                          data: 'Mapping[str, Any]') -> 'bytes':
        """Make contents with no format registered.

        Args:
            class_num: Class-Num.
            c_type: C-Type.
            data: Contents fields, of which there are none.

        Raises:
            ProtocolError: Always, as there is no format to make them by.

        """
        raise ProtocolError(f'{self.alias}: {self._rsvp_name("Class-Num", class_num)} has no format for '
                            f'contents {dict(data)!r}')
