# -*- coding: utf-8 -*-
"""ForCES - Forwarding and Control Element Separation
========================================================

.. module:: pcapkit.protocols.application.forces.protocol

:mod:`pcapkit.protocols.application.forces.protocol` holds
:class:`~pcapkit.protocols.application.forces.protocol.ForCES`, the extractor for
the Forwarding and Control Element Separation (ForCES) protocol layer [:rfc:`5810`]
over its SCTP transport mapping layer [:rfc:`5811`]. It is bound to SCTP payload
protocol identifiers 21, 22 and 23, of the higher-, medium- and lower-priority
channels
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.ForCES_HP`,
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.ForCES_MP`
and
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.ForCES_LP`,
:rfc:`5811#section-4.2.1`); its SCTP ports are not.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.forces.message_type import MessageType as Enum_MessageType
from pcapkit.const.forces.oper_tlv_type import OperTLVType as Enum_OperTLVType
from pcapkit.const.forces.tlv_type import TLVType as Enum_TLVType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.forces.const import (_WIRESHARK_OPER_TLVS, _WIRESHARK_TLVS,
                                                        FORCES_ALIGN, FORCES_FLAGS,
                                                        FORCES_HEADER_LENGTH, FORCES_LFBSELECT,
                                                        FORCES_TEARDOWN, FORCES_TLV_LENGTH,
                                                        FORCES_TYPES, FORCES_VERSION)
from pcapkit.protocols.application.forces.data import TLV as Data_TLV
from pcapkit.protocols.application.forces.data import Flags as Data_Flags
from pcapkit.protocols.application.forces.data import ForCES as Data_ForCES
from pcapkit.protocols.application.forces.data import LFBSelectTLV as Data_LFBSelectTLV
from pcapkit.protocols.application.forces.data import OperTLV as Data_OperTLV
from pcapkit.protocols.application.forces.schema import ForCES as Schema_ForCES
from pcapkit.utilities import config
from pcapkit.utilities.conformance import anomalous, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.sctp import SCTP as AppType_SCTP

__all__ = ['ForCES']

#: The SCTP port registry :meth:`ForCES.index_member` reads its member from,
#: resolved there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_SCTP: 'ModuleDescriptor[AppType_SCTP]' = ModuleDescriptor('pcapkit.const.reg.apptype.sctp', 'SCTP')


class ForCES(Application[Data_ForCES, Schema_ForCES],
             data=Data_ForCES, schema=Schema_ForCES):
    """This class implements the Forwarding and Control Element Separation protocol layer.

    An SCTP user message is one message (:rfc:`5811#section-4.2.1`): the common
    header, then TLVs to the end its Length gives in 32-bit words
    (:rfc:`5810#section-6`). An LFBselect-TLV is read for its LFB Class ID, LFB
    Instance ID and OPER-TLVs (:rfc:`5810#section-7.1.5`), each OPER-TLV's PATH-DATA
    being kept as octets; another TLV's value is kept as octets too. The three
    channels share the format, so one class reads each; which messages a channel
    carries, and at what priority (:rfc:`5811#section-4.2.1`), is not checked, as
    it is the transport mapping's to enforce. A Version other than 1 and a Message
    Type :rfc:`5810#appendix-A.1` does not assign are refused, as no format is known
    for either.

    A message breaking one of these format and value rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * an rsvd field other than zero (:rfc:`5810#section-6.1`);
    * an AssociationTeardown whose Correlator is not zero (:rfc:`5810#section-7.5.3`);
    * TLV padding that is not zeros (:rfc:`5810#section-7.1.8`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each is read and
    built silently, as Wireshark checks none of them; there a top-level TLV other
    than a REDIRECT-, ASResult-, ASTreason- or LFBselect-TLV, and an OPER-TLV of a
    type after TRCOMP, warn on a parse, a rebuild and a construction and are built,
    as Wireshark flags them where :rfc:`5810#section-6.2` lets a receiver ignore a
    TLV it does not know.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Forwarding and Control Element Separation"]':
        """Name of current protocol."""
        return 'Forwarding and Control Element Separation'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ForCES"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ForCES',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_ForCES':  # pylint: disable=unused-argument
        """Read Forwarding and Control Element Separation (ForCES).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is malformed, of a Version other than 1 or
                of a Message Type :rfc:`5810` does not assign, or if octets follow it;
                or, on a construction, if it breaks a format or value rule the class
                lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule.

        """
        data = self.__header__.data
        if len(data) < FORCES_HEADER_LENGTH:
            raise ProtocolError(f'ForCES: invalid format: {len(data)} octet(s) for the common header')
        version, rsvd = data[0] >> 4, data[0] & 0x0F
        if version != FORCES_VERSION:
            raise ProtocolError(f'ForCES: unsupported version: {version}')
        if data[1] not in FORCES_TYPES:
            raise ProtocolError(f'ForCES: unsupported message type: {data[1]:#04x}')
        words = int.from_bytes(data[2:4], 'big')
        size = words * FORCES_ALIGN
        if size < FORCES_HEADER_LENGTH or size != len(data):
            raise ProtocolError(f'ForCES: invalid length: {words} word(s) of {len(data)} octet(s)')
        if rsvd:
            nonconforming(f'ForCES: invalid rsvd field: {rsvd:#x}, not zero', mimic=self._mimic())

        kind = Enum_MessageType.get(data[1])
        correlator = int.from_bytes(data[12:20], 'big')
        if correlator and data[1] == FORCES_TEARDOWN:
            nonconforming(f'ForCES: invalid correlator: {correlator:#018x} of {kind.name}, not zero',
                          mimic=self._mimic())
        bits = int.from_bytes(data[20:24], 'big')
        flags = Data_Flags(**{name: (bits >> shift) & ((1 << width) - 1)
                              for name, (shift, width) in FORCES_FLAGS.items()})

        tlvs = []  # type: list[Data_TLV | Data_LFBSelectTLV]
        for code, size_, value, padding in self._read_tlvs(data[FORCES_HEADER_LENGTH:]):
            tlv_type = Enum_TLVType.get(code)
            if config.MIMIC == 'wireshark' and code not in _WIRESHARK_TLVS:
                # NOTE: RFC 5810 allows the type, so it is reported but built (#3359).
                anomalous(f'ForCES: unknown TLV type: {code:#06x} at the top level')
            if code != FORCES_LFBSELECT:
                tlvs.append(Data_TLV(type=tlv_type, length=size_, value=value, padding=padding))
                continue
            if len(value) < 8:
                raise ProtocolError(f'ForCES: invalid LFBselect-TLV: {len(value)} octet(s) of value, not at least 8')
            operations = []  # type: list[Data_OperTLV]
            for oper, oper_size, oper_value, oper_padding in self._read_tlvs(value[8:]):
                if config.MIMIC == 'wireshark' and oper not in _WIRESHARK_OPER_TLVS:
                    anomalous(f'ForCES: unsupported OPER-TLV type: {oper:#06x}')
                operations.append(Data_OperTLV(type=Enum_OperTLVType.get(oper), length=oper_size,
                                               value=oper_value, padding=oper_padding))
            tlvs.append(Data_LFBSelectTLV(type=tlv_type, length=size_,
                                          class_id=int.from_bytes(value[0:4], 'big'),
                                          instance_id=int.from_bytes(value[4:8], 'big'),
                                          operations=tuple(operations), padding=padding))

        return Data_ForCES(version=version, rsvd=rsvd, type=kind, length=words,
                           source=int.from_bytes(data[4:8], 'big'),
                           destination=int.from_bytes(data[8:12], 'big'),
                           correlator=correlator, flags=flags, tlvs=tuple(tlvs))

    def make(self, *,
             version: 'int' = FORCES_VERSION,
             rsvd: 'int' = 0,
             type: 'Optional[Enum_MessageType | int]' = None,  # pylint: disable=redefined-builtin
             source: 'int' = 0,
             destination: 'int' = 0,
             correlator: 'int' = 0,
             flags: 'Optional[Mapping[str, int]]' = None,
             tlvs: 'Optional[Iterable[Mapping[str, Any]]]' = None,
             **kwargs: 'Any') -> 'Schema_ForCES':
        """Make (construct) packet data.

        Args:
            version: Version.
            rsvd: rsvd, the four bits after the Version.
            type: Message Type, a
                :class:`~pcapkit.const.forces.message_type.MessageType` member or its
                :class:`int` code.
            source: Source ID.
            destination: Destination ID.
            correlator: Correlator.
            flags: Flags, a mapping of the fields
                :class:`~pcapkit.protocols.application.forces.data.Flags` names, each
                zero where not given; :obj:`None` for all zeros.
            tlvs: TLVs, each a mapping of its fields as :meth:`read` returns them, an
                LFBselect-TLV's ``operations`` among them; :obj:`None` for none.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is not given, is a name or a :obj:`bool`, or
                does not fit in 8 bits; if a field does not fit its bits; if a TLV
                cannot be made or its padding would not read back; or if the
                message does not end on a 32-bit word or is longer than its Length
                takes.

        """
        if type is None:
            raise ProtocolError("ForCES: invalid format: no 'type' given")
        kind = self._make_index(type, Enum_MessageType, bits=8, name='message type')
        first = (self._make_uint(version, bits=4, name='version') << 4) | self._make_uint(rsvd, bits=4, name='rsvd')

        bits = 0
        given = {} if flags is None else flags
        for name, (shift, width) in FORCES_FLAGS.items():
            bits |= self._make_uint(given.get(name, 0), bits=width, name=f'{name} flag') << shift

        items = list(tlvs or ())
        body = b''.join(self._make_tlv(item, last=index == len(items) - 1) for index, item in enumerate(items))
        size = FORCES_HEADER_LENGTH + len(body)
        if size % FORCES_ALIGN or size // FORCES_ALIGN > 0xFFFF:
            raise ProtocolError(f'ForCES: invalid length: {size} octet(s)')
        header = (bytes([first, int(kind)]) + self._make_pack(size // FORCES_ALIGN, size=2)
                  + self._make_pack(self._make_uint(source, bits=32, name='source ID'), size=4)
                  + self._make_pack(self._make_uint(destination, bits=32, name='destination ID'), size=4)
                  + self._make_pack(self._make_uint(correlator, bits=64, name='correlator'), size=8)
                  + self._make_pack(bits, size=4))
        return Schema_ForCES(data=header + body)

    @classmethod
    def index_member(cls) -> 'AppType_SCTP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.frc_hp <pcapkit.const.reg.apptype.sctp.SCTP.frc_hp>`,
            SCTP port 6704, of the higher-priority channel.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _SCTP.klass.frc_hp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the octets of the common header."""
        return FORCES_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_ForCES') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'version': data.version,
            'rsvd': data.rsvd,
            'type': data.type,
            'source': data.source,
            'destination': data.destination,
            'correlator': data.correlator,
            'flags': data.flags,
            'tlvs': data.tlvs,
        }

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'``, as ``dissect_forces`` in
            :file:`epan/dissectors/packet-forces.c` checks none of the rules;
            :obj:`None` otherwise, since neither DPKT nor Scapy dissects ForCES.

        """
        return 'accept' if config.MIMIC == 'wireshark' else None

    def _read_tlvs(self, data: 'bytes') -> 'list[tuple[int, int, bytes, bytes]]':
        """Split ``data`` into the TLVs it holds, each padded to a 32-bit word.

        Args:
            data: The octets, the Length of what encloses them having ended them.

        Returns:
            Each one's type, Length, value and padding; the last one's padding is
            what the enclosing Length counts of it.

        Raises:
            ProtocolError: If a Length is shorter than its header or runs past
                ``data``, or if octets too few for a TLV are left.

        """
        tlvs = []  # type: list[tuple[int, int, bytes, bytes]]
        pos = 0
        while pos < len(data):
            if len(data) - pos < FORCES_TLV_LENGTH:
                raise ProtocolError(f'ForCES: invalid format: {len(data) - pos} octet(s) left for a TLV')
            code = int.from_bytes(data[pos:pos + 2], 'big')
            size = int.from_bytes(data[pos + 2:pos + 4], 'big')
            if size < FORCES_TLV_LENGTH or pos + size > len(data):
                raise ProtocolError(f'ForCES: invalid TLV length: {size}, of {len(data) - pos} octet(s) left')
            end = min(pos + -(-size // FORCES_ALIGN) * FORCES_ALIGN, len(data))
            padding = data[pos + size:end]
            if any(padding):
                nonconforming(f'ForCES: invalid padding: {padding!r} is not zeros', mimic=self._mimic())
            tlvs.append((code, size, data[pos + FORCES_TLV_LENGTH:pos + size], padding))
            pos = end
        return tlvs

    def _make_tlv(self, item: 'Mapping[str, Any]', *, last: 'bool') -> 'bytes':
        """Make a TLV of a message, with its padding.

        Args:
            item: Its fields, as :meth:`read` returns them; its ``length`` is made,
                and checked where given.
            last: Whether it is the message's last TLV.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping, if a field is missing or
                does not fit, or if a given ``length`` or ``padding`` would not read
                back.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'ForCES: invalid TLV: {item!r}')
        code = int(self._make_index(item.get('type'), Enum_TLVType, bits=16, name='TLV type'))
        if code == FORCES_LFBSELECT:
            operations = list(item.get('operations') or ())
            value = (self._make_pack(self._make_uint(item.get('class_id', 0), bits=32, name='LFB class ID'), size=4)
                     + self._make_pack(self._make_uint(item.get('instance_id', 0), bits=32,
                                                       name='LFB instance ID'), size=4))
            for index, oper in enumerate(operations):
                if not hasattr(oper, 'get'):
                    raise ProtocolError(f'ForCES: invalid OPER-TLV: {oper!r}')
                oper_code = int(self._make_index(oper.get('type'), Enum_OperTLVType, bits=16, name='OPER-TLV type'))
                value += self._make_value(oper_code, oper, last=index == len(operations) - 1)
        else:
            value = self._make_bytes(item.get('value', b''), 'TLV value')
        return self._make_value(code, item, last=last, value=value)

    def _make_value(self, code: 'int', item: 'Mapping[str, Any]', *, last: 'bool',
                    value: 'Optional[bytes]' = None) -> 'bytes':
        """Make the Type, Length and padding around a TLV's value.

        Args:
            code: Its type.
            item: Its fields, for its ``length`` and ``padding``, and its ``value``
                where ``value`` is not given.
            last: Whether it is the last TLV its encloser holds, whose padding may
                be short, its encloser padding it.
            value: Its value; :obj:`None` to take ``item``'s.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If the value is not octets, or a given ``length`` or
                ``padding`` would not read back.

        """
        if value is None:
            value = self._make_bytes(item.get('value', b''), 'TLV value')
        size = FORCES_TLV_LENGTH + len(value)
        full = -(-size // FORCES_ALIGN) * FORCES_ALIGN - size
        padding = item.get('padding')
        if padding is None:
            padding = bytes(full)
        if (size > 0xFFFF or item.get('length', size) != size or not isinstance(padding, (bytes, bytearray))
                or len(padding) > full or (not last and len(padding) != full)):
            raise ProtocolError(f'ForCES: invalid TLV: length {item.get("length", size)!r}, padding {padding!r}')
        return self._make_pack(code, size=2) + self._make_pack(size, size=2) + value + bytes(padding)

    def _make_bytes(self, value: 'Any', name: 'str') -> 'bytes':
        """Check that ``value`` is octets.

        Args:
            value: The value given.
            name: The field's name, for the error message.

        Returns:
            ``value`` as :class:`bytes`.

        Raises:
            ProtocolError: If ``value`` is not :class:`bytes` or :class:`bytearray`.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'ForCES: invalid {name}: {value!r}')
        return bytes(value)
