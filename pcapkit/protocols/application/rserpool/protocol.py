# -*- coding: utf-8 -*-
"""RSerPool - Reliable Server Pooling
========================================

.. module:: pcapkit.protocols.application.rserpool.protocol

:mod:`pcapkit.protocols.application.rserpool.protocol` holds
:class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`, the abstract
base of the Reliable Server Pooling (RSerPool) protocol family [*]_:
:class:`~pcapkit.protocols.application.asap.protocol.ASAP` and
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, whose messages share the
format and the parameters of :rfc:`5354`.

.. versionadded:: 1.12.0

.. [*] https://en.wikipedia.org/wiki/Reliable_server_pooling

"""
import ipaddress
from typing import TYPE_CHECKING, Generic

from pcapkit.const.rserpool.error_cause import ErrorCause as Enum_ErrorCause
from pcapkit.const.rserpool.parameter_type import ParameterType as Enum_ParameterType
from pcapkit.const.rserpool.policy_type import PolicyType as Enum_PolicyType
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.rserpool.const import (RSERPOOL_ADDRESS_LENGTHS, RSERPOOL_ALIGN,
                                                          RSERPOOL_DEPTH, RSERPOOL_HEADER_LENGTH,
                                                          RSERPOOL_POLICY_FIELDS,
                                                          RSERPOOL_TLV_LENGTH,
                                                          RSERPOOL_TRANSPORT_USES,
                                                          RSERPOOL_TRANSPORTS,
                                                          RSERPOOL_USER_TRANSPORTS)
from pcapkit.protocols.application.rserpool.data import AddressParameter as Data_AddressParameter
from pcapkit.protocols.application.rserpool.data import CookieParameter as Data_CookieParameter
from pcapkit.protocols.application.rserpool.data import \
    DCCPTransportParameter as Data_DCCPTransportParameter
from pcapkit.protocols.application.rserpool.data import ErrorCause as Data_ErrorCause
from pcapkit.protocols.application.rserpool.data import \
    OpaqueTransportParameter as Data_OpaqueTransportParameter
from pcapkit.protocols.application.rserpool.data import \
    OperationErrorParameter as Data_OperationErrorParameter
from pcapkit.protocols.application.rserpool.data import Parameter as Data_Parameter
from pcapkit.protocols.application.rserpool.data import \
    PEChecksumParameter as Data_PEChecksumParameter
from pcapkit.protocols.application.rserpool.data import \
    PEIdentifierParameter as Data_PEIdentifierParameter
from pcapkit.protocols.application.rserpool.data import PolicyParameter as Data_PolicyParameter
from pcapkit.protocols.application.rserpool.data import \
    PoolElementParameter as Data_PoolElementParameter
from pcapkit.protocols.application.rserpool.data import \
    PoolHandleParameter as Data_PoolHandleParameter
from pcapkit.protocols.application.rserpool.data import \
    SCTPTransportParameter as Data_SCTPTransportParameter
from pcapkit.protocols.application.rserpool.data import \
    ServerInformationParameter as Data_ServerInformationParameter
from pcapkit.protocols.application.rserpool.data import \
    TransportParameter as Data_TransportParameter
from pcapkit.protocols.application.rserpool.data import UnknownParameter as Data_UnknownParameter
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.utilities import config
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

__all__ = ['RSerPool']


class RSerPool(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Abstract base class for the RSerPool protocol family.

    - Aggregate Server Access Protocol
      (:class:`~pcapkit.protocols.application.asap.protocol.ASAP`) [:rfc:`5352`]
    - Endpoint Handlespace Redundancy Protocol
      (:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`) [:rfc:`5353`]

    Each member is bound to its own payload protocol identifier on
    :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`,
    so nothing dispatches here. The base holds what both read and build alike: the
    message header and its padding (:rfc:`5354#section-4`), and the parameters and
    error causes of :rfc:`5354#section-3`, each a TLV whose Length counts neither its
    own padding nor, where it nests parameters, that of the last of them
    (:rfc:`5354#section-2`). A parameter of a type :rfc:`5354` does not define is kept
    as :class:`~pcapkit.protocols.application.rserpool.data.UnknownParameter`.
    An error cause's Cause-Specific Information is kept as octets, including the whole TLV or
    message that an Unrecognized Parameter, Unrecognized Message, Invalid Values,
    Inconsistent Pool Policy or Inconsistent Transport Type cause carries
    (:rfc:`5354#section-3.12.2` to :rfc:`5354#section-3.12.8`), as no superset of a
    cause's own format is decoded: what it carries is reported, not a parameter of the
    message, and may be one its sender could not read or found invalid.

    A message breaking one of these format and value rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * padding that is not zeros, that is short, or that the enclosing Length counts
      (:rfc:`5354#section-2`, :rfc:`5354#section-4`);
    * a Transport Use other than DATA ONLY and DATA plus CONTROL
      (:rfc:`5354#section-3.4`);
    * an SCTP Transport parameter holding no address parameter, or a DCCP, TCP, UDP
      or UDP-Lite one holding other than one (:rfc:`5354#section-3.3` to
      :rfc:`5354#section-3.7`), or any of them holding another parameter;
    * the Policy-specific Data of a Policy Type :rfc:`5356` defines, of a length
      other than its fields' (:rfc:`5356#section-4`, :rfc:`5356#section-5`);
    * a Pool Element parameter holding other than a User Transport, a Member
      Selection Policy and an SCTP Transport parameter, in that order
      (:rfc:`5354#section-3.10`);
    * a Server Information parameter holding other than an SCTP Transport parameter
      (:rfc:`5354#section-3.11`);
    * an Operation Error parameter holding no error cause (:rfc:`5354#section-3.12`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'``, each is read and
    built silently, as Wireshark checks none of them.

    A parameter nested where :rfc:`5354` does not place it is read on, its encloser
    warning by the rules above. A Length too short for its own header or fields, one
    running past the octets that enclose it, and octets left after the last
    parameter or after the message's padding are refused, as nothing more decodes;
    so are parameters nested past
    :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH` levels, a
    bound for safety alone, as :rfc:`5354` sets none.

    """

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ASAP"], Literal["ENRP"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ASAP', 'ENRP')

    ##########################################################################
    # Utilities.
    ##########################################################################

    @staticmethod
    def _mimic() -> 'Optional[Literal["accept"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a message breaking a rule.

        Returns:
            ``'accept'`` under ``'wireshark'``, as ``dissect_asap`` and
            ``dissect_enrp`` in :file:`epan/dissectors/packet-asap.c` and
            :file:`epan/dissectors/packet-enrp.c` check none of the rules;
            :obj:`None` otherwise, since neither DPKT nor Scapy dissects ASAP or
            ENRP.

        """
        return 'accept' if config.MIMIC == 'wireshark' else None

    @staticmethod
    def _align(length: 'int') -> 'int':
        """Round ``length`` up to the boundary a message, a parameter and an error cause end on.

        Args:
            length: Octets of the message, parameter or error cause, without padding.

        Returns:
            Its octets with padding.

        """
        return -(-length // RSERPOOL_ALIGN) * RSERPOOL_ALIGN

    def _read_header(self, data: 'bytes') -> 'tuple[int, int, int]':
        """Read the Message Type, the Message Flags and the Message Length.

        Args:
            data: The SCTP user message.

        Returns:
            The three, the type as its code.

        Raises:
            ProtocolError: If the header is cut short, or the Message Length is
                shorter than it or runs past ``data``.

        """
        if len(data) < RSERPOOL_HEADER_LENGTH:
            raise ProtocolError(f'{self.alias}: invalid format: {len(data)} octet(s) for the message header')
        length = int.from_bytes(data[2:4], 'big')
        if length < RSERPOOL_HEADER_LENGTH or length > len(data):
            raise ProtocolError(f'{self.alias}: invalid message length: {length} of {len(data)} octet(s)')
        return data[0], data[1], length

    def _read_flags(self, flags: 'int', mask: 'int') -> 'None':
        """Check the Message Flags, of which the type defines ``mask`` alone.

        Args:
            flags: The Message Flags.
            mask: The bits the message type defines.

        """
        if flags & ~mask:
            defined = f'of which only {mask:#04x} is defined' if mask else 'none of which is defined'
            nonconforming(f'{self.alias}: invalid message flags: {flags:#04x}, {defined}', mimic=self._mimic())

    def _read_message_padding(self, data: 'bytes', length: 'int') -> 'bytes':
        """Read the padding after a message, which is all ``data`` has left.

        Args:
            data: The SCTP user message.
            length: The Message Length.

        Returns:
            The padding, as captured.

        Raises:
            ProtocolError: If octets follow the padding, as an SCTP user message
                carries one message (:rfc:`5352#section-2.1`).

        """
        padding = data[length:]
        if len(padding) > self._align(length) - length:
            raise ProtocolError(f'{self.alias}: invalid format: {len(padding)} octet(s) after the message')
        self._read_padding(padding, self._align(length) - length, 'message')
        return padding

    def _read_padding(self, padding: 'bytes', size: 'int', what: 'str') -> 'None':
        """Check padding read, which should be ``size`` zeros.

        Args:
            padding: The padding, as captured.
            size: The octets it should take.
            what: What it pads, for the warning.

        """
        if len(padding) != size:
            nonconforming(f'{self.alias}: invalid padding: {len(padding)} octet(s) padding the {what}, '
                          f'not {size}', mimic=self._mimic())
        if any(padding):
            nonconforming(f'{self.alias}: invalid padding: {padding!r} padding the {what} is not zeros',
                          mimic=self._mimic())

    def _read_parameters(self, data: 'bytes', depth: 'int' = 0) -> 'tuple[Data_Parameter, ...]':
        """Read the parameters ``data`` holds, the Length of what encloses them having ended it.

        Args:
            data: The octets, from the first parameter to the end of the enclosing
                Length.
            depth: How deep the parameters are nested, ``0`` for a message's.

        Returns:
            The parameters, in order.

        Raises:
            ProtocolError: If a parameter is malformed, if octets too few for one
                are left, or if the parameters are nested past
                :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH`
                levels.

        """
        if data and depth >= RSERPOOL_DEPTH:
            raise ProtocolError(f'{self.alias}: invalid format: parameters nested more than {RSERPOOL_DEPTH} '
                                'levels deep')
        parameters = []  # type: list[Data_Parameter]
        for code, length, value, padding in self._read_tlvs(data, 'parameter'):
            parameters.append(self._read_parameter(code, length, value, padding, depth))
        return tuple(parameters)

    def _read_tlvs(self, data: 'bytes', what: 'str') -> 'list[tuple[int, int, bytes, bytes]]':
        """Split ``data`` into the parameters or error causes it holds.

        Args:
            data: The octets, the enclosing Length having ended them.
            what: ``'parameter'`` or ``'error cause'``, for the error message.

        Returns:
            Each one's type or code, Length, value and padding; the last one's
            padding is what the enclosing Length counts of it.

        Raises:
            ProtocolError: If a Length is shorter than its header or runs past
                ``data``, or if octets too few for one are left.

        """
        tlvs = []  # type: list[tuple[int, int, bytes, bytes]]
        pos = 0
        while pos < len(data):
            if len(data) - pos < RSERPOOL_TLV_LENGTH:
                raise ProtocolError(f'{self.alias}: invalid format: {len(data) - pos} octet(s) left for a {what}')
            code = int.from_bytes(data[pos:pos + 2], 'big')
            length = int.from_bytes(data[pos + 2:pos + 4], 'big')
            if length < RSERPOOL_TLV_LENGTH or pos + length > len(data):
                raise ProtocolError(f'{self.alias}: invalid {what} length: {length}, '
                                    f'of {len(data) - pos} octet(s) left')
            end = min(pos + self._align(length), len(data))
            padding = data[pos + length:end]
            if end == len(data):
                # NOTE: The last one's padding is its encloser's (RFC 5354, section 2).
                self._read_padding(padding, 0, f'last {what}')
            else:
                self._read_padding(padding, len(padding), what)
            tlvs.append((code, length, data[pos + RSERPOOL_TLV_LENGTH:pos + length], padding))
            pos = end
        return tlvs

    def _read_parameter(self, code: 'int', length: 'int', value: 'bytes', padding: 'bytes',
                        depth: 'int') -> 'Data_Parameter':
        """Read a parameter's value by its Parameter Type.

        Args:
            code: The Parameter Type.
            length: The Parameter Length.
            value: The Parameter Value.
            padding: The padding, as captured.
            depth: How deep the parameter is nested.

        Returns:
            The parameter.

        Raises:
            ProtocolError: If the value is of a length its type does not take.

        """
        kind = Enum_ParameterType.get(code)
        if code in RSERPOOL_ADDRESS_LENGTHS:
            self._read_size(value, RSERPOOL_ADDRESS_LENGTHS[code], kind)
            address = ipaddress.ip_address(value)
            return Data_AddressParameter(type=kind, length=length, address=address, padding=padding)
        if code in RSERPOOL_TRANSPORTS:
            return self._read_transport(kind, length, value, padding, depth)
        if code == Enum_ParameterType.Pool_Member_Selection_Policy:
            return self._read_policy(kind, length, value, padding)
        if code == Enum_ParameterType.Pool_Handle:
            return Data_PoolHandleParameter(type=kind, length=length, handle=value, padding=padding)
        if code == Enum_ParameterType.Pool_Element:
            self._read_size(value, 12, kind, least=True)
            parameters = self._read_parameters(value[12:], depth + 1)
            codes = tuple(int(item.type) for item in parameters)
            if (len(codes) != 3 or codes[0] not in RSERPOOL_USER_TRANSPORTS
                    or codes[1] != Enum_ParameterType.Pool_Member_Selection_Policy
                    or codes[2] != Enum_ParameterType.SCTP_Transport):
                nonconforming(f'{self.alias}: invalid {kind.name} parameter: holds {self._names(parameters)}, '
                              'not a user transport, a selection policy and an SCTP transport',
                              mimic=self._mimic())
            return Data_PoolElementParameter(
                type=kind, length=length,
                identifier=int.from_bytes(value[0:4], 'big'),
                home_server=int.from_bytes(value[4:8], 'big'),
                lifetime=self._read_sint(int.from_bytes(value[8:12], 'big'), 32),
                parameters=parameters, padding=padding,
            )
        if code == Enum_ParameterType.Server_Information:
            self._read_size(value, 4, kind, least=True)
            parameters = self._read_parameters(value[4:], depth + 1)
            if tuple(int(item.type) for item in parameters) != (Enum_ParameterType.SCTP_Transport,):
                nonconforming(f'{self.alias}: invalid {kind.name} parameter: holds {self._names(parameters)}, '
                              'not an SCTP transport', mimic=self._mimic())
            return Data_ServerInformationParameter(type=kind, length=length,
                                                   server_id=int.from_bytes(value[0:4], 'big'),
                                                   parameters=parameters, padding=padding)
        if code == Enum_ParameterType.Operation_Error:
            causes = tuple(Data_ErrorCause(code=Enum_ErrorCause.get(cause), length=size, info=info, padding=pad)
                           for cause, size, info, pad in self._read_tlvs(value, 'error cause'))
            if not causes:
                nonconforming(f'{self.alias}: invalid {kind.name} parameter: holds no error cause',
                              mimic=self._mimic())
            return Data_OperationErrorParameter(type=kind, length=length, causes=causes, padding=padding)
        if code == Enum_ParameterType.Cookie:
            return Data_CookieParameter(type=kind, length=length, cookie=value, padding=padding)
        if code == Enum_ParameterType.PE_Identifier:
            self._read_size(value, 4, kind)
            return Data_PEIdentifierParameter(type=kind, length=length,
                                              identifier=int.from_bytes(value, 'big'), padding=padding)
        if code == Enum_ParameterType.PE_Checksum:
            self._read_size(value, 2, kind)
            return Data_PEChecksumParameter(type=kind, length=length,
                                            checksum=int.from_bytes(value, 'big'), padding=padding)
        if code == Enum_ParameterType.Opaque_Transport:
            return Data_OpaqueTransportParameter(type=kind, length=length, data=value, padding=padding)
        return Data_UnknownParameter(type=kind, length=length, data=value, padding=padding)

    def _read_transport(self, kind: 'Enum_ParameterType', length: 'int', value: 'bytes', padding: 'bytes',
                        depth: 'int') -> 'Data_Parameter':
        """Read a DCCP, SCTP, TCP, UDP or UDP-Lite Transport parameter's value.

        Args:
            kind: The Parameter Type.
            length: The Parameter Length.
            value: The Parameter Value.
            padding: The padding, as captured.
            depth: How deep the parameter is nested.

        Returns:
            The parameter.

        Raises:
            ProtocolError: If the value is too short for its fixed fields.

        """
        fixed = 8 if kind == Enum_ParameterType.DCCP_Transport else 4
        self._read_size(value, fixed, kind, least=True)
        port = int.from_bytes(value[0:2], 'big')
        second = int.from_bytes(value[2:4], 'big')
        parameters = self._read_parameters(value[fixed:], depth + 1)

        addresses = sum(1 for item in parameters if int(item.type) in RSERPOOL_ADDRESS_LENGTHS)
        if addresses != len(parameters) or (addresses < 1 if kind == Enum_ParameterType.SCTP_Transport
                                            else addresses != 1):
            nonconforming(f'{self.alias}: invalid {kind.name} parameter: holds {self._names(parameters)}, '
                          f'not {"address parameters" if kind == Enum_ParameterType.SCTP_Transport else "an address parameter"}',  # pylint: disable=line-too-long
                          mimic=self._mimic())

        if kind == Enum_ParameterType.SCTP_Transport:
            if second not in RSERPOOL_TRANSPORT_USES:
                nonconforming(f'{self.alias}: invalid transport use: {second:#06x}', mimic=self._mimic())
            return Data_SCTPTransportParameter(type=kind, length=length, port=port, transport_use=second,
                                               parameters=parameters, padding=padding)
        if kind == Enum_ParameterType.DCCP_Transport:
            return Data_DCCPTransportParameter(type=kind, length=length, port=port, reserved=second,
                                               service_code=int.from_bytes(value[4:8], 'big'),
                                               parameters=parameters, padding=padding)
        return Data_TransportParameter(type=kind, length=length, port=port, reserved=second,
                                       parameters=parameters, padding=padding)

    def _read_policy(self, kind: 'Enum_ParameterType', length: 'int', value: 'bytes',
                     padding: 'bytes') -> 'Data_PolicyParameter':
        """Read a Pool Member Selection Policy parameter's value.

        Args:
            kind: The Parameter Type.
            length: The Parameter Length.
            value: The Parameter Value.
            padding: The padding, as captured.

        Returns:
            The parameter, with the fields of a Policy Type :rfc:`5356` defines where
            its Policy-specific Data is as long as they are.

        Raises:
            ProtocolError: If the value is too short for the Policy Type.

        """
        self._read_size(value, 4, kind, least=True)
        code = int.from_bytes(value[0:4], 'big')
        policy = Enum_PolicyType.get(code)
        rest = value[4:]

        fields = RSERPOOL_POLICY_FIELDS.get(code)
        if fields is not None and len(rest) != 4 * len(fields):
            nonconforming(f'{self.alias}: invalid {policy.name} policy: {len(rest)} octet(s) of '
                          f'policy-specific data, not {4 * len(fields)}', mimic=self._mimic())
            fields = None
        if fields is None:
            return Data_PolicyParameter(type=kind, length=length, policy=policy, data=rest, padding=padding)

        made = Data_PolicyParameter(type=kind, length=length, policy=policy, data=b'', padding=padding)
        made.__update__([(name, int.from_bytes(rest[4 * index:4 * index + 4], 'big'))
                         for index, name in enumerate(fields)])
        return made

    def _read_size(self, value: 'bytes', size: 'int', kind: 'Enum_ParameterType', *,
                   least: 'bool' = False) -> 'None':
        """Check the length of a parameter's value.

        Args:
            value: The Parameter Value.
            size: The octets its type takes.
            kind: The Parameter Type.
            least: Whether ``size`` is the fewest it takes, the rest being nested.

        Raises:
            ProtocolError: If it is not ``size`` octets, or, with ``least``, fewer.

        """
        if len(value) < size if least else len(value) != size:
            raise ProtocolError(f'{self.alias}: invalid {kind.name} parameter: {len(value)} octet(s) of value, '
                                f'not {"at least " if least else ""}{size}')

    @staticmethod
    def _names(parameters: 'tuple[Data_Parameter, ...]') -> 'str':
        """Name parameters read, for a warning.

        Args:
            parameters: The parameters.

        Returns:
            Their types' names, or ``nothing``.

        """
        return ', '.join(item.type.name for item in parameters) or 'nothing'

    def _make_message(self, kind: 'int', flags: 'Any', fixed: 'bytes',
                      parameters: 'Optional[Iterable[Mapping[str, Any]]]',
                      padding: 'Optional[bytes | bytearray]') -> 'bytes':
        """Make a message, its Message Length counting all but its padding.

        Args:
            kind: The Message Type.
            flags: The Message Flags.
            fixed: The fields before the parameters, as octets.
            parameters: The parameters, each a mapping of its fields, as
                :meth:`read` returns them; :obj:`None` for none.
            padding: The padding; :obj:`None` writes the zeros that end the message
                on a word.

        Returns:
            The message's octets.

        Raises:
            ProtocolError: If ``flags`` is not an octet, if a parameter cannot be
                made, if the message is longer than its 16-bit Message Length takes,
                or if ``padding`` is more than the message takes.

        """
        flags_ = self._make_uint(flags, bits=8, name='message flags')
        body = fixed + self._make_parameters(parameters, 0)
        length = RSERPOOL_HEADER_LENGTH + len(body)
        if length > 0xFFFF:
            raise ProtocolError(f'{self.alias}: invalid message length: {length}')
        return (bytes([kind, flags_]) + length.to_bytes(2, 'big') + body
                + self._make_padding(padding, length, last=False, what='message'))

    def _make_padding(self, padding: 'Optional[bytes | bytearray]', length: 'int', *, last: 'bool',
                      what: 'str') -> 'bytes':
        """Make the padding after a message, a parameter or an error cause.

        Args:
            padding: The padding; :obj:`None` writes the zeros that end it on a word,
                or nothing for the last parameter or error cause of those an
                encloser holds, which the encloser pads.
            length: Its Length.
            last: Whether it is the last parameter or error cause an encloser holds.
            what: What it pads, for the error message.

        Returns:
            The padding.

        Raises:
            ProtocolError: If ``padding`` is not octets, or would not read back:
                longer than the octets to the next word, or, but for the last of
                those an encloser holds, shorter.

        """
        size = self._align(length) - length
        if padding is None:
            return b'' if last else bytes(size)
        if not isinstance(padding, (bytes, bytearray)) or len(padding) > size or (
                not last and what != 'message' and len(padding) != size):
            raise ProtocolError(f'{self.alias}: invalid padding: {padding!r} padding the {what}')
        return bytes(padding)

    def _make_parameters(self, parameters: 'Optional[Iterable[Mapping[str, Any]]]', depth: 'int') -> 'bytes':
        """Make parameters, each with its padding.

        Args:
            parameters: The parameters, each a mapping of its fields; :obj:`None` for
                none.
            depth: How deep the parameters are nested, ``0`` for a message's.

        Returns:
            Their octets.

        Raises:
            ProtocolError: If a parameter cannot be made, or the parameters are
                nested past
                :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_DEPTH`
                levels.

        """
        items = list(parameters or ())
        if items and depth >= RSERPOOL_DEPTH:
            raise ProtocolError(f'{self.alias}: invalid format: parameters nested more than {RSERPOOL_DEPTH} '
                                'levels deep')
        return b''.join(self._make_parameter(item, depth, last=index == len(items) - 1)
                        for index, item in enumerate(items))

    def _make_parameter(self, item: 'Mapping[str, Any]', depth: 'int', *, last: 'bool') -> 'bytes':
        """Make a parameter, with its padding.

        Args:
            item: Its fields, as :meth:`read` returns them; its ``length`` is made,
                and checked where given.
            depth: How deep it is nested.
            last: Whether it is the last parameter its encloser holds.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping, if a field is missing or
                not one its type takes, or if a given ``length`` is not the one made.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'{self.alias}: invalid parameter: {item!r}')
        kind = self._make_index(self._field(item, 'type'), Enum_ParameterType, bits=16, name='parameter type')
        code = int(kind)

        if code in RSERPOOL_ADDRESS_LENGTHS:
            address = parse_ip_address(self._field(item, 'address'), f'{self.alias}: address',
                                       version=4 if RSERPOOL_ADDRESS_LENGTHS[code] == 4 else 6)
            value = address.packed
        elif code in RSERPOOL_TRANSPORTS:
            port = self._make_pack(self._make_uint(item.get('port', 0), bits=16, name='port'), size=2)
            if code == Enum_ParameterType.SCTP_Transport:
                second = self._make_uint(item.get('transport_use', 0), bits=16, name='transport use')
            else:
                second = self._make_uint(item.get('reserved', 0), bits=16, name='reserved')
            value = port + self._make_pack(second, size=2)
            if code == Enum_ParameterType.DCCP_Transport:
                value += self._make_pack(self._make_uint(item.get('service_code', 0), bits=32,
                                                         name='service code'), size=4)
            value += self._make_parameters(item.get('parameters'), depth + 1)
        elif code == Enum_ParameterType.Pool_Member_Selection_Policy:
            policy = self._make_index(self._field(item, 'policy'), Enum_PolicyType, bits=32, name='policy type')
            value = self._make_pack(int(policy), size=4)
            fields = RSERPOOL_POLICY_FIELDS.get(int(policy), ())
            if all(name in item for name in fields):
                for name in fields:
                    value += self._make_pack(self._make_uint(item[name], bits=32, name=name), size=4)
            value += self._make_bytes(item.get('data', b''), 'policy-specific data')
        elif code == Enum_ParameterType.Pool_Element:
            value = (self._make_pack(self._make_uint(self._field(item, 'identifier'), bits=32,
                                                     name='PE identifier'), size=4)
                     + self._make_pack(self._make_uint(item.get('home_server', 0), bits=32,
                                                       name='home ENRP server identifier'), size=4)
                     + self._make_pack(self._make_sint(item.get('lifetime', -1), bits=32,
                                                       name='registration life'), size=4)
                     + self._make_parameters(item.get('parameters'), depth + 1))
        elif code == Enum_ParameterType.Server_Information:
            value = (self._make_pack(self._make_uint(self._field(item, 'server_id'), bits=32,
                                                     name='server ID'), size=4)
                     + self._make_parameters(item.get('parameters'), depth + 1))
        elif code == Enum_ParameterType.Operation_Error:
            causes = list(item.get('causes') or ())
            value = b''.join(self._make_cause(cause, last=index == len(causes) - 1)
                             for index, cause in enumerate(causes))
        elif code == Enum_ParameterType.PE_Identifier:
            value = self._make_pack(self._make_uint(self._field(item, 'identifier'), bits=32,
                                                    name='PE identifier'), size=4)
        elif code == Enum_ParameterType.PE_Checksum:
            value = self._make_pack(self._make_uint(self._field(item, 'checksum'), bits=16,
                                                    name='PE checksum'), size=2)
        elif code == Enum_ParameterType.Pool_Handle:
            value = self._make_bytes(self._field(item, 'handle'), 'pool handle')
        elif code == Enum_ParameterType.Cookie:
            value = self._make_bytes(self._field(item, 'cookie'), 'cookie')
        else:
            value = self._make_bytes(item.get('data', b''), 'parameter value')

        length = RSERPOOL_TLV_LENGTH + len(value)
        return (self._make_tlv(code, length, item.get('length'), 'parameter') + value
                + self._make_padding(item.get('padding'), length, last=last, what='parameter'))

    def _make_cause(self, item: 'Mapping[str, Any]', *, last: 'bool') -> 'bytes':
        """Make an error cause, with its padding.

        Args:
            item: Its fields, as :meth:`read` returns them; its ``length`` is made,
                and checked where given.
            last: Whether it is the last error cause its parameter holds.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping, if a field is not one it
                takes, or if a given ``length`` is not the one made.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'{self.alias}: invalid error cause: {item!r}')
        code = self._make_index(self._field(item, 'code'), Enum_ErrorCause, bits=16, name='cause code')
        info = self._make_bytes(item.get('info', b''), 'cause-specific information')
        length = RSERPOOL_TLV_LENGTH + len(info)
        return (self._make_tlv(int(code), length, item.get('length'), 'error cause') + info
                + self._make_padding(item.get('padding'), length, last=last, what='error cause'))

    def _make_tlv(self, code: 'int', length: 'int', given: 'Any', what: 'str') -> 'bytes':
        """Make the Type and Length a parameter or an error cause opens with.

        Args:
            code: Its type or code.
            length: Its Length, as made.
            given: The Length given, :obj:`None` for none.
            what: ``'parameter'`` or ``'error cause'``, for the error message.

        Returns:
            The four octets.

        Raises:
            ProtocolError: If ``length`` is more than 16 bits take, or ``given`` is
                not it.

        """
        if length > 0xFFFF or (given is not None and given != length):
            raise ProtocolError(f'{self.alias}: invalid {what} length: {length if given is None else given!r}')
        return self._make_pack(code, size=2) + self._make_pack(length, size=2)

    def _field(self, item: 'Mapping[str, Any]', name: 'str') -> 'Any':
        """Get a field a parameter or an error cause cannot be made without.

        Args:
            item: Its fields.
            name: The field's name.

        Returns:
            The field.

        Raises:
            ProtocolError: If ``item`` has no such field.

        """
        if name not in item:
            raise ProtocolError(f'{self.alias}: invalid format: no {name!r} given')
        return item[name]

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
            raise ProtocolError(f'{self.alias}: invalid {name}: {value!r}')
        return bytes(value)
