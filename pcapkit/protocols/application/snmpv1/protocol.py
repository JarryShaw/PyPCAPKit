# -*- coding: utf-8 -*-
"""SNMPv1 - Simple Network Management Protocol
=================================================

.. module:: pcapkit.protocols.application.snmpv1.protocol

:mod:`pcapkit.protocols.application.snmpv1.protocol` holds
:class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`, the extractor for
the Simple Network Management Protocol of :rfc:`1157`, and
:class:`~pcapkit.protocols.application.snmpv1.protocol.Syntax`, the alternatives of a
variable binding's value. A message is a BER-encoded ``Message``
(:rfc:`1157#section-4`), read as below:

.. list-table::
   :header-rows: 1

   * - Name
     - Description
   * - ``snmp.version``
     - version, ``0``
   * - ``snmp.community``
     - community
   * - ``snmp.pdu``
     - the PDU its ``data`` carries: a
       :class:`~pcapkit.protocols.application.snmpv1.data.PDU` or, for a Trap-PDU,
       a :class:`~pcapkit.protocols.application.snmpv1.data.Trap`
   * - ``snmp.raw``
     - the message as captured, where its BER encoding is not the one
       :meth:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1.make` writes

It is decoded with the ASN.1 modules of :rfc:`1155` and :rfc:`1157` that |pycrate|_
ships compiled, at ``pycrate_asn1dir/SNMP.py``, as
:class:`~pcapkit.protocols.application.ngap.protocol.NGAP` is with its own. The
``data`` that :rfc:`1157#section-4` types ``ANY`` is decoded as ``PDUs``, the one
form it defines, which trivial authentication sends (:rfc:`1157#section-4.1`).

.. versionadded:: 1.12.0

"""
import collections.abc
import copy
import ipaddress
import threading
from typing import TYPE_CHECKING, cast

from pcapkit.const.snmpv1.error_status import ErrorStatus as Enum_ErrorStatus
from pcapkit.const.snmpv1.generic_trap import GenericTrap as Enum_GenericTrap
from pcapkit.const.snmpv1.pdu_type import PDUType as Enum_PDUType
from pcapkit.corekit.enum import EnumLookup
from pcapkit.protocols.application.snmp.protocol import SNMP, _unbounded, load_pycrate
from pcapkit.protocols.application.snmpv1.const import (SNMPV1_ADDRESS_LENGTH, SNMPV1_MIMIC,
                                                        SNMPV1_MIMIC_INT64, SNMPV1_PDU_FIELDS,
                                                        SNMPV1_SIMPLE_SYNTAX, SNMPV1_SYNTAX_TYPES,
                                                        SNMPV1_TRAP_FIELDS, SNMPV1_UINT32_MAX,
                                                        SNMPV1_VERSION)
from pcapkit.protocols.application.snmpv1.data import PDU as Data_PDU
from pcapkit.protocols.application.snmpv1.data import SNMPv1 as Data_SNMPv1
from pcapkit.protocols.application.snmpv1.data import Trap as Data_Trap
from pcapkit.protocols.application.snmpv1.data import Value as Data_Value
from pcapkit.protocols.application.snmpv1.data import VarBind as Data_VarBind
from pcapkit.protocols.application.snmpv1.schema import SNMPv1 as Schema_SNMPv1
from pcapkit.utilities import config
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Optional

    from typing_extensions import Literal

__all__ = ['SNMPv1', 'Syntax']

#: The private copy of |pycrate|_'s ``Message`` that :meth:`SNMPv1.read` and
#: :meth:`SNMPv1.make` share; see :func:`_message`. :data:`None` until it is built.
_MESSAGE = None  # type: Any

#: Guards :data:`_MESSAGE`, which is stateful. A decode stores its value there and
#: ``get_val()`` hands back the decoder's own containers, so the lock is held until
#: they are converted, as for NGAP's ``_PDU_LOCK``.
_MESSAGE_LOCK = threading.Lock()


def _message(module: 'Any') -> 'Any':
    """The private ``Message`` copy, built on first use; call it holding :data:`_MESSAGE_LOCK`.

    Its ``data`` is ``PDUs``, and no bound of its own is checked, so that a Counter
    past its range or an IpAddress of another length is read for
    :meth:`SNMPv1.read` to report; the shared objects keep checking them.

    Args:
        module: ``pycrate_asn1dir.SNMP``.

    Returns:
        The copy.

    """
    global _MESSAGE  # pylint: disable=global-statement

    if _MESSAGE is None:
        message = copy.deepcopy(module.RFC1157_SNMP.Message)
        pdus = copy.deepcopy(module.RFC1157_SNMP.PDUs)
        pdus._name = 'data'  # pylint: disable=protected-access
        message._cont['data'] = pdus  # pylint: disable=protected-access
        _MESSAGE = _unbounded(message)
    return _MESSAGE


class Syntax(EnumLookup, StrEnum):
    """Which alternative of ``ObjectSyntax`` a variable binding's value takes
    (:rfc:`1155#section-6`).

    The values are spelled as the ASN.1 identifiers, so that a name decoded by
    |pycrate|_ resolves by value, as for
    :class:`~pcapkit.protocols.application.ap.protocol.PDUKind`.

    """

    #: ``SimpleSyntax``'s INTEGER.
    NUMBER = 'number'
    #: ``SimpleSyntax``'s OCTET STRING.
    STRING = 'string'
    #: ``SimpleSyntax``'s OBJECT IDENTIFIER.
    OBJECT = 'object'
    #: ``SimpleSyntax``'s NULL.
    EMPTY = 'empty'
    #: ``ApplicationSyntax``'s NetworkAddress, an IpAddress.
    ADDRESS = 'address'
    #: ``ApplicationSyntax``'s Counter.
    COUNTER = 'counter'
    #: ``ApplicationSyntax``'s Gauge.
    GAUGE = 'gauge'
    #: ``ApplicationSyntax``'s TimeTicks.
    TICKS = 'ticks'
    #: ``ApplicationSyntax``'s Opaque.
    ARBITRARY = 'arbitrary'


class SNMPv1(SNMP[Data_SNMPv1, Schema_SNMPv1],
             schema=Schema_SNMPv1, data=Data_SNMPv1):
    """This class implements the Simple Network Management Protocol of :rfc:`1157`.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where |pycrate|_ is not installed;
    * where it is not a well-formed ``Message``: cut short, or carrying a PDU type
      :rfc:`1157` does not define, as SNMPv2's GetBulkRequest-PDU;
    * where octets follow it, as a datagram holds one message
      (:rfc:`1157#section-4`);
    * where a ``SEQUENCE`` holds more components than :rfc:`1157` gives it, which
      |pycrate|_ reads past;
    * where its ``version`` is not ``0``, as :rfc:`1157#section-4.1` discards it.

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule
    (:issue:`3234`):

    * an indefinite length, or a constructed encoding of a simple type, where
      :rfc:`1157#section-3.2.2` and :rfc:`1155#section-3.2.3.2` use only the
      definite and the primitive forms;
    * a GetRequest-, GetNextRequest- or SetRequest-PDU whose error-status or
      error-index is not 0, as :rfc:`1157#section-4.1.2`,
      :rfc:`1157#section-4.1.3` and :rfc:`1157#section-4.1.5` give them;
    * a Counter, Gauge or TimeTicks, the Trap-PDU's time-stamp among them, outside
      ``0..4294967295`` (:rfc:`1155#section-6`);
    * an IpAddress, the Trap-PDU's agent-addr among them, of other than four octets
      (:rfc:`1155#section-3.2.3.2`), kept as :class:`bytes`.

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the error-status,
    error-index and range rules are read and built silently, and the encoding and
    IpAddress rules refused; at ``'wireshark'``, the error-status and error-index
    rule is read and built silently, and so is the range rule but for a value
    Wireshark flags or leaves undecoded; see the
    :ref:`Mimic Mode table <mimic-mode-snmpv1>`.

    A message whose BER encoding is not the one :meth:`make` writes, by a long-form
    length, a non-minimal INTEGER or a form the rules above refuse, keeps its octets
    as ``raw``, which :meth:`make` writes back, so that it rebuilds byte for byte.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Simple Network Management Protocol"]':
        """Name of current protocol."""
        return 'Simple Network Management Protocol'

    @property
    def alias(self) -> 'Literal["SNMPv1"]':
        """Acronym of current protocol, as :rfc:`3411#section-2.14` names it.

        .. versionchanged:: 1.12.0

           Was ``'SNMP'``, the family's name (:issue:`3719`).

        """
        return 'SNMPv1'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return len(self.__header__.data)

    @property
    def type(self) -> 'Enum_PDUType':
        """PDU type."""
        return self._info.pdu.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SNMP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name.

        """
        return ('SNMP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SNMPv1':  # pylint: disable=unused-argument
        """Read Simple Network Management Protocol.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is not one, as the class lists; or, on a
                construction, if it breaks a format or value rule.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule, once
                per offending field and once per encoding rule, unless
                :data:`~pcapkit.utilities.config.MIMIC` accepts it.
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        module, codec, charpy, _ = load_pycrate('decoding')
        with _MESSAGE_LOCK:
            spec = _message(module)
            try:
                char = charpy(data)
                spec.from_ber(char)
                trailing = char.len_byte()
                value = spec.get_val()
                canonical = spec.to_ber()
                tlv = codec.decode_all(charpy(data))[0]
                # NOTE: Converted under the lock, as ``get_val()`` hands back the decoder's
                # own containers; the PDU's type is its tag, as pycrate names its alternative.
                pdu = self._read_pdu(value['data'], tlv[4][2][2])
            except Exception as error:
                # NOTE: ``Exception``, as pycrate raises from its own hierarchies (``ASN1Err``,
                # ``CharpyErr``) or ``IndexError`` where the octets end first.
                raise ProtocolError(f'SNMPv1: malformed message: {error}') from error
        if trailing:
            raise ProtocolError(f'SNMPv1: {trailing} octet(s) after the message')
        leaves = self._read_layout(tlv)
        if value['version'] != SNMPV1_VERSION:
            raise ProtocolError(f'SNMPv1: invalid version: {value["version"]}')

        self._check_encoding(tlv, leaves)
        # NOTE: Each simple type's content octets, for the mimic sites that turn on them;
        # empty where constructed, a form pycrate refuses for an INTEGER.
        contents = [b'' if leaf[1] else data[leaf[4][0] // 8:leaf[4][1] // 8] for leaf in leaves]
        self._check_pdu(pdu, contents)
        snmp = Data_SNMPv1(
            version=value['version'],
            community=value['community'],
            pdu=pdu,
        )
        if canonical != data:
            snmp.__update__([('raw', data)])
        return snmp

    def make(self, *,
             version: 'int' = SNMPV1_VERSION,
             community: 'bytes | str' = b'',
             type: 'Optional[Enum_PDUType | int]' = None,  # pylint: disable=redefined-builtin
             request_id: 'Optional[int]' = None,
             error_status: 'Optional[Enum_ErrorStatus | int]' = None,
             error_index: 'Optional[int]' = None,
             enterprise: 'Optional[Iterable[int]]' = None,
             agent_addr: 'Optional[ipaddress.IPv4Address | str | bytes]' = None,
             generic_trap: 'Optional[Enum_GenericTrap | int]' = None,
             specific_trap: 'Optional[int]' = None,
             time_stamp: 'Optional[int]' = None,
             variable_bindings: 'Iterable[Data_VarBind | collections.abc.Mapping[str, Any] | tuple[Any, Any]]' = (),
             raw: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_SNMPv1':
        """Make (construct) packet data.

        ``type`` names the PDU, and takes the keywords of its data model, every
        other refused: those of
        :class:`~pcapkit.protocols.application.snmpv1.data.PDU`, or of
        :class:`~pcapkit.protocols.application.snmpv1.data.Trap` for a Trap-PDU.
        The octets are then read back, so that a construction holds to the rules
        the class lists.

        Args:
            version: version, which must be ``0``.
            community: community, a :obj:`str` encoded as UTF-8.
            type: PDU type.
            request_id: request-id; :obj:`None` for 0.
            error_status: error-status; :obj:`None` for 0.
            error_index: error-index; :obj:`None` for 0.
            enterprise: enterprise, as its arcs, which a Trap-PDU needs.
            agent_addr: agent-addr, :class:`bytes` written as the IpAddress's
                octets; :obj:`None` for ``0.0.0.0``.
            generic_trap: generic-trap; :obj:`None` for 0.
            specific_trap: specific-trap; :obj:`None` for 0.
            time_stamp: time-stamp; :obj:`None` for 0.
            variable_bindings: variable-bindings, each a
                :class:`~pcapkit.protocols.application.snmpv1.data.VarBind`, a
                mapping of its keys, or a ``(name, value)`` pair whose value is a
                :class:`~pcapkit.protocols.application.snmpv1.data.Value`, a mapping
                of its keys, or a ``(syntax, value)`` pair.
            raw: The message's octets, written verbatim in place of the encoding of
                every other argument, as :meth:`read` keeps them.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not ``0``; if ``type`` is missing or
                names no PDU of :rfc:`1157`; if a keyword is not its PDU's; if a
                value does not fit its field, or an enumeration field is given a
                name or a :obj:`bool`; if a Trap-PDU has no ``enterprise``; or if
                |pycrate|_ is not installed. On a construction, :meth:`read` then
                refuses those breaking a format or value rule.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        version_ = self._make_version(version)
        if raw is not None:
            return Schema_SNMPv1(data=bytes(raw))

        community_ = self._make_string(community, 'community')
        if type is None:
            raise ProtocolError('SNMPv1: no PDU type; pass type')
        type_ = self._make_enum(type, Enum_PDUType, 'PDU type')
        body = self._make_pdu(type_, {
            'request_id': request_id, 'error_status': error_status, 'error_index': error_index,
            'enterprise': enterprise, 'agent_addr': agent_addr, 'generic_trap': generic_trap,
            'specific_trap': specific_trap, 'time_stamp': time_stamp,
        }, variable_bindings)

        module, _, _, _ = load_pycrate('encoding')
        with _MESSAGE_LOCK:
            spec = _message(module)
            tags = spec._cont['data']._cont_tags  # pylint: disable=protected-access
            if (2, int(type_)) not in tags:
                raise ProtocolError(f'SNMPv1: invalid PDU type: {int(type_)}, which RFC 1157 does not define')
            alternative = tags[(2, int(type_))]
            try:
                spec.set_val({'version': version_, 'community': community_, 'data': (alternative, body)})
                encoded = spec.to_ber()
            except Exception as error:
                # NOTE: As in ``read``, pycrate's encoder raises from its own hierarchies.
                raise ProtocolError(f'SNMPv1: cannot encode message: {error}') from error
        return Schema_SNMPv1(data=encoded)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_SNMPv1') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: the message's fields, its
            PDU's, and ``raw`` where the message holds it.

        """
        pdu = data['pdu']
        fields = {
            'version': data['version'],
            'community': data['community'],
            'raw': data.get('raw'),
        }  # type: dict[str, Any]
        for name in pdu:
            fields[name] = pdu[name]
        return fields

    def _read_pdu(self, choice: 'tuple[str, dict[str, Any]]',  # type: ignore[override]
                  tag: 'int') -> 'Data_PDU | Data_Trap':
        """Read the PDU a message's ``data`` carries.

        Args:
            choice: The ``PDUs`` alternative, as |pycrate|_ decodes it.
            tag: Its context-specific tag.

        Returns:
            Its data model.

        """
        alternative, body = choice
        type_ = Enum_PDUType.get(tag)
        bindings = self._read_varbinds(body['variable-bindings'])
        if alternative == 'trap':
            return Data_Trap(
                type=type_,
                enterprise=tuple(body['enterprise']),
                agent_addr=self._read_address(body['agent-addr'][1]),
                generic_trap=self._read_enum(body['generic-trap'], Enum_GenericTrap),
                specific_trap=body['specific-trap'],
                time_stamp=body['time-stamp'],
                variable_bindings=bindings,
            )
        return Data_PDU(
            type=type_,
            request_id=body['request-id'],
            error_status=self._read_enum(body['error-status'], Enum_ErrorStatus),
            error_index=body['error-index'],
            variable_bindings=bindings,
        )

    def _make_pdu(self, type_: 'Enum_PDUType', given: 'dict[str, Any]',  # type: ignore[override]  # pylint: disable=arguments-differ
                  bindings: 'Iterable[Any]') -> 'dict[str, Any]':
        """Make the PDU a message's ``data`` carries.

        Args:
            type_: PDU type.
            given: The PDU keywords :meth:`make` was given, :obj:`None` where not.
            bindings: variable-bindings.

        Returns:
            Its value, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If a keyword is not its PDU's, a Trap-PDU has no
                ``enterprise``, or a value does not fit its field.

        """
        trap = type_ == Enum_PDUType.Trap_PDU
        names = SNMPV1_TRAP_FIELDS if trap else SNMPV1_PDU_FIELDS
        for name, value in given.items():
            if value is not None and name not in names:
                raise ProtocolError(f'SNMPv1: {name} is not a field of a {type_.name}')
        # NOTE: Every field but enterprise and agent-addr is an INTEGER, 0 where not given.
        number = {name: (0 if value is None else value) for name, value in given.items()}
        body = {'variable-bindings': self._make_varbinds(bindings)}  # type: dict[str, Any]
        if trap:
            if given['enterprise'] is None:
                raise ProtocolError('SNMPv1: no enterprise for a Trap_PDU; pass enterprise')
            address = given['agent_addr']
            body.update({
                'enterprise': self._make_oid(given['enterprise'], 'enterprise'),
                'agent-addr': ('internet', self._make_address(
                    ipaddress.IPv4Address(0) if address is None else address, 'agent-addr')),
                'generic-trap': self._make_integer(number['generic_trap'], 'generic-trap'),
                'specific-trap': self._make_integer(number['specific_trap'], 'specific-trap'),
                'time-stamp': self._make_integer(number['time_stamp'], 'time-stamp'),
            })
        else:
            body.update({
                'request-id': self._make_integer(number['request_id'], 'request-id'),
                'error-status': self._make_integer(number['error_status'], 'error-status'),
                'error-index': self._make_integer(number['error_index'], 'error-index'),
            })
        return body

    def _read_layout(self, message: 'list[Any]') -> 'list[list[Any]]':
        """Check that each ``SEQUENCE`` of the message holds the components :rfc:`1157` gives it.

        Args:
            message: The message's TLV, as ``ASN1CodecBER.decode_all`` of |pycrate|_
                lays it out: class, constructed bit, tag, length (``-1`` where
                indefinite), components or value bounds, offset.

        Returns:
            The TLVs of its simple types, in order.

        Raises:
            ProtocolError: If a ``SEQUENCE`` holds more components, which |pycrate|_
                reads one of past, or fewer.

        """
        parts = self._read_components(message, 3, 'Message')
        pdu = parts[2]
        trap = pdu[2] == Enum_PDUType.Trap_PDU
        fields = self._read_components(pdu, 6 if trap else 4, 'PDU')
        leaves = parts[:2] + fields[:-1]
        for binding in self._read_components(fields[-1], None, 'variable-bindings'):
            leaves.extend(self._read_components(binding, 2, 'VarBind'))
        return leaves

    def _check_encoding(self, message: 'list[Any]', leaves: 'list[list[Any]]') -> 'None':  # type: ignore[override]  # pylint: disable=arguments-renamed
        """Report an indefinite length, or a simple type of the constructed form
        (:rfc:`1157#section-3.2.2`, :rfc:`1155#section-3.2.3.2`).

        Args:
            message: The message's TLV, as for :meth:`_read_layout`.
            leaves: The TLVs of its simple types.

        """
        pending, indefinite = [message], False
        while pending and not indefinite:
            node = pending.pop()
            indefinite = node[3] == -1
            if isinstance(node[4], list):
                pending.extend(node[4])
        if indefinite:
            nonconforming('SNMPv1: invalid encoding: an indefinite length, where only the definite '
                          'form is used', mimic=self._mimic('definite'))
        if any(leaf[1] for leaf in leaves):
            nonconforming('SNMPv1: invalid encoding: a constructed encoding of a simple type, where '
                          'only the primitive form is used', mimic=self._mimic('primitive'))

    def _check_pdu(self, pdu: 'Data_PDU | Data_Trap', contents: 'list[bytes]') -> 'None':  # type: ignore[override]
        """Report a PDU field breaking its rule, as the class lists them.

        Args:
            pdu: The PDU.
            contents: The content octets of the message's simple types, as
                :meth:`_read_layout` orders them.

        """
        # each VarBind's name and value close the simple types, a Trap-PDU's time-stamp before them
        first = len(contents) - 2 * len(pdu.variable_bindings)
        if isinstance(pdu, Data_Trap):
            self._check_address(pdu.agent_addr, 'agent-addr')
            self._check_uint32(pdu.time_stamp, 'time-stamp', self._range_site(contents[first - 1]))
        elif pdu.type in (Enum_PDUType.GetRequest_PDU, Enum_PDUType.GetNextRequest_PDU,
                          Enum_PDUType.SetRequest_PDU):
            for name, number in (('error-status', pdu.error_status), ('error-index', pdu.error_index)):
                if number != 0:
                    nonconforming(f'SNMPv1: invalid {name}: {int(number)}, where a {pdu.type.name} '
                                  'always has 0', mimic=self._mimic('zero'))
        for binding, octets in zip(pdu.variable_bindings, contents[first + 1::2]):
            value = binding.value
            if value.syntax == Syntax.ADDRESS:
                self._check_address(cast('ipaddress.IPv4Address | bytes', value.value),
                                    SNMPV1_SYNTAX_TYPES[value.syntax])
            elif value.syntax in (Syntax.COUNTER, Syntax.GAUGE, Syntax.TICKS):
                self._check_uint32(cast('int', value.value), SNMPV1_SYNTAX_TYPES[value.syntax],
                                   self._range_site(octets, value.syntax))

    def _read_varbinds(self, items: 'list[dict[str, Any]]') -> 'tuple[Data_VarBind, ...]':
        """Read variable-bindings.

        Args:
            items: The ``VarBindList``, as |pycrate|_ decodes it.

        Returns:
            Their data models.

        """
        return tuple(Data_VarBind(name=tuple(item['name']), value=self._read_value(item['value']))
                     for item in items)

    def _make_varbinds(self, bindings: 'Iterable[Any]') -> 'list[dict[str, Any]]':
        """Make variable-bindings, as :meth:`make` takes them.

        Args:
            bindings: The bindings.

        Returns:
            The ``VarBindList``, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If one is none of the forms :meth:`make` takes, or a value
                does not fit its syntax.

        """
        if not isinstance(bindings, collections.abc.Iterable) or isinstance(bindings, (str, bytes)):
            raise ProtocolError(f'SNMPv1: invalid variable-bindings: {bindings!r}')
        items = []
        for binding in bindings:
            if isinstance(binding, collections.abc.Mapping):
                name, value = binding.get('name'), binding.get('value')
            elif isinstance(binding, tuple) and len(binding) == 2:
                name, value = binding
            else:
                raise ProtocolError(f'SNMPv1: invalid VarBind: {binding!r}')
            items.append({'name': self._make_oid(name, 'ObjectName'), 'value': self._make_value(value)})
        return items

    def _read_value(self, choice: 'tuple[str, tuple[str, Any]]') -> 'Data_Value':  # type: ignore[override]
        """Read a variable binding's value.

        Args:
            choice: The ``ObjectSyntax`` alternative, as |pycrate|_ decodes it.

        Returns:
            Its data model.

        """
        _, (alternative, value) = choice
        syntax = Syntax(alternative)
        if syntax == Syntax.EMPTY:
            value = None
        elif syntax == Syntax.ADDRESS:
            value = self._read_address(value[1])
        elif syntax == Syntax.OBJECT:
            value = tuple(value)
        return Data_Value(syntax=syntax, value=value)

    def _make_value(self, value: 'Any') -> 'tuple[str, tuple[str, Any]]':
        """Make a variable binding's value, as :meth:`make` takes it.

        Args:
            value: A :class:`~pcapkit.protocols.application.snmpv1.data.Value`, a
                mapping of its keys, or a ``(syntax, value)`` pair, the syntax a
                :class:`Syntax` or its value.

        Returns:
            The ``ObjectSyntax`` alternative, as |pycrate|_ encodes it.

        Raises:
            ProtocolError: If ``value`` is none of those, or does not fit its syntax.

        """
        if isinstance(value, collections.abc.Mapping):
            syntax, content = value.get('syntax'), value.get('value')
        elif isinstance(value, tuple) and len(value) == 2:
            syntax, content = value
        else:
            raise ProtocolError(f'SNMPv1: invalid ObjectSyntax: {value!r}')
        try:
            syntax = Syntax(syntax)
        except ValueError:
            raise ProtocolError(f'SNMPv1: invalid ObjectSyntax: {syntax!r}') from None

        if syntax == Syntax.EMPTY:
            if content is not None:
                raise ProtocolError(f'SNMPv1: invalid {SNMPV1_SYNTAX_TYPES[syntax]}: {content!r}')
            content = 0
        elif syntax == Syntax.ADDRESS:
            content = ('internet', self._make_address(content, SNMPV1_SYNTAX_TYPES[syntax]))
        elif syntax == Syntax.OBJECT:
            content = self._make_oid(content, SNMPV1_SYNTAX_TYPES[syntax])
        elif syntax in (Syntax.STRING, Syntax.ARBITRARY):
            content = self._make_string(content, SNMPV1_SYNTAX_TYPES[syntax])
        else:
            content = self._make_integer(content, SNMPV1_SYNTAX_TYPES[syntax])
        branch = 'simple' if syntax.value in SNMPV1_SIMPLE_SYNTAX else 'application-wide'
        return branch, (syntax.value, content)

    def _check_address(self, value: 'ipaddress.IPv4Address | bytes', name: 'str') -> 'None':
        """Report an IpAddress of other than four octets (:rfc:`1155#section-3.2.3.2`).

        Args:
            value: The address, as :meth:`_read_address` reads it.
            name: Its field, for the message.

        """
        if isinstance(value, bytes):
            nonconforming(f'SNMPv1: invalid {name}: {len(value)} octet(s), not {SNMPV1_ADDRESS_LENGTH}',
                          mimic=self._mimic('address'))

    def _check_uint32(self, value: 'int', name: 'str', site: 'str') -> 'None':
        """Report a Counter, Gauge or TimeTicks outside ``0..4294967295`` (:rfc:`1155#section-6`).

        Args:
            value: The value.
            name: Its field, for the message.
            site: Its mimic site, as :meth:`_range_site` gives it.

        """
        if not 0 <= value <= SNMPV1_UINT32_MAX:
            nonconforming(f'SNMPv1: invalid {name}: {value}, past 0 to {SNMPV1_UINT32_MAX}',
                          mimic=self._mimic(site))

    @staticmethod
    def _range_site(octets: 'bytes', syntax: 'Optional[Syntax]' = None) -> 'str':  # type: ignore[override]  # pylint: disable=arguments-differ
        """The mimic site of a Counter, Gauge or TimeTicks, by the octets Wireshark reads.

        Args:
            octets: Its content octets.
            syntax: Its syntax in a variable binding, or :obj:`None` for the
                Trap-PDU's time-stamp.

        Returns:
            For a variable binding's value, ``'range'`` where Wireshark decodes it,
            in up to :data:`~pcapkit.protocols.application.snmpv1.const.SNMPV1_MIMIC_INT64`
            octets, or one more, a leading zero, for a Counter or TimeTicks, which it
            reads unsigned; ``'range_long'`` otherwise. For the time-stamp,
            ``'range_ts_sign'`` where Wireshark reads its octets as a negative 64-bit
            integer, and ``'range_ts'`` otherwise.

        """
        fits = len(octets) <= SNMPV1_MIMIC_INT64 or (len(octets) == SNMPV1_MIMIC_INT64 + 1 and octets[0] == 0)
        if syntax is None:
            negative = fits and int.from_bytes(octets, 'big') >> (8 * SNMPV1_MIMIC_INT64 - 1) == 1
            return 'range_ts_sign' if negative else 'range_ts'
        if len(octets) <= SNMPV1_MIMIC_INT64 or (fits and syntax != Syntax.GAUGE):
            return 'range'
        return 'range_long'

    @staticmethod
    def _mimic(site: 'str') -> 'Optional[Literal["accept", "refuse"]]':
        """What the engine :data:`~pcapkit.utilities.config.MIMIC` names does with a
        value breaking the rule ``site`` names.

        Args:
            site: The rule broken: ``'definite'``, ``'primitive'``, ``'zero'``,
                ``'address'``, or a range site :meth:`_range_site` gives.

        Returns:
            As :data:`~pcapkit.protocols.application.snmpv1.const.SNMPV1_MIMIC` lists
            them: Scapy reads the error-status, error-index and range rules
            silently, and so does Wireshark, but for a range value it flags or
            leaves undecoded; Scapy refuses a message breaking another;
            :obj:`None` where Wireshark flags one, and for DPKT, which has no SNMP
            layer. The SNMPv1 page's Mimic Mode table cites the code.

        """
        return SNMPV1_MIMIC[site].get(config.MIMIC or '')  # type: ignore[return-value]
