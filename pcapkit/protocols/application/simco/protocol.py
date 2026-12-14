# -*- coding: utf-8 -*-
"""SIMCO - Simple Middlebox Configuration
============================================

.. module:: pcapkit.protocols.application.simco.protocol

:mod:`pcapkit.protocols.application.simco.protocol` holds
:class:`~pcapkit.protocols.application.simco.protocol.SIMCO`, the extractor for
NEC's Simple Middlebox Configuration (SIMCO) protocol version 3.0 [:rfc:`4540`],
which an agent speaks to configure a firewall or a NAT. It is bound to SCTP payload
protocol identifier 15, the ``SIMCO_draft_kiesel_midcom_simco_sctp_00_txt`` member of
:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`,
as draft-kiesel-midcom-simco-sctp-02 section 4.3 maps it; its TCP and SCTP ports
are not.

.. versionadded:: 1.12.0

"""
import collections
import ipaddress
from typing import TYPE_CHECKING

from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.simco.const import (SIMCO_ADDRESS_LENGTHS, SIMCO_ATTRIBUTES,
                                                       SIMCO_COMPOSITION, SIMCO_EITHER,
                                                       SIMCO_FIELDS, SIMCO_FIXED,
                                                       SIMCO_HEADER_LENGTH, SIMCO_INTEGER,
                                                       SIMCO_LOCATIONS, SIMCO_NAT, SIMCO_OCTETS,
                                                       SIMCO_SUBTYPES, SIMCO_TLV_LENGTH,
                                                       SIMCO_TRANSLATION)
from pcapkit.protocols.application.simco.data import SIMCO as Data_SIMCO
from pcapkit.protocols.application.simco.data import \
    AddressTupleAttribute as Data_AddressTupleAttribute
from pcapkit.protocols.application.simco.data import Attribute as Data_Attribute
from pcapkit.protocols.application.simco.data import \
    CapabilitiesAttribute as Data_CapabilitiesAttribute
from pcapkit.protocols.application.simco.data import IntegerAttribute as Data_IntegerAttribute
from pcapkit.protocols.application.simco.data import OctetsAttribute as Data_OctetsAttribute
from pcapkit.protocols.application.simco.data import \
    PERParameterSetAttribute as Data_PERParameterSetAttribute
from pcapkit.protocols.application.simco.data import \
    PRRParameterSetAttribute as Data_PRRParameterSetAttribute
from pcapkit.protocols.application.simco.data import UnknownAttribute as Data_UnknownAttribute
from pcapkit.protocols.application.simco.data import VersionAttribute as Data_VersionAttribute
from pcapkit.protocols.application.simco.schema import SIMCO as Schema_SIMCO
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.sctp import SCTP as AppType_SCTP

__all__ = ['SIMCO']

#: The SCTP port registry :meth:`SIMCO.index_member` reads its member from,
#: resolved there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_SCTP: 'ModuleDescriptor[AppType_SCTP]' = ModuleDescriptor('pcapkit.const.reg.apptype.sctp', 'SCTP')


class SIMCO(Application[Data_SIMCO, Schema_SIMCO],
            data=Data_SIMCO, schema=Schema_SIMCO):
    """This class implements Simple Middlebox Configuration.

    An SCTP user message is one message (draft-kiesel-midcom-simco-sctp-02, section
    4.3): the SIMCO header, then the attributes to the end its Message Length gives
    (:rfc:`4540#section-4`), each of a type, a length of its value and the value,
    unpadded (:rfc:`4540#section-4.3`). A Basic Type
    :rfc:`4540#section-4.2.1` does not define, a fixed-size attribute of another
    size, and an address tuple whose first field and IP version
    :rfc:`4540#section-4.3.8` gives no format for, or of another size, are refused,
    as no format is known for any of them.

    A message breaking one of these format and value rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * a Sub-Type its Basic Type does not define (:rfc:`4540#section-4.2.2` to
      :rfc:`4540#section-4.2.4`);
    * an attribute type :rfc:`4540#section-4.3` does not define;
    * an authentication attribute longer than 4096 octets or a policy rule owner
      longer than 255 (:rfc:`4540#section-4.3.2`, :rfc:`4540#section-4.3.7`);
    * an enumerated field holding a value its attribute does not define
      (:rfc:`4540#section-4.3.3`, :rfc:`4540#section-4.3.8` to
      :rfc:`4540#section-4.3.10`);
    * a translation MB type bit without the NAT bit (:rfc:`4540#section-4.3.3`);
    * a port range of zero (:rfc:`4540#section-4.3.8`, :rfc:`4540#section-4.3.9`);
    * fewer or more attributes of a type than the message's type holds, as
      :data:`~pcapkit.protocols.application.simco.const.SIMCO_COMPOSITION` and
      :data:`~pcapkit.protocols.application.simco.const.SIMCO_EITHER` list them
      (:rfc:`4540#section-5`), an attribute type :rfc:`4540#section-4.3` does not
      define aside; :rfc:`4540#section-6` checks the type and number of each, not
      their order;
    * a PER, a PEA and a PDR request whose address tuples are not an internal and
      an external one, in that order, as
      :data:`~pcapkit.protocols.application.simco.const.SIMCO_LOCATIONS` lists them
      (:rfc:`4540#section-8.3.1`, :rfc:`4540#section-8.4.1`,
      :rfc:`4540#section-8.8.2`); this is checked where it holds two at locations
      :rfc:`4540#section-4.3.8` defines, as either rule broken warns already. A
      reply's are not: :rfc:`4540#section-6` checks the type and number of
      attributes alone, and a pure firewall reports a request's internal and
      external tuples as a PER reply's outside and inside ones without saying their
      location fields change (:rfc:`4540#section-8.3.2`,
      :rfc:`4540#section-8.4.2`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Simple Middlebox Configuration"]':
        """Name of current protocol."""
        return 'Simple Middlebox Configuration'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SIMCO"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('SIMCO',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SIMCO':  # pylint: disable=unused-argument
        """Read Simple Middlebox Configuration (SIMCO).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is malformed or of a Basic Type
                :rfc:`4540` does not define, if an attribute has no format to read,
                or if octets follow the message; or, on a construction, if it
                breaks a format or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule.

        """
        data = self.__header__.data
        if len(data) < SIMCO_HEADER_LENGTH:
            raise ProtocolError(f'SIMCO: invalid format: {len(data)} octet(s) for the header')
        basic, subtype = data[0], data[1]
        if basic not in SIMCO_SUBTYPES:
            raise ProtocolError(f'SIMCO: unsupported basic type: {basic:#04x}')
        size = int.from_bytes(data[2:4], 'big')
        if SIMCO_HEADER_LENGTH + size != len(data):
            raise ProtocolError(f'SIMCO: invalid message length: {size}, of '
                                f'{len(data) - SIMCO_HEADER_LENGTH} octet(s)')
        if subtype not in SIMCO_SUBTYPES[basic]:
            nonconforming(f'SIMCO: invalid sub-type: {subtype:#04x} of basic type {basic:#04x}, '
                          'not one it defines')

        attributes = []  # type: list[Data_Attribute]
        pos = SIMCO_HEADER_LENGTH
        while pos < len(data):
            if len(data) - pos < SIMCO_TLV_LENGTH:
                raise ProtocolError(f'SIMCO: invalid format: {len(data) - pos} octet(s) left for an attribute')
            code = int.from_bytes(data[pos:pos + 2], 'big')
            end = pos + SIMCO_TLV_LENGTH + int.from_bytes(data[pos + 2:pos + 4], 'big')
            if end > len(data):
                raise ProtocolError(f'SIMCO: invalid attribute length: {end - pos - SIMCO_TLV_LENGTH}, '
                                    f'of {len(data) - pos - SIMCO_TLV_LENGTH} octet(s) left')
            attributes.append(self._read_attribute(code, data[pos + SIMCO_TLV_LENGTH:end]))
            pos = end

        self._read_composition(basic, subtype, attributes)
        return Data_SIMCO(type=basic, subtype=subtype, length=size, tid=int.from_bytes(data[4:8], 'big'),
                          attributes=tuple(attributes))

    def make(self, *,
             type: 'Optional[int]' = None,  # pylint: disable=redefined-builtin
             subtype: 'Optional[int]' = None,
             tid: 'int' = 0,
             attributes: 'Optional[Iterable[Mapping[str, Any]]]' = None,
             **kwargs: 'Any') -> 'Schema_SIMCO':
        """Make (construct) packet data.

        Args:
            type: Basic Type.
            subtype: Sub-Type.
            tid: Transaction Identifier (TID).
            attributes: Attributes, each a mapping of its fields, as :meth:`read`
                returns them; a field whose zero value its attribute defines is
                zero where not given. :obj:`None` for none.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` or ``subtype`` is not given or does not fit
                in 8 bits; if an attribute cannot be made; or if the message is
                longer than its Message Length takes.

        """
        if type is None or subtype is None:
            raise ProtocolError("SIMCO: invalid format: no 'type' and 'subtype' given")
        header = bytes([self._make_uint(type, bits=8, name='basic type'),
                        self._make_uint(subtype, bits=8, name='sub-type')])
        body = b''.join(self._make_attribute(item) for item in attributes or ())
        if len(body) > 0xFFFF:
            raise ProtocolError(f'SIMCO: invalid message length: {len(body)} octet(s)')
        return Schema_SIMCO(data=header + self._make_pack(len(body), size=2)
                            + self._make_pack(self._make_uint(tid, bits=32, name='transaction identifier'), size=4)
                            + body)

    @classmethod
    def index_member(cls) -> 'AppType_SCTP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.simco <pcapkit.const.reg.apptype.sctp.SCTP.simco>`,
            SCTP port 7626.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _SCTP.klass.simco  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the octets of the SIMCO header."""
        return SIMCO_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_SIMCO') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'type': data.type,
            'subtype': data.subtype,
            'tid': data.tid,
            'attributes': data.attributes,
        }

    def _read_attribute(self, code: 'int', value: 'bytes') -> 'Data_Attribute':
        """Read an attribute.

        Args:
            code: Its type.
            value: Its value.

        Returns:
            The attribute.

        Raises:
            ProtocolError: If it has no format to read.

        Warns:
            ProtocolWarning: If it breaks a format or value rule the class lists.

        """
        size = len(value)
        if code not in SIMCO_ATTRIBUTES:
            nonconforming(f'SIMCO: invalid attribute type: {code:#06x}, not one RFC 4540 defines')
            return Data_UnknownAttribute(type=code, length=size, value=value)
        if code in SIMCO_FIXED and size != SIMCO_FIXED[code]:
            raise ProtocolError(f'SIMCO: invalid attribute length: {size} of type {code:#06x}, '
                                f'not {SIMCO_FIXED[code]}')

        if code in SIMCO_OCTETS:
            if size > SIMCO_OCTETS[code]:
                nonconforming(f'SIMCO: invalid attribute length: {size} of type {code:#06x}, '
                              f'more than {SIMCO_OCTETS[code]}')
            return Data_OctetsAttribute(type=code, length=size, value=value)
        if code in SIMCO_INTEGER:
            return Data_IntegerAttribute(type=code, length=size, value=int.from_bytes(value, 'big'))
        if code == 0x0001:
            return Data_VersionAttribute(type=code, length=size, major=value[0], minor=value[1],
                                         reserved=int.from_bytes(value[2:4], 'big'))

        attribute: 'Data_Attribute'
        if code == 0x0004:
            bits = value[1]
            attribute = Data_CapabilitiesAttribute(
                type=code, length=size, mb_type=value[0], internal_wildcard=bool(bits & 0x80),
                external_wildcard=bool(bits & 0x40), port_wildcard=bool(bits & 0x20), persistent=bool(bits & 0x10),
                internal_version=(bits >> 2) & 0x03, external_version=bits & 0x03,
                reserved=int.from_bytes(value[2:4], 'big'), lifetime=int.from_bytes(value[4:8], 'big'),
            )
            if value[0] & SIMCO_TRANSLATION and not value[0] & SIMCO_NAT:
                nonconforming(f'SIMCO: invalid MB type: {value[0]:#04x}, translation without NAT')
        elif code == 0x0009:
            pair = (value[0] >> 4, value[0] & 0x0F) if value else None
            if SIMCO_ADDRESS_LENGTHS.get(pair) != size:  # type: ignore[arg-type]
                raise ProtocolError(f'SIMCO: invalid address tuple: {value!r}')
            attribute = Data_AddressTupleAttribute(type=code, length=size, kind=value[0] >> 4,
                                                   version=value[0] & 0x0F, prefix=value[1],
                                                   protocol=Enum_TransType.get(value[2]), location=value[3])
            if size > 4:
                attribute.__update__(port=int.from_bytes(value[4:6], 'big'),
                                     port_range=int.from_bytes(value[6:8], 'big'),
                                     address=ipaddress.ip_address(value[8:]))
                self._read_range(attribute.port_range)
        elif code == 0x000A:
            bits = value[0]
            attribute = Data_PRRParameterSetAttribute(
                type=code, length=size, nat_mode=bits >> 6, parity=(bits >> 4) & 0x03,
                inside_version=(bits >> 2) & 0x03, outside_version=bits & 0x03,
                protocol=Enum_TransType.get(value[1]), port_range=int.from_bytes(value[2:4], 'big'),
            )
            self._read_range(attribute.port_range)
        else:
            attribute = Data_PERParameterSetAttribute(type=code, length=size, parity=value[0], direction=value[1],
                                                      reserved=int.from_bytes(value[2:4], 'big'))

        for name, values in SIMCO_FIELDS.get(code, {}).items():
            if attribute[name] not in values:
                nonconforming(f'SIMCO: invalid {name}: {attribute[name]} of attribute type {code:#06x}, '
                              'not one it defines')
        return attribute

    def _make_attribute(self, item: 'Mapping[str, Any]') -> 'bytes':
        """Make an attribute.

        Args:
            item: Its fields, as :meth:`read` returns them; its ``length`` is made,
                and checked where given.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping, if a field is missing or
                does not fit, or if a given ``length`` is not the one made.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'SIMCO: invalid attribute: {item!r}')
        code = self._make_uint(self._field(item, 'type'), bits=16, name='attribute type')

        if code == 0x0001:
            value = (bytes([self._make_uint(self._field(item, 'major'), bits=8, name='major version'),
                            self._make_uint(self._field(item, 'minor'), bits=8, name='minor version')])
                     + self._make_pack(self._make_uint(item.get('reserved', 0), bits=16, name='reserved'), size=2))
        elif code in SIMCO_INTEGER:
            value = self._make_pack(self._make_uint(self._field(item, 'value'), bits=32, name='value'), size=4)
        elif code == 0x0004:
            bits = ((self._make_uint(item.get('internal_wildcard', False), bits=1, name='I') << 7)
                    | (self._make_uint(item.get('external_wildcard', False), bits=1, name='E') << 6)
                    | (self._make_uint(item.get('port_wildcard', False), bits=1, name='P') << 5)
                    | (self._make_uint(item.get('persistent', False), bits=1, name='S') << 4)
                    | (self._make_uint(self._field(item, 'internal_version'), bits=2, name='IIV') << 2)
                    | self._make_uint(self._field(item, 'external_version'), bits=2, name='EIV'))
            value = (bytes([self._make_uint(item.get('mb_type', 0), bits=8, name='MB type'), bits])
                     + self._make_pack(self._make_uint(item.get('reserved', 0), bits=16, name='reserved'), size=2)
                     + self._make_pack(self._make_uint(item.get('lifetime', 0), bits=32,
                                                       name='max policy rule lifetime'), size=4))
        elif code == 0x0009:
            value = self._make_address(item)
        elif code == 0x000A:
            bits = ((self._make_uint(self._field(item, 'nat_mode'), bits=2, name='NM') << 6)
                    | (self._make_uint(item.get('parity', 0), bits=2, name='PP') << 4)
                    | (self._make_uint(item.get('inside_version', 0), bits=2, name='IPi') << 2)
                    | self._make_uint(item.get('outside_version', 0), bits=2, name='IPo'))
            protocol = self._make_index(item.get('protocol', 0), Enum_TransType, bits=8, name='transport protocol')
            value = (bytes([bits, int(protocol)])
                     + self._make_pack(self._make_uint(item.get('port_range', 1), bits=16, name='port range'), size=2))
        elif code == 0x000B:
            value = (bytes([self._make_uint(item.get('parity', 0), bits=8, name='port parity'),
                            self._make_uint(self._field(item, 'direction'), bits=8, name='direction')])
                     + self._make_pack(self._make_uint(item.get('reserved', 0), bits=16, name='reserved'), size=2))
        else:
            value = item.get('value', b'')
            if not isinstance(value, (bytes, bytearray)):
                raise ProtocolError(f'SIMCO: invalid attribute value: {value!r}')
            value = bytes(value)

        if len(value) > 0xFFFF or item.get('length', len(value)) != len(value):
            raise ProtocolError(f'SIMCO: invalid attribute length: {item.get("length")!r}, '
                                f'of {len(value)} octet(s)')
        return self._make_pack(code, size=2) + self._make_pack(len(value), size=2) + value

    def _read_composition(self, basic: 'int', subtype: 'int', attributes: 'list[Data_Attribute]') -> 'None':
        """Check the attributes of a message against those its type holds.

        Args:
            basic: Its Basic Type.
            subtype: Its Sub-Type.
            attributes: Its attributes.

        Warns:
            ProtocolWarning: Once per attribute type :rfc:`4540#section-4.3` defines
                of which it holds fewer or more than its type does
                (:rfc:`4540#section-5`), if it holds none of the attribute types
                of which its type holds one at least, and if it is a request whose
                address tuples are other than at the locations, in their order, its
                type holds them at.

        """
        rules = SIMCO_COMPOSITION.get((basic, subtype))
        if rules is None:
            return
        kind = f'{basic:#04x}/{subtype:#04x}'
        counts = collections.Counter(item.type for item in attributes)
        for code in SIMCO_ATTRIBUTES:
            least, most = rules.get(code, (0, 0))
            if least <= counts[code] and (most is None or counts[code] <= most):
                continue
            span = f'at least {least}' if most is None else str(least) if least == most else f'{least} to {most}'
            nonconforming(f'SIMCO: invalid composition: {counts[code]} attribute(s) of type {code:#06x} '
                          f'in message type {kind}, not {span}')
        either = SIMCO_EITHER.get((basic, subtype), ())
        if either and not any(counts[code] for code in either):
            nonconforming(f'SIMCO: invalid composition: no attribute of type '
                          f'{" or ".join(f"{code:#06x}" for code in either)} in message type {kind}')

        order = SIMCO_LOCATIONS.get((basic, subtype))
        held = tuple(item.location for item in attributes if isinstance(item, Data_AddressTupleAttribute))
        # NOTE: Too few or too many tuples, and a location RFC 4540 does not define,
        # warn already, so the order is checked of a request holding neither.
        if (order is None or held == order or len(held) != len(order)
                or not set(held) <= set(SIMCO_FIELDS[0x0009]['location'])):
            return
        nonconforming(f'SIMCO: invalid composition: address tuples at '
                      f'{", ".join(f"{location:#04x}" for location in held)} in message type {kind}, not '
                      f'{", ".join(f"{location:#04x}" for location in order)}')

    def _make_address(self, item: 'Mapping[str, Any]') -> 'bytes':
        """Make the value of an address tuple attribute.

        Args:
            item: Its fields; ``version`` is that of ``address`` where full
                addresses do not give it, and ``prefix`` is, where not given,
                the address's length for full addresses and zero for protocols
                only (:rfc:`4540#section-8.2.2`).

        Returns:
            Its value.

        Raises:
            ProtocolError: If a field is missing or does not fit, or if a port, a
                port range or an address is given for protocols only.

        """
        kind = self._make_uint(item.get('kind', 0), bits=4, name='address tuple kind')
        version = item.get('version')
        if kind:
            if any(name in item for name in ('port', 'port_range', 'address')):
                raise ProtocolError(f'SIMCO: invalid address tuple: full address fields given for kind {kind}')
            version = self._make_uint(self._field(item, 'version'), bits=4, name='IP version')
            tail = b''
        else:
            if version not in (None, 1, 2):
                raise ProtocolError(f'SIMCO: invalid address tuple: IP version {version!r} of full addresses')
            address = parse_ip_address(self._field(item, 'address'), 'SIMCO: address',
                                       version=None if version is None else 2 * version + 2)
            version = 1 if address.version == 4 else 2
            tail = (self._make_pack(self._make_uint(item.get('port', 0), bits=16, name='port number'), size=2)
                    + self._make_pack(self._make_uint(item.get('port_range', 1), bits=16, name='port range'), size=2)
                    + address.packed)
        width = 0 if kind else {1: 32, 2: 128}[version]
        prefix = self._make_uint(item.get('prefix', width), bits=8, name='prefix length')
        protocol = self._make_index(item.get('protocol', 0), Enum_TransType, bits=8, name='transport protocol')
        location = self._make_uint(item.get('location', 0), bits=8, name='location')
        return bytes([(kind << 4) | version, prefix, int(protocol), location]) + tail

    @staticmethod
    def _read_range(port_range: 'int') -> 'None':
        """Check a port range.

        Args:
            port_range: The port range.

        Warns:
            ProtocolWarning: If it is zero.

        """
        if not port_range:
            nonconforming('SIMCO: invalid port range: 0, not at least 1')

    @staticmethod
    def _field(item: 'Mapping[str, Any]', name: 'str') -> 'Any':
        """Get a field an attribute cannot be made without.

        Args:
            item: Its fields.
            name: The field's name.

        Returns:
            The field.

        Raises:
            ProtocolError: If ``item`` has no such field.

        """
        if name not in item:
            raise ProtocolError(f'SIMCO: invalid format: no {name!r} given')
        return item[name]
