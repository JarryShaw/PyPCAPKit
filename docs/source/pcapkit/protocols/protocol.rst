Root Protocol
=============

.. module:: pcapkit.protocols.protocol
.. currentmodule:: pcapkit.protocols.protocol

:mod:`pcapkit.protocols.protocol` contains
:class:`~pcapkit.protocols.protocol.Protocol`, the abstract base for a new
protocol stack. A protocol in an existing layer subclasses that layer's base
instead -- :class:`~pcapkit.protocols.link.link.Link`,
:class:`~pcapkit.protocols.internet.internet.Internet`,
:class:`~pcapkit.protocols.transport.transport.Transport` or
:class:`~pcapkit.protocols.application.application.Application` (:doc:`/ext`).
The built-in families, those bases included, derive from
:class:`~pcapkit.protocols.protocol.ProtocolBase`, whose metaclass is
:class:`~pcapkit.protocols.protocol.ProtocolMeta`, both under
`Internal Definitions`_.

.. versionchanged:: 1.5.0

   Constructing a protocol with a keyword that none of its signatures
   declares raises :exc:`~pcapkit.utilities.exceptions.UnsupportedCall`,
   where it was discarded (:issue:`617`). A next layer captured shorter than
   its header is kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it
   was parsed with zero-filled fields (:issue:`1170`).

.. versionchanged:: 1.8.0

   Calling the class parses a positional file, as :meth:`~Protocol.from_file` does,
   and constructs from keywords alone, as :meth:`~Protocol.from_fields` does
   (:issue:`3081`). A construction's unknown keyword raises
   :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`, a :exc:`TypeError`
   too, a parse refuses any field, every ``make`` takes its fields as keywords
   only, and :meth:`~Protocol.analyze` takes the parse's keywords (:issue:`2840`).

.. versionremoved:: 1.8.0

   ``Protocol.__reconstructing__``, with no replacement: :meth:`~Protocol.from_data`
   no longer runs :meth:`~Protocol.__init__` (:issue:`2840`).

   ``pcapkit.protocols.protocol.OUT_OF_BAND_KEYWORDS``, the keywords
   ``Proto(**fields)`` took beyond the fields: a construction takes ``context``
   alone (:issue:`2840`).

.. versionchanged:: 1.11.0

   A field given an option, sub-option, parameter, extension, chunk, cause or
   record, or routing data, decryption secrets or a PPP control packet, that
   its builder does not take raises
   :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`, where it was dropped
   and the item built from defaults (:issue:`3572`). A field of the item's data
   model, as a parsed one's ``to_dict()`` holds it, is still taken, and a
   constructor registered as a callable still gets every keyword unchecked.
   A field given a message, frame or block body, a DNS question or record, an
   IGMPv3 or MLDv2 record, a HIP locator or a radiotap field, an option
   container, as DHCP's and DNS's are, or an entry nested in a checked option,
   as a DHCP Relay Agent Information sub-option, raises it too (:issue:`3600`).
   So does a key of a mapping given for a field a builder spreads over its
   keywords, as a nested ``flags``, that neither the builder nor the field's
   own data model names (:issue:`3626`).

.. autoclass:: pcapkit.protocols.protocol.Protocol
   :no-members:
   :show-inheritance:

   .. autoproperty:: name
   .. autoproperty:: alias
   .. autoproperty:: info_name
   .. autoproperty:: info
   .. autoproperty:: data
   .. autoproperty:: length
   .. autoproperty:: payload
   .. autoproperty:: protocol
   .. autoproperty:: protochain
   .. autoproperty:: packet
   .. autoproperty:: schema
   .. autoproperty:: context

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: register
   .. automethod:: analyze

   .. automethod:: from_schema
   .. automethod:: from_file
   .. automethod:: from_fields
   .. automethod:: from_data

   .. automethod:: read
   .. automethod:: make

   .. automethod:: unpack
   .. automethod:: pack

   .. automethod:: decode
   .. automethod:: unquote
   .. automethod:: resolve_index

   .. automethod:: expand_comp

   .. autoattribute:: __layer__
      :no-value:
   .. autoattribute:: __proto__
      :no-value:
   .. autoattribute:: __keywords__
      :no-value:
   .. autoattribute:: __own_make_keywords__
      :no-value:
   .. autoattribute:: __hold_warnings__
      :no-value:
   .. autoattribute:: __parse_keys__
   .. autoattribute:: __rebuild_aliases__

   .. autoattribute:: __schema__
      :no-value:
   .. autoattribute:: __header__
      :no-value:

   .. automethod:: _read_packet
   .. automethod:: _get_payload

   .. automethod:: _make_data
   .. automethod:: _make_index
   .. automethod:: _make_payload
   .. automethod:: _pack_keywords
   .. automethod:: _packing_target
   .. automethod:: _construction_member
   .. automethod:: _call_fields
   .. automethod:: _construct
   .. automethod:: _initialise
   .. automethod:: _start_parse
   .. automethod:: _parse

   .. automethod:: _read_file
   .. automethod:: _read_unpack
   .. automethod:: _read_octets
   .. automethod:: _read_uint
   .. automethod:: _read_sint
   .. automethod:: _read_vector
   .. automethod:: _read_whole_vector
   .. automethod:: _read_uints

   .. automethod:: _make_pack
   .. automethod:: _make_octets
   .. automethod:: _fill_short_read
   .. automethod:: _make_uint
   .. automethod:: _make_sint
   .. automethod:: _uint_size
   .. automethod:: _make_vector
   .. automethod:: _make_uints

   .. automethod:: _read_mac_addr
   .. automethod:: _make_mac_addr
   .. automethod:: _read_float_code
   .. automethod:: _make_float_code

   .. automethod:: _lookup_registry
   .. automethod:: _check_keywords
   .. automethod:: _check_entry
   .. automethod:: _check_builder
   .. automethod:: _check_collection
   .. automethod:: _read_fields
   .. automethod:: _check_model
   .. automethod:: _lookup_next_layer
   .. automethod:: _decode_next_layer
   .. automethod:: _import_next_layer
   .. automethod:: _empty_next_layer
   .. automethod:: _parse_next_layer
   .. automethod:: _analyze_from_parent
   .. automethod:: _analyze_next_layer
   .. automethod:: _from_parent
   .. automethod:: _next_layer_state
   .. automethod:: _analyze_stop
   .. automethod:: _check_stops
   .. automethod:: _get_context

   .. autoattribute:: _data
   .. autoattribute:: _file
   .. autoattribute:: _info
   .. autoattribute:: _next
   .. autoattribute:: _protos
   .. autoattribute:: _seekset
   .. autoattribute:: _sigterm
   .. autoattribute:: __short_read__
   .. autoattribute:: __next_layer__
   .. autoattribute:: __named_fields__
   .. autoattribute:: __read_ahead__
   .. autoattribute:: _past_layer_limit
   .. autoattribute:: __data__

   .. automethod:: __init__
   .. automethod:: __post_init__
   .. automethod:: __init_subclass__

   .. automethod:: __repr__
   .. automethod:: __str__

   .. automethod:: __getitem__
   .. automethod:: __contains__
   .. automethod:: __index__
   .. automethod:: __length_hint__

   .. autoattribute:: _exlayer
   .. autoattribute:: _exproto
   .. autoattribute:: _exctx

Parsing and Construction
------------------------

Parsing and construction, :meth:`~Protocol.from_schema`, :meth:`~Protocol.from_file`,
:meth:`~Protocol.from_fields` and :meth:`~Protocol.from_data` included, end in one
path. Calling the class with a file parses, and with keywords alone constructs:

.. mermaid::

   flowchart TD
       accTitle: Parsing and Construction
       accDescr {
           Flowchart: from_schema(schema), setting __header__ to the schema and passing
           its octets, and from_file(file, length, ...) call Proto(file, length, /, *,
           layer, protocol, context), which, like Proto(field=value, ..., context),
           reaches __init__, or an override taking keywords of its own. With a file,
           _start_parse refuses no octets and any field, checks the stops and takes
           __next_layer__ over the keywords. With none, _call_fields takes a stop as a
           field where the class takes one, else refusing it as a length is, then, as
           from_fields(field=value, ...) and from_data(data), through _make_data(data),
           do, reaches _construction_member, where a versioned family's base picks its
           member, and _check_construction_keywords, which raises UnexpectedKeyword for
           an undeclared keyword, or warns for one _make_data gives. Both paths reach
           _initialise, for the stops and the context, then __post_init__, which to
           construct packs, make() giving the schema, kept as __header__, and its
           octets, and to parse takes file.read(length), of bytes as of a stream, giving
           _data and _file over it. unpack calls __schema__.unpack(_file, length,
           packet) where __header__ is unset, and otherwise keeps it, or replaces it by
           the parse of its octets where it holds raw items, then read() builds the data
           model, calling _decode_next_layer, and _info is updated with packet.
       }

       FS["from_schema(schema)"] -->|"__header__ = schema,<br/>then its octets"| P
       PA["from_file(file, length, ...)"] --> P
       P["Proto(file, length, /, *,<br/>layer, protocol, context)"] --> INIT
       PF["Proto(field=value, ..., context)"] --> INIT
       INIT["__init__, or an override taking keywords of its own"] -->|"a file"| START
       INIT -->|"no file"| CALL["_call_fields<br/>a stop is a field where the class takes one,<br/>else refused, as a length is"]
       START["_start_parse<br/>refuses no octets and any field, checks the stops,<br/>takes __next_layer__ over the keywords"]
       FF["from_fields(field=value, ...)<br/>construct"] --> MEM
       CALL --> MEM
       FD["from_data(data)"] -->|"_make_data(data) gives the fields"| MEM
       MEM["_construction_member<br/>a versioned family's base picks its member"] --> CHK
       CHK["_check_construction_keywords<br/>an undeclared keyword: UnexpectedKeyword,<br/>or a warning for one _make_data gives"]
       START --> IN
       CHK --> IN["_initialise<br/>the stops and the context"]
       IN -->|construct| PACK["__post_init__: pack(...)<br/>make() gives the schema, kept as __header__,<br/>and its octets"]
       IN -->|parse| OCT["__post_init__: file.read(length),<br/>bytes read as a stream"]
       PACK --> DATA["_data, and _file over it"]
       OCT --> DATA
       DATA --> UNP{"unpack: __header__ set?"}
       UNP -->|no| SCH["__schema__.unpack(_file, length, packet)"]
       UNP -->|yes| KEPT["kept, or replaced by the parse of its octets<br/>where it holds raw items"]
       SCH --> READ
       KEPT --> READ
       READ["read(): the data model,<br/>calling _decode_next_layer"] --> INFO["_info updated with packet"]

       click FS "protocol.html#pcapkit.protocols.protocol.Protocol.from_schema"
       click PA "protocol.html#pcapkit.protocols.protocol.Protocol.from_file"
       click CALL "protocol.html#pcapkit.protocols.protocol.Protocol._call_fields"
       click FF "protocol.html#pcapkit.protocols.protocol.Protocol.from_fields"
       click FD "protocol.html#pcapkit.protocols.protocol.Protocol.from_data"
       click MEM "protocol.html#pcapkit.protocols.protocol.Protocol._construction_member"
       click INIT "protocol.html#pcapkit.protocols.protocol.Protocol.__init__"
       click START "protocol.html#pcapkit.protocols.protocol.Protocol._start_parse"
       click IN "protocol.html#pcapkit.protocols.protocol.Protocol._initialise"
       click PACK "protocol.html#pcapkit.protocols.protocol.Protocol.pack"
       click UNP "protocol.html#pcapkit.protocols.protocol.Protocol.unpack"
       click READ "protocol.html#protocol-next-layer-dispatch"

A rebuild of a header the capture cut short drops the header :meth:`~Protocol.pack`
made, so :meth:`~Protocol.unpack` parses its octets back (:issue:`2761`), and inside a
payload being rebuilt the parse's warnings are held and dropped (:issue:`2711`).

A next layer is parsed through :meth:`~Protocol._from_parent`, which calls the class
as a caller would, with the stops and the context, and puts the state the enclosing
layer hands on, keyed as :data:`_NEXT_LAYER_KEYWORDS`, on
:attr:`~Protocol.__next_layer__` for :meth:`~Protocol._start_parse` to take, so it
reaches the hooks and never the public signature (:issue:`2840`).

.. _protocol-next-layer-dispatch:

Next-Layer Dispatch
-------------------

How a layer picks and builds the layer it carries, and where it keeps
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` or
:class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload` instead:

.. mermaid::

   flowchart TD
       accTitle: Next-Layer Dispatch
       accDescr {
           Flowchart: _decode_next_layer(dict_, proto, length), called from read(),
           calls _import_next_layer, wrapped by beholder. Its _empty_next_layer gives
           Raw for no octets and a length below 0, and NoPayload for any other with no
           octets or a length of 0, while octets with a non-zero length get Raw where
           layer= or protocol= is reached, else what _lookup_next_layer(__proto__,
           proto) gives, the registered class or the registry's fallback, normally Raw.
           _parse_next_layer gives Raw, marked _past_layer_limit with one
           ProtocolWarning, past FRAME_LAYER_LIMIT unless the class is already Raw or
           NoPayload, and otherwise klass._from_parent(file_, length, ...), passing the
           stops and context to __init__ and the state on __next_layer__. A raise there
           gives beholder's NoPayload for an end-of-file StructError, else Raw carrying
           the error, and a parse capturing fewer octets than both __length_hint__() and
           its length gives Raw, its held warnings dropped, else the parsed layer, and
           each way dict_ gets its info, __next_type__ and __next_name__, and self._next
           and self._protos are set.
       }

       DEC["_decode_next_layer(dict_, proto, length)<br/>called from read()"] --> IMP["_import_next_layer, wrapped by beholder"]
       IMP --> EMP{"_empty_next_layer"}
       EMP -->|"octets and a non-zero length"| TERM{"layer= or protocol= reached?"}
       EMP -->|"no octets, length &lt; 0"| KRAW["Raw"]
       EMP -->|"otherwise: no octets,<br/>or a length of 0"| KNOP["NoPayload"]
       TERM -->|yes| KRAW
       TERM -->|no| LOOK["_lookup_next_layer(__proto__, proto)<br/>the registered class, or the registry's fallback,<br/>normally Raw"]
       KRAW --> LIM
       KNOP --> LIM
       LOOK --> LIM
       LIM{"_parse_next_layer:<br/>past FRAME_LAYER_LIMIT,<br/>and not already Raw or NoPayload?"}
       LIM -->|yes| RAWL["Raw, marked _past_layer_limit<br/>one ProtocolWarning"]
       LIM -->|no| NEW["klass._from_parent(file_, length, ...)<br/>the stops and context to __init__,<br/>the state on __next_layer__"]
       NEW -->|raises| BEH["beholder: NoPayload for an end-of-file StructError,<br/>else Raw carrying the error"]
       NEW -->|parsed| SHORT{"captured fewer octets than both<br/>__length_hint__() and its length?"}
       SHORT -->|yes| RAWS["Raw, its held warnings dropped"]
       SHORT -->|no| KEEP["the parsed layer"]
       RAWL --> WRITE
       BEH --> WRITE
       RAWS --> WRITE
       KEEP --> WRITE
       WRITE["dict_ gets its info, __next_type__ and __next_name__<br/>self._next and self._protos set"]

       click DEC "protocol.html#pcapkit.protocols.protocol.Protocol._decode_next_layer"
       click IMP "protocol.html#pcapkit.protocols.protocol.Protocol._import_next_layer"
       click EMP "protocol.html#pcapkit.protocols.protocol.Protocol._empty_next_layer"
       click LOOK "protocol.html#pcapkit.protocols.protocol.Protocol._lookup_next_layer"
       click LIM "protocol.html#pcapkit.protocols.protocol.Protocol._parse_next_layer"
       click NEW "protocol.html#pcapkit.protocols.protocol.Protocol._from_parent"
       click BEH "../corekit/decorators.html#pcapkit.corekit.decorators.beholder"

Some layers add steps of their own:
:class:`~pcapkit.protocols.internet.internet.Internet` the
:data:`~pcapkit.utilities.config.EXTENSION_HEADER_LIMIT` bound and IGMP's dispatch,
:class:`~pcapkit.protocols.transport.transport.Transport` a family base's dispatch, and
:class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6` the walk drawn under
:ref:`ipv6-ext-walk`.

Layers per Frame
----------------

A frame is dissected to at most
:data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` layers, counted from the
first layer its frame record carries, through tunnels, VLAN tags and IPv6
extension headers alike; a protocol constructed from its own octets is not
counted, so its count starts at the first layer it dissects. The rest is kept as
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with one
:exc:`~pcapkit.utilities.warnings.ProtocolWarning` (:issue:`1610`), and marked
:attr:`~pcapkit.protocols.protocol.Protocol._past_layer_limit`, so the
:term:`default engine`'s TCP reassembly and flow tracing do not read a TCP segment
back out of it, as they do one the TCP parser rejected (:issue:`1518`). One chain
of extension headers is bounded separately, by
:data:`~pcapkit.utilities.config.EXTENSION_HEADER_LIMIT`.

The ``pyshark``, ``scapy`` and ``pypcapfile`` engines dissect with their own
parsers, which do not apply the frame's bound (:issue:`1609`); the ``dpkt``
toolkit reads what |dpkt|_ decodes, which applies neither bound.

Value Helpers
-------------

A protocol reads and makes field values through the helpers on
:class:`~pcapkit.protocols.protocol.Protocol`, not copies of its own
(:issue:`2614`). A maker checks a caller's values through them before packing,
and raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` for a value its
field cannot carry rather than masking it (:issue:`2617`):

=================================================== ===========================================================
Helper                                              Does
=================================================== ===========================================================
:meth:`~Protocol._make_uint`                        checks an unsigned integer; a :obj:`bool` passes for a
                                                    one-bit field only
:meth:`~Protocol._make_sint`                        checks a two's-complement integer, the inverse of
                                                    :meth:`~Protocol._read_sint`
:meth:`~Protocol._make_octets`                      checks a fixed-size field's octets, refusing any other
                                                    width rather than padding or cutting it (:issue:`2676`)
:meth:`~Protocol._fill_short_read`                  zero-fills the octets a cut capture left out of a value
                                                    taken from its model, before :meth:`~Protocol._make_octets`,
                                                    for the rebuild to cut back
:meth:`~Protocol._uint_size`                        counts the octets a variable-width integer needs
:func:`~pcapkit.corekit.schema.padding.pad_length`  counts the padding that takes a length to an alignment
                                                    boundary
=================================================== ===========================================================

Data Models
-----------

.. autoclass:: pcapkit.protocols.data.Protocol
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.data.Packet
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.protocol.Layer
   :members: LINK, INTERNET, TRANSPORT, APPLICATION

.. autoclass:: pcapkit.protocols.protocol.ProtocolName

Internal Definitions
--------------------

.. autoclass:: pcapkit.protocols.protocol.ProtocolBase
   :no-members:
   :show-inheritance:

   .. autoattribute:: __registry__
      :no-value:

   .. automethod:: register_protocol
   .. automethod:: get_protocol

   .. automethod:: __init_subclass__

   :class:`Protocol` inherits the other members of this class, and they are
   documented under it above; each group below links to its entries.

   .. py:property:: name
                    alias
                    info_name
                    info
                    data
                    length
                    payload
                    protocol
                    protochain
                    packet
                    schema
                    context
      :no-index-entry:
      :no-contents-entry:

      :attr:`~Protocol.name`, :attr:`~Protocol.alias`,
      :attr:`~Protocol.info_name`, :attr:`~Protocol.info`,
      :attr:`~Protocol.data`, :attr:`~Protocol.length`,
      :attr:`~Protocol.payload`, :attr:`~Protocol.protocol`,
      :attr:`~Protocol.protochain`, :attr:`~Protocol.packet`,
      :attr:`~Protocol.schema`, :attr:`~Protocol.context`

   .. py:method:: id
                  index_member
                  register
                  analyze
                  from_schema
                  from_file
                  from_fields
                  from_data
                  read
                  make
                  unpack
                  pack
                  decode
                  unquote
                  resolve_index
                  expand_comp
                  _read_packet
                  _get_payload
                  _make_data
                  _make_index
                  _make_payload
                  _packing_target
                  _construction_member
                  _initialise
                  _start_parse
                  _parse
                  _read_unpack
                  _read_octets
                  _read_uint
                  _read_sint
                  _read_vector
                  _read_whole_vector
                  _read_uints
                  _make_pack
                  _make_octets
                  _fill_short_read
                  _make_uint
                  _make_sint
                  _uint_size
                  _make_vector
                  _make_uints
                  _read_mac_addr
                  _make_mac_addr
                  _read_float_code
                  _make_float_code
                  _lookup_registry
                  _check_keywords
                  _check_entry
                  _check_builder
                  _check_collection
                  _read_fields
                  _check_model
                  _lookup_next_layer
                  _decode_next_layer
                  _import_next_layer
                  _parse_next_layer
                  _analyze_from_parent
                  _analyze_next_layer
                  _from_parent
                  _next_layer_state
                  _analyze_stop
                  _check_stops
                  _get_context
                  __init__
                  __post_init__
                  __repr__
                  __str__
                  __getitem__
                  __contains__
                  __index__
                  __length_hint__
      :no-index-entry:
      :no-contents-entry:

      :meth:`~Protocol.id`, :meth:`~Protocol.index_member`, :meth:`~Protocol.register`,
      :meth:`~Protocol.analyze`, :meth:`~Protocol.from_schema`, :meth:`~Protocol.from_file`,
      :meth:`~Protocol.from_fields`, :meth:`~Protocol.from_data`, :meth:`~Protocol.read`,
      :meth:`~Protocol.make`, :meth:`~Protocol.unpack`, :meth:`~Protocol.pack`,
      :meth:`~Protocol.decode`, :meth:`~Protocol.unquote`,
      :meth:`~Protocol.resolve_index`, :meth:`~Protocol.expand_comp`,
      :meth:`~Protocol._read_packet`, :meth:`~Protocol._get_payload`,
      :meth:`~Protocol._make_data`,
      :meth:`~Protocol._make_index`, :meth:`~Protocol._make_payload`,
      :meth:`~Protocol._packing_target`, :meth:`~Protocol._construction_member`,
      :meth:`~Protocol._initialise`, :meth:`~Protocol._start_parse`,
      :meth:`~Protocol._parse`, :meth:`~Protocol._read_unpack`,
      :meth:`~Protocol._read_octets`, :meth:`~Protocol._read_uint`,
      :meth:`~Protocol._read_sint`, :meth:`~Protocol._read_vector`,
      :meth:`~Protocol._read_whole_vector`, :meth:`~Protocol._read_uints`,
      :meth:`~Protocol._make_pack`, :meth:`~Protocol._make_octets`,
      :meth:`~Protocol._fill_short_read`,
      :meth:`~Protocol._make_uint`, :meth:`~Protocol._make_sint`,
      :meth:`~Protocol._uint_size`, :meth:`~Protocol._make_vector`,
      :meth:`~Protocol._make_uints`, :meth:`~Protocol._read_mac_addr`,
      :meth:`~Protocol._make_mac_addr`, :meth:`~Protocol._read_float_code`,
      :meth:`~Protocol._make_float_code`,
      :meth:`~Protocol._lookup_registry`, :meth:`~Protocol._check_keywords`,
      :meth:`~Protocol._check_entry`,
      :meth:`~Protocol._check_builder`, :meth:`~Protocol._check_collection`,
      :meth:`~Protocol._read_fields`,
      :meth:`~Protocol._check_model`, :meth:`~Protocol._lookup_next_layer`,
      :meth:`~Protocol._decode_next_layer`,
      :meth:`~Protocol._import_next_layer`,
      :meth:`~Protocol._parse_next_layer`, :meth:`~Protocol._analyze_from_parent`,
      :meth:`~Protocol._analyze_next_layer`,
      :meth:`~Protocol._from_parent`, :meth:`~Protocol._next_layer_state`,
      :meth:`~Protocol._analyze_stop`, :meth:`~Protocol._check_stops`,
      :meth:`~Protocol._get_context`,
      :meth:`~Protocol.__init__`, :meth:`~Protocol.__post_init__`,
      :meth:`~Protocol.__repr__`, :meth:`~Protocol.__str__`,
      :meth:`~Protocol.__getitem__`, :meth:`~Protocol.__contains__`,
      :meth:`~Protocol.__index__`, :meth:`~Protocol.__length_hint__`

   .. py:attribute:: __layer__
                     __proto__
                     __keywords__
                     __own_make_keywords__
                     __rebuild_aliases__
                     __schema__
                     __header__
                     _data
                     _file
                     _info
                     _next
                     _protos
                     _seekset
                     _sigterm
                     _past_layer_limit
                     __data__
                     _exlayer
                     _exproto
                     _exctx
      :no-index-entry:
      :no-contents-entry:

      :attr:`~Protocol.__layer__`, :attr:`~Protocol.__proto__`,
      :attr:`~Protocol.__keywords__`, :attr:`~Protocol.__own_make_keywords__`,
      :attr:`~Protocol.__rebuild_aliases__`, :attr:`~Protocol.__schema__`,
      :attr:`~Protocol.__header__`, :attr:`~Protocol._data`,
      :attr:`~Protocol._file`, :attr:`~Protocol._info`,
      :attr:`~Protocol._next`, :attr:`~Protocol._protos`,
      :attr:`~Protocol._seekset`, :attr:`~Protocol._sigterm`,
      :attr:`~Protocol._past_layer_limit`, :attr:`~Protocol.__data__`,
      :attr:`~Protocol._exlayer`, :attr:`~Protocol._exproto`,
      :attr:`~Protocol._exctx`

.. autoclass:: pcapkit.protocols.protocol.ProtocolMeta
   :no-members:
   :show-inheritance:

   .. autoproperty:: registry

.. autofunction:: pcapkit.protocols.protocol._layer_names

.. autodata:: pcapkit.protocols.protocol._NEXT_LAYER_KEYWORDS
   :no-value:

.. autodata:: pcapkit.protocols.protocol._analyze_state
   :no-value:

.. autodata:: pcapkit.protocols.protocol._KEYWORD_CONSUMERS
   :no-value:

.. autodata:: pcapkit.protocols.protocol._PARSE_NAMES
   :no-value:

.. autofunction:: pcapkit.protocols.protocol._declared_keywords

.. autofunction:: pcapkit.protocols.protocol._forwards_keywords

.. autofunction:: pcapkit.protocols.protocol._layout

.. autofunction:: pcapkit.protocols.protocol._computes

.. autofunction:: pcapkit.protocols.protocol._ships_builder

.. autofunction:: pcapkit.protocols.protocol._model_fields

.. autofunction:: pcapkit.protocols.protocol._alias_fields

.. autofunction:: pcapkit.protocols.protocol._fields_of

.. autofunction:: pcapkit.protocols.protocol._reads_as

.. autofunction:: pcapkit.protocols.protocol._typing_only_fields

.. autofunction:: pcapkit.protocols.protocol._nothing_to_parse

.. autofunction:: pcapkit.protocols.protocol._read_ahead

.. autofunction:: pcapkit.protocols.protocol._clamp_length

Type Variables
--------------

.. data:: _PT
   :type: pcapkit.protocols.data.Data

.. data:: _ST
   :type: pcapkit.protocols.schema.Schema
