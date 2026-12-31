.. _protocol-member-order:

Protocol Member Order
---------------------

The order of members inside a protocol class body. Settled by the owner on
:issue:`2490`, so a new dissector and a refactor land in the same layout.

Each group sits under its section comment, spelled as the repo spells it:
``# Properties.``, ``# Methods.``, ``# Data models.`` and ``# Utilities.`` Those
comments also title the member groups on the API pages
(:ref:`documentation-member-lists`).

**Every class with section comments.** The four comments mean the same in any
class body that uses section comments, not only a protocol's: every ``@property``
goes under ``# Properties.``, public methods under ``# Methods.``, every dunder
under ``# Data models.``, and everything else under ``# Utilities.``, which a class
adds where it has none. A topic section, such as ``# Defaults.``,
``# Reassembly.`` or ``# Availability.``, keeps what it gathers. Ruled on
:issue:`2911`, so one rule files every class and the API pages follow from the
source. No member sits above such a class's first section comment, and an engine
files ``unsupported_reason()`` and its helpers under ``# Availability.``, as
:class:`~pcapkit.foundation.engines.engine.EngineBase` does; ruled on :issue:`2922`.
:file:`tests/project/test_section_meanings_2911_unit.py` holds every class under
:file:`pcapkit/` to the meanings and fails a member above the first comment. The
order below binds protocol classes.

The Order
~~~~~~~~~

#. **Properties.** Every ``@property`` member.
#. **Methods.** Public methods: mostly ``id()``, ``read()``, ``make()``,
   ``register_xxx()`` and ``index_member()``.
#. **Data models.** Every dunder name: ``__length_hint__``, ``__init__``,
   ``__new__``, ``__post_init__`` and any other.
#. **Utilities.** Everything else, mostly private methods, in the subgroups below.
   Every private helper, including ``_check_*``, sits here, after ``_make_data()``.

   a. **Data.** ``_make_data()`` comes first, where the class writes one out
      rather than declaring its rebuild (`Declared Rebuilds`_).
   b. **Helpers.** The helpers that ``read()`` or ``make()`` call, one helper at a
      time, in the order ``read()`` or ``make()`` first uses them. "Uses" means a
      direct reference in the body of ``read()`` or ``make()``. Helpers reached only
      through ``getattr``, or through the registry maps (``__proto__``,
      ``__option__``, ``__parameter__`` and similar), do not count. They are ordered
      by the enum value order of the corresponding code, or by the registry's order
      where there is no enum. A registry fallback that ``read()`` or ``make()``
      names directly, such as ``_read_msg_unknown()`` in
      :class:`~pcapkit.protocols.internet.mh.protocol.MH`, does not count either: it is a
      specific reader, ruled on :issue:`2490`. Each helper's
      ``_read_`` and ``_make_`` methods stay together, with the reader first:
      ``_read_addr_resolve()`` then ``_make_addr_resolve()``.
   c. **Specific readers and makers.** The option, type and parameter methods,
      all ``_read_*()`` before all ``_make_*()``. Each set opens with the registry's
      default, its fallback for a code with no entry of its own, as
      ``_read_opt_unassigned()`` opens the readers of
      :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4`; the rest follow the enum value
      of the code or type each handles, not alphabetical order. Ruled on
      :issue:`2490`. A class with several registries puts every registry's readers
      before any registry's makers, as :class:`~pcapkit.protocols.internet.mh.protocol.MH`
      and :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG` do, ruled on
      :issue:`2772`.
   d. **Other helpers.** Every helper that ``read()``, ``make()`` and the registries
      do not reach goes last, including one that only another helper calls, such as
      ``_decode_text()`` in :class:`~pcapkit.protocols.application.httpv1.protocol.HTTPv1`.
      Ruled on :issue:`2490`.

**Registry maps.** The registry maps themselves (``__proto__``, ``__option__``,
``__parameter__`` and similar) are ordered by their enum values, by key value where
an :class:`int` key has no enum, and alphabetically where the key is a string, as the
namespaces of
:attr:`Option.__enum__ <pcapkit.protocols.misc.pcapng.schema.Option.__enum__>` are.
:attr:`PCAPNG.__option__ <pcapkit.protocols.misc.pcapng.protocol.PCAPNG.__option__>`,
keyed by an option's namespace and value, is ordered by namespace, in the order
:class:`~pcapkit.const.pcapng.option_type.OptionType` declares them, then by value.
Ruled on :issue:`2772`.
:attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`
groups its built-in entries by layer under the comments ``# Link Layer``,
``# Internet Layer``, ``# Transport Layer``, ``# Application Layer`` and
``# Miscellaneous``, in that order, the last holding what belongs to no layer, and
is alphabetical within each group, ruled on :issue:`2773`.

**The guard.** :file:`tests/project/test_protocol_member_order_2490_unit.py` holds
every protocol class to the groups, ``_make_data()`` first, each ``_read_xxx()``
before its ``_make_xxx()``, subgroups b, c and d, and the order of the registry
maps, layer groups included, with a table of known exceptions (:issue:`2490`). It
values a key that is an enum member, an :class:`int`, a string or a PCAP-NG option
key, and orders a string-keyed map within each group its comment lines open; a map
with a key of another shape it leaves in its own order, which rule c then follows.

Declared Rebuilds
~~~~~~~~~~~~~~~~~

**A protocol declares how its data model rebuilds in** ``__rebuild_aliases__``
**rather than writing out** ``_make_data()``, chosen on :issue:`4323` and tracked in
:issue:`4407`. The table is a dunder, so it sits under ``# Data models.``, and it
lives on the protocol class, as ``make()`` and ``__checksum__`` do: it maps the data
model onto ``make()``'s keywords and never reads the schema, and a field argument
could not name a nested info field. It takes
:func:`~pcapkit.utilities.functools.keyword_aliases`' syntax, each field mapping to
the keyword it stands for, to that keyword and a function converting the value, to a
mapping spreading a sub-model over the keywords its keys stand for, or to
:obj:`None` for none.
:meth:`ProtocolBase._make_data <pcapkit.protocols.protocol.ProtocolBase._make_data>`
gives every other field named as a ``make()`` keyword as it is, and ``payload`` from
``_make_payload()``; a field the data model lacks is left out, for ``make()``'s
default. The class's creation checks the table, and the guard below orders its keys
as a string-keyed registry map's.

*  **A row built from the cut record or from several fields** stays in a short
   ``_make_data()`` over ``super()._make_data(data)``.
*  **A rebuild that picks its keywords by message type stays hand-written**, with a
   one-line ``# NOTE:`` saying why, rather than taking a table per layout, chosen on
   :issue:`4323`.
*  **A versioned base's dispatching** ``_make_data()`` **hands a member that declares
   its own table to the derived rebuild**, as
   :class:`~pcapkit.protocols.application.http.protocol.HTTP`'s does (:issue:`4407`).
*  **Each** ``@keyword_aliases`` **stays its builder's own table**, naming what a
   caller may pass, and does not move onto the data model, chosen on :issue:`4323`.

Entry Checks
~~~~~~~~~~~~

**An entry given as a mapping is checked against its data model with**
:meth:`ProtocolBase._check_entry <pcapkit.protocols.protocol.ProtocolBase._check_entry>`
**rather than a hand-written tuple of its keys**, which can drift from the model
(:issue:`3600`); an entry of several layouts passes the model of the one it is built
in. A check that builds its own set stays hand-written, with a one-line ``# NOTE:``
saying why, as the check of a CGA extension in
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` does. Chosen on
:issue:`4323`;
:file:`tests/protocols/test_check_entry_4407_unit.py` fails on a ``_check_keywords``
call in a protocol module with no ``# NOTE:`` above it, except those its ``PENDING``
table leaves for a later step.

Example
~~~~~~~

The utilities of :class:`~pcapkit.protocols.link.arp.protocol.ARP`, reduced to its member
names. ``read()`` resolves a hardware address before a protocol address, so the
hardware pair comes first:

.. code-block:: python

   class ARP(Link[Data_ARP, Schema_ARP]):

       # Data models.
       __rebuild_aliases__ = {}                      # declared rebuild

       # Utilities.
       def _read_addr_resolve(self, addr, htype):    # b. first helper: reader ...
           ...

       def _make_addr_resolve(self, addr, htype):    # ... then its maker
           ...

       def _read_proto_resolve(self, addr, ptype):   # b. next helper: reader ...
           ...

       def _make_proto_resolve(self, addr, ptype):   # ... then its maker
           ...

The Reference
~~~~~~~~~~~~~

:class:`~pcapkit.protocols.link.arp.protocol.ARP` is the reference for the utilities
order. Its utilities are the helpers that ``read()`` and ``make()`` name, and nothing
else, and there is more than one helper, so the first-use order of subgroup b shows as
well as each reader preceding its maker. Chosen on :issue:`2614`.
