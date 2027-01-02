.. _registry-protocol:

The Registry Protocol
---------------------

:meth:`~pcapkit.corekit.enum.EnumLookup.get`,
:meth:`~pcapkit.corekit.enum.EnumLookup.get_all`,
:meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
:meth:`~pcapkit.corekit.enum.EnumRegistry.register_alias` exist on **every**
registry, per the ruling on :issue:`842`. They come from
:class:`~pcapkit.corekit.enum.EnumRegistry`, mixed in ahead of the enum base so that
``_member_type_`` still resolves to :class:`int` or :class:`str`:

.. code-block:: python

   class LinkType(EnumRegistry, IntEnum):
       ...

These registries define their own ``__new__`` to carry extra attributes and so do not
share the generated template: :class:`~pcapkit.const.ftp.command.Command`,
:class:`~pcapkit.const.ftp.return_code.ReturnCode`,
:class:`~pcapkit.const.http.method.Method`,
:class:`~pcapkit.const.http.status_code.StatusCode`,
:class:`~pcapkit.const.pcapng.option_type.OptionType` and
:class:`~pcapkit.const.reg.apptype.apptype.AppType`. They are on the base too
(:issue:`860`): a bespoke ``__new__`` exempts a registry from the template, not from
the protocol.

The Two-Tier Hierarchy
~~~~~~~~~~~~~~~~~~~~~~

Per phase 1 of :issue:`877`, :class:`~pcapkit.corekit.enum.EnumRegistry` has a
parent, and the line between them is whether the enumeration may *grow*:

=================================================== ==============================================================
:class:`~pcapkit.corekit.enum.EnumLookup`           ``get``, ``get_all``, ``_validate_value``
:class:`~pcapkit.corekit.enum.EnumRegistry`         ``register``, ``register_alias``, ``register_aliases``,
                                                    ``_extend``, ``_unregistered_member``, ``_make_reducible``
=================================================== ==============================================================

The owner ruled on :issue:`877` that a registry may subclass a bare base enum out of
:mod:`pcapkit.corekit.enum`, which :class:`~pcapkit.corekit.enum.EnumRegistry`
subclasses in turn for the mutable ones. So a **closed** set inherits
:class:`~pcapkit.corekit.enum.EnumLookup` directly and is never handed a ``register``
it would have to refuse; an **open** registry inherits
:class:`~pcapkit.corekit.enum.EnumRegistry`.

The owner's own second thought settled the split: a base carrying ``register`` has no
principled reason not to carry ``register_alias`` too, which leaves
:class:`~pcapkit.corekit.enum.EnumRegistry` too thin to justify a second class and
collapses the two tiers into one -- the opposite of what was ruled.

**Both tiers are plain classes, and that is load-bearing.** The parent above
:class:`~pcapkit.corekit.enum.EnumRegistry` leaves the member data type with the enum
base -- ``LinkType -> EnumRegistry -> EnumLookup -> IntEnum -> int`` -- so
``_member_type_`` still comes from the enum base. A tier subclassing ``aenum.Enum``
to "be an enum" would become the member type itself and break ``int``, ``str`` and
flag registries at once.

The base carries :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value` *instead*
of ``register``, meeting the owner's other requirement: range-validation logic for
inheriting classes to hook into. The base accepts everything; an override states a
range, in the shape the generated registries spell by hand in ``_missing_``:

.. code-block:: python

   @classmethod
   def _validate_value(cls, value: 'Any') -> 'None':
       if not (isinstance(value, int) and 0 <= value <= 0xFF):
           raise EnumValueError(f'{value!r} is not a valid {cls.__name__}')

**Every registry overrides it**, so that ``register`` and ``get`` refuse a value failing
its range check in the same words (:issue:`1816`), the constructor standing in for the
``get`` of :class:`~pcapkit.const.pcapng.option_type.OptionType`, which answers every
code. Each vendor generator emits the override from the check at the top of
its ``_missing_``, with the same message: the ``FLAG`` of most crawlers, or a bespoke
template's own range where its ``_missing_`` checks something else:
``0``-``999`` for :class:`~pcapkit.const.http.status_code.StatusCode` and
:class:`~pcapkit.const.ftp.return_code.ReturnCode`, and :class:`str` for
:class:`~pcapkit.const.ftp.command.Command`,
:class:`~pcapkit.const.ftp.command.FEATCode` and
:class:`~pcapkit.const.http.method.Method`.
:class:`~pcapkit.const.pcapng.option_type.OptionType` and
:class:`~pcapkit.const.reg.apptype.apptype.AppType` are :class:`str`-valued too, but their
``_missing_`` checks an :class:`int` range, so their overrides check ``0``-``0xFFFF``
and ``0``-``65535``.
:class:`~pcapkit.const.pcapng.tls_key_label.TLSKeyLabel` and
:class:`~pcapkit.const.ipv6.extension_header.ExtensionHeader` have no ``_missing_`` to
copy from, because their constructor refuses every value no member carries, so the
first checks its member type and the second the 8-bit Next Header field the type is
sent in. The :class:`~pcapkit.const.reg.apptype.apptype.AppType` transports inherit
:class:`~pcapkit.const.reg.apptype.apptype.AppType`'s own.

The check is the *range*, not everything ``_missing_`` decides. A value inside the range
that matches neither a member nor an unassigned range -- ``CauseCode(0)``, say -- still
fails to resolve through ``get``, and ``register`` may still mint it. Nor is a composite
that ``get`` builds on a flag registry a registration, ``SYN|FIN`` on
:class:`~pcapkit.const.tcp.flags.Flags` say, so ``register`` may still mint its value
(:issue:`4502`).

Easy to get wrong:

* **It guards, it does not convert.** It returns :obj:`None` deliberately, so an
  override cannot normalise a value on its way through and silently change what a
  lookup resolves to.
* **Raise from** :mod:`pcapkit.utilities.exceptions`.
  :exc:`~pcapkit.utilities.exceptions.EnumValueError` is the fitting one, and because
  it subclasses :exc:`ValueError` a rejection is caught by ``get``'s own ``except`` and
  falls back to ``default`` like any other unresolvable value. An override raising
  outside that hierarchy propagates past ``default`` instead.

  With **no usable** ``default``, the rejection reaches the caller **unwrapped**.
  ``get`` re-raises a :exc:`ValueError` that is already a
  :exc:`~pcapkit.utilities.exceptions.BaseError` exactly as the override raised it,
  and converts only |aenum|_'s and :mod:`enum`'s own "no member carries this
  value". That is the point: the override's **own message** reaches the caller in
  place of the base's, so it should say what it rejected and why.
* **A** ``str`` **key never reaches it.** That path never calls ``cls(key)``, so it
  resolves only against already-populated lookup tables, where every value present is
  legal by construction. ``register`` does call it, after its duplicate check.

.. note::

   Re-parenting every non-registry enumeration onto
   :class:`~pcapkit.corekit.enum.EnumLookup` was **phase 2** of
   :issue:`877`, and it is **complete**: the phase landed for every non-registry
   enumeration. **No enumeration remains outside the hierarchy** but the carve-out
   below, measured by a runtime walk over both the :mod:`enum` and |aenum|_ flavours.

   **The carve-out** is Mimic Mode's and extraction's engine names and verdicts
   (:issue:`4368`): :class:`~pcapkit.utilities.config.MimicEngine`,
   :class:`~pcapkit.utilities.conformance.Verdict`,
   :class:`~pcapkit.utilities.conformance.ReportVerdict`,
   :class:`~pcapkit.utilities.conformance.MimicVerdict` and
   :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` are plain
   :class:`enum.StrEnum`. All but the last live in :mod:`pcapkit.utilities`, which may
   not import :mod:`pcapkit.corekit` (:issue:`1735`), and none of them needs
   :meth:`~pcapkit.corekit.enum.EnumLookup.get` or a quiet miss. Only the last folds
   case, in a ``_missing_`` hook, and ``aenum.extend_enum`` adds it a member for a
   newly registered engine; the others are case-sensitive, as the audit below
   records.

   So are the names of the open registries (:issue:`4456`, :issue:`4464`), on the
   shared base :class:`~pcapkit.corekit.registry.RegistryName`:
   :class:`~pcapkit.dumpkit.common.DumpFormat`,
   :class:`~pcapkit.protocols.protocol.Layer`,
   :class:`~pcapkit.protocols.protocol.ProtocolName`,
   :class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName` and
   :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowName`. Each registration
   under a new name adds a member, and each folds case where its registry's lookup
   does: all but dump formats.

Failed-Lookup Exceptions
~~~~~~~~~~~~~~~~~~~~~~~~

Two rules govern which exception a failed lookup raises, pulling in opposite
directions on purpose. The owner ruled on :issue:`923` that the choice between
:exc:`ValueError` and :exc:`KeyError` follows whichever stdlib's :class:`~enum.Enum`
would raise in the same circumstance, and that whichever it is comes from
:mod:`pcapkit.utilities.exceptions` rather than from builtins.

So the **provenance** is in-library and the **shape** is stdlib's:

*  :meth:`~pcapkit.corekit.enum.EnumLookup.get` raises
   :exc:`~pcapkit.utilities.exceptions.EnumKeyError` for a **name** miss and
   :exc:`~pcapkit.utilities.exceptions.EnumValueError` for a **value** miss, both
   from :mod:`pcapkit.utilities.exceptions` rather than from builtins.
*  The split between the two is not taste. ``E['nosuch']`` raises :exc:`KeyError`
   and ``E(999)`` raises :exc:`ValueError` on a stdlib :class:`~enum.Enum`, so a
   miss by name is :exc:`KeyError`-derived here and a miss by value is
   :exc:`ValueError`-derived, matching it.
*  That is what keeps the ruling cheap to carry out:
   :exc:`~pcapkit.utilities.exceptions.EnumKeyError` derives :exc:`KeyError` and
   :exc:`~pcapkit.utilities.exceptions.EnumValueError` derives :exc:`ValueError`,
   so **only the provenance changed** -- every ``except KeyError`` and
   ``except ValueError`` around a lookup keeps catching, in this tree and in a
   caller's.

Which branch a key takes, and what each miss ends in:

.. mermaid::

   flowchart TD
       accTitle: get() Key Resolution
       accDescr {
           Flowchart: get(key, default) looks a str key up in _member_map_, and passes
           any other key to _validate_value(key), then cls(key). The name lookup gives
           the canonical member on a hit, or on a miss where the key or the default is a
           registered value, and raises EnumKeyError, which is quiet and derives
           KeyError, on a miss with no usable default. The value lookup gives the
           canonical member when it resolves, when _missing_ answers, or on a ValueError
           where the default is a registered value, and raises EnumValueError, which is
           quiet and derives ValueError, on a ValueError with no usable default.
       }

       GET["get(key, default)"] -->|"isinstance(key, str)"| NAME["_member_map_ lookup"]
       GET -->|"otherwise"| VALUE["_validate_value(key)<br/>then cls(key)"]
       NAME -->|"miss, no usable default"| KEYERR["EnumKeyError<br/>quiet, derives KeyError"]
       NAME -->|"hit,<br/>or miss, key is a registered value,<br/>or miss, default is a registered value"| OK["canonical member"]
       VALUE -->|"resolves, or _missing_ answers,<br/>or ValueError, default is a registered value"| OK
       VALUE -->|"ValueError, no usable default"| VALERR["EnumValueError<br/>quiet, derives ValueError"]
       KEYERR ~~~ VALUE

Do not "improve" on the shape by making both misses report identically: :issue:`923`
retired exactly that, where
:meth:`TransportProtocol.get <pcapkit.const.reg.apptype.apptype.TransportProtocol.get>`
and ``Criticality.get`` turned the base's :exc:`KeyError` into a :exc:`ValueError` and
``FastBindingAcknowledgmentStatus.get`` raised
:exc:`~pcapkit.utilities.exceptions.EnumValueError` for a name miss.

The exception class does not show, deliberately, whether a miss is **reported**.
**Every miss** ``get`` **reports is quiet** -- by name or by value, whether
``default`` answers it or it is raised -- while ``register`` refusing the same value
is loud. Quiet means what
:class:`~pcapkit.utilities.exceptions.BaseError`'s ``quiet=True`` means: nothing is
logged and no exception hook is installed. A raised miss is still an ordinary
exception that reaches the caller; left uncaught, it is printed by whichever hook is
installed: the interpreter's own in development mode, ``tbtrim``'s otherwise, unless a
loud error has installed :mod:`pcapkit`'s.

* **The name miss** is raised with ``quiet=True``. It is in-library control flow at
  several call sites, and at :meth:`Method.get <pcapkit.const.http.method.Method.get>` it
  is part of a *successful* call -- that override catches it and returns an unregistered
  member, which mints nothing (:ref:`mint-criterion`).
* **The value miss** is quiet with or without a usable ``default``. The owner ruled
  for that on :issue:`1845`, on the ground that ``get`` is mostly called from
  protocol parsing, where a value that does not resolve is input for the caller to
  handle rather than a fault to report. ``get`` runs ``_validate_value`` and
  ``cls(key)`` in a block declaring that it catches :exc:`ValueError` itself, so the
  loud :exc:`~pcapkit.utilities.exceptions.EnumValueError` a generated override
  raises is constructed quietly without the override passing ``quiet=True``, and
  the error ``get`` converts from |aenum|_'s own is raised quiet as well. An error
  of any other class is not a lookup miss, and stays loud.
* :meth:`~pcapkit.corekit.enum.EnumRegistry.register` **stays loud**, even when
  reached from inside such a block: refusing a mint the caller explicitly asked for
  is a fault to report, not a lookup that missed.

A loud miss would put a :data:`logging.CRITICAL` record on every lookup that misses
-- the :issue:`362` defect ``quiet`` exists for -- and, outside development mode,
install :mod:`pcapkit`'s exception hooks. So catching either miss as control flow, in
a ``get`` override or anywhere else, follows the convention and silences nothing.

``get`` Override Obligations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Rulings settled what an override owes
:meth:`~pcapkit.corekit.enum.EnumLookup.get`, and the last of them deleted
overrides outright. They are collected here because each was reached by the same
argument: the base's contract is house-wide, so an override that diverges from it is
a defect rather than a local judgement about its own callers. The first item below is
not a ruling but a language constraint, recorded with them because the rulings
all presuppose it. The ruled exceptions,
:meth:`Command.get <pcapkit.const.ftp.command.Command.get>` and
:meth:`Method.get <pcapkit.const.http.method.Method.get>`, are listed under the folding
rule in the next section.

**An override that delegates is a** ``@classmethod``, and this one is forced by
Python rather than decided. Zero-argument :class:`super` binds the enclosing
function's **first positional parameter** as its instance, whatever that parameter
is named -- so inside ``@staticmethod def get(key, default=NO_DEFAULT)`` it binds
``key``, the lookup key, and ``return super().get(key)`` fails on the key rather
than reaching the base. On Python 3.13 and newer::

   TypeError: super(type, obj): obj (instance of str) is not an instance or
   subtype of type (FastBindingAcknowledgmentStatus).

and on 3.10 through 3.12, where CPython words it differently and names neither the
instance nor the type::

   TypeError: super(type, obj): obj must be an instance or subtype of type

Both forms share ``instance or subtype of type``, which is the only part of the
message anything here relies on -- pinning either full sentence would fail on some
of the supported versions.

Corollaries worth stating, because the obvious summary of this is wrong in both
directions. ``RuntimeError: super(): no arguments`` is a *different* failure, raised
only when the enclosing function takes no parameters at all -- no real ``get``
override qualifies, since every one takes ``key``. And the ``TypeError`` is not
guaranteed either: pass a first argument that *is* an instance of the class and the
delegation **silently succeeds**, so a ``@staticmethod`` override cannot even be
relied on to fail loudly. Measured, every case, rather than reasoned about.
:meth:`~pcapkit.corekit.enum.EnumLookup.get` is itself a ``@classmethod``. The
precedent is :issue:`903`, which made
:meth:`FEATCode.get <pcapkit.const.ftp.command.FEATCode.get>` a ``@classmethod def
get(cls, key, default=NO_DEFAULT)`` ending in ``return super().get(key, default)``;
:issue:`908` followed it, which is what turned
:meth:`Method.get <pcapkit.const.http.method.Method.get>` into a classmethod.

Callers cannot see the switch -- ``Method.get('X')`` binds identically either way --
so there is no compatibility argument for keeping the ``@staticmethod``.
:class:`~pcapkit.const.ftp.command.Command`'s override made the same switch on
:issue:`1824`, once it delegated a non-``str`` key to the base instead of calling
``key.upper()`` on it.
:class:`~pcapkit.const.pcapng.option_type.OptionType`'s ``@staticmethod`` override
does survive and is correct: it never calls ``super()`` at all, so it does not
meet the condition.

**Raise the way the base raises, which means** ``quiet=True``.
:issue:`933` asked whether two
overrides raising :exc:`~pcapkit.utilities.exceptions.EnumKeyError` **without**
``quiet=True`` should adopt the base's. The owner first declined, then reversed
course: they should follow the house convention and not be loud.

Both answers are on the issue deliberately, and the reversal is the ruling. What it
settles is not the one keyword -- it is the tie-breaker. A loud
:class:`~pcapkit.utilities.exceptions.BaseError` logs a :data:`logging.CRITICAL`
record, the :issue:`362` hazard, and outside development mode installs
:mod:`pcapkit`'s exception hooks **process-wide**, so loudness is
paid for by the whole library rather than by the override's own callers. The argument
against changing them was that ``quiet=True`` exists on the base for a name miss
inside a *successful* call at :meth:`Method.get <pcapkit.const.http.method.Method.get>`
and these two had no such caller; uniformity beat it, because a per-class judgement about
present callers cannot price a process-wide effect.

**A signature the base advertises has to be honoured, not suppressed.** Re-parenting
onto :class:`~pcapkit.corekit.enum.EnumLookup` gave those same two classes an
inherited two-argument ``get(key, default)`` that their one-argument overrides then
refused::

   FastBindingAcknowledgmentStatus.get('bogus', 'Handover_Accepted')
   TypeError: get() takes 1 positional argument but 2 were given

A ``# type: ignore[override] # pylint: disable=arguments-differ`` pair hid the
mismatch from ``mypy`` and ``pylint``, and both docstrings disclosed it in prose
instead. Put to the owner on
:issue:`935` as one of three options
-- widen and delegate, refuse ``default`` explicitly with an in-library error, or
leave the disclosure as the settled answer -- the first was the ruling. So
**a suppression plus a docstring is not an answer to a contract the class advertises
and breaks.** The check that the suppression was load-bearing is the one to repeat
before believing any such pair: stripping these two yielded
``Signature of "get" incompatible with supertype "EnumLookup"  [override]`` at both
lines, with ``--warn-unused-ignores`` reporting neither as unused.

**And an override that only reimplements the base is deleted, not repaired.** Widening
those two signatures made them faithful copies of the base. Rather than merge them,
the owner asked, in review of that same widening, why the two overrides needed to
exist at all, if they could simply fall back to the base's.

They could. Nine cases per class -- name hit, name miss, value hit, value miss and
every ``default`` combination -- differed from ``EnumLookup.get.__func__(cls, ...)``
in **zero** of them, and neither class carried an alias (``__members__`` 6 and 4,
``list(cls)`` 6 and 4) for the *"Backport support for original codes"* in their
docstrings to refer to. Offered the choice between merging the widened copies and
deleting them in a follow-up, the owner ruled for deleting them outright. Both
``get`` methods and both suppressions went with it, and
:mod:`pcapkit.protocols.internet.mh.protocol` defines no ``get`` at all.

The one input where the copies **did** differ is why this matters beyond line count,
and it is the trap for whoever writes the next override: the base branches on
``isinstance(key, str)`` and treats everything else as a *value*, while those two
branched on ``isinstance(key, int)`` and fell through to the *name* path for anything
else. ``get(None)`` therefore raised a quiet
:exc:`~pcapkit.utilities.exceptions.EnumKeyError` on those two and a loud
:exc:`~pcapkit.utilities.exceptions.EnumValueError` on the other
locally-defined helpers, and no prose
anywhere said so. Re-implementing the dispatch is how an override acquires a
divergence nobody wrote down; delegating to it is how it does not.

Taken with the ``Criticality.get`` deletion below -- an override emptied by :issue:`923`
rather than by redundancy -- the rule generalises: **an override justifies itself by
what it adds to the base, and goes when the answer is nothing.**

RFC-Directed Case Sensitivity
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The rule, as the owner ruled it on
:issue:`877`: where the RFC states the
values are case-insensitive, the enumeration treats them that way too; otherwise it
treats them as case-sensitive.

And the reason a registry's spelling is never quietly normalised, from the same thread:
an enumeration honours and keeps the original writing the registrar used, and
case-insensitivity applies only to the selected registries where it makes logical sense
-- :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` being one -- or where the
RFC documentation itself recognises the values as case-insensitive, FTP and HTTP commands
being the candidates the owner named. Only FTP survived the audit below:
:rfc:`9110#section-9.1` makes the HTTP method token case-sensitive outright, so
:meth:`Method.get <pcapkit.const.http.method.Method.get>` does not fold. Its constructor
does, by the ruling below.

So :meth:`~pcapkit.corekit.enum.EnumLookup.get` is **case-sensitive**, and that is the
default every enumeration gets. Case-insensitivity is a per-class ``get`` override that
has to cite the RFC or IANA registry making the values case-insensitive; without one it
is a defect rather than a convenience. That also means no public member is ever renamed
to make a lookup work -- which is what keeps
:class:`~pcapkit.const.hip.parameter.Parameter`'s ``R1_Counter = 128`` and
``R1_COUNTER = 129``, two IANA-registered HIP parameters differing only in case, both
resolvable.

**A fold can rest on a ruling rather than an RFC.**
:class:`~pcapkit.const.http.method.Method`'s ``_missing_`` upper-cases the token and
matches it against member names, then values, so ``Method('get')`` is
:attr:`Method.GET <pcapkit.const.http.method.Method.GET>` -- while ``Method.get('get')``
is not (:issue:`896`) -- and ``Method('baseline_control')`` is ``BASELINE_CONTROL`` by
name, as is ``Method('baseline-control')`` by the value match the fix for :issue:`2284`
added. The owner kept this fold on :issue:`2552`: HTTP methods are case-insensitive here,
and member names follow Python's naming conventions, so the token's dash is an underscore
in the name. That departs from :rfc:`9110#section-9.1` on purpose, so the ruling is the
citation.

**Some crawlers re-case the names they generate**, each an exception recorded with its
basis:

* The :class:`~pcapkit.const.reg.apptype.apptype.AppType` crawler lower-cases the
  service name, so IANA's ``CAIlic`` (port 216) is the
  :class:`~pcapkit.const.reg.apptype.tcp.TCP` member ``cailic``, valued
  ``'cailic [216 - tcp]'``. :rfc:`6335#section-5.1` ignores case when comparing service
  names, so the lower-cased name denotes the same service; the owner kept the
  lower-casing rather than rename those members (:issue:`2551`).
* :class:`~pcapkit.const.tls.content_type.ContentType` lower-cases IANA's ``ACK`` (26) to
  ``ack``, the spelling :rfc:`9147#section-4.1` uses for that content type
  (:issue:`2565`).
* :class:`~pcapkit.const.tls.handshake_type.HandshakeType`'s crawler lower-cases each
  cell the same way, which changes only IANA's single-row ``Unassigned`` entries, to
  ``unassigned_7`` and ``unassigned_255``; the ranges ``_missing_`` names keep
  ``Unassigned`` (:issue:`2582`).
* :class:`~pcapkit.const.ipv4.tos_del.ToSDelay`,
  :class:`~pcapkit.const.ipv4.tos_thr.ToSThroughput`,
  :class:`~pcapkit.const.ipv4.tos_rel.ToSReliability` and
  :class:`~pcapkit.const.ipv6.seed_id.SeedID` upper-case their labels: ``Normal`` is
  ``NORMAL``, ``IPv6 Source Address`` is ``IPV6_SOURCE_ADDRESS``. Each label is typed into
  its crawler's own ``DATA`` rather than read from a registrar's CSV, so the casing
  changed is the project's own (:issue:`2565`).
  :class:`~pcapkit.const.ipv4.tos_pre.ToSPrecedence` keeps its ``DATA`` casing
  (``Network_Control``).

**A crawler keeps what** :meth:`~pcapkit.vendor.default.Vendor.safe_name` **would drop
where dropping it merges distinct members.** That default strips any parenthetical, which
would name every DHKEM of :class:`~pcapkit.const.tls.hpke_kem_id.HpkeKemId` ``DHKEM``,
told apart only by its code, so its crawler keeps the text: ``DHKEM(X25519, HKDF-SHA256)``
is ``DHKEM_X25519_HKDF_SHA256``. :class:`~pcapkit.const.tls.extension_type.ExtensionType`'s
crawler keeps ``(deprecated)`` as a suffix on the same ground, since
``connection_id_deprecated`` (53) would otherwise merge with ``connection_id`` (54).
Ruled in review of :pr:`2873` (:issue:`2851`).

And a folding override carries **only** the fold.
:meth:`TransportProtocol.get <pcapkit.const.reg.apptype.apptype.TransportProtocol.get>` is
the worked example: it lowers ``key``, forwards ``default`` verbatim and delegates to
``super().get()``, and that is all it does. :issue:`923`'s ruling retired the conversion
of the base's name-miss :exc:`KeyError` into a :exc:`ValueError` that it also carried;
the :issue:`808` refusal to extend the class at all is untouched by the retirement,
since only the exception class moved. ``Criticality.get`` went further and was
deleted: conversion was the *only* thing it added over the base, so once that went there
was nothing left for an override to hold, and the class inherits
:meth:`~pcapkit.corekit.enum.EnumLookup.get` unchanged. **An override left with nothing
to add is deleted, not kept as a pass-through** -- a ``get`` that only calls
``super().get()`` reads as though it were doing something, and the next reader has to diff
it against the base to find out that it is not.

:meth:`Command.get <pcapkit.const.ftp.command.Command.get>` does more than fold, and
:meth:`Method.get <pcapkit.const.http.method.Method.get>`, which does not fold, does the
same. The owner ruled each of these an exception to this rule and to the obligations
above, not a defect (:issue:`2553`):

1. **A name miss returns an unregistered member** where the base raises
   :exc:`~pcapkit.utilities.exceptions.EnumKeyError`: ``Command.get('xyzzy')`` is an
   ``XYZZY`` valued ``'xyzzy'`` that neither lookup table holds. This is :issue:`860`'s
   no-mint design.
2. ``default`` **is that member's value**, where the base's names a registered value to
   fall back to: ``Method.get('ZZZ', 'GET')`` is an unregistered ``ZZZ`` valued ``'GET'``,
   not :attr:`Method.GET <pcapkit.const.http.method.Method.GET>`. Settled on
   :issue:`2553`, on the basis :issue:`2552` gives above.
3. **A non-**\ :class:`str` **key goes to the base without** ``default``, so the base's
   refusal reaches the caller whatever ``default`` is: ``Command.get(5, 'USER')`` raises
   :exc:`~pcapkit.utilities.exceptions.EnumValueError` where the base returns
   ``Command.USER``. ``Command.get`` delegates such a key rather than upper-casing it
   (:issue:`1824`), and ``Method.get`` delegates every key.

So on these classes ``default`` is the value an unregistered member carries on a name
miss, and does nothing on any other path.

The Lenient Criterion, in Two Limbs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The ruling above leaves one question open, and
:issue:`903` settled it: does a
specification have to state a **comparison rule** for a registry to be treated
case-insensitively, or does it also count when the authorities merely **disagree
about spelling**? The owner ruled for the lenient reading, with
:class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` as the example given: upper
and lower casings are used throughout the RFCs and IANA's own data, and that mixed usage
is itself an indication of case-insensitivity.

So the test a new registry has to pass has **two limbs**, and satisfying either one
justifies case-insensitivity:

1. **A comparison rule in the governing document.** :rfc:`959#section-5` for FTP
   command codes, :rfc:`5797#section-2` for FTP FEAT codes, :rfc:`6335#section-5.1`
   for IANA service names.
2. **A documented spelling disagreement between the specification and the registry.**
   If the RFC writes a field one way throughout and the live IANA data writes it
   another, then neither authority is treating case as significant, and a lookup that
   does would reject a caller holding the spec's own spelling.

Limb 2 has to be **measured, not assumed** -- count the casings in the registry the
crawler actually reads, and say how many rows carried each. A guess about which way
IANA spells a column is not evidence.

Where neither limb holds, the lookup is case-sensitive and inherits
:meth:`~pcapkit.corekit.enum.EnumLookup.get` unchanged.

The Audit, Per Class
~~~~~~~~~~~~~~~~~~~~

:issue:`903`'s sweep, so that a
registry added later has something to check itself against. The owner set its scope:
audit every registry first, and decide case-sensitivity per registry from that.

The population it covers is every :class:`~pcapkit.corekit.enum.EnumRegistry`
subclass, every one of them under :mod:`pcapkit.const` and each either
:class:`int`-valued (the flag registries among them) or ``aenum.StrEnum``-valued,
plus every non-registry enumeration a runtime walk over both the :mod:`enum` and
|aenum|_ flavours finds, nested classes included -- such as
:class:`FrameType.Flags <pcapkit.protocols.application.httpv2.schema.FrameType.Flags>` in
:mod:`pcapkit.protocols.application.httpv2.schema` and its concrete per-frame subclasses.

**The** :class:`int`\ **-valued tier is case-sensitive throughout, and the criterion
is vacuous on it rather than merely unmet.** A registry whose values are numbers has
nothing for case to apply to; the only way a string reaches
:meth:`~pcapkit.corekit.enum.EnumLookup.get` on one is as a member *name*, and a name
is the Python identifier :meth:`pcapkit.vendor.default.Vendor.safe_name` derives from
the registry's own name column -- it preserves the registrar's casing exactly, though a
crawler may re-case the result as recorded above, and it is not itself a value any
specification states a comparison rule for. Measured across
every enumeration: **only** :class:`~pcapkit.const.hip.parameter.Parameter` would
collide if names were folded, on ``R1_Counter`` against ``R1_COUNTER`` -- and
**no** enumeration anywhere has two ``str`` *values* that
collide when folded. So folding names is not merely unjustified, it is unsafe in a
measured case; folding values is safe but unjustified except where the table below
says otherwise.

That leaves the classes with something to decide:

.. list-table::
   :header-rows: 1
   :widths: 22 20 40 18

   * - Class
     - Governing source
     - What it says
     - Verdict
   * - :class:`~pcapkit.const.ftp.command.Command`
     - :rfc:`959#section-5`
     - *"Upper and lower case alphabetic characters are to be treated
       identically."* Limb 1.
     - **case-insensitive** -- ``get``/``_missing_`` fold, correctly
   * - :class:`~pcapkit.const.ftp.command.FEATCode`
     - :rfc:`5797#section-2`, :rfc:`2389#section-3.2`
     - *"IANA maintains uniqueness of feature names (FEAT codes) based on
       case-insensitive comparison."* Limb 1. Limb 2 holds too: RFC 2389 recommends
       upper case on the wire while the registry spells 5 of its 15 codes lower case
       (measured: of 64 rows, 11 upper-case / 10 distinct, 52 lower-case / 5
       distinct, 1 blank, 0 mixed). Read §3.2 to the end before concluding it
       disagrees: it *opens* by calling the feature-label *"nominally case
       sensitive"*, then defers to *"the definitions of specific labels"*, which
       RFC 5797 §2 above is. Note also that the §2 sentence is wrapped across a
       line break in the RFC's text file, at ``case-`` / ``insensitive``, so a
       line-oriented grep for the phrase finds nothing.
     - **case-insensitive** -- ``get`` folds (:issue:`903`)
   * - :class:`~pcapkit.const.http.method.Method`
     - :rfc:`9110#section-9.1`
     - *"The method token is case-sensitive."* Explicitly the opposite of limb 1.
     - **case-sensitive** -- ``get`` does not fold (:issue:`896`); the constructor folds
       by ruling (:issue:`2552`)
   * - :class:`~pcapkit.const.pcapng.option_type.OptionType`
     - ``draft-tuexen-opsawg-pcapng``
     - Nothing states a rule; the draft never discusses option-name case.
     - **case-sensitive** -- already exact-matches, conforms
   * - :class:`~pcapkit.const.pcapng.tls_key_label.TLSKeyLabel`
     - :rfc:`9850#section-4.2`
     - Nothing states a rule. Limb 2 fails on measurement: all 10 rows of the RFC's
       table and all 10 of the live IANA CSV are upper case, so the authorities
       agree. (RFC 9850 notes the labels *"correspond to lowercase labels in the TLS
       key schedule"*, but those are a different document's secret names, not a
       second spelling of the log label.)
     - **case-sensitive** -- no override, conforms
   * - :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol`
     - :rfc:`6335#section-8.1.1`
     - Nothing states a rule for the ``Transport Protocol`` field -- only *"limited
       to one or more of TCP, UDP, SCTP, and DCCP"*. Limb 2 carries it: the RFC and
       its §10.2 templates write the field upper case, the live CSV is lower case in
       all 14,536 rows (``tcp`` 6608, ``udp`` 6357, blank 1467, ``sctp`` 93,
       ``dccp`` 11, zero upper-case).
     - **case-insensitive** -- ``get`` folds, and this is the owner's own example.
       Folding is the *only* thing that override adds (:issue:`923`)
   * - :class:`~pcapkit.const.reg.apptype.apptype.AppType`
     - --
     - Moot: its ``get`` takes a port number and refuses a non-:class:`int` outright,
       so there is no string to fold. It does inherit the row above through
       ``_dispatch``, which resolves a ``proto`` string via
       :meth:`TransportProtocol.get <pcapkit.const.reg.apptype.apptype.TransportProtocol.get>`.
     - **n/a** -- int-keyed
   * - :class:`~pcapkit.const.reg.apptype.tcp.TCP`,
       :class:`~pcapkit.const.reg.apptype.udp.UDP`,
       :class:`~pcapkit.const.reg.apptype.sctp.SCTP`,
       :class:`~pcapkit.const.reg.apptype.dccp.DCCP`
     - :rfc:`6335#section-5.1`
     - *"case is ignored for comparison purposes, so both "http" and "HTTP" denote
       the same service."* Limb 1, emphatically -- and these registries **derive their
       member names from the registry's service-name column**, falling back to the
       description where it is blank, and lower-case them as recorded above
       (``cailic`` for IANA's ``CAIlic``, :issue:`2551`); the *value* is a composite
       that embeds the name (``'cailic [216 - tcp]'``), not the bare name.
     - **unimplemented** -- no service-name lookup exists to fold; see below
   * - :class:`~pcapkit.const.ftp.command.CommandType`,
       :class:`~pcapkit.const.ftp.command.ConformanceRequirement`
     - :rfc:`959#section-4`, :rfc:`5797#section-2`
     - Limb 2 holds on measurement: the RFC and registry pages present the kind and
       conformance letters upper case (``A``/``P``/``S``, ``M``/``O``/``H``) while
       the CSV columns the crawler reads are lower case in every row (``s`` 26,
       ``a`` 18, ``p`` 16, ``s/p`` 3, blank 1; ``o`` 28, ``m`` 27, ``h`` 7,
       ``m [1]`` 2). Both tallies cover all 64 rows.
     - **open** -- see below
   * - The :mod:`~pcapkit.protocols.internet.mh.protocol` and
       :class:`~pcapkit.protocols.application.ap.protocol.AP` family helper enumerations
     - IANA Mobility Header registries, the AP family's specifications
     - :class:`~pcapkit.protocols.internet.mh.protocol.FastBindingAcknowledgmentStatus`,
       :class:`~pcapkit.protocols.internet.mh.protocol.IPv6AddressPrefixCode`,
       :class:`~pcapkit.protocols.internet.mh.protocol.LMAAddressCode`,
       :class:`~pcapkit.protocols.internet.mh.protocol.LocalizedRoutingStatus`,
       :class:`~pcapkit.protocols.application.ap.protocol.Criticality`,
       :class:`~pcapkit.protocols.application.nbap.protocol.DDMode`,
       :class:`~pcapkit.protocols.application.nbap.protocol.MessageDiscriminator`, and the
       ``PDUKind`` enumerations :class:`~pcapkit.protocols.application.ap.protocol.PDUKind`,
       :class:`~pcapkit.protocols.application.nbap.protocol.PDUKind` and
       :class:`~pcapkit.protocols.application.f1ap.protocol.PDUKind`. **All but** the
       ``PDUKind`` enumerations carry numeric codes, so the criterion is vacuous on them
       exactly as for the :class:`int` tier above; a ``PDUKind``'s are :class:`str` ASN.1
       identifiers from its specification, and ASN.1 identifiers are case-significant by
       construction, so it lands the same way for a different reason. **None** of them
       defines a ``get`` of its own. Some did when this audit was taken --
       :class:`~pcapkit.protocols.internet.mh.protocol.FastBindingAcknowledgmentStatus` and
       :class:`~pcapkit.protocols.internet.mh.protocol.IPv6AddressPrefixCode`, for signature
       reasons (no ``default``, and an :class:`int`/:class:`str` dispatch) rather than for
       case -- and both were deleted as redundant rather than widened, on the ruling
       recorded in the section above and given in review of the widening itself; each
       inherits ``get`` from :class:`~pcapkit.corekit.enum.EnumLookup` unchanged.
       :class:`~pcapkit.protocols.internet.mh.protocol.LMAAddressCode` and
       :class:`~pcapkit.protocols.internet.mh.protocol.LocalizedRoutingStatus` never carried a
       ``get`` at all, so they had no string lookup to fold.
       :class:`~pcapkit.protocols.application.ap.protocol.Criticality` had one when this audit
       was taken and inherits ``get`` unchanged: :issue:`877` re-parented it onto
       :class:`~pcapkit.corekit.enum.EnumLookup` and :issue:`923` retired the exception
       conversion that was the override's only remaining job.
     - **case-sensitive** -- conforms
   * - :class:`~pcapkit.foundation.engines.engine.ExtractorEngine`
     - --
     - Nothing to cite: pcapkit names the engines after the packages they wrap, and no
       authority assigns those names. ``engine`` was lower-cased before it was a member,
       as :attr:`Extractor.__engine__ <pcapkit.foundation.extraction.Extractor.__engine__>`
       is keyed below (:issue:`2879`), and every value is lower case.
     - **case-insensitive** -- ``_missing_`` and ``lookup`` fold, keeping ``engine``'s
       fold (:issue:`4368`)
   * - :class:`~pcapkit.protocols.misc.pcapng.protocol.WireGuardKeyLabel`
     - ``draft-tuexen-opsawg-pcapng``
     - The draft names the labels outright (*"The key type is one of
       LOCAL_STATIC_PRIVATE_KEY, ..."*) and, as for
       :class:`~pcapkit.const.pcapng.option_type.OptionType` above, never discusses their
       case. Both authorities write them upper case.
     - **case-sensitive** -- no override, conforms
   * - Every other non-registry enumeration
     - --
     - Each is one of pcapkit's own discriminators and bit labels, with no registrar behind
       them at all -- :class:`~pcapkit.foundation.reassembly.data.Completion`,
       :class:`ftp.Type <pcapkit.protocols.application.ftp.protocol.Type>`,
       :class:`httpv1.Type <pcapkit.protocols.application.httpv1.protocol.Type>`,
       :class:`~pcapkit.corekit.infoclass.FinalisedState`,
       :class:`~pcapkit.protocols.internet.esp.protocol.ESPStatus`,
       :class:`~pcapkit.protocols.misc.pcapng.protocol.PacketDirection`,
       :class:`~pcapkit.protocols.misc.pcapng.protocol.PacketReception`, and the httpv2
       :class:`~pcapkit.protocols.application.httpv2.schema.FrameType.Flags`, and Mimic
       Mode's :class:`~pcapkit.utilities.config.MimicEngine`,
       :class:`~pcapkit.utilities.conformance.Verdict`,
       :class:`~pcapkit.utilities.conformance.ReportVerdict` and
       :class:`~pcapkit.utilities.conformance.MimicVerdict`. So are
       :class:`~pcapkit.protocols.link.llc.protocol.ControlFormat` and
       :class:`~pcapkit.protocols.link.ieee802_11.protocol.HTControlVariant`
       (:issue:`4455`): IEEE Std 802.2 and :ieee:`802.11-2020` name the bit patterns
       they label, and no comparison rule applies to a name never sent on the wire.
     - **case-sensitive** -- nothing to cite, nothing to change

Rows the audit deliberately left open rather than acting on, because each is
wider than a case fix:

* **A service-name lookup on the** :class:`~pcapkit.const.reg.apptype.apptype.AppType`
  **transport registries.** This is the inverse of every other row:
  :rfc:`6335#section-5.1` *does* make service names case-insensitive, and
  :class:`~pcapkit.const.reg.apptype.tcp.TCP`, :class:`~pcapkit.const.reg.apptype.udp.UDP`,
  :class:`~pcapkit.const.reg.apptype.sctp.SCTP` and
  :class:`~pcapkit.const.reg.apptype.dccp.DCCP` take their member names from that column -- but
  :meth:`AppType.get <pcapkit.const.reg.apptype.apptype.AppType.get>` refuses a
  non-:class:`int` key, so no service-name lookup exists for the rule to apply to.
  Implementing one is new public API on a registry of thousands of members where one name
  maps to many ports, which is a ``get_all`` design question rather than a case fold.
* :class:`~pcapkit.const.ftp.command.CommandType` **and**
  :class:`~pcapkit.const.ftp.command.ConformanceRequirement`. By parity with
  :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` -- an :class:`int`-valued
  enumeration whose *names* are the specification's own tokens -- the measured spelling
  disagreement above would make these two case-insensitive. Nothing looks them up by
  string, though: the crawler translates the CSV's lower-case letters to the upper-case
  member names at generation time. Both classes inherit
  :class:`~pcapkit.corekit.enum.EnumLookup` (:issue:`930`), so a ``get`` exists on each, case-sensitive like the base's own. Whether
  to fold case to match :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol`'s
  own override is a design question for whoever writes the first string-keyed caller, not
  one this audit settles.

Some case folds live **outside** any registry's ``get``, and so escape this convention.
Each is recorded here with its basis, or the lack of one:

* :func:`~pcapkit.corekit.ipsec.resolve_transform` upper-cases its ``value`` before
  matching it against :class:`~pcapkit.const.esp.cipher.Cipher` and
  :class:`~pcapkit.const.esp.integrity.Integrity` member names, and
  :meth:`IntegritySuite.get <pcapkit.corekit.ipsec.IntegritySuite.get>`
  upper-cases a name before handing it on. :rfc:`7296` states no comparison rule for
  IKEv2 transform names -- checked, it does not discuss case at all -- so these are
  conveniences with no citation behind them.
* :func:`~pcapkit.foundation.registry.protocols.transport.register_apptype` lower-cases a
  :class:`str` transport before matching it against
  :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol`'s member names, so
  ``'TCP'`` names ``TransportProtocol.tcp``. Its basis is that class's row above,
  :rfc:`6335#section-8.1.1` by limb 2.
* :attr:`Extractor.__engine__ <pcapkit.foundation.extraction.Extractor.__engine__>`,
  :attr:`Extractor.__reassembly__ <pcapkit.foundation.extraction.Extractor.__reassembly__>`
  and :attr:`Extractor.__traceflow__ <pcapkit.foundation.extraction.Extractor.__traceflow__>`
  are keyed by lower-cased name: their registrars lower-case the name as every lookup of
  them does, so ``'IPv4'`` names the ``ipv4`` reassembler (:issue:`2879`). No authority
  assigns these names, so there is nothing to cite.
* :meth:`TCP.read <pcapkit.protocols.transport.tcp.protocol.TCP.read>` and
  :meth:`TCP.make <pcapkit.protocols.transport.tcp.protocol.TCP.make>` upper-case the TCP
  schema's flag keys, ``cwr`` to ``fin``, to look up
  :class:`~pcapkit.const.tcp.flags.Flags` members. Both spellings are pcapkit's own and
  the keys a fixed set, so no caller's text is folded and there is nothing to cite.
* :meth:`TLSKeyLog.post_process <pcapkit.protocols.misc.pcapng.schema.TLSKeyLog.post_process>`
  and
  :meth:`WireGuardKeyLog.post_process <pcapkit.protocols.misc.pcapng.schema.WireGuardKeyLog.post_process>`
  upper-case a key log line's label before matching
  :class:`~pcapkit.const.pcapng.tls_key_label.TLSKeyLabel` or
  :class:`~pcapkit.protocols.misc.pcapng.protocol.WireGuardKeyLabel`, so ``client_random`` parses
  as ``CLIENT_RANDOM``, and
  :func:`~pcapkit.protocols.misc.pcapng.schema._malformed_line_message` folds the same
  way to name a malformed line's label. No comparison rule backs them:
  :rfc:`9850#section-2` makes only the hexadecimal fields case-insensitive, and the rows
  above find none for either label set.
* :func:`~pcapkit.toolkit.scapy.ip_traceflow`, :func:`~pcapkit.toolkit.scapy.tcp_traceflow`,
  :func:`~pcapkit.toolkit.scapy.udp_traceflow` and :func:`~pcapkit.toolkit.scapy.sctp_traceflow`
  upper-case a Scapy packet's name to look
  up :class:`~pcapkit.const.reg.linktype.LinkType` by member name when the packet carries
  no link type, so ``'Ethernet'`` resolves to ``LinkType.ETHERNET``. A Scapy layer name
  has no registrar behind it, so there is nothing to cite.

None of them is a registry override, which is why the audit records them here rather
than changing them.

.. note::

   :meth:`~pcapkit.corekit.enum.EnumLookup.get` checks ``_value2member_map_`` when
   the name lookup misses, so an ``aenum.StrEnum`` registry still resolves a valid
   value that is not also a name:

   .. code-block:: pycon

      >>> FEATCode['base'].value
      '<base>'
      >>> '<base>' in FEATCode._member_map_
      False
      >>> FEATCode.get('<base>')
      <FEATCode [base]>

   The example above is :class:`~pcapkit.const.ftp.command.FEATCode`'s shape, and it
   resolves exactly as shown -- but that class overrides ``get`` too
   (:issue:`903`), so the output is only the base's because its override delegates an
   exact name-or-value hit straight through. Measure the base on a registry that does
   **not** override ``get`` at all. **These** do --
   :class:`~pcapkit.const.ftp.command.Command`,
   :class:`~pcapkit.const.ftp.command.FEATCode`,
   :class:`~pcapkit.const.http.method.Method`,
   :class:`~pcapkit.const.imap.command.Command`,
   :class:`~pcapkit.const.imap.response_code.ResponseCode`,
   :class:`~pcapkit.const.nntp.command.Command`,
   :class:`~pcapkit.const.pop3.command.Command`,
   :class:`~pcapkit.const.pop3.response_code.ResponseCode`,
   :class:`~pcapkit.const.smtp.command.Command`,
   :class:`~pcapkit.const.pcapng.option_type.OptionType`,
   :class:`~pcapkit.const.reg.apptype.apptype.TransportProtocol` and
   :class:`~pcapkit.const.reg.apptype.apptype.AppType` -- and probing one of those
   measures the override rather than the base. The unconditionally clean witness is
   ``tests/corekit/test_enum_lookup_base_unit.py``'s own ``_Str``, a purpose-built
   closed set carrying ``angled = '<angled>'`` precisely so that the value
   fall-through can be measured on a class that defines no ``get``.
   :meth:`Command.get <pcapkit.const.ftp.command.Command.get>` upper-cases its key
   before matching, which makes it look as though the base were case-insensitive --
   deliberately, since :rfc:`959#section-5` treats FTP command codes identically
   regardless of case. :meth:`Method.get <pcapkit.const.http.method.Method.get>` does not
   fold case, as ruled on :issue:`896`: :rfc:`9110#section-9.1` says the HTTP method token
   is case-sensitive, so ``Method.get('get')`` does not resolve to
   :attr:`Method.GET <pcapkit.const.http.method.Method.GET>`. It returns an unregistered
   ``GET`` valued ``'get'``, the name-miss exception recorded above, while
   ``Method('get')`` resolves through the constructor's fold.

What does survive is narrower and deliberate: a **declared-but-unassigned** ``str``
value resolves through ``cls(value)`` but not through ``get(value)``, because
:meth:`~pcapkit.corekit.enum.EnumRegistry._unregistered_member` returns it without
growing either lookup table. ``FEATCode.get('ZZ-NOT-REAL')`` raises
:exc:`~pcapkit.utilities.exceptions.EnumKeyError` -- which *is* a :exc:`KeyError`, so
an ``except KeyError`` around it is unaffected -- while
``FEATCode('ZZ-NOT-REAL')`` yields an unregistered member.
:meth:`Command.get <pcapkit.const.ftp.command.Command.get>` and
:meth:`Method.get <pcapkit.const.http.method.Method.get>` are the exceptions: by the
name-miss exception above, ``get`` returns an unregistered member there too. Closing
the gap elsewhere would mean calling ``cls(key)`` for a ``str`` value too, which
reopens the minting hazard above -- so the asymmetry is intended, and ``get``'s own
docstring carries the full reasoning.

.. seealso::

   :mod:`pcapkit.vendor` generates these modules. A change to the shape of a
   generated registry belongs in the crawler or in
   :mod:`pcapkit.vendor.default`'s template, never in the generated file alone --
   the next regeneration would discard it.

Registration Wrappers
~~~~~~~~~~~~~~~~~~~~~

The owner ruled on :issue:`2511` that every class-level registry map a protocol
dispatches through -- ``__proto__``, ``__option__``, ``__chunk__`` and the like -- has a
public wrapper in :mod:`pcapkit.foundation.registry`, carrying the validation the
established ones carry. A map's registration comes in two parts:

1. **A** ``register`` **or** ``register_<kind>`` **classmethod** on the class owning
   the map -- ``register`` for ``__proto__``, ``register_<kind>`` for ``__<kind>__``,
   and ``register_protocol`` for the by-name registry below, named for the class it
   registers (:issue:`2763`) -- which writes it and warns when it displaces an
   entry. An inherited one counts
   only when it is typed and validated for exactly that map's keys, which the owner
   chose over an override on every class (:issue:`2511`). So
   :class:`~pcapkit.protocols.transport.tcp.protocol.TCP` and
   :class:`~pcapkit.protocols.transport.udp.protocol.UDP` keep
   :meth:`Transport.register <pcapkit.protocols.transport.transport.Transport.register>`,
   typed for the port their maps are keyed by. A class whose map takes other keys
   overrides its parent's instead: :class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` for
   payload protocol identifiers rather than ports;
   :class:`~pcapkit.protocols.internet.ipx.protocol.IPX` for IPX packet types rather than the
   :class:`~pcapkit.const.reg.transtype.TransType`
   :meth:`Internet.register <pcapkit.protocols.internet.internet.Internet.register>`
   takes; and :class:`~pcapkit.protocols.link.loopback.protocol.Loopback`,
   :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL`,
   :class:`~pcapkit.protocols.link.frad.protocol.FRAD`,
   :class:`~pcapkit.protocols.link.netlink.protocol.Netlink` and
   :class:`~pcapkit.protocols.link.mpls.protocol.MPLS` for address families, ARPHRD types,
   NLPIDs, ``nlmsg_type`` values and bottom-of-stack labels rather than the
   :class:`~pcapkit.const.reg.ethertype.EtherType`
   :meth:`Link.register <pcapkit.protocols.link.link.Link.register>` takes.
2. **A** ``register_<name>`` **function** in the submodule of
   :mod:`pcapkit.foundation.registry.protocols` for the layer of the class owning
   the map, tagged ``# NOTE: <map path>`` on the line above its ``def``. It calls the
   classmethod and logs, and a bad argument writes nothing: ``_check_code`` checks
   the code against the map's enum, or, with ``kind=None``, as a bare :class:`int`
   where no enum keys the map, and a bare :class:`int` against the width of the
   field it is read from, which the class owning a ``__proto__`` map declares as
   ``__proto_bits__``, as the field's specification gives it and never wider
   (:issue:`3777`); a parser named by string has to exist as a
   ``_read_*`` method, and ``_check_meth`` refuses any other parser but a pair of
   two callables; and a ``__proto__`` entry has to be a
   :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass or a descriptor naming
   one. A wrapper writing a ``__proto__`` map also records the class's name with
   ``_register_name``, and one whose entries have a schema registry takes a
   keyword-only ``schema``.

**A call that raises writes nothing** (:issue:`3826`, :issue:`3854`, :issue:`3867`). A
wrapper writing a second registry or a name after its first writes them inside
``_restoring``, which puts back what ``_held_entries`` recorded the first holding should
a later write raise, a :exc:`~pcapkit.utilities.warnings.RegistryWarning` raised as an
error included. The last write takes no record: a ``register`` classmethod refuses or
warns before it writes, and ``_register_name`` puts back what it writes itself.
:file:`tests/foundation/registry/test_registrar_restore_3867_unit.py` fails on a
wrapper that keeps a write when a later one raises.

``code=`` **refuses what the map's wrapper refuses.** Bound for a registry no enum
names, :func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code`
checks a key with ``_check_code`` and ``kind=None``, as the wrapper does, so it
refuses a :class:`bool`, an enum member and a number such as ``2.0`` with the
wrapper's message (:issue:`3789`). Ruled in review of :pr:`3785` (:issue:`3777`).

**A wrapper takes the one entry its classmethod takes, under the classmethod's
parameter name** -- ``protocol`` for a ``__proto__`` map, ``meth`` for a parser map,
and ``engine``, ``dumper``, ``reassembly``, ``traceflow``, ``adapter`` or ``callback``
in :mod:`~pcapkit.foundation.registry.foundation` -- never a module name and a class
name to build a :class:`~pcapkit.corekit.module.ModuleDescriptor` from, which the
caller writes itself. Whatever follows the entry is keyword-only, as
:func:`~pcapkit.foundation.registry.protocols.transport.register_apptype`'s
``transport`` is. Settled on :issue:`2834` and specified on :issue:`2838`, with no
shim. A callback goes in through
:func:`~pcapkit.foundation.registry.foundation.register_reassembly_callback` or
:func:`~pcapkit.foundation.registry.foundation.register_traceflow_callback`, each
taking the name its class is registered by in the extractor, so one function reaches
every registered class. :file:`tests/foundation/registry/test_registry_wrapper_signatures_2838_unit.py`
fails on a wrapper whose parameters are not its classmethod's.

**A map keyed by a pair takes the key and the entry positionally and the pair's
qualifier keyword-only**, as
:meth:`MH.register_multicast <pcapkit.protocols.internet.mh.protocol.MH.register_multicast>`
takes ``option`` beside the format octet and
:meth:`SNAP.register_pid <pcapkit.protocols.link.snap.protocol.SNAP.register_pid>` takes
``oui`` beside the PID, and their wrappers mirror them (:issue:`3986`).

**The wrappers are split by layer**, one submodule of
:mod:`pcapkit.foundation.registry.protocols` per subpackage of
:mod:`pcapkit.protocols` -- :mod:`~pcapkit.foundation.registry.protocols.link`,
:mod:`~pcapkit.foundation.registry.protocols.internet`,
:mod:`~pcapkit.foundation.registry.protocols.transport`,
:mod:`~pcapkit.foundation.registry.protocols.application` and
:mod:`~pcapkit.foundation.registry.protocols.misc` -- which the owner chose over one
module per protocol, since a per-layer file is a size a reader can scan
(:issue:`2578`). A wrapper goes in the submodule matching the subpackage of the
class owning its map, so the PCAP and PCAP-NG frames' registrars are in
:mod:`~pcapkit.foundation.registry.protocols.misc`. What they share -- ``_check_code``,
``_check_meth``, ``_register_name``, ``_restoring``, ``_held_entries``,
:func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol` and
:func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code` -- is
in :mod:`~pcapkit.foundation.registry.protocols.protocol`, named after
:mod:`pcapkit.protocols.protocol`. The package exports every public function its
submodules define, so ``pcapkit.foundation.registry.protocols.register_tcp`` and
``pcapkit.foundation.registry.register_tcp`` both resolve, and each wrapper is named
in its submodule's ``__all__``, the package's and :mod:`pcapkit.foundation.registry`'s.
:file:`tests/foundation/registry/test_registry_protocols_layout_2578_unit.py` fails on
a wrapper in the wrong submodule or missing from one of those lists.

**A** ``__proto__`` **wrapper is named after its keys.** One taking only an enum's
members takes the enum's name, as
:func:`~pcapkit.foundation.registry.protocols.link.register_ethertype` does; one
taking bare :class:`int` keys, with or without an enum beside them, takes the owning
protocol's name, as
:func:`~pcapkit.foundation.registry.protocols.transport.register_tcp` and
:func:`~pcapkit.foundation.registry.protocols.link.register_loopback` do. These
depart from it:

* :func:`~pcapkit.foundation.registry.protocols.misc.register_pcap` and
  :func:`~pcapkit.foundation.registry.protocols.misc.register_pcapng` take only
  :class:`~pcapkit.const.reg.linktype.LinkType` members, but
  :func:`~pcapkit.foundation.registry.protocols.misc.register_linktype` holds that
  name for writing both their maps at once, so each takes its capture format's name.
* :func:`~pcapkit.foundation.registry.protocols.link.register_radiotap` takes only
  :class:`~pcapkit.const.reg.linktype.LinkType` members too, keyed by the link type
  of the frame behind a radiotap header, and takes its owning protocol's name for the
  same reason.
* :func:`~pcapkit.foundation.registry.protocols.transport.register_apptype` takes
  bare :class:`int` keys, but writes :class:`~pcapkit.protocols.transport.tcp.protocol.TCP`'s
  map, :class:`~pcapkit.protocols.transport.udp.protocol.UDP`'s or both, by transport, so no
  one owner's name fits and it takes
  :class:`~pcapkit.const.reg.apptype.apptype.AppType`'s.

:func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol` and
:func:`~pcapkit.foundation.registry.protocols.protocol.register_protocol_code` are
outside the rule: the first writes the by-name registry, keyed by class name, and the
second whichever maps its ``code`` names.

**The by-name registry is a class-level map as well**, ruled on :issue:`2763`.
:attr:`ProtocolBase.__registry__ <pcapkit.protocols.protocol.ProtocolBase.__registry__>`
maps each upper-cased class name to its class, and lists every built-in protocol as a
:class:`~pcapkit.corekit.module.ModuleDescriptor`, as a ``__proto__`` map names its
targets, so it is whole before any protocol module is imported and
:meth:`ProtocolBase.get_protocol <pcapkit.protocols.protocol.ProtocolBase.get_protocol>`
imports a class only when it resolves its entry, while
:attr:`ProtocolMeta.registry <pcapkit.protocols.protocol.ProtocolMeta.registry>` is a
read-only view of the entries as stored, read as ``AnyProtocol.registry`` and importing
nothing. The map and both readers stay on the internal base, and only the hook that
fills it is on the public one: a concrete subclass of
:class:`~pcapkit.protocols.protocol.Protocol` names itself from
:meth:`Protocol.__init_subclass__ <pcapkit.protocols.protocol.Protocol.__init_subclass__>`,
as the library's other public bases register theirs, and an abstract one, or a class
deriving :class:`~pcapkit.protocols.protocol.ProtocolBase` alone, does not. A name
already held keeps its entry, and the clash is
reported as a :exc:`~pcapkit.utilities.warnings.RegistryWarning`; only
:meth:`ProtocolBase.register_protocol <pcapkit.protocols.protocol.ProtocolBase.register_protocol>`,
which the wrapper calls, replaces it. A built-in meeting its own descriptor there is no
clash. :file:`tests/protocols/test_protocol_registry_2763_unit.py` fails on a shipped
protocol class with no entry, or on an entry naming another module or class.

:func:`~pcapkit.foundation.registry.protocols.transport.register_sctp_chunk` is the
shape for a parser map:

.. code-block:: python

   # NOTE: pcapkit.protocols.transport.sctp.protocol.SCTP.__chunk__
   def register_sctp_chunk(code, meth, *, schema=None):
       _check_code(code, SCTP_Chunk, SCTP)
       _check_meth(meth, SCTP)
       if isinstance(meth, str) and not hasattr(SCTP, f'_read_chunk_{meth}'):
           raise RegistryError('method must be a valid SCTP chunk parser function')

       with _restoring() as held:
           held.extend(_held_entries(SCTP, code, '__chunk__'))
           SCTP.register_chunk(code, meth)
           if schema is not None:
               Schema_SCTP_Chunk.register(code, schema)
       logger.debug('registered SCTP chunk parser: %s', code.name)

:file:`tests/foundation/registry/test_registry_wrapper_coverage_2511_unit.py` walks
every protocol class for such a map, and fails on one that no wrapper's tag names
unless its ``EXCUSED`` table gives the reason. It fails as well on a map whose owner
defines no ``register*`` classmethod of its own, unless its ``INHERITED`` table names
the one typed for that map's keys, and its ``NAMED`` table holds the classmethod named
otherwise than for its map.

**A protocol's table from a code to the layout read under it is such a map as well, and
each layout is a concrete schema.** Ruled in review of :pr:`2657` (:issue:`2576`): the
table is a class-level map on the protocol, with its ``register_<kind>`` classmethod and
its wrapper, and never a dictionary at module level; each layout is a
:class:`~pcapkit.protocols.schema.Schema` subclass with typed fields, defined with
the protocol's other schemas, and never built inside the map. Radiotap's field types are
the example:
:attr:`Radiotap.__field__ <pcapkit.protocols.link.radiotap.protocol.Radiotap.__field__>` is
written by :meth:`Radiotap.register_field <pcapkit.protocols.link.radiotap.protocol.Radiotap.register_field>`
and :func:`~pcapkit.foundation.registry.protocols.link.register_radiotap_field`, in the
shape of :func:`~pcapkit.foundation.registry.protocols.transport.register_sctp_chunk`
above, and each type's layout is a
:class:`~pcapkit.protocols.link.radiotap.schema.RadiotapField` subclass, whose fields
are the type's subfields and whose ``__align__`` is its alignment.

.. _registry-protocol-make-fields:

Enumeration Fields of ``make()``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**A** ``make()`` **field that holds an enumeration takes the member or an**
:class:`int` **code, resolved with the enumeration's**
:meth:`~pcapkit.corekit.enum.EnumLookup.get`. Ruled in review of :pr:`2593`
(:issue:`2489`), for every ``make()`` and every ``_make_*`` maker. Nothing inside
``make()`` turns a :obj:`str` into a member: a name is refused, and a caller holding
one resolves it first with :meth:`Protocol.resolve_index
<pcapkit.protocols.protocol.Protocol.resolve_index>`, which takes the name, a
default, the namespace and whether a :obj:`dict` namespace maps names to codes. No
such field takes an ``X_default``, ``X_namespace`` or ``X_reversed`` keyword beside
it, and none is kept as a shim, ruled on :issue:`2594`.

* **Resolve through** :meth:`~pcapkit.protocols.protocol.Protocol._make_index`, giving
  the enumeration and the field's width in bits. It checks the code as
  ``_make_uint()`` checks an integer -- a :obj:`bool` passes only for a one-bit
  field, and a negative or too wide code is refused -- and each refusal is
  :exc:`~pcapkit.utilities.exceptions.ProtocolError`, never a masked or wrapped
  code, by :issue:`2617`'s ruling. The field's width decides what is refused, not
  the enumeration's range, so every code the field carries builds and parses
  back. It returns what ``get`` resolves, which is a minted ``Unassigned`` member
  for most registries' unassigned codes. Where ``get`` raises :exc:`ValueError` for
  a code the field carries, it returns the code itself as an :class:`int`.
* **An option, a sub-option or a chunk given as a** ``(code, arguments)`` **pair
  resolves its code the same way**, before anything reads it, so that a
  :obj:`bool` is refused rather than read as a padding code.
* **The enumeration is named at the call**, never read from the caller's frame or
  from its arguments' defaults: that inference is what :issue:`2356` and
  :issue:`2394` broke.

:file:`tests/project/test_make_keyword_groups_2594_unit.py` fails on a maker taking
an ``X_default``, ``X_namespace`` or ``X_reversed`` parameter, on a ``_make_index``
call without the field's width, and on the resolver reaching a frame.

.. _registry-protocol-index:

The Registry Index
~~~~~~~~~~~~~~~~~~

**A protocol's** :meth:`~pcapkit.protocols.protocol.Protocol.index_member` **returns its**
:class:`~pcapkit.const.reg.linktype.LinkType`, :class:`~pcapkit.const.reg.ethertype.EtherType`,
:class:`~pcapkit.const.reg.transtype.TransType` **or**
:class:`~pcapkit.const.reg.apptype.apptype.AppType` **member wherever one names it**, ahead of
any other registry's code, such as an :class:`~pcapkit.const.linux.arphrd.ARPHRD` type or an
NLPID. Ruled on :issue:`2627`. So :class:`~pcapkit.protocols.link.radiotap.protocol.Radiotap` returns
``LinkType.IEEE802_11_RADIOTAP`` rather than ``ARPHRD.IEEE80211_RADIOTAP``.

**Its** :meth:`~pcapkit.protocols.protocol.Protocol.__index__` **is that member as a plain**
:class:`int`, ruled on :issue:`3588`: Python deprecates an ``__index__`` returning a subclass
of :class:`int`, which an enumeration member is. :class:`~pcapkit.protocols.protocol.ProtocolBase`
defines ``__index__`` once, as ``int(cls.index_member())``. A subclass implements the
abstract ``index_member()`` rather than overriding ``__index__``, as one overriding only
``__index__`` raises :exc:`TypeError` when instantiated.

* **An AppType member's index is its port.** An
  :class:`~pcapkit.const.reg.apptype.apptype.AppType` member is a :class:`str`, whose
  :func:`int` is its port: the :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP` family base,
  which :class:`~pcapkit.protocols.link.l2tpv2.protocol.L2TPv2` inherits it from, returns
  ``UDP.l2tp``, so its index is 1701.
  :class:`~pcapkit.protocols.application.tls.protocol.TLS`, which
  :class:`~pcapkit.protocols.application.sslv3.protocol.SSLv3` inherits, and
  :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` return the members of the ports TCP
  and UDP dispatch them at, 443 and 5684, although IANA registers those ports as ``https`` and
  ``coaps``, the protocols carried over them. Ruled on :issue:`2627`.
* **Netlink keeps** ``ARPHRD.NETLINK``: ``LINKTYPE_NETLINK`` (253) names the SLL-framed
  form, not the ``nlmsghdr`` :class:`~pcapkit.protocols.link.netlink.protocol.Netlink` reads. Ruled
  on :issue:`2627`.
* **The index keys no registration.** Every built-in ``__proto__`` entry spells out its key,
  so a class keeps its place in a secondary registry whatever its index:
  :class:`~pcapkit.protocols.link.frad.protocol.FRAD` stays under ``ARPHRD.FRAD`` in
  :attr:`LinuxSLL.__proto__ <pcapkit.protocols.link.linux_sll.protocol.LinuxSLL.__proto__>`.
* **A class dispatched under several values returns one of them.**
  :class:`~pcapkit.protocols.internet.ipv4.protocol.IPv4` and
  :class:`~pcapkit.protocols.internet.ipv6.protocol.IPv6`, dispatched under LinkType 228 and 229,
  EtherType 0x0800 and 0x86DD, and TransType 4 and 41, and
  :class:`~pcapkit.protocols.internet.ipx.protocol.IPX`, under EtherType 0x8137 and TransType 111,
  keep the TransType value they shipped with, so no shipped value changes.
  :class:`~pcapkit.protocols.link.loopback.protocol.Loopback`, at LinkType 0 and 108, returns
  ``LinkType.NULL``, 0, and :class:`~pcapkit.protocols.application.http.protocol.HTTP`, at TCP and
  UDP ports 80 and 8080, returns ``TCP.http``, 80.
* **A member is a reachability claim** wherever its enum declares ``__proto_dest__``.
  :file:`tests/protocols/test_dispatch_reachability_unit.py` requires the class in the
  registry that enum keys, or an entry in its ``UNBOUND`` table giving the reason nothing
  dispatches it there, which the binding deletes. An AppType member makes no such claim,
  since AppType declares no ``__proto_dest__``.
* **No value, no index.** :class:`~pcapkit.protocols.link.link.Link`,
  :class:`~pcapkit.protocols.internet.internet.Internet` and
  :class:`~pcapkit.protocols.transport.transport.Transport`, and the
  :class:`~pcapkit.protocols.internet.ip.protocol.IP`, :class:`~pcapkit.protocols.internet.ipsec.protocol.IPsec`
  and :class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` family bases, leave the abstract method
  unimplemented, so ``index_member()`` returns :obj:`None` and ``__index__`` raises
  :exc:`TypeError`. The ``index_member()`` of these raises, and so does their ``__index__``:

  - :class:`~pcapkit.protocols.link.vlan.protocol.VLAN` and
    :class:`~pcapkit.protocols.link.linux_sll.protocol.LinuxSLL`, abstract family bases nothing
    dispatches to, whose members each carry a value of their own;
  - :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`, which parses whichever
    :rfc:`6564`-format header a direct call names, so its value differs per instance, and
    ``index_member()`` is a class method;
  - :class:`~pcapkit.protocols.application.application.Application`, and the classes that
    define no ``index_member()`` and inherit its raise: the
    :class:`~pcapkit.protocols.application.ap.protocol.AP`,
    :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool`,
    :class:`~pcapkit.protocols.application.ssl.protocol.SSL` and
    :class:`~pcapkit.protocols.application.tali.protocol.TALI` family bases,
    :class:`~pcapkit.protocols.application.nbap.protocol.NBAP`,
    :class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`,
    :class:`~pcapkit.protocols.application.ddp.protocol.DDP`,
    :class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2`,
    :class:`~pcapkit.protocols.application.taliv1.protocol.TALIv1` and
    :class:`~pcapkit.protocols.application.taliv2.protocol.TALIv2`. Nothing dispatches to SSLv2: an SSLv2 record on
    TCP port 443 parses as a TLS layer adopting SSLv2's data;
  - :class:`~pcapkit.protocols.misc.raw.protocol.Raw` and
    :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload`, the undissected octets and the
    empty payload, and :class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`, the
    checksum pseudo-header, which no registry value names. TransType 59, under which
    :attr:`Internet.__proto__ <pcapkit.protocols.internet.internet.Internet.__proto__>`
    dispatches Raw, is IPv6-NoNxt, no next header;
  - the PCAP :class:`~pcapkit.protocols.misc.pcap.header.protocol.Header` and
    :class:`~pcapkit.protocols.misc.pcap.frame.protocol.Frame`, and
    :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG`, the capture file's own records.
    Frame and PCAPNG are the classes that override ``__index__``: a PCAP frame or PCAP-NG
    packet block instance returns its frame or block number, an ordinal outside the rule,
    which the class-level ``index_member()`` cannot see.

  A member sharing its family base's value inherits the base's ``index_member()`` rather than
  overriding it.

:file:`tests/protocols/test_protocol_index_registry_2627_unit.py` holds every protocol
class to the rule, with each member derived from the registry and the number it assigns,
and each ``__index__`` to an exact :class:`int` that :func:`operator.index` reads without a
:exc:`DeprecationWarning`.

