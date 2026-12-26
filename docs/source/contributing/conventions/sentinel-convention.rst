.. _sentinel-convention:

Naming a Sentinel
-----------------

A *sentinel* here is a module-level singleton whose only job is to be recognised by
identity -- ``value is SENTINEL`` -- so that it can never be confused with a value a
caller might legitimately pass. The house rule, from the maintainer, covers the type:
the sentinel object's type class is named ``<SENTINEL>Type``, the instance's name in
CamelCase with ``Type`` appended.

That rule says nothing about the **object**'s own name, which let the casings diverge
with no rule naming any of them wrong. :issue:`937` closed that gap: the owner ruled
for SCREAMING_SNAKE and accepted the breaking change outright, with no backport. So the
type name derives from the object's mechanically -- title-case each
underscore-separated word and append ``Type``, with no per-sentinel exception:

.. list-table::
   :header-rows: 1
   :widths: 30 30 40

   * - Instance
     - Type
     - Defined in
   * - ``NULL``
     - :class:`~pcapkit.corekit.sentinels.NullType`
     - :mod:`pcapkit.corekit.sentinels`
   * - ``NO_VALUE``
     - :class:`~pcapkit.corekit.sentinels.NoValueType`
     - :mod:`pcapkit.corekit.sentinels`
   * - ``NO_DEFAULT``
     - :class:`~pcapkit.corekit.sentinels.NoDefaultType`
     - :mod:`pcapkit.corekit.sentinels`
   * - ``ABSENT``
     - :class:`~pcapkit.corekit.sentinels.AbsentType`
     - :mod:`pcapkit.corekit.sentinels`
   * - ``MISSING``
     - :class:`~pcapkit.corekit.sentinels.MissingType`
     - :mod:`pcapkit.corekit.sentinels`

:issue:`911`'s housing ruling -- one module for all of them -- is why the table names a
single defining module, and it is the only import path. The modules that *use* a
sentinel import it from there but do not re-export it: :issue:`1744` dropped the
per-module re-exports, under the ruling that a moved name keeps no re-export at its old
path, ruled in review of :pr:`1715` (:issue:`1711`). Import the object, and the type for
an annotation, from :mod:`pcapkit.corekit.sentinels`.

Where a sentinel name already exists and already follows SCREAMING_SNAKE, keep it;
renaming a published sentinel again costs every caller for no further gain.

``ABSENT`` carries no leading underscore even though it is private -- it is read in
:func:`~pcapkit.protocols.protocol._declared_keywords` and discarded there, never leaving
:mod:`pcapkit.protocols.protocol`. The owner ruled on :issue:`937` that dropping the
underscore is fine so long as the documentation states that the type and the object are
private and not for public use, which is what this page and
:class:`~pcapkit.corekit.sentinels.AbsentType`'s own docstring do in its place. So
**privacy here is documentation-only**, and nothing in the name marks it out: when
adding a sentinel, add it to the table above whether or not it is public.

What reaches users is the **object only**. The owner ruled on :issue:`911`
that the objects alone -- ``NULL`` and its siblings -- are exported to users, so a
public sentinel names its instance in :mod:`pcapkit.corekit.sentinels`'s ``__all__`` and
leaves the type out of it. The type stays importable by its dotted path there, for an
annotation; it is only ``import *`` that does not offer it. The
``__all__`` there does name :class:`~pcapkit.corekit.sentinels.Sentinel`, the abstract
base every sentinel type shares, since that is no sentinel's own type. The private
sentinels, ``ABSENT`` and ``MISSING``, are in neither, which is what private means
here. :class:`~pcapkit.corekit.sentinels.AbsentType`,
:data:`~pcapkit.corekit.sentinels.ABSENT` and their ``MISSING`` counterparts are
documented on :doc:`the sentinels API page </pcapkit/corekit/sentinels>` as private
rather than left off it, since nothing in the name says so.

.. note::

   Every sentinel type subclasses :class:`~pcapkit.corekit.sentinels.Sentinel`, the public
   abstract base that carries the singleton protocol, the repr and the immutability, and
   whose metaclass is :class:`~pcapkit.corekit.sentinels.SentinelMeta`. So a new sentinel
   is short: subclass it, set ``__slots__ = ()`` and ``_name`` to the object's name, and
   add ``__bool__`` if the sentinel stands for an absent value.
   :class:`~pcapkit.corekit.sentinels.NoValueType` is the smallest example. Everything
   goes in the ``class`` body, since the type refuses any attribute set on it afterwards.

Why a Class and Not ``object()``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A bare ``object()`` is just as safe under ``is``, so safety is not the reason. The
reason is legibility: a dedicated class can define ``__repr__``, and that repr is what
appears in a signature, in :func:`help` output and in a traceback. Compare what
:func:`inspect.signature` renders for a method whose default is the sentinel:

.. code-block:: text

   # bare object(): an address, different every process
   default: 'Any' = <object object at 0x7fc393324cf0>

   # dedicated type with __repr__
   default: 'Any' = NO_DEFAULT

.. warning::

   Do **not** justify a dedicated class by claiming a subclass "could still compare
   equal via a custom ``__eq__``". A class that defines only ``__repr__`` inherits
   identity ``__eq__`` and is exactly as safe as ``object()``.

**Ported code is exempt.** A verbatim upstream port keeps its upstream's sentinels
as written: the value of a vendored copy is that it can still be diffed against
upstream, and a house-style rewrite destroys that in exchange for a sentinel nobody
outside the port ever sees. The rule above is for sentinels this package writes
itself. The ruling was made for ``_NOT_FOUND = object()`` in the backport of
:func:`functools.cached_property` that served interpreters below 3.8. Since the floor
reached 3.8, :class:`~pcapkit.utilities.compat.cached_property` has been a re-export
of :func:`functools.cached_property` itself (:issue:`2051`).

Per-Sentinel Dunder Methods
~~~~~~~~~~~~~~~~~~~~~~~~~~~

Most of the protocol is shared and lives on :class:`~pcapkit.corekit.sentinels.Sentinel`.
Where the sentinels differ, the differences are **needs, not inconsistencies**:

``__new__`` returning a cached instance
   Every sentinel has it, from the base, and returns the instance the metaclass made as
   the ``class`` statement ran. It guards against a caller constructing a second,
   non-identical sentinel that then fails every ``is`` check, and it hands back the
   cached instance rather than raising, as ``type(None)()`` does, so that mistake
   corrects itself.
   :class:`~pcapkit.corekit.sentinels.NullType` documents the limit honestly: a module
   **reload** re-executes the class statement, so the guard does not survive one, and
   code holding the pre-reload instance will fail ``is``. The module that matters there
   is :mod:`pcapkit.corekit.sentinels`, where the class statement lives; reloading one
   of the modules that imports a sentinel from there has no effect on it.

``__bool__`` returning :obj:`False`
   ``NULL``, ``NO_VALUE``, ``ABSENT`` and ``MISSING`` have it, because each stands for
   an *absent value* and reads naturally in a boolean test. ``NO_DEFAULT``
   deliberately does **not**: it is a marker meaning *no default was supplied*, it is
   only ever tested with ``is``, and making it falsy would invite
   ``if not default:`` -- which would then treat a caller's genuine falsy default
   (``0``, ``''``, :obj:`None`, :obj:`False`) the same as the sentinel, the very
   confusion the sentinel exists to prevent.

``__copy__`` / ``__deepcopy__`` / ``__reduce__``
   Every sentinel has them, from the base. The owner ruled on :issue:`1842` that every
   sentinel is a true singleton, rather than gaining these only once a deep copy is
   found to reach it. ``__copy__`` and ``__deepcopy__`` return the object itself, and
   ``__reduce__`` returns its module-level name, so :mod:`pickle` stores a reference to
   that name and every protocol loads the same object back. A guarded ``__new__``
   alone would not do, since pickle protocols 0 and 1 rebuild through
   ``copyreg._reconstructor``, which calls :meth:`object.__new__` directly. That
   path also limits pickles written before :issue:`1842`: one of ``NO_VALUE``,
   ``NO_DEFAULT`` or ``ABSENT`` at protocol 0 or 1 still loads, but as a second
   instance, because nothing on the class can intercept it.

``__repr__``
   Every sentinel has it, from the base. It is the object's own name -- ``NULL``,
   ``NO_VALUE``, ``NO_DEFAULT``, ``ABSENT``, ``MISSING`` -- as ``repr(None)`` is
   ``'None'``, and :class:`str` gives the same. That is what a signature, :func:`help`
   and a traceback show.

``__setattr__`` / ``__delattr__``
   Every sentinel has them, from the base, and they raise :exc:`AttributeError` for any
   name, as ``None.x = 1`` does. ``__slots__`` is empty, so there is no ``__dict__`` to
   reach round them either. The metaclass does the same for the type, raising
   :exc:`TypeError` as ``type(None).x = 1`` does, so neither ``_name`` nor the cached
   instance can be swapped out. It lets through only ``_abc_negative_cache`` and
   ``_abc_negative_cache_version``, which ``_py_abc``, the fallback ``abc`` uses
   without the C ``_abc`` module, rebinds during an :func:`isinstance` check
   (:issue:`1960`). It also refuses to let a concrete sentinel type be
   subclassed, by a ``class`` statement or by ``register``, as ``type(None)`` cannot be;
   :class:`~pcapkit.corekit.sentinels.Sentinel` itself stays subclassable, being abstract.
   The owner asked for this in review of the change for :issue:`1842`: a sentinel's repr
   and its other behaviour follow Python's own singletons, :obj:`None`, :obj:`Ellipsis`
   and :obj:`NotImplemented`.

.. _sentinel-matching:

Matching a Sentinel
~~~~~~~~~~~~~~~~~~~

**A match against a sentinel is** ``x is SENTINEL`` **or** ``x is not SENTINEL``, as
the owner ruled on :issue:`3663`. The other spellings each accept an object that is
not the sentinel:

*  ``==``, ``!=`` and ``in``. No sentinel defines ``__eq__``, so they add nothing to
   identity but a call to the other operand's ``__eq__``, and one that answers yes
   to anything, as :data:`unittest.mock.ANY`'s does, matches.
*  :func:`isinstance`, :func:`issubclass` or ``type(x) is`` against a concrete sentinel
   type. Each accepts a second instance, such as an old protocol 0 or 1 pickle loads
   through ``copyreg._reconstructor``, past the guarded ``__new__``. The first two
   also accept a class registered by calling :meth:`abc.ABCMeta.register` directly,
   past the type's own refusal, and its instances.

mypy does not narrow a union on ``is`` against a sentinel, as it does on
:func:`isinstance`. Where the code after a guard needs the narrower type, a
:func:`~typing.cast` follows the guard, as in :attr:`ModuleDescriptor.klass
<pcapkit.corekit.module.ModuleDescriptor.klass>`:

.. code-block:: python

   if file is NO_VALUE:
       ...
       return
   file = cast('IO[bytes] | bytes', file)

Two forms stay allowed:

*  **Truthiness**, for the falsy sentinels, as ``__bool__`` above sets out.
*  :func:`isinstance` **against** :class:`~pcapkit.corekit.sentinels.Sentinel`, the
   abstract base, to ask whether a value is any sentinel at all; and against a
   concrete type in the tests of the sentinel types themselves.

:file:`tests/project/test_sentinel_identity_3663_unit.py` fails on any other match in
:mod:`pcapkit`.

