# -*- coding: utf-8 -*-
"""Which CI job installs the dependency each ``HAS_*`` gate asks for.

:mod:`tests._tiers` answers "may this module read that capture". This module
answers the neighbouring question: **when a test is gated on an optional
dependency, does the job whose selection reaches that test install
it?**

The reason it needs asking is that the failure mode is silence. A
``@unittest.skipUnless(HAS_CRYPTO, ...)`` whose dependency nobody installs does
not fail -- it skips, and :program:`pytest` run as CI runs it (``-q``, no
``-r``) prints neither the count against the flag nor the reason. So the leg
goes green, the required check passes, and the tests are not run. That
happened twice, with #729 (``dpkt``) and #738 (``cryptography``, ``emoji``,
``pycrate``), and both times it was found by hand months later. #745 is the
ticket for stopping the third instance, and this module is its machinery.

The chain it ties together, per flag, is three links long, and each is derived
rather than remembered:

1. **What the flag gates**, from :func:`gated_scopes` -- an :mod:`ast` pass over
   every ``test_*.py`` looking at :func:`unittest.skipUnless` decorators on
   classes *and* on methods. A text search finds the method-level ones and
   misses the class-level ones entirely, which is most of them: ``HAS_EMOJI``'s
   methods, for one, are gated by class decorators alone. A decorator names a
   flag bare or as ``<module>.HAS_*``, resolved through that import, or probes
   inline: ``find_spec('dpkt') is not None`` in the decorator is a gate named
   by its source text. Its condition is read first or as ``condition=``; one
   passed through ``*`` or ``**`` is refused. A decorator calls ``skipUnless`` as
   an attribute, through ``getattr`` of its name, or by a name bound only to it, as
   ``su = unittest.skipUnless`` binds ``su``. One a collected module reaches through
   ``functools.partial``, an element, a call in place of ``@``, a nested function,
   off what holds such a name, or by a name bound to it and to something else, is
   refused, naming its line, as is one :func:`_getattrs` rewrites a getter to: by
   another name, through ``functools.partial`` or ``operator.attrgetter``, or an
   item of ``vars()`` or ``__dict__`` (#4239). Read nowhere are one in a module
   pytest does not collect, as on a base class, and a ``getattr`` of it by a name
   the scan cannot spell. An ``or`` of probes needs one side
   (:func:`flag_alternatives`).
2. **What the flag requires**, from :func:`flag_requirements` -- the module
   names its defining expression probes, read out of the source rather than
   listed here. A probe is ``find_spec`` or ``import_module`` called as an
   attribute, through ``getattr``, or by a name every binding of which binds
   one, as ``from importlib.util import find_spec as fs`` and
   ``fs = importlib.util.find_spec`` do (:func:`~tests._tiers.call_aliases`),
   with the module passed first or as ``name=``, or through a helper's
   parameter, bound to the argument the call passes it, by position or keyword,
   else to its default. A helper's free names resolve in its module, never in
   its caller, and a name holds a string, or a tuple of them, only through its
   one binding in its scope: bound twice, or rebound with no binding written, as
   through ``globals()``, a frame, ``exec`` or a :mod:`unittest.mock` patch of the
   module or of an object it cannot tell from the module (one naming its
   attribute, only that name, whatever object it patches; one whose attribute is
   not read, every name), it holds nothing. Such an object is one whose chain
   holds an attribute a store may set to the module: an attribute store,
   ``setattr``, ``object.__setattr__`` or a patch given ``new`` sets the one it
   names, unless to a value plainly not the module, and a reach of a namespace or
   a store under a lookup name or one not read sets any. It is also an import or
   string patch finding a ``sys.modules`` entry the module sets, read by key. A
   string ``patch``, ``patch.multiple`` or ``patch.dict`` target is read the way
   :func:`pkgutil.resolve_name` finds it, a ``:`` parting two parts as a ``.``
   does: as the chain of its other parts off an import of its first, so one
   through such an attribute, or through a part naming the module, patches its
   name. A ``%``-built target is read as Python builds it from what the scan
   spells, and one it cannot spell may be the module.
   A ``getattr`` by a name not read, or one holding ``patch``, off an import of
   :mod:`unittest`, ``mock``, :mod:`sys`, :mod:`importlib`, :mod:`builtins` or a
   module of this repository may get a patcher, so patches any name, unless
   that module binds none by its own statements, a star import of a module of
   this repository free so in turn and of any other never, and a value or a
   ``def`` it calls reading no name of another module not free so in turn
   (:func:`_reaches_free`). A ``getattr`` called any other way, by a name bound
   to it, ``builtins.getattr``, ``functools.partial`` or ``reduce``,
   ``operator.attrgetter`` or ``methodcaller``, a ``lambda`` called in place, or
   a module-level ``lambda`` or ``def`` whose whole body returns ``getattr`` or
   a call of it, reads as one by that name, as do ``__getattribute__``, bound or
   not, and an item of ``vars()``, ``__dict__`` or ``__builtins__``
   (:func:`_getattrs`). One, ``operator.attrgetter`` or ``methodcaller``
   reached any way but as such a call, as a default, an argument, an element
   or a ``class`` attribute, by a name bound otherwise too or passed on, given
   through ``*``, or ``__builtins__`` by a key not spelt, patches any name, as
   JarryShaw/DictDumper@f0fe965 reads it (:func:`_getattr_loose`). Beyond it,
   ``inspect.getattr_static`` and ``reduce`` given ``initial=`` read as
   ``getattr``; a ``getattr`` of a getter, a ``:=`` binding one, and an item
   keyed by one's name, as ``globals()['getattr']``, patch any name
   (:func:`_getter_unread`), as does a patcher held but by a name bound to it,
   a from-import's too, as in a tuple, a ``class`` attribute, a ``def``'s
   return value or an argument (:func:`_patcher_held`) (#4239). A
   ``__setattr__`` or ``__delattr__`` reached but as a call, unless off a
   literal or a ``super`` bound to another object, and ``super`` held but as a
   call or by a name bound to it, or bound to the module but as an attribute's
   owner, as ``s = super(type(M), M)``, rebind any name (#4239). A repository
   module an absolute import, or ``importlib.import_module``, ``__import__``
   (its ``fromlist`` too) or ``runpy.run_module`` given a string, runs may set
   an entry of ``sys.modules`` to the module (:func:`_others_write`) only where
   it, or one it imports, sets one at import and spells the module's name
   (:func:`_spellings`), through a star import of a star import
   (:func:`_starred_tables`) or an ``exec`` of a constant too, or where a call
   here of what it binds is given the module or its name. Where one may, a
   string target reads as naming the module; an imported repository module and
   a name bound to one read as it for ``patch.object``, ``patch.multiple`` and
   ``patch.dict`` of its ``__dict__``; and those, a ``def`` parameter and an
   ``import_module`` call holding one (:func:`_repository_modules`) for
   ``setattr``, ``delattr`` and ``__setattr__`` (#4239). The module anywhere in
   a call's arguments, or in what a name there is bound to, given to what
   reaches a repository module's binding by any name, container or
   ``getattr``, patches any name (#4239). A patcher ``pkgutil.resolve_name``
   or ``pydoc.locate`` gets by a name the scan spells reads as that chain of
   attributes, either reached by an alias, a ``getattr``, a namespace item,
   ``import_module``, ``__import__`` or ``sys.modules`` (:func:`_resolved_as`);
   either given a name it cannot spell, called or bound to a name that is, or
   reached but as a call, as through ``map``, and ``inspect.getmembers`` or
   ``getmembers_static`` of what a ``getattr`` by a name not read may get a
   patcher off, patch any name (:func:`_resolver_chains`). Where the module
   replaces ``importlib.import_module``, by a store, ``setattr`` or a patch, a
   string target and a ``patch.object`` or ``patch.multiple`` of an
   ``import_module`` call may name the module (:func:`_answering`) (#4242).
   Read nowhere
   are a ``setattr`` passed on, a default, an item, a ``staticmethod``, or
   chosen by a ternary or ``or``; a zero-argument ``super().__setattr__`` in a
   class the module is made an instance of; a class's ``__setattr__`` storing
   the module on another object ahead of a string target;
   a ``getattr`` or ``setattr`` a repository module binds for the test module
   to import, and a patcher a repository module binds, unless the test module
   hands it itself; a module another repository module runs by
   ``pkgutil.resolve_name``, or by ``runpy.run_module`` but in the test module
   itself (#4342), which is not followed as an import is; a ``sys.modules``
   entry another module sets, reached other than as
   a string target or an imported module, or set by a module imported
   relatively, by a name not spelt, as an f-string, a concatenation or a
   variable is, by ``spec.loader.exec_module``, ``runpy.run_path``,
   ``run_module`` imported by another name or an ``exec`` not of a constant;
   an entry whose key never spells the module's name, as one computed from a
   listing, from ``sys.modules.items()`` or by a prefix or suffix filter, and
   the name spelt in three or more concatenated pieces or held as a constant
   in another helper, or given as ``__spec__.name`` or
   ``globals()['__name__']``; a writer reached through
   ``import_module(...).reg(...)``;
   a ``setattr`` whose target is ``sys.modules['tests.other']``, or one held in
   a container, a loop or comprehension variable, a ternary, a return value, a
   method's parameter, a default or a class attribute; a patcher reached
   through ``import_module(...).q``, a loop variable or a ``def`` or
   ``staticmethod`` wrapping it; the module handed to a parameter, as one a
   repository module's patcher is passed as or a default of, to a method of a
   class or to an attribute of a parameter; a repository class whose
   ``__setattr__`` writes the test module; a ``resolve_name`` or ``locate`` of
   a name not spelt whose result is returned or passed on; a ``setattr`` of an
   ``import_module`` call a replaced one answers; a module a package's extended
   ``__path__`` finds in place of the file the scan reads, and one a relative
   import runs, ``__package__`` bound first or not (#4242); and a ``%`` target,
   which is not read per conversion;
   :mod:`sys` reached as another module's attribute, as ``os.sys``, or given by
   name to ``importlib.import_module``, is :mod:`sys`. A ``patch.dict`` target
   bound once to a string reads as it, and one the scan cannot spell that is no
   dict, call of one or attribute chain may be ``sys.modules``, as may a
   chain is a mapping only off an import, ``self`` or a ``class`` of no bases
   binding it only to a plain mapping (:func:`_class_mapping`); a
   ``getattr`` off ``import_module`` given ``'sys'`` gets ``modules``
   (:func:`_member`); a ``setattr``,
   ``__setattr__``, patch, or item store, ``operator.setitem`` or
   ``dict.__setitem__``, by a name bound once to it too, ``update``, ``|=`` or
   ``__ior__`` of :mod:`sys`'s namespace replacing ``sys.modules`` whole sets
   any entry (:func:`_replaced`). A helper whose result owns a ``patch.object``
   is read as JarryShaw/DictDumper@d8266f7 reads it: its own locals only
   (:func:`_own_locals`), a name changed in place, or through an alias, not
   clean, an import's attribute read where it is bound (:func:`_clean_import`),
   and only a call :func:`_callable` allows. Beyond it, an alias may be a name
   of a display unpacked or bound, an item of one, a walrus, or what a ``def``
   returns (:func:`_held`); a ``for`` or comprehension target is none, since
   names are read across scopes and one would reach every list it shares a
   name with, nor is a ``getattr`` reached through any other callable. A module
   along the import that writes ``sys.modules``, or one it imports in turn,
   hides it, as does a write of the import's own key or a package above it;
   beyond DictDumper, an import by a name the scan cannot spell runs any module
   of its package, and a ``del`` or a loop sets no entry there. Beyond
   DictDumper, a package none of whose modules names ``mock`` or ``patch``, or
   builds a string the scan spells naming one or :mod:`unittest`, is read as
   binding none, a class of one of its modules too; a class of any other
   repository module may hold one. A name a ``for`` over a tuple of strings
   binds, and no ``global`` or ``nonlocal`` declares, is read as each of them.
   To tell a submodule from a name its package binds, a star import counts
   only the strings of an ``__all__`` display touched nowhere else. Not read
   are a ``getattr`` off a local, a parameter, ``self`` or a call, a
   ``sys.modules`` key the scan cannot spell, a patcher another module stores
   on an attribute of a repository module or class, as ``pkg.sub = m`` and
   ``pkg.helper.C.p = m`` do, and any other owner. A package that runs
   ``exec`` or ``eval``, or calls ``getattr(builtins, ...)`` or an importer,
   with a string the scan cannot spell is still read as binding none.
   A probe reads nothing unless it is called by a name or chain bound only by
   imports of it, or once by an assignment of one or of a ``getattr`` of one by
   a constant name, and the module, as it is imported, sets no part of that
   chain on anything, no ``__class__``, ``__code__`` or ``__import__``, nothing
   under :mod:`importlib`, no entry of ``sys.modules`` and nothing an import
   searches, as JarryShaw/DictDumper@ff85eb6 reads it (:class:`_Trust`, #4241).
   A store into the module's own namespace refuses it too, unless each is by a
   constant key into ``globals()``, ``vars()`` or ``locals()``, which refuses
   only a probe whose chain holds that key (:func:`_own_keys`), and so does code
   a runner called by name with a namespace of its own is given, or ``compile``
   is, read beside the module's statements where :func:`_code_text` resolves it,
   each builtin it calls rebound where that namespace may bind it, every one where
   its globals hold ``__builtins__``, or its locals where the module binds the
   runner's name, and ``compile`` called off what may be :mod:`builtins` is a
   runner (:func:`_runs_unread`, #4287, #4290, #4292). It reaches
   :mod:`sys` and :mod:`importlib` through ``getattr``, ``vars()``, a
   ``__dict__``, an item of one by a key the scan cannot spell, ``__import__``,
   ``import_module``, ``resolve_name`` and ``locate`` by any name (#4292),
   :mod:`sys` as another
   module's attribute, as ``os.sys``, and ``importlib._bootstrap`` as
   ``_frozen_importlib``, its other name, as JarryShaw/DictDumper@e8f152c reads
   it (:func:`_also`, #4250), ``_imp`` and :mod:`zipimport` as modules under it
   (#4290), ``setattr`` through
   ``functools.partial`` and ``__setattr__``, and a writing method, as
   ``update`` or ``__ior__``, of anything under either (:data:`_WRITING`). The
   namespace of either, ``vars()`` or a ``__dict__``, a value out of it or out
   of ``sys.modules`` or what else an import searches (:data:`_PROBED`), a copy
   of the namespace, and either module or one under :mod:`importlib` are
   trusted only where each use is one :meth:`_Trust._read_only` lists; any
   other refuses, as an argument, a return value, an item of a container or a
   ``with`` item. A namespace reads by a key or a count, as ``in``, ``keys()``,
   ``len()``, ``list()``, ``iter()``, ``sorted()``, ``tuple()``, ``set()`` or a
   loop over it, gives a value by an item, ``get``, ``items()`` or ``values()``,
   and a copy by ``copy()`` or ``dict()``, which may also write itself. A value
   reads where it is compared by ``is`` or ``is not`` or with constants only
   (#4252), truth-tested, a bare expression, in an f-string
   or given to a reader such as ``isinstance``, ``len``, ``print`` or, first,
   ``format``, and is followed through an item, an attribute, a reading method
   such as ``get``, ``pop`` of ``sys.modules`` too, ``getattr`` and a loop; an
   item of ``sys.modules`` by the module's own name is the module, read as
   above. A module reads as an attribute, compared by ``is`` or ``is not`` or
   with constants only, a bare expression, a test, given to ``vars``,
   ``getattr``, ``hasattr``, ``isinstance``, ``id``, ``repr``, ``type`` or
   ``dir``, or to a patch or ``setattr`` read as above. Each may be bound once
   to a name outside a class body, never augmented nor spelt as an attribute or
   a string, whose every load is then followed; a value or a copy also by an
   unpacked assignment or a ``:=``, as JarryShaw/DictDumper@9ce9f50 follows it
   (#4251). A reader refuses where the module binds its name in any scope
   (:func:`_rebound`), and every reader where a ``setattr`` names what the scan
   cannot spell on anything but a chain off an import other than
   :mod:`builtins`, or the namespace of :mod:`builtins` is bound, or used other
   than read as below (#4252), or :mod:`gc` is reached, by an import, a call
   given a string that may name it, read as for :mod:`site` below (#4312), or an
   item of a namespace keyed by ``'gc'``, as
   ``vars(timeit)['gc']`` (#4299), but for a member of :data:`_GC_LEAVING` called
   off an import of it, as ``gc.collect()``, or written, as ``gc.collect = None``,
   which rebinds no namespace; a bare load, as ``gc.collect``, and an attribute
   off one, as ``gc.collect.__self__``, reach it (#4290). Every probe refuses
   where a name an import binds to :mod:`sys`, :mod:`os`, :mod:`importlib` or a
   module under it, a member of any but :mod:`os` too, is bound again, as a
   parameter (#4267, #4290). It refuses
   where a star import may bind the probe's head, and a star import leaves no
   reader trusted, as does a store, ``setattr`` or patch on what it traces to
   :mod:`builtins` of a member of :data:`_MACHINERY_BUILTINS` (#4292). It refuses
   where the module uses a namespace whose owner the scan cannot trace to an import,
   as ``print.__self__.__dict__``, other than to load an item of it or ``get`` one
   by a key the scan spells, read a ``copy()`` of it so, call one of
   :data:`_NAMESPACE_READS` on it, test ``in`` it or take its ``len`` (#4292), or to bind
   it, as DictDumper's reader does, to a name outside a class body, in a module
   that reaches no namespace of its own nor a frame's, by a name of
   :data:`_OWN_NAMESPACE` or ``vars`` uncalled, and never spells the name as a
   string or an attribute, whose every use is one of these. Such an owner is one
   off a name the module never binds, or binds by a loop, an unpacked assignment, a
   parameter or more than once, but not off a method's ``self``, its first
   positional parameter with no default outside a ``staticmethod``, so a method
   called unbound by any route, with a non-instance as ``self``, as ``C.m(print)``,
   is not traced. A ``def``'s body counts as run on import only where code run on
   import reads its name, or a decorator is applied other than a builtin's name the
   module never binds, a chain off an import it never writes, through a name bound
   to its namespace too (#4267), or a call of one given no ``lambda`` nor name the
   module binds by ``def``, ``class`` or to a ``lambda`` (:class:`_Decorators`), a
   builtin's name an import binds counting as imported; and a method's where it
   reads its class other than as a base or a whole annotation
   (:func:`_import_time`, #4252). Not read are a ``def`` run without its name, what
   an imported decorator runs, a ``setattr`` or ``__setattr__`` passed on, as to
   ``map``, the namespace of a module reached through a call's result, ``sys.path``
   or ``sys.meta_path`` changed through a ``from sys import``, and what another
   module does. This scan reads a test module as written, as
   JarryShaw/DictDumper#550 bounds its own, so a reach routed through other code
   is not read either: another module's attribute other than those named here, as
   ``timeit.gc``, a frame's ``f_builtins``, and a string another module runs, as
   ``timeit.timeit`` does. ``patch.multiple`` given a string target, or a name
   bound once to one as for ``patch.dict``, reads as setting a member of
   :mod:`sys` or of the import machinery only where it is a part of the probe's
   chain, ``__import__``, what ``**`` gives or, on a string naming :mod:`sys`,
   ``'os.sys'`` too, ``modules``, and a member of :data:`_MACHINERY_BUILTINS` only
   where the string names :mod:`builtins`, so
   ``patch.multiple('sys', meta_path=[])`` reads as a decorator (#4299, #4302). A
   ``patch.multiple`` of :mod:`sys`, of the import machinery or of a target the
   scan cannot spell, as a string, a name it cannot trace, a ``:=`` or a starred
   argument, run on import other than as a decorator, as by ``start()``,
   ``__enter__()`` or ``with``, refuses every probe whatever it sets, and given
   ``modules``, one of such a target refuses as a decorator too (#4302, #4312,
   #4315); so does a
   ``patch.dict`` of a target the scan cannot spell that is no mapping, whether
   or not the module spells ``modules`` (#4312). Every
   probe refuses where the module, as it is imported, imports :mod:`site`, whose
   ``addsitedir`` adds to ``sys.path``, or gives a call a string naming it, as
   ``__import__('site')``, shapes JarryShaw/DictDumper@ff85eb6 reads anywhere in
   a module, and beyond it any argument or a name bound once to such a string
   (#4305), or to such a name in turn, as ``S2 = S``, and a string built in place
   whose start the scan spells as the start of such a name, as ``f's{k}'``, or
   ``f'{S}'`` through such a name or a ``:=`` (:func:`_may_name`, #4315); one whose
   start it cannot spell reads, as a name it cannot spell does. A name the module
   stores, augments or deletes on anything but a name only ``import`` statements
   bind to a top-level module, as ``json`` and not ``xml.dom``, or patches on
   itself, refuses where it would be read so, as ``S`` beside ``M.S = 'site'`` or
   ``L[0].S = 'site'`` (:func:`_own_attributes`, #4317).
   An import under any ``if``, as ``if TYPE_CHECKING:``, refuses too,
   as the scan reads every arm as run (#4312).
   Read as setting nothing, beyond DictDumper, are a namespace only read by an
   item, ``in``, a reading method or call, and a constant or a ``lambda`` of
   one stored under any name. A store's name reads through a parameter every
   call gives a string, or a loop over a tuple of them. A
   probe under a ``not``, compared ``is None`` or ``== None``, or tested ``in`` a
   one-element container of :data:`None`, as ``x in (None,)`` and ``None in [x]``
   are, asks for the module's absence and requires nothing; ``is not None``,
   ``!= None`` and ``not in`` are the plain probe, and a ``not`` over a
   comparison negates it again. Which way any other comparison turns a probe is
   not read, as ``x is False`` negates a :class:`bool` and ``x is True`` does
   not, so a probe in one reads either way. A helper is an undecorated
   module-level ``def``, or a ``lambda`` bound once to a module-level name; a
   call of any other ``def``, ``class`` or ``lambda`` cannot be read, under a
   negation too. A helper's body reads under the polarity of its call, so
   ``not g()`` requires ``dpkt`` where ``g`` returns ``find_spec('dpkt') is
   None``. An early-out guard in one, ``if T:`` over a body every way through
   which ends in a falsy return, as ``return False`` or a bare ``return`` does,
   reads as ``not T``, so a helper opening with ``if find_spec('cryptography')
   is None: return False`` requires ``cryptography``. Under a negated call that
   guard reads either way, as do a conditional expression's test, an ``if``
   whose arms bind a name the helper reads, and the value bound to such a name.
   A flag defined in one module and imported by
   another (``HAS_EMOJI`` lives in :file:`tests/integration/_helpers.py`)
   resolves through the import, and so does a tuple of module names one
   module of the suite imports by name from another. A gate holding a probe
   whose module this scan cannot read, alone or beside probes it can, reads
   as requiring nothing, so
   :meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests.test_every_gated_flag_is_classified`
   refuses it rather than reading it as requiring only the rest.
3. **Which jobs reach it and what they install**, from :func:`pytest_jobs` --
   the jobs of :file:`.github/workflows/unit-tests.yml` that run
   :program:`pytest`, each with the extras of its ``pip install -e '.[...]'``
   line and the shape of its selection.

Only one link is a hand-written table: :data:`MODULE_PROVIDERS`, mapping an
import name to the distribution that ships it. That cannot be derived without
installing the distribution -- ``bs4`` comes from ``beautifulsoup4``,
``pycrate_asn1dir`` from ``pycrate``, ``pcapfile`` from ``pypcapfile`` -- so it
is declared, and
:meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests.test_every_gated_flag_is_classified`
makes an unmapped module a failure rather than a silent pass. Which *extra*
carries a distribution is read back out of :file:`pyproject.toml`, so renaming
an extra or emptying it is caught too.

One thing this deliberately does not model, recorded here rather than left to
be discovered: **environment markers.** ``PyPCAPFile = [ "pypcapfile;
python_version < '3.12'" ]`` resolves to nothing on every leg from 3.12 up,
so an install line carrying that extra would satisfy this module while only the
legs below 3.12 ran the tests. :func:`requirement_key`
strips the marker and :func:`provided_by` ignores it; the marker text is kept
on :class:`Requirement` so a diagnostic can say so. A marker that leaves a
distribution out on PyPy alone is recorded instead, in :data:`PYPY_EXCLUSIONS`
(#3201): a PyPy leg runs the ``ALL`` tier only (#1958), so
:func:`pypy_dark_modules` names the ``ALL``-tier modules gated on it.

**Which of two distributions owns a shared import name is modelled, not
tripwired**, and #762 is the history of why that distinction matters. ``pcap``
is shipped by both ``pypcap`` and ``pcap-ct``, and ``HAS_PYPCAP`` tells them
apart by requiring ``pcap`` and *not* ``pcap._pcap``. :func:`flag_requirements`
resolves the positive half correctly, per flag -- ``HAS_PYPCAP`` needs
``{'pcap'}`` and ``HAS_PCAP_CT`` needs ``{'pcap._pcap'}`` -- but
:func:`extras_providing`'s :data:`MODULE_PROVIDERS` lookup truncates to the
*top-level* package (``module.partition('.')[0]``) before looking anything up,
so ``pcap._pcap`` lands on the very same ``'pcap'`` entry as plain ``pcap`` and
:func:`dependency_gate_gaps` cannot tell PyPCAP's install from PCAP_CT's: a job
installing either would read as satisfying *both* flags' gates. #751 put each
extra on a *different* job's install line, and neither job's selection reaches
the *other* flag's gate (confirmed with :func:`job_reaches`), so that blind spot
never bit. An allowlist naming the "correct" distribution per ``(job, flag)``
pair was tried and is the same trust with an extra layer: it agrees with
whatever the job installs rather than checking it, so flipping a job's install
line and the allowlist entry together stays green.

:func:`ambiguous_satisfactions` closes it, using two pieces of
information :func:`dependency_gate_gaps` never needed on its own.
:func:`module_flag_exclusions` recovers the *negative* half
:func:`flag_requirements` correctly drops -- ``HAS_PYPCAP``'s own ``not
importable('pcap._pcap')`` -- and :func:`module_providers` resolves that
excluded module *exactly*, not truncated: only ``pcap-ct`` really ships
``pcap._pcap``, so it alone is what the negation disqualifies from plain
``pcap``'s two-wide entry. Subtracting the two leaves exactly one legitimate
distribution for each flag, derived from the source rather than hand-written,
so a job installing the wrong half changes what resolves without
changing what is "legitimate" -- which is precisely what makes the mismatch
visible. Scoped to :data:`MUTUALLY_EXCLUSIVE_IMPORTS` rather than to every name
:data:`MODULE_PROVIDERS` happens to list more than one requirement string for:
``html5lib`` has two entries there too, but both name the *same* one
distribution (``beautifulsoup4``) reached two ways, not a second one that
could win the import instead -- a length-based scope would have flagged the
first job to gain the unrelated ``vendor`` extra with nothing wrong to report.

"""
from __future__ import annotations

import ast
import builtins
import collections.abc
import contextlib
import copy
import functools
import gc
import hashlib
import itertools
import os
import pathlib
import pickle  # nosec: B403 -- reads only what this module wrote under the checkout it scans
import re
import string
import sys
import time
import tokenize
import unicodedata
from typing import TYPE_CHECKING, NamedTuple, TypeVar

from tests import _tiers

try:
    import fcntl
except ImportError:  # off POSIX, where two processes keeping one summary both scan
    fcntl = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, Iterator, Mapping, Optional

__all__ = [
    'WORKFLOW', 'PYPROJECT', 'LATEST_LEG_CONDITION', 'EDITABLE_INSTALL', 'CORE', 'MODULE_PROVIDERS',
    'NON_DISTRIBUTION_FLAGS', 'MUTUALLY_EXCLUSIVE_IMPORTS', 'DEPENDENCY_GATE_EXCLUSIONS',
    'PYPY_EXCLUSIONS',
    'Requirement', 'Gate', 'Job', 'Gap', 'Exclusion', 'PyPyExclusion', 'AmbiguousProvider',
    'requirement_key', 'provided_by', 'declared_requirements', 'extras_providing',
    'module_providers', 'contested_imports',
    'SCAN_CACHE', 'SUMMARIES', 'scan_key', 'prime',
    'gated_scopes', 'module_gates', 'flag_requirements', 'module_flag_requirements',
    'flag_exclusions', 'module_flag_exclusions', 'module_inline_requirements',
    'flag_alternatives', 'module_flag_alternatives',
    'pytest_jobs', 'job_sections',
    'job_reaches', 'dependency_gate_gaps', 'describe_gap', 'pypy_dark_modules',
    'ambiguous_satisfactions', 'describe_ambiguous_satisfaction',
]

#: The workflow holding every blocking job that runs :program:`pytest`.
#: :file:`experimental.yml` runs the unit tier as well, on legs nothing waits on
#: (#1732), and :file:`cron-vendor.yml` runs ``tests/const`` and ``tests/vendor``
#: over a freshly crawled tree, where a failure discards modules rather than
#: failing the job (#1853); neither is read here. Other workflows install
#: ``.[all]`` somewhere -- a docs build and the lint pass --
#: and none of them invokes the suite;
#: :file:`python-compatibility.yml` installs a bare ``.`` and only compiles and
#: imports, and :file:`codeql-analysis.yml` installs nothing explicitly at all
#: (CodeQL's own autobuild step). That is exactly why this module keys on *jobs that
#: run pytest* rather than on install lines anywhere in the workflow tree: some
#: of those install ``.[all,dev]`` -- carrying ``pypcapfile``, ``pyshark``
#: and ``scapy`` through the ``dev`` extra #910 added when it narrowed ``all``
#: to core addons only -- so a guard reading those lines would satisfy nearly
#: every flag here vacuously.
WORKFLOW = _tiers.ROOT / '.github' / 'workflows' / 'unit-tests.yml'
#: Where the extras are declared.
PYPROJECT = _tiers.ROOT / 'pyproject.toml'
#: The ``if:`` of a step that runs on the ``latest`` leg alone (#1958), which is
#: how :func:`pytest_jobs` tells that leg's install line from every leg's.
LATEST_LEG_CONDITION = 'matrix.python-version == needs.python-versions.outputs.latest'
#: An editable install of the checkout, its one group the extras: pip's own
#: ``pip install -e '.[...]'``, or ``util/pip_install.py -e '.[...]'``, which runs
#: it for most install steps (#1967). Every reader of an install line uses it.
EDITABLE_INSTALL = re.compile(r"(?:pip install|util/pip_install\.py) -e '\.\[([^]]*)\]'")

#: Stands in for ``[project] dependencies`` where an extra name is expected:
#: what ``pip install -e .`` installs with no extra asked for at all. Spelled
#: with brackets so it cannot collide with a real extra name.
CORE = '<core>'

#: Import name -> the requirement that has to appear in an extra for it to be
#: importable. Several alternatives mean any one of them suffices.
#:
#: Keyed on the *top-level* package by default, so ``pcapfile.savefile``
#: resolves through ``pcapfile`` -- :func:`module_providers` and
#: :func:`extras_providing` both fall back to that truncated key when a dotted
#: path has no entry of its own. ``pcap._pcap`` is the one exception, and
#: deliberately so: it has its own, more specific entry below, because unlike
#: every other truncation in this table, the *submodule* and its *top-level
#: package* are shipped by different, mutually exclusive distributions (see
#: :data:`MUTUALLY_EXCLUSIVE_IMPORTS`) -- collapsing them would make the two
#: indistinguishable, which is exactly the #762 defect
#: :func:`ambiguous_satisfactions` exists to catch.
#:
#: Declared rather than derived because an import name and a distribution name
#: are different strings often enough to matter, and the only way to learn the
#: mapping mechanically is to install the distribution and look -- which no
#: test may do. :data:`NON_DISTRIBUTION_FLAGS` covers the flags that ask about
#: something pip cannot install at all.
MODULE_PROVIDERS = {
    # ``pip install -e .`` installs these whatever extras follow.
    'aenum': (CORE,),
    'chardet': (CORE,),
    'dictdumper': (CORE,),
    'tbtrim': (CORE,),
    # The one entry no extra carries, and deliberately so. ``mypy`` is a
    # lint-tier tool: it ships as a :file:`Pipfile` ``[dev-packages]`` entry
    # (``mypy = "*"``), :file:`.github/workflows/lint.yml` installs it directly
    # (``pip install -U vermin pylint mypy bandit``), and no
    # :file:`pyproject.toml` extra declares it at all -- so
    # :func:`extras_providing` resolves it to the empty set and every pytest
    # job reaching a ``HAS_MYPY`` gate is reported as a :class:`Gap`. That is
    # the honest answer rather than a :exc:`KeyError` for a missing entry: the
    # gate really is dark in CI, and
    # :data:`DEPENDENCY_GATE_EXCLUSIONS`'s ``HAS_MYPY`` entry is where the reason
    # for declining to close it lives (#779). Spelled as a requirement string
    # anyway, so the day some extra does carry mypy the gap closes itself
    # rather than needing this table rewritten.
    'mypy': ('mypy',),
    # The other lint-tier tool with a gate, and the counter-example to the entry
    # above rather than a copy of it. ``isort`` is a ``test`` extra requirement
    # (#766), so :func:`extras_providing` resolves it to ``{'test'}``, every
    # pytest job installs it, and ``HAS_ISORT`` is a satisfied gate with no
    # :data:`DEPENDENCY_GATE_EXCLUSIONS` entry at all -- which is the whole point
    # of listing it here: the guard *counts* a gate it could not see without
    # the entry, and finds nothing to report.
    #
    # Why the opposite ruling from ``mypy``, whose gap is declined above: that
    # entry's reason turns on lint.yml already running mypy over the whole
    # package, so a pytest leg would pay for a second copy of an existing check.
    # No such check exists for isort. lint.yml installs "vermin pylint mypy
    # bandit" and its own header says isort is deliberately not among them --
    # it appears only in cron-vendor.yml, as a formatter that rewrites the
    # generated constants on a schedule rather than as a check -- so excluding
    # this flag would have left `make isort`'s verdict unverified everywhere,
    # which is the #766 complaint. Cost does not argue the other way either:
    # isort is a pure-Python wheel and the Makefile's isort lines together measure
    # about 1.5s, against the ~238 MB and licence questions ``pycrate`` brings
    # to ``asn1`` and ``all``.
    'isort': ('isort',),
    # The plugin the xdist tier-guard checks run under, which the ``test`` extra carries.
    'xdist': ('pytest-xdist',),
    # The linter ``HAS_PYLINT`` asks for, whose message store the #1923 pragma
    # check reads. Like ``mypy`` above, no extra declares it: the Pipfile's
    # ``[dev-packages]`` and lint.yml's direct install are what carry it, so the
    # gate is dark on every pytest job and its exclusion says why.
    'pylint': ('pylint',),
    # The workflow parser ``HAS_YAML`` asks for, which the ``test`` extra carries.
    'yaml': ('PyYAML',),
    # ``beautifulsoup4`` ships ``bs4``; ``html5lib`` is an *extra of* that
    # distribution, so ``beautifulsoup4`` alone does not provide it. That
    # distinction is why ``HAS_CRAWLER_DEPS`` is satisfied by the ``test``
    # extra on every job and ``HAS_VENDOR_DEPS`` only where ``vendor`` joins it,
    # the ``latest`` legs (#1958): the ``test`` extra carries plain
    # ``beautifulsoup4``, and only ``vendor`` and ``dev`` carry
    # ``beautifulsoup4[html5lib]``. The second alternative below is not a
    # second *distribution* -- pyproject.toml never declares bare
    # ``html5lib`` -- so this is one distribution reached two ways, not the
    # kind of ambiguity :data:`MUTUALLY_EXCLUSIVE_IMPORTS` names.
    'bs4': ('beautifulsoup4',),
    'html5lib': ('beautifulsoup4[html5lib]', 'html5lib'),
    'requests': ('requests',),
    'cryptography': ('cryptography',),
    'gostcrypto': ('gostcrypto',),
    'dpkt': ('dpkt',),
    'emoji': ('emoji',),
    'scapy': ('scapy',),
    'pyshark': ('pyshark',),
    # ``pycrate`` ships one distribution holding every specification it has
    # compiled; ``pycrate_asn1dir`` is the package the AP family reads.
    'pycrate_asn1dir': ('pycrate',),
    'pcapfile': ('pypcapfile',),
    # Both distributions ship a top-level ``pcap`` -- genuinely either, which
    # is why this entry stays two-wide and why ``pcap`` is the one name in
    # :data:`MUTUALLY_EXCLUSIVE_IMPORTS`.
    'pcap': ('pypcap', 'pcap-ct'),
    # Only ``pcap-ct`` ships this exact submodule; ``pypcap``'s own ``pcap``
    # package has no ``_pcap`` member at all. This is what
    # ``HAS_PYPCAP = _importable('pcap') and not _importable('pcap._pcap')``
    # distinguishes on, and what :func:`module_flag_exclusions` and
    # :func:`ambiguous_satisfactions` use to prune ``pcap-ct`` back out of
    # ``HAS_PYPCAP``'s candidates -- see :func:`ambiguous_satisfactions`'s own
    # docstring.
    'pcap._pcap': ('pcap-ct',),
    # The :file:`docs/source/conf.py` imports at module level, which the
    # ``HAS_SPHINX`` gate on its hook tests (#1775) asks for. Only the ``docs``
    # extra carries them.
    'sphinx': ('Sphinx',),
    'sphinx_autodoc_typehints': ('sphinx-autodoc-typehints',),
    # The reST parser Sphinx renders the const comments with, which the
    # ``HAS_DOCUTILS`` gate on #1846's rendering check asks for. No extra
    # declares it: Sphinx requires it, so the ``docs`` extra is what installs it.
    # The bare name is listed as well, as with ``html5lib`` above, and the day an
    # extra declares docutils itself this entry has to change: the bare name goes
    # live alongside Sphinx, :func:`contested_imports` reports docutils, and the
    # :data:`MUTUALLY_EXCLUSIVE_IMPORTS` liveness test fails until the entry is
    # cut to ``('docutils',)``. The ``latest`` legs install the ``docs`` extra
    # (#1958), which is what closes the ``HAS_DOCUTILS`` gate there.
    'docutils': ('Sphinx', 'docutils'),
    # The theme ``HAS_FURO`` asks for, whose table wrapper the #1861 transform
    # test runs. Only the ``docs`` extra carries it.
    'furo': ('furo',),
    # The template engine ``HAS_JINJA2`` renders the sidebar templates with.
    # Sphinx requires it and no extra declares it, so it is listed as
    # ``docutils`` is.
    'jinja2': ('Sphinx', 'Jinja2'),
    # The strict XML parser ``HAS_LXML`` asks for (#1894): util/ci_timing.py
    # reads JUnit and util/pyshark_encap_map.py reads PDML with it, and neither
    # falls back to a laxer parser. The ``test`` extra carries it with a
    # ``platform_python_implementation == 'CPython'`` marker, because PyPI has
    # no wheel for GraalPy or PyPy 8, so the gate skips on experimental.yml's
    # GraalPy leg and on unit-tests.yml's PyPy legs (#1958). The PyPy half is a
    # :data:`PYPY_EXCLUSIONS` entry; the GraalPy half needs none, as this module
    # does not read experimental.yml.
    'lxml': ('lxml',),
}

#: Flags whose condition is not a distribution, with what it is instead. A flag
#: here needs no :data:`MODULE_PROVIDERS` entry and can never be a gap, because
#: no install line could close it. A ``HAS_*`` flag on a ``shutil.which`` or
#: ``os.name`` condition probes no module, so it reads as requiring nothing and
#: needs an entry here; the same condition written inline is no gate the scan
#: sees.
NON_DISTRIBUTION_FLAGS = {
    'HAS_PROC_FD': (
        'asks whether /proc/self/fd is a directory, i.e. whether this kernel '
        'exposes the procfs file-descriptor listing -- nothing pip installs'
    ),
    # tests/project/test_pyshark_encap_map.py (#851/#853). Asks whether the
    # tshark/editcap binaries are on PATH -- a Wireshark install, not a Python
    # distribution any pyproject.toml extra could ever provide. Declared here
    # rather than left as an unprefixed shutil.which check: the latter was
    # tried first and made the AST scan blind to two classes skipping on every
    # CI leg, which is the opposite of what "no unaccounted HAS_* gate" was
    # meant to prevent.
    'HAS_WIRESHARK': (
        'asks whether the tshark/editcap binaries are on PATH -- a Wireshark '
        'install, not a Python distribution any extra could provide'
    ),
}

#: Top-level import names two (or more) genuinely *mutually exclusive*
#: distributions can ship, where installing the wrong one silently satisfies
#: the wrong flag. Declared explicitly rather than inferred from
#: ``len(MODULE_PROVIDERS[name]) > 1``, because that length counts alternative
#: *requirement strings*, not competing distributions -- ``html5lib`` also has
#: two entries in :data:`MODULE_PROVIDERS` and is not this: both name the same
#: one distribution (``beautifulsoup4``), reached two ways, and a job that
#: happened to gain the ``vendor`` extra would trip a length-based check with
#: no wrong half to report. ``pcap`` is the one name that is genuinely
#: contested -- ``pypcap`` and ``pcap-ct`` are two different sdists that both
#: create a top-level ``pcap`` package -- and :func:`ambiguous_satisfactions`
#: is scoped to exactly this set.
#:
#: Hand-written rather than computed, for the same reason
#: :data:`DEPENDENCY_GATE_EXCLUSIONS` is: a human decides *that* a name is
#: contested, with a reason worth reading. What is checked, not trusted, is
#: whether this set still matches reality: a liveness test asserts it equals
#: :func:`contested_imports`, so a name going contested without a matching
#: entry here -- the omission a hand-written set cannot itself notice -- fails
#: loudly instead of silently reopening #762 under a different name.
MUTUALLY_EXCLUSIVE_IMPORTS = frozenset({'pcap'})


class Exclusion(NamedTuple):
    """A gap that is known, deliberate, and not to be reported as a failure."""

    #: Job name -> the top-level packages that job knowingly does not install.
    #: Checked for *exact* equality against what :func:`dependency_gate_gaps`
    #: derives, in both directions. An entry that has stopped being true fails
    #: the guard rather than sitting here forever: a bare skip list rots into
    #: the same invisibility the gap itself had, which is #745's own warning.
    dark: 'dict[str, tuple[str, ...]]'
    #: Why the dependency is not installed. Prose, for the next reader.
    reason: 'str'


#: Gaps that are deliberate. Every entry states the jobs and packages it covers,
#: and
#: :meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests.test_each_exclusion_still_describes_a_gap_that_is_really_there`
#: fails if the derived gap is wider, narrower, or gone.
DEPENDENCY_GATE_EXCLUSIONS = {
    'HAS_PYPCAP': Exclusion(
        dark={'integration': ('pcap',), 'gate': ('pcap',)},
        reason=(
            'pypcap ships no wheel: it compiles a C extension against libpcap and needs '
            'both its headers and its shared library, and its pre-generated pcap.c does '
            'not build against the Python 3.12+ C API at all (measured, see the PyPCAP '
            'extra in pyproject.toml). So the extra carries a '
            "\"python_version < '3.12'\" marker: installing it takes a toolchain step, "
            'and only Python 3.10 and 3.11 can use the result. #738 records the same '
            'exclusion, if less precisely -- pypcap needs the headers, pcap-ct below does '
            'not. The flag also requires pcap._pcap to be *absent*, which is how it tells '
            "upstream pypcap from pcap-ct; see this module's docstring.\n\n"
            "The owner's ruling on #751 is to build it in CI rather than decline it, and to "
            'drop the build if CI proves a poor fit for it. pypcap-parity installs a '
            'toolchain plus libpcap headers and builds it on Python 3.11, '
            "pypcap-parity-ktlo on 3.10, and engine-tests' PyPCAP cell builds it on 3.10 "
            'and 3.11 and records 3.12 onwards as not installable. integration and gate '
            'stay dark deliberately: the ruling on #751 is a dedicated job, not one more '
            "install line on either. If pypcap-parity's build step does not fit CI, the "
            'fix is deleting that job and widening this exclusion to name it too, with '
            'the failing run linked.'
        ),
    ),
    'HAS_PCAP_CT': Exclusion(
        dark={'test': ('pcap',), 'gate': ('pcap',)},
        reason=(
            'pcap-ct needs no toolchain, contrary to how #738 grouped it with pypcap: it '
            'and libpcap both publish py3-none-any wheels. Two other reasons stand, '
            'though. Both are published only as pre-releases, which is why '
            'pyproject.toml keeps them out of the all extra -- and its ctypes loader '
            'calls find_library("pcap"), so a system libpcap has to be present on the '
            'runner at run time. A green install would therefore not imply the engine '
            'can start.\n\n'
            "#751's dedicated engine-tests job covers it: its PCAP_CT cell installs "
            'PCAP_CT and a system libpcap (apt-get libpcap0.8) on Python 3.11-3.15, plus '
            'the non-blocking KTLO 3.10 (#1633), with one venv per Python version and '
            'engine (#849). PCAP_CT therefore never shares an environment with PyPCAP, '
            'which matters because pypcap and pcap-ct both install a top-level ``pcap`` '
            'module and cannot coexist -- see '
            "pcapkit/foundation/engines/_pcap_backend.py's own docstring. test and gate "
            "stay dark on purpose, per #751's ruling that per-engine coverage gets its "
            'own job rather than one more install line on either. The latest legs '
            'install every engine pip can install there (#1958); PCAP_CT alone also '
            "needs that system libpcap, which engine-tests' PCAP_CT cell installs, "
            'latest included.'
        ),
    ),
    'HAS_PYPCAPFILE': Exclusion(
        dark={'test': ('pcapfile',), 'integration': ('pcapfile',), 'gate': ('pcapfile',)},
        reason=(
            'Not because the gated tests fail: with the extra installed they pass (#747 '
            'in the toolkit, #748 in the engine, the defects #745 excluded this flag '
            '"pending" on). What keeps it dark is the marker. PyPCAPFile is declared '
            "\"pypcapfile; python_version < '3.12'\", because released 0.12.0 imports the "
            'imp module that 3.12 removed, so the extra resolves to nothing on Python 3.12 '
            'onwards. Adding it to test would satisfy this guard -- which does not model '
            'markers -- while every leg from 3.12 up went on skipping: partial coverage '
            'bought with exactly the false confidence #745 exists to remove.\n\n'
            "#751's ruling covers it with a dedicated job instead. engine-tests' "
            'PyPCAPFile cell runs the HAS_PYPCAPFILE methods in test_pypcapfile_unit.py, '
            'test_pypcapfile_engine.py and, by node ID, the PyPCAPFileTests class of '
            'test_udp_ip_traceflow_adapters_2956_unit.py (#3726) on every Python it runs, '
            '3.10 to 3.15 (#849): '
            "on 3.10 and 3.11 it installs the ordinary extra, and on 3.12 onwards, where "
            "pyproject.toml's marker would resolve it to nothing, it installs the raw "
            'pypcapfile distribution instead (expect: unsupported), bypassing the marker so '
            "the tests run for real and assert the engine's own version-aware decline (see "
            "this workflow's own engine-tests comment). pypcap-parity and "
            'pypcap-parity-ktlo do the same for the gated methods in '
            'test_new_engine_parity_runtime.py, on 3.11 and 3.10, which the marker allows. '
            'This guard takes selection and extras from the YAML, not from what a given '
            "cell resolves to, so in general it does not model markers (see this module's "
            'docstring); for PyPCAPFile the workflow bypasses the marker itself, so that '
            'caveat leaves no gap here. test, integration and gate stay dark on purpose, '
            "per #751's ruling that per-engine coverage gets its own job rather than one "
            'more install line on any of them.'
        ),
    ),
    'HAS_MYPY': Exclusion(
        dark={'test': ('mypy',), 'gate': ('mypy',)},
        reason=(
            'Not a missing *runtime* dependency, and not a gap an install line fixes. '
            'mypy is a type checker: the method it gates runs mypy over the generated '
            'pcapkit/const/reg/apptype/apptype.py and requires a clean result (#770), '
            'which is a lint question asked from a unit test rather than a code path '
            'pcapkit executes. It belongs to the lint tier accordingly -- a Pipfile '
            '[dev-packages] entry that `make mypy` resolves, and a direct '
            '"pip install -U vermin pylint mypy bandit" in lint.yml -- and no '
            'pyproject.toml extra declares it at all.\n\n'
            'So the fix this guard would otherwise propose -- put an extra carrying mypy '
            "on a pytest job's install line -- is the wrong one, and declining it is what "
            'this entry records. A pytest leg that installed mypy would pay for a second, '
            'slower copy of a check lint.yml already runs across the whole package, and it '
            'would make every unit-test leg depend on the type checker resolving. Note too '
            'that lint.yml runs no pytest at all, so pytest_jobs() never sees the one job '
            'that does install mypy: an extra added for its benefit would satisfy this '
            'guard without changing what runs anywhere. What the gate buys instead is that '
            'the check runs wherever mypy happens to be importable -- a developer '
            "checkout, `make mypy`'s own environment -- and skips *visibly* where it is "
            'not. Visibly is the whole point of #779: an inline try/except ImportError '
            'skipTest works but is invisible to this module by construction, since '
            '_gates_of() walks a decorator list and never a function body. That is the dark-test hazard #745 exists to stop.\n\n'
            'The sibling isort check (#766) had the identical invisible shape and was '
            'fixed the other way -- a HAS_ISORT gate plus isort in the test extra, so it '
            'is a satisfied gate with no entry here. The two rulings disagree for a '
            'reason that is specific to this paragraph rather than to lint tools in '
            'general: the "second copy of a check lint.yml already runs" argument above '
            'is what declines mypy, and lint.yml installs no isort at all (its header '
            'records that deliberately -- isort appears only in cron-vendor.yml, as a '
            'formatter rather than as a check), so for isort there was no first copy to '
            'defer to and excluding it would have left `make isort` verified nowhere. '
            'This entry is therefore narrow: it is not a precedent that a gate on a lint '
            'tool gets excluded, only that a gate duplicating an existing lint.yml check '
            'does.\n\n'
            'test and gate are the jobs whose selection reaches '
            'tests/vendor/test_vendor_reg_apptype_generator_unit.py -- test by its '
            'ignore shape, gate by running the whole suite. engine-tests runs one '
            'explicit TEST_PATHS list per matrix.engine cell (#849), and none names '
            'tests/vendor/, so it never reaches this gate; integration and pypcap-parity '
            'select by fixture tier and never collect that module. That is why none of '
            'them is listed, and '
            ':meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests\
.test_each_exclusion_still_describes_a_gap_that_is_really_there` fails if that '
            'stops being true. If a lint extra is ever declared in pyproject.toml, the '
            'right change is to delete this entry and let the gap close on its own rather '
            'than to widen it.'
        ),
    ),
    'HAS_PYLINT': Exclusion(
        dark={'project-tests': ('pylint',), 'gate': ('pylint',)},
        reason=(
            'The method it gates (#1923) looks every pylint pragma name in pcapkit/ up in '
            "pylint's own message store, with the plugins `make pylint` loads, so it needs "
            'pylint, which no pytest job installs. pylint is a lint-tier tool, as mypy is: '
            'a Pipfile [dev-packages] entry that `make pylint` resolves, and a direct '
            '"pip install -U vermin pylint mypy bandit" in lint.yml, which runs no pytest; '
            'no pyproject.toml extra declares it. The argument that declines HAS_MYPY above '
            'declines it here: lint.yml already runs pylint over the whole package, and an '
            'unknown pragma name shows there as W0012 unknown-option-value, so a pytest leg '
            'that installed pylint would pay for a second copy of that check. What runs '
            'instead is the ungated check in the same module, a project pin that '
            'project-tests runs (#1954), which holds each '
            'pragma name to the pinned KNOWN_MESSAGES list; the lookup keeps that list '
            'honest wherever pylint is importable, a developer checkout included, and skips '
            'visibly elsewhere.'
        ),
    ),
}


class PyPyExclusion(NamedTuple):
    """A distribution :file:`pyproject.toml`'s markers leave out on PyPy, and CPython keeps."""

    #: The Python version PyPy goes without it from, or :data:`None` on every one.
    since: 'Optional[str]'
    #: The ``ALL``-tier modules with a gate needing it, which skip on those PyPy legs.
    #: Checked for exact equality against :func:`pypy_dark_modules`.
    modules: 'tuple[str, ...]'
    #: Why the markers leave it out. Prose, for the next reader.
    reason: 'str'


#: What PyPy goes without, which :func:`dependency_gate_gaps` credits every leg
#: with, since it evaluates no marker.
#: :file:`tests/project/test_pypy312_cryptography_3201.py` derives the keys
#: and ``since`` from :file:`pyproject.toml`, and
#: :meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests.test_each_pypy_exclusion_names_the_modules_dark_on_pypy`
#: the ``modules``.
PYPY_EXCLUSIONS = {
    'lxml': PyPyExclusion(
        since=None, modules=(),
        reason='PyPI has no PyPy 8 wheel of it, so the test extra carries it on CPython only (#1958).',
    ),
}


class Requirement(NamedTuple):
    """One requirement string of an extra, split into what matching needs."""

    #: PEP 503 normalised distribution name.
    name: 'str'
    #: Extras asked of it, e.g. ``{'html5lib'}`` for ``beautifulsoup4[html5lib]``.
    extras: 'frozenset[str]'
    #: The environment marker, when there was one. Kept for diagnostics only --
    #: see this module's docstring on why markers are not evaluated.
    marker: 'Optional[str]'
    #: The requirement exactly as :file:`pyproject.toml` spells it.
    text: 'str'


class Gate(NamedTuple):
    """One gate set by a ``skipUnless`` decorator in the suite."""

    #: The flag name, e.g. ``'HAS_CRYPTO'``, or an inline condition's source text.
    flag: 'str'
    #: Module holding the decorator, relative to :data:`~tests._tiers.ROOT`.
    module: 'str'
    #: Line the decorated definition starts on.
    lineno: 'int'
    #: Enclosing class name, for a method-level gate and for a class-level gate
    #: alike; :data:`None` for a module-level function.
    class_name: 'Optional[str]'
    #: The decorated function's name, or :data:`None` for a class-level gate.
    func_name: 'Optional[str]'
    #: The module name a ``<module>.HAS_*`` gate reads its flag from, e.g. ``'edge'``.
    via: 'Optional[str]' = None


class Job(NamedTuple):
    """A job of :data:`WORKFLOW` that runs :program:`pytest`.

    Normally one :class:`Job` per YAML job -- but ``engine-tests`` (#849) is
    not one static install line and one static selection: each
    ``matrix.engine`` cell installs a different extra and runs a different,
    explicit list of tests, so :func:`pytest_jobs` yields one
    :class:`Job` per engine for it, all sharing the one YAML job ``name``.
    That is deliberate rather than an oddity to special-case away:
    :func:`dependency_gate_gaps` aggregates by ``(flag, job.name)``, and a gate
    reached by *any* of a job's per-engine variants is exactly what "this job
    reaches this gate" has to mean when one job's cells do not all install
    and select the same thing.

    """

    #: Job name as the workflow spells it.
    name: 'str'
    #: Extras of its ``pip install -e '.[...]'`` line, in declaration order.
    extras: 'tuple[str, ...]'
    #: How the job selects tests: ``'fixture-tier'`` when it asks
    #: :func:`~tests._tiers.fixture_tier_paths` for the selection,
    #: ``'ignore'`` when it subtracts ``--ignore`` flags from the whole suite,
    #: ``'whole-suite'`` when it passes no selection at all, ``'explicit'``
    #: when it names literal test-file paths (see :attr:`paths`), and
    #: ``'project-pins'`` when it runs what :func:`~tests._tiers.project_pin_paths`
    #: prints (#1954), a :func:`~tests._tiers.project_pin_half` per cell (#2798).
    selection: 'str'
    #: The literal ``TEST_PATHS`` entries of an ``'explicit'`` selection, test files
    #: and node IDs (#3726), empty for every other shape. :func:`job_reaches` reads
    #: them as it reads a ``'fixture-tier'`` selection.
    paths: 'tuple[str, ...]' = ()
    #: The test tier a ``'fixture-tier'`` selection is limited to on every leg
    #: (#1958): ``'ALL'`` for a job none of whose legs is ``latest``, which asks
    #: :func:`~tests._tiers.fixture_tier_paths` for that tier alone, :data:`None`
    #: for one whose ``latest`` leg asks for every tier, and for every other shape.
    tier: 'Optional[str]' = None
    #: Extras of the job's ``latest``-only install step (#1958), empty when it has
    #: none. That leg's selection holds every other leg's, so a gate the job
    #: reaches runs there with these installed; see :func:`dependency_gate_gaps`.
    latest_extras: 'tuple[str, ...]' = ()


class Gap(NamedTuple):
    """A gated test a job reaches without installing what it is gated on."""

    #: The flag.
    flag: 'str'
    #: The job that reaches it.
    job: 'str'
    #: Top-level packages the job does not install, sorted.
    missing: 'tuple[str, ...]'
    #: The gates this applies to, sorted by module and line.
    gates: 'tuple[Gate, ...]'


class AmbiguousProvider(NamedTuple):
    """A satisfied gate resolved through an import name more than one distribution ships.

    Not a :class:`Gap` -- the job in question *did* install something that
    provides the module, so :func:`dependency_gate_gaps` calls it satisfied.
    What this reports is the question that function never asks: whether the
    thing it installed is the *right* one of several possible providers, or
    merely one of them.

    """

    #: The flag.
    flag: 'str'
    #: The job whose install line satisfied it.
    job: 'str'
    #: The import name more than one *distribution* ships.
    module: 'str'
    #: Every distribution :func:`extras_providing`/:func:`dependency_gate_gaps`
    #: would credit with shipping ``module`` -- the *unnarrowed* set, keyed on
    #: ``module``'s top-level package the way that function always is.
    providers: 'frozenset[str]'
    #: Of those, the ones the job's install line resolves. What
    #: :func:`dependency_gate_gaps` treats as proof the gate is satisfied.
    satisfied: 'frozenset[str]'
    #: The distribution(s) that would *genuinely* leave the flag true --
    #: :func:`module_providers`'s exact-path-aware reading of ``module``, minus
    #: whatever :func:`module_flag_exclusions` says this flag needs absent.
    #: ``satisfied`` is flagged as ambiguous precisely when it disagrees with
    #: this set: resolving to something outside it, or to more than one thing
    #: even inside it.
    valid: 'frozenset[str]'


def requirement_key(text: 'str') -> 'Requirement':
    """Split one requirement string into a :class:`Requirement`.

    Deliberately not a PEP 508 parser: it handles what the extras in
    :file:`pyproject.toml` use -- a name, optional bracketed extras, an
    optional version specifier, and an optional ``;`` marker -- and normalises
    the name per PEP 503 so ``pcap-ct``, ``pcap_ct`` and ``PCAP.CT`` compare
    equal. Anything it cannot split yields a :class:`Requirement` whose name is
    the stripped text, which fails to match rather than matching wrongly.

    """
    body, _, marker = text.partition(';')
    body = body.strip()
    marker = marker.strip() or None

    match = re.match(r'^([A-Za-z0-9._-]+)\s*(?:\[([^]]*)\])?', body)
    if match is None:
        return Requirement(body, frozenset(), marker, text)

    name = re.sub(r'[-_.]+', '-', match.group(1)).lower()
    extras = frozenset(
        re.sub(r'[-_.]+', '-', part.strip()).lower()
        for part in (match.group(2) or '').split(',') if part.strip()
    )
    return Requirement(name, extras, marker, text)


def provided_by(requirements: 'tuple[Requirement, ...]', provider: 'str') -> 'bool':
    """Whether ``requirements`` installs ``provider``.

    ``provider`` is spelled as a requirement too, so ``'beautifulsoup4'`` is
    satisfied by ``beautifulsoup4[html5lib]`` -- asking for an extra installs
    the base distribution -- while ``'beautifulsoup4[html5lib]'`` is *not*
    satisfied by plain ``beautifulsoup4``. That asymmetry is the whole point:
    it is what separates ``HAS_CRAWLER_DEPS``, which the ``test`` extra
    satisfies, from ``HAS_VENDOR_DEPS``, which needs ``vendor`` as well.

    """
    wanted = requirement_key(provider)
    return any(
        candidate.name == wanted.name and wanted.extras <= candidate.extras
        for candidate in requirements
    )


def _strip_comment(line: 'str') -> 'str':
    """``line`` up to its first ``#`` that an even number of double quotes precedes, since no backslash escapes
    one."""
    quoted = False
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif char == '#' and not quoted:
            return line[:index]
    return line


def _toml_array(text: 'str', name: 'str') -> 'Optional[tuple[Requirement, ...]]':
    """The ``name = [ ... ]`` array in ``text`` of double-quoted strings, none holding an escaped quote.

    A targeted scan rather than :mod:`tomllib`, which is 3.11+ while the oldest
    leg to run the suite is 3.8 (``test-ktlo``'s, #1633, #1738) -- and a guard that skips on
    some legs is the shape of invisibility this whole module exists to remove.
    Comments are stripped first, quote-aware, because the arrays here are
    heavily annotated; the brackets inside ``"requests[socks]"`` are what makes
    a naive "up to the first ``]``" slice wrong.

    """
    match = re.search(rf'(?m)^{re.escape(name)}\s*=\s*\[', text)
    if match is None:
        return None

    depth = 0
    body = []  # type: list[str]
    for line in text[match.end() - 1:].splitlines(keepends=True):
        stripped = _strip_comment(line)
        body.append(stripped)
        for char in stripped:
            if char == '[':
                depth += 1
            elif char == ']':
                depth -= 1
        if depth <= 0:
            break
    return tuple(requirement_key(item) for item in re.findall(r'"([^"]*)"', ''.join(body)))


def _toml_section(text: 'str', header: 'str') -> 'str':
    """The body of TOML table ``header``, up to the next table header."""
    match = re.search(rf'(?ms)^\[{re.escape(header)}\]\n(.*?)(?=^\[|\Z)', text)
    if match is None:
        raise AssertionError(f'{PYPROJECT} has no [{header}] table')
    return match.group(1)


@functools.lru_cache(maxsize=1)
def declared_requirements() -> 'dict[str, tuple[Requirement, ...]]':
    """Extra name -> its requirements, with :data:`CORE` for the base install."""
    text = PYPROJECT.read_text(encoding='utf-8')

    core = _toml_array(_toml_section(text, 'project'), 'dependencies')
    if core is None:
        raise AssertionError(f'{PYPROJECT} declares no [project] dependencies')

    declared = {CORE: core}
    extras = _toml_section(text, 'project.optional-dependencies')
    for name in re.findall(r'(?m)^([A-Za-z0-9._-]+)\s*=\s*\[', extras):
        requirements = _toml_array(extras, name)
        assert requirements is not None  # it was just matched
        declared[name] = requirements
    return declared


def _top_level_providers(module: 'str') -> 'tuple[str, ...]':
    """:data:`MODULE_PROVIDERS`'s entry for ``module``'s top-level package.

    The one place that table is subscripted, so that a module nobody has mapped
    fails with a message naming it and naming the fix rather than with a bare
    ``KeyError: 'mypy'`` out of a dict lookup three call sites deep. Auditing
    gates is the whole purpose of this module, so crashing opaquely on the first
    unrecognised one is the worst answer available; #779 is what that cost, and
    :func:`_disqualified_providers` below is the message shape this follows.

    For a mapped module it is the same tuple a subscript returns, so only the
    failure for an unmapped one differs from a bare lookup.

    """
    top_level = module.partition('.')[0]
    try:
        return MODULE_PROVIDERS[top_level]
    except KeyError:
        raise AssertionError(
            f'{module!r} has no MODULE_PROVIDERS entry (looked up under its top-level '
            f'{top_level!r}), so nothing here knows which distribution ships it or which '
            f'extra would install it. Add a MODULE_PROVIDERS[{top_level!r}] entry naming '
            f'the requirement string(s) that provide it -- and, when no pyproject.toml '
            f'extra carries any of them, a DEPENDENCY_GATE_EXCLUSIONS entry for the flag '
            f'saying why the jobs reaching its gates decline it. A flag whose condition no '
            f'extra could ever satisfy belongs in NON_DISTRIBUTION_FLAGS instead.'
        ) from None


def module_providers(module: 'str') -> 'frozenset[str]':
    """Every distribution (or :data:`CORE`) :data:`MODULE_PROVIDERS` says could ship ``module``.

    Unlike :func:`extras_providing`, keyed on the dotted path *exactly as given*
    when :data:`MODULE_PROVIDERS` has a dedicated entry for it -- ``pcap._pcap``
    resolves to ``('pcap-ct',)`` alone rather than falling back to plain
    ``pcap``'s two-wide entry. Falls back to the top-level package otherwise,
    the same rule :func:`extras_providing` always uses, which is what makes an
    unmapped module a failure there rather than a silent pass here too (the
    fallback goes through :func:`_top_level_providers`, so it raises the same
    :exc:`AssertionError` naming the module that that function's own lookup
    does).

    :func:`ambiguous_satisfactions` is the reason this exists: it needs the
    narrower, exact-path answer to tell a distribution that genuinely,
    uniquely ships a submodule apart from the wider set that merely ships its
    top-level package -- see that function's own docstring.

    """
    return frozenset(MODULE_PROVIDERS.get(module, _top_level_providers(module)))


def contested_imports() -> 'frozenset[str]':
    """What :data:`MUTUALLY_EXCLUSIVE_IMPORTS` should be, derived rather than trusted.

    For each :data:`MODULE_PROVIDERS` entry, counts how many of its
    alternative requirement strings some declared extra provides --
    not how many alternatives the entry merely lists. ``html5lib``'s two
    alternatives (``beautifulsoup4[html5lib]``, plain ``html5lib``) resolve to
    one *live* distribution, because pyproject.toml never declares bare
    ``html5lib`` under any extra; ``pcap``'s two (``pypcap``, ``pcap-ct``)
    resolve to two. A top-level name qualifies once two or more of its
    alternatives are live -- genuinely reachable by installing a real,
    different thing -- which is exactly the question
    :func:`ambiguous_satisfactions` has to ask, and exactly what separates
    ``pcap`` from the ``html5lib`` near-miss automatically.

    This is the liveness half :data:`MUTUALLY_EXCLUSIVE_IMPORTS` does not have
    on its own: a hand-written set can go stale exactly the way this module's
    own docstring warns a skip list does (#745) -- it would not notice a
    *third* contested name go undeclared, only a wrong entry among the ones
    already there. Comparing this function's answer against the hand-written
    set is what closes that gap.

    """
    declared = declared_requirements()

    def _is_live(provider: 'str') -> 'bool':
        return provider == CORE or any(
            provided_by(requirements, provider) for requirements in declared.values())

    contested = set()  # type: set[str]
    for module, providers in MODULE_PROVIDERS.items():
        if sum(1 for provider in providers if _is_live(provider)) >= 2:
            contested.add(module.partition('.')[0])
    return frozenset(contested)


@functools.lru_cache(maxsize=None)
def extras_providing(module: 'str') -> 'frozenset[str]':
    """Every extra (or :data:`CORE`) whose requirements make ``module`` importable.

    Raises :exc:`AssertionError` -- through :func:`_top_level_providers`, which
    names the module and the table to add it to -- for a module with no
    :data:`MODULE_PROVIDERS` entry, which is what makes a newly gated dependency
    a failure rather than a pass. An entry no extra carries is a different thing
    and is *not* an error: it resolves to the empty set, so every job reaching
    the gate is reported as a :class:`Gap`, which is what ``mypy`` is.

    """
    providers = _top_level_providers(module)
    declared = declared_requirements()
    satisfying = set()  # type: set[str]
    for provider in providers:
        if provider == CORE:
            # Not a distribution name to look up: `pip install -e .` installs
            # it whatever extras follow, so only CORE itself provides it.
            satisfying.add(CORE)
            continue
        satisfying.update(name for name, requirements in declared.items()
                          if provided_by(requirements, provider))
    return frozenset(satisfying)


#: The functions asking whether a module is importable.
_PROBES = frozenset({'find_spec', 'import_module'})
#: The decorator a gate is read from.
_SKIPS = frozenset({'skipUnless'})
#: What :func:`_probed_modules` yields for a probe whose module it cannot read, so that the probe still gates.
_UNREAD = '<unread>'
#: Functions reaching the namespace they are called in, with no binding of a name in it written: ``locals()`` at
#: module level is the module's.
_NAMESPACE_WRITERS = frozenset({'globals', 'locals'})
#: Attributes holding a module's namespace: a function's ``__globals__``, a frame's ``f_globals`` and ``f_locals``.
_NAMESPACES = frozenset({'__globals__', 'f_globals', 'f_locals'})
#: Functions reaching the namespace of the object they are given first, ``vars()`` the caller's where it is given
#: none, and attributes holding an object's: the module's only where that object is :func:`the module <_the_module>`,
#: since the suite reads them on other objects.
_OBJECT_WRITERS = frozenset({'vars', 'setattr', 'delattr'})
_OBJECT_NAMESPACES = frozenset({'__dict__', '__setattr__', '__delattr__'})
#: Functions running code in the namespace they are given as globals, the caller's where that is none or None.
_RUNNERS = frozenset({'exec', 'eval'})
#: What sets or deletes an attribute it is given by name, called by any name (#4239).
_WRITERS = frozenset({'setattr', 'delattr'})
#: ``super``, called by any name (#4239).
_SUPER = frozenset({'super'})
#: What binds the name its ``name`` field holds, the ``match`` captures from 3.10.
_NAMED_BINDERS = tuple(getattr(ast, kind) for kind in (
    'FunctionDef', 'AsyncFunctionDef', 'ClassDef', 'ExceptHandler', 'MatchAs', 'MatchStar') if hasattr(ast, kind))
#: A ``case {..., **rest}`` pattern, from 3.10; an empty tuple, which nothing is an instance of, before.
_MATCH_MAPPING = getattr(ast, 'MatchMapping', ())
#: A ``match`` statement and its ``case`` clause, from 3.10; empty before.
_MATCH = tuple(getattr(ast, kind) for kind in ('Match',) if hasattr(ast, kind))
_MATCH_CASE = tuple(getattr(ast, kind) for kind in ('match_case',) if hasattr(ast, kind))
#: A ``try`` statement, its ``except*`` form from 3.11 too.
_TRY = tuple(getattr(ast, kind) for kind in ('Try', 'TryStar') if hasattr(ast, kind))
#: The exceptions a handler catching an absent module's :exc:`ImportError` may name.
_IMPORT_ERRORS = frozenset({'ImportError', 'ModuleNotFoundError', 'Exception', 'BaseException'})


class _Probes(collections.abc.Mapping):
    """The :func:`~tests._tiers.call_aliases` of one module for :data:`_PROBES`, read the first time a call
    by a bare name asks: most modules gate on no such call, and their trees are never walked for it."""

    def __init__(self, tree: 'ast.Module', source: 'str') -> None:
        self._tree, self._source = tree, source
        self._aliases = None  # type: Optional[dict[str, frozenset[str]]]

    def _read(self) -> 'dict[str, frozenset[str]]':
        if self._aliases is None:
            self._aliases = _call_aliases(self._tree, _PROBES, self._source)
        return self._aliases

    def __getitem__(self, name: 'str') -> 'frozenset[str]':
        return self._read()[name]

    def __iter__(self) -> 'Iterator[str]':
        return iter(self._read())

    def __len__(self) -> 'int':
        return len(self._read())


class _Sequence(tuple):  # type: ignore[type-arg]
    """What a name bound to a tuple of strings holds: its strings, any one of which an element of it is. A name
    holding a string holds a plain tuple of it, since an element or a slice of a string, or a loop over one, reads
    a part of it this scan does not name."""

    __slots__ = ()


class _Binding(NamedTuple):
    """One binding of a name, as :func:`_bindings` finds them."""

    #: Where it is, so that the bindings of a scope are read in the order Python runs them.
    position: 'tuple[int, int]'
    #: What binds the name: a ``Name`` target, a ``def`` or ``class``, an import, a capture, a ``global``.
    node: 'ast.AST'
    #: What a plain assignment binds the name to, or what a ``for`` loop runs it over; :data:`None` for any other.
    value: 'Optional[ast.expr]'
    #: Whether :attr:`value` is what a ``for`` loop runs the name over.
    iterates: 'bool'


class _Helper(NamedTuple):
    """A module-level helper, as :func:`_scan` finds them."""

    #: Its ``def``, or the ``lambda`` its name is bound to.
    node: 'ast.FunctionDef | ast.Lambda'
    #: What each defaulted parameter's default holds, read where Python evaluates it: in the module, never in a
    #: caller.
    defaults: 'dict[str, tuple[str, ...]]'


class _Module(NamedTuple):
    """One module, as :func:`_scan` reads it: what a helper's free names and the helpers it calls resolve to,
    since Python resolves them in the module, never in the caller."""

    #: What each name bound at module level holds, as :func:`_scope_strings` reads it.
    names: 'dict[str, tuple[str, ...]]'
    #: Each name bound at module level to a ``def``, a ``class`` or a ``lambda``, and its :class:`_Helper`;
    #: :data:`None` for one this scan cannot follow, so that a call of it is :data:`_UNREAD`.
    helpers: 'dict[str, Optional[_Helper]]'
    #: Names bound only to a probe, the :func:`~tests._tiers.call_aliases` of :data:`_PROBES`.
    probes: 'Mapping[str, frozenset[str]]'
    #: The names :func:`_settled` finds bound once at module level and rebound nowhere.
    settled: 'frozenset[str]'
    #: Each ``def`` and ``class``, by ``id``, and the names bound in the scopes around it short of the module,
    #: where its decorators are evaluated.
    around: 'Mapping[int, frozenset[str]]'
    #: Whether a probe calls the one it names, as :class:`_Trust` reads it; a call of any other is :data:`_UNREAD`.
    trust: 'Callable[[ast.Call], bool]'


def _module_probes(node: 'ast.AST', probes: 'Mapping[str, frozenset[str]]') -> 'bool':
    """Whether ``node`` is a call that asks whether a module is importable: one of :data:`_PROBES` called as an
    attribute, through ``getattr``, or by a name of ``probes``, their :func:`~tests._tiers.call_aliases`."""
    return isinstance(node, ast.Call) and bool(_tiers.referenced(node.func, _PROBES, probes))


#: Each of :data:`_PROBES` by the dotted name an import of it spells.
_PROBE_PATHS = frozenset({'importlib.util.find_spec', 'importlib.import_module'})
#: The attributes of :mod:`sys` an import searches: a write of any changes what a probe finds.
_SEARCHED = frozenset({'path', 'meta_path', 'path_hooks', 'path_importer_cache'})
#: The attributes a store of which, on anything, may change what any probe finds: a module's class, a function's
#: code and the importer; ``*`` stands for one the scan cannot spell.
_SPOILERS = frozenset({'__class__', '__code__', '__import__', '*'})
#: The methods of a list or a mapping that leave it as it is, and those of them that compare what they are given
#: with each item or key, read only as :func:`_given_settled` reads it.
_LEAVING = frozenset({'copy', 'count', 'index', 'get', 'keys', 'values', 'items', '__contains__', '__getitem__',
                      '__iter__', '__len__'})
_MATCHING = frozenset({'count', 'index', '__contains__', 'get', '__getitem__'})
#: The hooks ``isinstance`` runs of a class it is given, or of one an ABC among them reaches, each given what it
#: checks.
_HOOKS = frozenset({'__instancecheck__', '__subclasscheck__', '__subclasshook__'})
#: The methods of a namespace of builtins, or of an owner the scan cannot trace, that only read its keys (#4267,
#: #4292).
_NAMESPACE_READS = frozenset({'keys', '__contains__'})
#: The names by which a module reaches a namespace of its own, or a frame's, as a name, an attribute, a string or an
#: import; ``vars`` too where it is not called on something (#4267).
_OWN_NAMESPACE = frozenset({'globals', 'locals', 'f_locals', 'f_globals', 'f_back', '__globals__', 'gi_frame',
                            'cr_frame', 'ag_frame', 'tb_frame', 'getargvalues', 'modules', '__import__',
                            'import_module', 'getmodule', 'resolve_name', 'locate', '__main__'})
#: The members of :mod:`gc` that give out no object, so no namespace a reader may be rebound through (#4290).
_GC_LEAVING = frozenset({'collect', 'disable', 'enable', 'isenabled', 'freeze', 'unfreeze', 'get_freeze_count',
                         'get_count', 'get_threshold', 'set_threshold', 'get_debug', 'get_stats', 'is_tracked',
                         'is_finalized'})
#: The methods of a namespace, ``vars()`` or a ``__dict__``, its copy or a value out of either, that give a value of
#: it, and those of a copy that write only the copy.
_VALUE_READS = frozenset({'get', 'items', 'values', 'pop', 'popitem', 'setdefault', '__getitem__'})
_COPY_WRITES = frozenset({'update', 'clear', '__setitem__', '__delitem__', '__ior__'})
#: The builtins that give only a key or a count of a namespace, those that only read a value, ``format`` the first it
#: is given only, and those that only read a module given them, as :mod:`sys` or :mod:`importlib`.
_KEY_READERS = frozenset({'len', 'list', 'iter', 'sorted', 'tuple', 'set'})
_VALUE_READERS = frozenset({'isinstance', 'id', 'repr', 'type', 'len', 'hasattr', 'dir', 'str', 'bool', 'callable',
                            'print', 'format'})
_MODULE_READERS = frozenset({'vars', 'getattr', 'hasattr', 'isinstance', 'id', 'repr', 'type', 'dir'})
#: The attributes of :mod:`sys` a probe reads, judged as a value of it where reached off it.
_PROBED = _SEARCHED | frozenset({'modules'})
#: The modules under :mod:`importlib` a chain off it may name, :data:`_FROZEN`'s too.
_IMPORTLIB_MODULES = frozenset({'abc', 'machinery', 'metadata', 'readers', 'resources', 'simple', 'util',
                                '_abc', '_bootstrap', '_bootstrap_external', '_imp', 'zipimport'})
#: The modules of the import machinery read by an :mod:`importlib` name: one the interpreter also binds them by, as
#: JarryShaw/DictDumper@e8f152c reads ``_frozen_importlib`` as ``importlib._bootstrap`` (#4250), or, for
#: :mod:`zipimport`, whose importer leads ``sys.path_hooks``, one under :mod:`importlib` (#4290).
_FROZEN = {'_frozen_importlib': 'importlib._bootstrap', '_frozen_importlib_external': 'importlib._bootstrap_external',
           '_imp': 'importlib._imp', 'zipimport': 'importlib.zipimport'}


def _also(paths: 'frozenset[str]') -> 'frozenset[str]':
    """``paths``, dotted names, and what each is as well: :mod:`sys` from an attribute ``sys`` of another module on,
    as ``os.sys.path`` is ``sys.path``, or one the scan cannot spell, as ``getattr(os, k)`` may be (#4292), and a
    module of :data:`_FROZEN` by its :mod:`importlib` name (#4250)."""
    if not any('.sys' in path or '.*' in path or path.partition('.')[0] in _FROZEN for path in paths):
        return paths
    found = set(paths)
    for path in paths:
        parts = path.split('.')
        if parts[0] in _FROZEN:
            parts[:1] = _FROZEN[parts[0]].split('.')
            found.add('.'.join(parts))
        for part in ('sys', '*'):
            if part in parts[1:]:
                found.add('.'.join(['sys', *parts[len(parts) - parts[::-1].index(part):]]))
    return frozenset(found)


#: The attributes of the standard library that hold :mod:`builtins` under another name, as
#: JarryShaw/DictDumper@3fc43f3 found them (#4292).
_BUILTINS_HELD = frozenset({'enum.bltns'})
#: The builtins the import machinery loads, as ``PathFinder`` loads ``isinstance``: each global a function of
#: :mod:`importlib._bootstrap`, :mod:`importlib._bootstrap_external` or :mod:`importlib.util` loads from
#: :mod:`builtins`, by :mod:`dis`, but ``print``, loaded only under ``-v`` (JarryShaw/DictDumper@3fc43f3, #4292).
_MACHINERY_BUILTINS = frozenset({
    'AttributeError', 'DeprecationWarning', 'EOFError', 'Exception', 'FileExistsError', 'FileNotFoundError',
    'ImportError', 'ImportWarning', 'IndexError', 'KeyError', 'ModuleNotFoundError', 'NotADirectoryError',
    'NotImplemented', 'NotImplementedError', 'OSError', 'PermissionError', 'RecursionError', 'RuntimeError',
    'StopIteration', 'TypeError', 'ValueError', '__import__', 'any', 'bool', 'bytearray', 'compile', 'delattr', 'dict',
    'exec', 'getattr', 'hasattr', 'hash', 'id', 'int', 'isinstance', 'iter', 'len', 'list', 'max', 'memoryview', 'next',
    'object', 'range', 'repr', 'reversed', 'set', 'setattr', 'sorted', 'staticmethod', 'str', 'super', 'tuple', 'type',
    'vars'})
#: The callables :meth:`_Trust._reach` reads as giving the module, or the attribute, the string they are given names.
_FETCHERS = frozenset({'__import__', 'import_module', 'resolve_name', 'locate'})


def _builtins_path(path: 'str') -> 'bool':
    """Whether the dotted ``path`` may name :mod:`builtins` or its namespace: one with a part ``builtins``,
    ``__builtins__`` or one the scan cannot spell, as ``inspect.builtins``, or one off :data:`_BUILTINS_HELD`
    (#4292)."""
    parts = path.split('.')
    return bool({'builtins', '__builtins__', '*'} & set(parts)) or any(
        '.'.join(parts[:index]) in _BUILTINS_HELD for index in range(2, len(parts) + 1))


def _builtins_space(node: 'Optional[ast.AST]') -> 'bool':
    """Whether ``node`` is an item or ``get`` of anything by the key ``__builtins__``, the namespace of
    :mod:`builtins`, as ``f.__globals__['__builtins__']`` is (#4292)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('get', '__getitem__'):
        return bool(node.args) and _spelt(node.args[0], _RAISES) == '__builtins__'
    return isinstance(node, ast.Subscript) and _spelt(node.slice, _RAISES) == '__builtins__'


def _probe_paths(name: 'str', tree: 'ast.Module', seen: 'frozenset[str]' = frozenset()) -> 'Optional[frozenset[str]]':
    """The dotted names ``name`` holds where ``tree`` binds it, in any scope, only by imports, or once by an
    assignment of a chain of attributes off such a name, as ``u = importlib.util``, or a ``getattr`` of one by a
    constant name (:func:`_probe_key`); :data:`None` otherwise."""
    paths = _imported(tree).get(name)
    if paths is not None:
        return paths
    bound = _bindings_of(tree).get(name, ())
    if len(bound) != 1 or bound[0] is None or name in seen:
        return None
    head, _, rest = _probe_key(bound[0]).partition('.')
    found = _probe_paths(head, tree, seen | {name}) if head else None
    return None if found is None else frozenset(f'{path}.{rest}' if rest else path for path in found)


def _own_keys(tree: 'ast.Module') -> 'tuple[frozenset[str], ast.Module]':
    """The names a module-level store by a constant key into ``globals()``, ``vars()`` or ``locals()`` of ``tree``
    sets, and a copy of ``tree`` without those stores, which :func:`_namespace_written` reads for any other write of
    the module's namespace, as JarryShaw/DictDumper@ff85eb6 reads a write by a key it spells (#4241)."""
    rest = copy.deepcopy(tree)
    keys = set()  # type: set[str]
    kept = []  # type: list[ast.stmt]
    for statement in rest.body:
        target = statement.targets[0] if isinstance(statement, ast.Assign) and len(statement.targets) == 1 else None
        if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Call) and not target.value.args
                and not target.value.keywords and isinstance(target.value.func, ast.Name)
                and target.value.func.id in ('globals', 'vars', 'locals') and isinstance(target.slice, ast.Constant)
                and isinstance(target.slice.value, str)):
            keys.add(target.slice.value)
        else:
            kept.append(statement)
    rest.body = kept
    return frozenset(keys), rest


def _probe_key(func: 'ast.expr') -> 'str':
    """The name or dotted chain a probe is called by, a ``getattr`` of one by a constant name too; empty for any
    other."""
    if isinstance(func, ast.NamedExpr):
        func = func.value
    if (isinstance(func, ast.Call) and isinstance(func.func, ast.Name) and func.func.id == 'getattr'
            and len(func.args) == 2 and isinstance(func.args[1], ast.Constant)
            and isinstance(func.args[1].value, str) and _dotted(func.args[0])):
        return f'{_dotted(func.args[0])}.{func.args[1].value}'
    return _dotted(func)


def _import_time(tree: 'ast.Module') -> 'ast.Module':
    """A copy of ``tree`` holding only what may run as it is imported, when a flag and a ``skipUnless`` are read:
    the body of a ``def`` stays only where a name or attribute of its name is read in what stays, and a method's
    also where Python may call it unnamed, as ``print`` calls ``write`` (#4252): where its class's name is read in
    what stays other than as a base or a whole annotation, the class is a base of such a class or has a decorator
    :func:`_unrunning` does not list, or it is ``__init_subclass__`` of a class read at all, or ``__new__`` or
    ``_generate_next_value_`` of one with a base, as of an :class:`~enum.Enum`; every class's where ``globals()``,
    ``locals()`` or ``vars()`` is called, ``__subclasses__`` is read, or ``getattr`` or ``hasattr`` looks up
    ``'__subclasses__'`` or a name not a constant. A ``def`` with such a decorator stays too; what a decorator off
    an import calls is another module's doing, and not read."""
    pruned = copy.deepcopy(tree)
    functions = [node for node in ast.walk(pruned) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    bodies = {id(node): node.body for node in functions}
    owners = {}  # type: dict[int, str]
    for node in ast.walk(pruned):
        statements = list(node.body) if isinstance(node, ast.ClassDef) else []  # type: list[ast.AST]
        while statements:  # a method under an ``if``, ``try`` or ``with`` of the class body too
            item = statements.pop()
            owners[id(item)] = node.name  # type: ignore[attr-defined]
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                statements.extend(child for child in ast.iter_child_nodes(item)
                                  if isinstance(child, (ast.stmt, ast.excepthandler))
                                  or type(child).__name__ == 'match_case')
    decorators = _Decorators(tree)
    named = any(isinstance(node, ast.Constant) and node.value == '__subclasses__' for node in _walked(tree))
    for node in functions:
        node.body = [ast.Pass()]
    while True:
        walked = list(ast.walk(pruned))
        classes = [node for node in walked if isinstance(node, ast.ClassDef)]
        bases = {id(base): _named(base) or getattr(base, 'attr', '') for node in classes for base in node.bases}
        typed = {id(getattr(node, field, None)) for node in walked for field in ('annotation', 'returns')}
        loads = [node for node in walked
                 if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)]
        read = {getattr(node, 'id', getattr(node, 'attr', None)) for node in loads}
        called = {getattr(node, 'id', getattr(node, 'attr', None)) for node in loads
                  if id(node) not in bases and id(node) not in typed} | {
            node.name for node in classes if not all(decorators.unrunning(deco) for deco in node.decorator_list)}
        if named or '__subclasses__' in read or any(isinstance(node, ast.Call) and (
                _dotted(node.func) in ('globals', 'locals', 'vars')
                or _dotted(node.func).rpartition('.')[2] in ('attrgetter', 'methodcaller') and not all(
                    isinstance(item, ast.Constant) and isinstance(item.value, str) for item in node.args)
                or _dotted(node.func).rpartition('.')[2] in ('getattr', 'hasattr') and len(node.args) > 1 and not (
                    isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)
                    and node.args[1].value != '__subclasses__')) for node in walked):
            called |= {node.name for node in classes}  # any class may be called by a name not read
        while True:
            more = {bases[id(base)] for node in classes if node.name in called for base in node.bases} - called
            if not more:
                break
            called |= more
        based = {node.name for node in classes if node.bases or node.keywords}
        kept = [node for node in functions if id(node) in bodies and (
            node.name in read or owners.get(id(node)) in called
            or node.name == '__init_subclass__' and owners.get(id(node)) in read
            or node.name in ('__new__', '_generate_next_value_') and owners.get(id(node)) in based
            or not all(decorators.unrunning(deco) for deco in node.decorator_list))]
        if not kept:
            return pruned
        for node in kept:
            node.body = bodies.pop(id(node))


class _Decorators:
    """Which decorators of a module leave what they decorate unrun (#4252)."""

    def __init__(self, tree: 'ast.Module') -> None:
        self._imported, self._local = _imported(tree), _rebound(tree)
        patchers = _call_aliases(tree, frozenset({'patch'}))
        spaced = functools.partial(_spaced, bound=_bindings_of(tree))
        roots, names, callables = set(), set(), set()  # type: set[str], set[str], set[str]
        for node in _walked(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                callables.add(node.name)
            target, key = None, None  # type: Optional[ast.AST], Optional[ast.AST]
            if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
                target, key = node.value, ast.Constant(node.attr)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                    '__setattr__', '__delattr__'):
                target, key = node.func.value, node.args[0] if node.args else None
            elif isinstance(node, ast.Call) and _dotted(node.func).rpartition('.')[2] in ('setattr', 'delattr'):
                target, key = (node.args[0] if node.args else None), (node.args[1] if len(node.args) > 1 else None)
            elif isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load) and spaced(node.value):
                target, key = spaced(node.value), _key(node)  # ``vars(m)['x'] = f`` (#4260), ``d['x'] = f``
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and spaced(node.target):
                target = spaced(node.target)  # ``d |= {...}`` (#4267)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr not in _LEAVING and spaced(node.func.value) is not None):
                target = spaced(node.func.value)  # ``m.__dict__.update(...)``, ``d.update(...)`` (#4267)
            elif isinstance(node, ast.Call) and _patch_method(node, patchers) in ('', 'object', 'dict', 'multiple'):
                method = _patch_method(node, patchers)
                target = _argument(node, 0, 'in_dict' if method == 'dict' else 'target')
                key = _argument(node, 1, 'attribute') if method == 'object' else None
                if method in ('', 'dict') and isinstance(target, ast.Constant) and isinstance(target.value, str):
                    head, _, key_name = target.value.replace(':', '.').rpartition('.')
                    target, key = ast.Name(head.partition('.')[0] or key_name), ast.Constant(key_name)
                elif isinstance(target, ast.JoinedStr) and target.values:  # an f-string, by what it spells
                    head, tail = (str(getattr(target.values[index], 'value', '')).replace(':', '.')
                                  for index in (0, -1))
                    if isinstance(target.values[0], ast.Constant) and '.' in head:
                        target = ast.Name(head.partition('.')[0])
                    elif isinstance(target.values[-1], ast.Constant) and '.' in tail:
                        key = ast.Constant(tail.rpartition('.')[2])  # its attribute, off a module it cannot spell
                space = _namespace_of(target) if target is not None else None
                target = target if space is None or space is target else space  # as ``patch.dict(vars(m))``
            else:
                continue
            spelt = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else '*'
            root = _chained(target)
            if isinstance(root, ast.Name):
                roots.add(root.id)
                spelt = '' if spelt == '*' else spelt
            names.add(spelt)
        while True:  # a name bound to what holds a ``lambda`` or such a name, other than as what it calls (#4260)
            more = {name for name, bound in _bindings_of(tree).items() if name not in callables and any(
                value is not None and self._holds(value, callables) for value in bound)}
            if not more:
                break
            callables |= more
        self._roots, self._names, self._callables = frozenset(roots), frozenset(names), frozenset(callables)

    @staticmethod
    def _holds(node: 'ast.AST', callables: 'Iterable[str]') -> 'bool':
        """Whether ``node`` holds a ``lambda`` or a name in ``callables``, as a starred argument or an item does; a
        call's function and a name ``node`` binds itself, such as a comprehension variable, do not count (#4260)."""
        called = {id(item.func) for item in ast.walk(node) if isinstance(item, ast.Call)}
        inner = {item.id for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}
        return any(isinstance(item, ast.Lambda) or isinstance(item, ast.Name) and item.id in callables
                   and item.id not in inner and id(item) not in called for item in ast.walk(node))

    def chain(self, node: 'ast.AST') -> 'bool':
        """Whether ``node`` is a name or attribute chain off one bound only by imports, which the module stores to,
        ``setattr`` or ``delattr`` on at no prefix and by no name the chain holds."""
        root, parts = node, set()  # type: ast.AST, set[str]
        while isinstance(root, ast.Attribute):
            parts.add(root.attr)
            root = root.value
        return (isinstance(root, ast.Name) and root.id in self._imported and root.id not in self._roots
                and '*' not in self._names and not parts & self._names)

    def unrunning(self, deco: 'ast.expr') -> 'bool':
        """Whether ``deco`` leaves what it decorates unrun, as another module's doing: a builtin's name the module
        never binds, a chain :meth:`chain` trusts, or a call of one given nothing holding a ``lambda`` or a name the
        module binds by ``def``, ``class`` or to a ``lambda``; any other, as a ``lambda``, an item, a name of the
        module, or a builtin's name an import binds, which counts as off an import, may call it."""
        if isinstance(deco, ast.Call):
            return self.chain(deco.func) and not any(
                isinstance(node, ast.Lambda) or isinstance(node, ast.Name) and node.id in self._callables
                for item in (*deco.args, *(keyword.value for keyword in deco.keywords)) for node in ast.walk(item))
        return self.chain(deco) or isinstance(deco, ast.Name) and deco.id not in self._local


def _literal(node: 'ast.AST') -> 'bool':
    """Whether ``node`` is a constant, or a tuple, list or set display of them, whose method a value compared with
    it is given runs none of the module's code (#4252)."""
    return isinstance(node, ast.Constant) or isinstance(node, (ast.Tuple, ast.List, ast.Set)) and all(
        _literal(item) for item in node.elts)


#: The builtins giving a namespace of the scope they are called in.
_SCOPES = frozenset({'locals', 'vars', 'globals'})


def _lambda_calls(node: 'ast.Lambda', names: 'set[str]') -> 'set[str]':
    """Which of ``names``, the parameters of ``node``, its body may call: each it loads anywhere but as what a
    ``lambda`` returns, or a branch of an ``if`` expression that is, since what is given or holds it may call it, or
    stores; all where it names one of :data:`_CODE_RUNNERS` or :data:`_SCOPES`, whose code or namespace reaches
    each, as JarryShaw/DictDumper@e975208 reads them (#4287)."""
    returned, called = {id(node.body)}, set()  # type: set[int], set[str]
    for item in ast.walk(node.body):
        if isinstance(item, ast.Lambda):
            returned.add(id(item.body))
        elif isinstance(item, ast.IfExp) and id(item) in returned:
            returned.update((id(item.body), id(item.orelse)))
        if getattr(item, 'id', getattr(item, 'attr', None)) in _CODE_RUNNERS | _SCOPES and isinstance(
                item, (ast.Name, ast.Attribute)):
            return names
        if isinstance(item, ast.Name) and (id(item) not in returned or not isinstance(item.ctx, ast.Load)):
            called.add(item.id)
    return names & called


def _rebound(tree: 'ast.Module') -> 'frozenset[str]':
    """Every name ``tree`` may rebind in any scope, which a reader called by it cannot be trusted as: one stored or
    deleted, as an attribute or an item by a string too, a ``def``, ``class``, import, parameter or capture, or
    declared ``global`` or ``nonlocal`` (#4252), but not a ``lambda``'s parameter its body only returns
    (:func:`_lambda_calls`, #4260)."""
    found = set()  # type: set[str]
    lambdas, kept = set(), set()  # type: set[str], set[str]
    for node in _walked(tree):  # a ``lambda``'s parameter its body never calls rebinds no reader (#4260)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            spec = node.args
            names = {item.arg for item in (*spec.posonlyargs, *spec.args, *spec.kwonlyargs, spec.vararg, spec.kwarg)
                     if item is not None}
            called = _lambda_calls(node, names) if isinstance(node, ast.Lambda) else names
            lambdas |= names - called
            kept |= names & called
    lambdas -= kept
    for node in _walked(tree):
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
            key = _key(node) if isinstance(node, ast.Subscript) else None
            found.add(getattr(node, 'id', getattr(node, 'attr', getattr(key, 'value', ''))))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            found.update(node.names)
        elif isinstance(node, ast.alias):
            found.add((node.asname or node.name).partition('.')[0])
        elif isinstance(node, ast.arg) and node.arg not in lambdas:
            found.add(node.arg)
        else:
            found.update(name for name in (getattr(node, 'name', None), getattr(node, 'rest', None))
                         if isinstance(name, str))
    return frozenset(name for name in found if isinstance(name, str))


class _Flow(NamedTuple):
    """What :meth:`_Trust._read_only` follows a use through, in the module as it is imported."""

    #: Each node's parent, by ``id``.
    parents: 'dict[int, ast.AST]'
    #: Each name's loads.
    loads: 'dict[str, list[ast.Name]]'
    #: The names, and as what, already followed.
    seen: 'set[tuple[str, str]]'
    #: The names bound to ``patch`` and to ``setattr`` or ``delattr``.
    patchers: 'Mapping[str, frozenset[str]]'
    setters: 'Mapping[str, frozenset[str]]'
    #: The names augmented, and those spelt as an attribute or a string, which a name bound once cannot follow.
    spelt: 'set[str]'
    #: The names each value is bound to by an unpacked assignment of one target or a ``:=``, as
    #: JarryShaw/DictDumper@9ce9f50 follows them (#4251).
    binds: 'dict[int, list[ast.Name]]'
    #: The names the module may rebind, whose call of a reader is not trusted (:func:`_rebound`, #4252).
    shadowed: 'frozenset[str]' = frozenset()


class _Trust:
    """Whether a probe of one module calls the probe it names, read the first time a probe asks (#4241); ``code``
    where the code a runner is given is read too (:func:`_runs_unread`), as it is already in what it reads."""

    def __init__(self, tree: 'ast.Module', source: 'str', own: 'str', code: 'bool' = True) -> None:
        self._tree, self._source, self._own, self._code = tree, source, own, code
        self._read = None  # type: Optional[tuple[bool, frozenset[str], frozenset[str]]]
        self._spreads = None  # type: Optional[frozenset[str]]
        self._methods = None  # type: Optional[tuple[str, ...]]

    def _reach(self, node: 'Optional[ast.AST]', seen: 'frozenset[str]' = frozenset()) -> 'Optional[frozenset[str]]':
        """The dotted names ``node`` may be, ``*`` for a part the scan cannot spell: a name bound only by imports,
        or once to what it reads, an attribute, ``getattr`` of one, an item or ``get`` of what ``vars()`` or a
        ``__dict__`` is the namespace of, an entry of ``sys.modules``, and what ``__import__`` or
        ``import_module`` is given, each with what :func:`_also` reads it as too; :data:`None` for anything else.
        Beyond those, as JarryShaw/DictDumper@3fc43f3 reads them (#4292): a ``copy()`` of a namespace is it, an
        item ``__builtins__`` of anything and the ``__self__`` of a builtin function the module never binds, as
        ``print.__self__``, are :mod:`builtins`, a name a loop over a namespace's ``values()`` or ``items()``
        binds, or an item of a comprehension over one, may be anything, and a call reached by any name, as
        ``im('_imp')`` after ``from importlib import import_module as im``, is read as the importer, or as
        ``resolve_name`` or ``locate``, it reaches."""
        def reach(child: 'Optional[ast.AST]') -> 'Optional[frozenset[str]]':
            return self._reach(child, seen)

        def joined(base: 'Optional[frozenset[str]]', key: 'Optional[ast.AST | str]') -> 'Optional[frozenset[str]]':
            spelt = _spelt(key, self._own) if isinstance(key, ast.AST) else key
            part = '*' if spelt is None else spelt
            if part == '__builtins__':
                return frozenset({'builtins'})
            return None if base is None else _also(frozenset(
                part if path == 'sys.modules' else f'{path}.{part}' for path in base))

        if isinstance(node, ast.NamedExpr):
            return reach(node.value)
        if isinstance(node, ast.Name):
            paths = _imported(self._tree).get(node.id)
            bound = _bindings_of(self._tree).get(node.id, ())
            if paths is None and node.id in self._spread():
                return frozenset({'*'})
            if paths is not None or node.id in seen or len(bound) != 1 or bound[0] is None:
                return paths if paths is None else _also(paths)
            return self._reach(bound[0], seen | {node.id})
        namespace = _namespace_of(node) if node is not None else None
        if namespace is not None and namespace is not node:
            return reach(namespace)
        if (isinstance(node, ast.Attribute) and node.attr == '__self__' and isinstance(node.value, ast.Name)
                and not _bindings_of(self._tree).get(node.value.id)
                and getattr(getattr(builtins, node.value.id, None), '__self__', None) is builtins):
            return frozenset({'builtins'})
        if isinstance(node, ast.Attribute):
            return joined(reach(node.value), node.attr)
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                return reach(node.value.elt)
            return joined(reach(node.value), node.slice)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'copy'
                and not node.args and not node.keywords and _namespace_of(node.func.value) is not None):
            return reach(node.func.value)
        if not isinstance(node, ast.Call) or not node.args:
            return None
        called = {_dotted(node.func).rpartition('.')[2]} | {path.rpartition('.')[2] for path in (
            reach(node.func) if isinstance(node.func, (ast.Name, ast.Call, ast.Subscript)) else None) or ()}
        if 'getattr' in called and len(node.args) > 1:
            return joined(reach(node.args[0]), node.args[1])
        if isinstance(node.func, ast.Attribute) and node.func.attr in ('get', '__getitem__'):
            return joined(reach(node.func.value), node.args[0])
        if called & _FETCHERS:
            spelt = _spelt(node.args[0], self._own)
            spelt = None if spelt is None else spelt.replace(':', '.')
            return frozenset({'*'}) if spelt is None else _also(frozenset({spelt, spelt.partition('.')[0]}))
        return None

    def _spread(self) -> 'frozenset[str]':
        """The names a ``for`` or a comprehension over ``values()`` or ``items()`` of a namespace, or of a copy of
        one, binds, as ``for v in vars(os).values()`` binds ``v``, which may be :mod:`sys` (#4292)."""
        if self._spreads is None:
            bound = _bindings_of(self._tree)
            self._spreads = frozenset(target.id for node in _walked(self._tree) if isinstance(
                node, (ast.For, ast.AsyncFor, ast.comprehension)) and isinstance(node.iter, ast.Call)
                and isinstance(node.iter.func, ast.Attribute) and node.iter.func.attr in ('values', 'items')
                and _spaced(node.iter.func.value, bound) is not None
                for target in ast.walk(node.target) if isinstance(target, ast.Name))
        return self._spreads

    def _selves(self) -> 'tuple[str, ...]':
        """A method's first positional parameter, with no default, outside a ``staticmethod``, as ``self`` or
        ``cls`` (#4267)."""
        if self._methods is None:
            self._methods = tuple(
                (method.args.posonlyargs or method.args.args)[0].arg for scope in _walked(self._tree)
                if isinstance(scope, ast.ClassDef) for method in scope.body
                if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
                and (method.args.posonlyargs or method.args.args)
                and len(method.args.defaults) < len(method.args.posonlyargs) + len(method.args.args)
                and not any(_dotted(deco).rpartition('.')[2] == 'staticmethod' for deco in method.decorator_list))
        return self._methods

    def _untraced(self, owner: 'ast.AST') -> 'bool':
        """Whether ``owner`` starts off a name the module never binds, as ``print.__self__`` does, or binds by a
        loop, an unpacked assignment, a parameter or more than once, but a method's ``self`` (#4267)."""
        root, seen, bindings = _chained(owner), set(), _bindings_of(self._tree)  # type: Any, set[str], Any
        selves = self._selves()
        while isinstance(root, ast.Name) and root.id not in seen:
            values = bindings.get(root.id, ())
            if not values:
                return True
            if selves.count(root.id) == len(values):  # only ever a method's ``self``
                return False
            if len(values) != 1 or values[0] is None:  # a loop or unpacked target, or one of several
                return True
            seen.add(root.id)
            root = _chained(values[0])
        return not isinstance(root, ast.Name)

    def _builtins_owner(self, node: 'ast.AST') -> 'Optional[bool]':
        """Whether ``node`` is :mod:`builtins` or its namespace: :data:`True` where :meth:`_reach` traces it to a
        path :func:`_builtins_path` reads so, :data:`None` where :meth:`_untraced`, as a parameter, :data:`False`
        else, as JarryShaw/DictDumper@3fc43f3 reads it (#4292)."""
        paths = self._reach(node)
        if paths is not None:
            return any(_builtins_path(path) for path in paths)
        return None if self._untraced(node) else False

    def _under(self, node: 'Optional[ast.AST]', head: 'str', unknown: 'bool' = False) -> 'bool':
        """Whether ``node`` may be ``head`` or an attribute of it (:meth:`_reach`), or, where ``head`` holds a
        ``.``, may be ``head`` itself; ``unknown`` where the scan cannot follow it."""
        paths = self._reach(node)
        if paths is None:
            return unknown
        if '.' in head:
            return bool(paths & {head, f'{head.partition(".")[0]}.*', '*'})
        return any(path.partition('.')[0] in (head, '*') for path in paths)

    def _setting(self, node: 'ast.Call',
                 setters: 'Mapping[str, frozenset[str]]') -> 'list[tuple[Optional[ast.expr], Optional[ast.expr]]]':
        """The object and the name each way ``node`` may call ``setattr`` or ``delattr`` sets: by any name bound to
        one, as a bound or an unbound ``__setattr__`` or ``__delattr__``, and through ``functools.partial``."""
        func = node.func
        if isinstance(func, ast.Call) and _dotted(func.func).rpartition('.')[2] == 'partial' and func.args:
            return self._setting(ast.Call(func=func.args[0], args=[*func.args[1:], *node.args],
                                          keywords=[*func.keywords, *node.keywords]), setters)
        if _tiers.referenced(func, _WRITERS, setters):
            return [(_argument(node, 0, 'obj'), _argument(node, 1, 'name'))]
        if not isinstance(func, ast.Attribute) or func.attr not in ('__setattr__', '__delattr__'):
            return []
        owner = func.value
        unbound = (isinstance(owner, ast.Name) and owner.id in ('object', 'type')
                   or isinstance(owner, ast.Call) and _dotted(owner.func) in ('type', 'super'))
        found = []  # type: list[tuple[Optional[ast.expr], Optional[ast.expr]]]
        if not unbound:
            found.append((owner, _argument(node, 0, 'name')))
        if unbound or self._reach(owner) is None:
            found.append((_argument(node, 0, 'obj'), _argument(node, 1, 'name')))
        return found

    def _namespace(self, node: 'ast.AST', seen: 'frozenset[str]' = frozenset()) -> 'bool':
        """Whether ``node`` may be the namespace, ``vars()`` or a ``__dict__``, of :mod:`sys`, :mod:`importlib` or
        a module under it, reached as :meth:`_reach` reaches one, or by a name bound once to one."""
        if isinstance(node, ast.Name):
            bound = _bindings_of(self._tree).get(node.id, ())
            if (not isinstance(node.ctx, ast.Load) or node.id in seen or _imported(self._tree).get(node.id) is not None
                    or len(bound) != 1 or bound[0] is None):
                return False
            return self._namespace(bound[0], seen | {node.id})
        owner = _namespace_of(node)
        return owner is not None and owner is not node and (self._under(owner, 'importlib')
                                                            or self._under(owner, 'sys'))

    def _module(self, node: 'ast.AST', heads: 'frozenset[str]') -> 'bool':
        """Whether ``node``, a name of ``heads``, a chain naming one of :data:`_IMPORTLIB_MODULES` or ``sys``, as
        ``os.sys`` does (#4250), or a call of :data:`_IMPORTERS`, as code a runner is given reaches :mod:`sys`
        (:func:`_runs_unread`), may be :mod:`sys`, :mod:`importlib` or a module under it (:meth:`_reach`)."""
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load) or node.id not in heads:
                return False
        elif isinstance(node, ast.Call):
            if _dotted(node.func).rpartition('.')[2] not in _IMPORTERS:
                return False
        elif not (isinstance(node, ast.Attribute) and (node.attr in _IMPORTLIB_MODULES or node.attr == 'sys')
                  and isinstance(node.ctx, ast.Load)):
            return False
        return any(path in ('sys', 'importlib') or path.startswith('importlib.') and path[10:] in _IMPORTLIB_MODULES
                   for path in self._reach(node) or ())

    def _read_only(self, node: 'ast.AST', kind: 'str', around: '_Flow') -> 'bool':
        """Whether what ``node`` is, as ``kind``, is only read where it is used, a ``namespace``, ``vars()`` or a
        ``__dict__``, a ``value`` out of one or one of :data:`_PROBED` off :mod:`sys`, a ``copy`` of a namespace, or
        a ``module``; each use not listed here refuses, as does a reader :attr:`_Flow.shadowed` names (#4252). A
        namespace reads by a key or a count, as ``in``, ``keys()``, a loop over it or one of :data:`_KEY_READERS`,
        and gives a value by an item, ``get``, ``items()`` or ``values()``, and a copy by ``copy()`` or ``dict()``,
        which may also write itself. A value reads where it is compared as a module is, or with displays of
        constants (:func:`_literal`, #4252), truth-tested, a bare expression, in an f-string or given to one of
        :data:`_VALUE_READERS`, and is followed through an item, an attribute, a reading method of
        :data:`_LEAVING`, one of :data:`_TABLE_READERS` of ``sys.modules`` too, ``getattr`` and a loop. A module
        reads as an attribute,
        compared by ``is`` or ``is not`` or with constants only, a bare expression, a test, given to one of
        :data:`_MODULE_READERS` or to a patch or ``setattr`` read as one. Any of them may be bound to a name once,
        outside a class body, never augmented nor spelt as an attribute or a string, whose every load is then
        followed; a value or a copy also by an unpacked assignment or a ``:=`` (#4251)."""
        parents = around.parents
        parent = parents.get(id(node))
        grand = parents.get(id(parent)) if parent is not None else None

        def follow(child: 'ast.AST', also: 'str') -> 'bool':
            return self._read_only(child, also, around)

        def bound(names: 'Iterable[ast.AST]', also: 'str') -> 'bool':
            for name in names:
                if not isinstance(name, ast.Name) or name.id in around.spelt:
                    return False
                if (name.id, also) not in around.seen:
                    around.seen.add((name.id, also))
                    if not all(follow(load, also) for load in around.loads.get(name.id, ())):
                        return False
            return True

        def attribute(attr: 'Optional[str]', holder: 'ast.AST') -> 'bool':
            outer = parents.get(id(holder))
            if isinstance(outer, ast.Call) and outer.func is holder:
                table = attr in _TABLE_READERS and self._reach(node) == frozenset({'sys.modules'})
                return ((attr in _LEAVING or table) and (attr not in _MATCHING or _given_settled(
                    outer, self._tree, self._own)) and follow(outer, 'value'))
            return follow(holder, 'value')

        def key(call: 'ast.Call') -> 'Optional[str]':
            name = call.args[1] if len(call.args) > 1 else None
            return name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None

        def trusted(func: 'ast.AST', readers: 'Iterable[str]') -> 'bool':  # none where a star import may rebind
            return isinstance(func, ast.Name) and func.id in readers and not {func.id, '*'} & around.shadowed

        def classes(item: 'ast.AST') -> 'bool':  # whose ``__instancecheck__`` runs none of the module's code (#4252)
            if isinstance(item, ast.Tuple):
                return all(classes(element) for element in item.elts)
            root, imported = _chained(item), _imported(self._tree)
            if (not isinstance(item, (ast.Name, ast.Attribute)) or not isinstance(root, ast.Name)
                    or '*' in around.shadowed or _hooked(self._tree, self._own)):  # as by a star import (#4267)
                return False
            if isinstance(item, ast.Name):
                return item.id not in around.shadowed or item.id in imported
            return root.id in imported and item.attr not in around.shadowed

        def checked(call: 'ast.Call') -> 'bool':  # ``isinstance`` given ``node`` first, and classes only
            return call.args[:1] == [node] and all(classes(item) for item in call.args[1:]) and not call.keywords

        def classed(statement: 'Optional[ast.AST]') -> 'bool':
            scope = parents.get(id(statement))
            while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope = parents.get(id(scope))
            return isinstance(scope, ast.ClassDef)

        names = around.binds.get(id(node))
        if names is not None:
            return (kind in ('value', 'copy') and not classed(parent) and bound(names, kind)
                    and (not isinstance(parent, ast.NamedExpr) or follow(parent, kind)))
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
            if parent.value is not node or len(targets) != 1 or classed(parent):
                return False
            if kind in ('value', 'copy'):
                return bound(targets, kind)
            name = targets[0]
            return (isinstance(name, ast.Name) and name.id not in around.spelt
                    and len(_bindings_of(self._tree).get(name.id, ())) == 1
                    and _imported(self._tree).get(name.id) is None)
        if kind == 'module':
            if isinstance(parent, ast.Attribute):
                return not isinstance(parent.ctx, ast.Load) or parent.attr not in _PROBED or follow(parent, 'value')
            if isinstance(parent, ast.Expr):
                return True
            if isinstance(parent, (ast.If, ast.While, ast.Assert, ast.IfExp)):
                return parent.test is node
            if isinstance(parent, ast.Compare):  # any other operand's method is given the module
                return all(isinstance(op, (ast.Is, ast.IsNot)) for op in parent.ops) or all(
                    isinstance(item, ast.Constant) for item in (parent.left, *parent.comparators) if item is not node)
            call = parent if isinstance(parent, ast.Call) else grand if isinstance(
                parent, (ast.keyword, ast.Starred)) else None
            if not isinstance(call, ast.Call) or call.func is node:
                return False
            if parent is call and trusted(call.func, _MODULE_READERS):
                if _dotted(call.func) == 'isinstance':
                    return checked(call)
                if _dotted(call.func) != 'getattr' or call.args[:1] != [node]:
                    return True
                spelt = key(call)
                if spelt in _IMPORTLIB_MODULES:
                    return follow(call, 'module')
                return spelt is not None and spelt not in _PROBED or follow(call, 'value')
            return _patch_method(call, around.patchers) is not None or bool(self._setting(call, around.setters))
        if kind in ('namespace', 'copy'):
            if isinstance(parent, ast.Subscript):
                return parent.value is node and (
                    follow(parent, 'value') if isinstance(parent.ctx, ast.Load) else kind == 'copy')
            if isinstance(parent, ast.Attribute):
                called = isinstance(grand, ast.Call) and grand.func is parent
                return isinstance(parent.ctx, ast.Load) and (parent.attr == 'keys' or called and grand is not None and (
                    parent.attr == 'copy' and follow(grand, 'copy')
                    or parent.attr in _VALUE_READS and follow(grand, 'value')
                    or kind == 'copy' and parent.attr in _COPY_WRITES))
            if isinstance(parent, ast.Compare):
                return any(item is node and isinstance(op, (ast.In, ast.NotIn))
                           for op, item in zip(parent.ops, parent.comparators))
            if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and node in parent.args:
                return trusted(parent.func, _KEY_READERS) or trusted(parent.func, ('dict',)) and follow(parent, 'copy')
            if isinstance(parent, ast.keyword) and parent.arg is None and isinstance(grand, ast.Call):
                return trusted(grand.func, ('dict',)) and follow(grand, 'copy')
            return isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)) and parent.iter is node
        if kind != 'value':
            return False
        if isinstance(parent, ast.Compare):  # any other operand's method is given the value, as a module (#4252)
            return all(isinstance(op, (ast.Is, ast.IsNot)) for op in parent.ops) or all(
                _literal(item) for item in (parent.left, *parent.comparators) if item is not node)
        if isinstance(parent, (ast.Expr, ast.FormattedValue)):
            return True
        if isinstance(parent, ast.UnaryOp):
            return isinstance(parent.op, ast.Not)
        if isinstance(parent, (ast.If, ast.While, ast.Assert)):
            return parent.test is node
        if isinstance(parent, ast.IfExp):
            return parent.test is node or follow(parent, 'value')
        if isinstance(parent, ast.BoolOp):
            return follow(parent, 'value')
        if isinstance(parent, ast.Call):
            if parent.func is node or node not in parent.args:
                return False
            if not trusted(parent.func, ('getattr', *_VALUE_READERS)):
                return (_patch_method(parent, around.patchers) is not None
                        or bool(self._setting(parent, around.setters)))
            if _dotted(parent.func) == 'getattr':
                return parent.args[0] is node and attribute(key(parent), parent)
            if _dotted(parent.func) == 'isinstance':
                return checked(parent)
            return _dotted(parent.func) != 'format' or parent.args[0] is node
        if isinstance(parent, ast.Subscript):
            if parent.value is not node or not isinstance(parent.ctx, ast.Load):
                return False
            item = parent.slice
            return (isinstance(item, ast.Name) and item.id == '__name__' or isinstance(item, ast.Constant)
                    and item.value == self._own or follow(parent, 'value'))
        if isinstance(parent, ast.Attribute):
            return isinstance(parent.ctx, ast.Load) and attribute(parent.attr, parent)
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
            target = parent.target
            return parent.iter is node and bound(list(target.elts) if isinstance(target, (ast.Tuple, ast.List))
                                                 else [target], 'value')
        return False

    def _used(self, tree: 'ast.Module', patchers: 'Mapping[str, frozenset[str]]',
              setters: 'Mapping[str, frozenset[str]]', found: 'frozenset[str]' = frozenset()) -> 'bool':
        """Whether ``tree`` uses a namespace :meth:`_namespace` finds, or a module :meth:`_module` finds, other than
        as :meth:`_read_only` reads one; modules are looked for only where the module imports :mod:`sys` or
        :mod:`importlib`, or spells ``sys``, and namespaces only where it spells ``__dict__`` or ``vars``."""
        imported, bindings = _imported(self._tree), _bindings_of(self._tree)
        heads = {name for name, paths in imported.items()
                 if any(path.partition('.')[0] in ('sys', 'importlib') for path in _also(paths))}
        while heads:
            more = {name for name, bound in bindings.items() if name not in heads and len(bound) == 1
                    and bound[0] is not None and _dotted(bound[0]).partition('.')[0] in heads}
            if not more:
                break
            heads |= more
        spaced = '__dict__' in self._source or 'vars' in self._source
        if not heads and not spaced and 'sys' not in self._source:
            return False
        around = _Flow({}, {}, set(), patchers, setters, set(), {}, _rebound(self._tree) | found)
        for parent in _walked(tree):
            for child in ast.iter_child_nodes(parent):
                around.parents[id(child)] = parent
            pairs = []  # type: list[tuple[ast.expr, ast.expr]]
            if isinstance(parent, ast.NamedExpr):
                around.binds.setdefault(id(parent.value), []).append(parent.target)
            elif (isinstance(parent, ast.Assign) and len(parent.targets) == 1
                  and isinstance(parent.targets[0], (ast.Tuple, ast.List))):  # a plain one is read as above
                pairs.append((parent.targets[0], parent.value))
            while pairs:
                target, value = pairs.pop()
                if isinstance(target, ast.Name):
                    around.binds.setdefault(id(value), []).append(target)
                elif (isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List))
                      and len(target.elts) == len(value.elts)
                      and not any(isinstance(item, ast.Starred) for item in (*target.elts, *value.elts))):
                    pairs.extend(zip(target.elts, value.elts))
            if isinstance(parent, ast.Name) and isinstance(parent.ctx, ast.Load):
                around.loads.setdefault(parent.id, []).append(parent)
            elif isinstance(parent, ast.AugAssign) and isinstance(parent.target, ast.Name):
                around.spelt.add(parent.target.id)
            elif isinstance(parent, ast.Attribute):
                around.spelt.add(parent.attr)
            elif isinstance(parent, ast.Constant) and isinstance(parent.value, str):
                around.spelt.add(parent.value)
        names = frozenset(heads)
        return any(spaced and self._namespace(node) and not self._read_only(node, 'namespace', around)
                   or self._module(node, names) and not self._read_only(node, 'module', around)
                   for node in _walked(tree))

    def _replaced(self) -> 'tuple[bool, frozenset[str], frozenset[str]]':
        """Whether the module may change what every probe finds as it is imported, the attributes it may then set on
        anything, and the names of its own it patches (:func:`_patched`)."""
        if self._read is not None:
            return self._read
        tree, own, under = _getattrs(_import_time(self._tree)), self._own, self._under
        patchers = _call_aliases(tree, frozenset({'patch'}))
        setters = _call_aliases(tree, _WRITERS)
        tables = _tables(tree, _bindings_of(tree))
        rebound = _patched_once(self._tree, own) | _others_set(self._tree, own)  # by another module too (#4319)
        found = set()  # type: set[str]
        spoiled = 'modules' in self._source and bool(_written(tree, tables, own)) or '*' in rebound
        if not spoiled and _namespace_written(self._tree, self._source, own):
            keys, rest = _own_keys(self._tree)
            spoiled = _namespace_written(rest, self._source, own)
            found.update(keys)
        searched = tuple(f'sys.{name}' for name in (*_SEARCHED, 'modules'))
        imported = _imported(self._tree)
        for node in _walked(self._tree):  # a name of sys, os or importlib bound otherwise too, as a parameter (#4267)
            if isinstance(node, ast.Import):
                pairs = [(alias.asname or alias.name.partition('.')[0],
                          alias.name if alias.asname else alias.name.partition('.')[0]) for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                pairs = [(alias.asname or alias.name, f'{node.module}.{alias.name}') for alias in node.names]
            else:
                continue
            spoiled = spoiled or any(name not in imported and any(  # a member of sys or importlib too (#4290)
                path == 'os' or path.partition('.')[0] in ('sys', 'importlib') for path in _also(frozenset({path})))
                for name, path in pairs)

        def state(node: 'Optional[ast.AST]') -> 'bool':
            return (isinstance(node, ast.Name) and node.id in tables or under(node, 'importlib')
                    or any(under(node, path) for path in searched))

        def named(node: 'Optional[ast.AST]') -> 'str':
            spelt = _spelt(node, own)
            return '*' if spelt is None else spelt.replace(':', '.')

        def foreign(node: 'Optional[ast.AST]') -> 'bool':  # a chain off an import, not of builtins nor sys.modules
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            parts = {part for path in self._reach(node) or () for part in path.split('.')[1:]}  # an alias too (#4260)
            return (isinstance(root, ast.Name) and root.id in _imported(self._tree) and not under(node, 'builtins')
                    and not under(node, 'sys.modules') and not (set(_dotted(node).split('.')[1:]) | parts) & {
                        'builtins', '__builtins__', 'modules', '__dict__', '__globals__'})

        bound, rebinding = _bindings_of(self._tree), _rebinding(self._tree)
        loose = _own_attributes(self._tree, own)

        def unbound(space: 'ast.AST') -> 'bool':  # off a name the module never binds, as ``print.__self__`` (#4267)
            root = _chained(space)
            return isinstance(root, ast.Name) and not bound.get(root.id)

        def space_of(node: 'Optional[ast.AST]') -> 'Optional[ast.AST]':  # an item ``__builtins__`` too (#4292)
            return node if _builtins_space(node) else _namespace_of(node) if node is not None else None

        def builtin(node: 'Optional[ast.AST]') -> 'bool':  # the namespace of builtins, or ``__builtins__`` (#4252)
            space = space_of(node)
            return space is not None and (space is node or not unbound(space) and (under(space, 'builtins') or any(
                'builtins' in path.split('.') for path in self._reach(space) or ())))  # as off ``unittest.mock``

        def held(node: 'ast.AST') -> 'bool':  # a namespace of builtins, or of an owner the scan cannot trace (#4267)
            space = space_of(node)
            return space is not None and (builtin(node) or (self._reach(space) is None or unbound(space))
                                          and self._untraced(space))

        def machinery(owner: 'Optional[ast.AST]', name: 'str', path: 'str' = '') -> 'bool':
            # a builtin the import machinery loads set on what may be builtins, as ``builtins.isinstance = ...`` makes
            # ``PathFinder`` find nothing, or one by a name the scan cannot spell (#4292)
            return (name == '*' or name in _MACHINERY_BUILTINS) and (
                _builtins_path(path) if owner is None else self._builtins_owner(owner) is True)

        parents = {id(child): node for node in _walked(tree) for child in ast.iter_child_nodes(node)}
        uses = {}  # type: dict[str, list[ast.AST]]
        for node in _walked(tree):
            name = node.target if isinstance(node, ast.AugAssign) else node if isinstance(node, ast.Name) and (
                isinstance(node.ctx, ast.Load)) else None
            if isinstance(name, ast.Name):
                uses.setdefault(name.id, []).append(name)

        def calling(node: 'ast.AST') -> 'bool':  # the function a call calls, so never itself handed on
            outer = parents.get(id(node))
            return isinstance(outer, ast.Call) and outer.func is node

        def leaving(use: 'ast.AST') -> 'bool':  # a member of _GC_LEAVING called or written, as ``gc.collect()``
            member = parents.get(id(use))
            if not isinstance(member, ast.Attribute) or member.attr not in _GC_LEAVING:
                return False  # an attribute off it, as ``gc.collect.__self__``, is gc again (#4290)
            return calling(member) if isinstance(member.ctx, ast.Load) else not isinstance(
                parents.get(id(member)), ast.AugAssign)  # which hands the member to what it adds

        def collecting(node: 'ast.AST') -> 'bool':  # gc reached, but for leaving() uses of an import of it (#4290)
            if isinstance(node, ast.Call):  # a string naming it, through a name bound once too, as siting() (#4312)
                return any(_may_name(arg, 'gc', own, bound, loose, rebinding) for arg in (
                    *node.args, *(keyword.value for keyword in node.keywords)))
            if isinstance(node, ast.ImportFrom):
                return not node.level and node.module == 'gc' and any(
                    alias.name not in _GC_LEAVING or not all(calling(use) for use in uses.get(
                        alias.asname or alias.name, ())) for alias in node.names)
            names = [alias.asname or 'gc' for alias in node.names
                     if alias.name.partition('.')[0] == 'gc'] if isinstance(node, ast.Import) else []
            return any(imported.get(name) != frozenset({'gc'}) or not all(leaving(use) for use in uses.get(name, ()))
                       for name in names)

        def siting(node: 'ast.AST') -> 'bool':
            """Whether ``node`` imports :mod:`site`, or gives a call a string naming it, as
            JarryShaw/DictDumper@ff85eb6 reads them, and beyond it as any argument, a name bound once to one too
            (#4305), a string it spells only the start of (:func:`_may_name`, #4312), or one holding a name of
            ``loose`` (#4317)."""
            if isinstance(node, ast.Call):
                return any(_may_name(arg, 'site', own, bound, loose, rebinding) for arg in (
                    *node.args, *(keyword.value for keyword in node.keywords)))
            return (isinstance(node, ast.Import) and any(alias.name.partition('.')[0] == 'site' for alias in node.names)
                    or isinstance(node, ast.ImportFrom) and not node.level and node.module == 'site')

        raw = list(_walked(self._tree))
        called = {id(node.func) for node in raw if isinstance(node, ast.Call) and node.args}
        spelt = frozenset(node.value if isinstance(node, ast.Constant) else node.attr for node in raw if isinstance(
            node, ast.Attribute) or isinstance(node, ast.Constant) and isinstance(node.value, str))
        if any(isinstance(node, ast.Constant) and node.value == '__builtins__' for node in raw):
            found.add('*')  # the string, as a runner's key, may reach the namespace of builtins (#4292)
        introspected = bool(spelt & _OWN_NAMESPACE) or any(  # a namespace of its own or a frame's reached (#4267)
            isinstance(node, ast.Name) and (node.id in _OWN_NAMESPACE or node.id == 'vars' and id(node) not in called)
            or isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                part in _OWN_NAMESPACE for alias in node.names
                for part in (alias.name.partition('.')[0], getattr(node, 'module', None))) for node in raw)

        def classed(node: 'ast.AST') -> 'bool':  # bound in a class body, so an attribute of its class too
            child, scope = node, parents.get(id(node))
            while scope is not None:
                if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) and (
                        any(child is item for item in scope.body) if isinstance(scope.body, list)
                        else child is scope.body):
                    return isinstance(scope, ast.ClassDef)
                child, scope = scope, parents.get(id(scope))
            return False

        def read(node: 'ast.AST', seen: 'frozenset[str]' = frozenset()) -> 'bool':
            """Whether ``node``, a namespace :func:`held` or a name bound to one, is only read where it is: an item
            of it loaded or ``get`` by a key the scan spells, one of :data:`_NAMESPACE_READS` called on it, a
            ``copy()`` of it read so but not bound, the right of an ``in``, ``len`` of it, or it bound to a name
            outside a class body, in a module that reaches no namespace of its own nor a frame's
            (:data:`_OWN_NAMESPACE`), never spelt as a string or an attribute, each use of which is too (#4267). An
            item by a key it cannot spell, ``values()`` and ``items()`` give a value unread, as ``getattr`` by such a
            key does (#4292)."""
            parent = parents.get(id(node))
            if isinstance(parent, ast.Subscript):  # by a key the scan spells, as ``getattr`` by it (#4292)
                return (parent.value is node and isinstance(parent.ctx, ast.Load)
                        and _spelt(parent.slice, own) is not None)
            if isinstance(parent, ast.Attribute):
                call = parents.get(id(parent))
                if not (isinstance(call, ast.Call) and call.func is parent):
                    return False
                if parent.attr in ('get', '__getitem__'):
                    return bool(call.args) and _spelt(call.args[0], own) is not None
                if parent.attr == 'copy':  # a copy bound to a name gives its values unread (#4292)
                    return not isinstance(parents.get(id(call)), (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and read(
                        call, seen)
                return parent.attr in _NAMESPACE_READS
            if isinstance(parent, ast.Compare):
                return parent.comparators[-1] is node and isinstance(parent.ops[-1], (ast.In, ast.NotIn))
            if isinstance(parent, ast.Call):
                return (isinstance(parent.func, ast.Name) and parent.func.id == 'len' and 'len' not in bound
                        and len(parent.args) == 1 and parent.args[0] is node and not parent.keywords)
            targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target] if isinstance(
                parent, (ast.AnnAssign, ast.NamedExpr)) else []  # type: Any
            return bool(targets) and parent.value is node and not introspected and not classed(parent) and all(
                isinstance(target, ast.Name) and target.id not in spelt and (target.id in seen or all(
                    read(use, seen | {target.id}) for use in uses.get(target.id, ()))) for target in targets) and (
                not isinstance(parent, ast.NamedExpr) or read(parent, seen))

        decorating = {id(deco) for node in _walked(tree) for deco in getattr(node, 'decorator_list', ())}

        def system(node: 'Optional[ast.AST]') -> 'bool':  # sys, or a string that may name it or the machinery
            node = _constant_of(node, bound)  # a name bound once to a string is it; one not traced, or starred, any
            if isinstance(node, (*_STRINGS, ast.Starred, ast.NamedExpr)) or isinstance(  # a := too (#4315)
                    node, ast.Name) and self._reach(node) is None:
                return any(path.partition('.')[0] in ('sys', 'importlib', '*')
                           for path in _also(frozenset({named(node)})))
            return under(node, 'sys')  # an object under importlib refuses already, whatever it sets

        for node in _walked(tree):
            if isinstance(node, (ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
                if isinstance(node, ast.Attribute):
                    found.add(node.attr)
                    spoiled = spoiled or machinery(node.value, node.attr)
                spoiled = spoiled or state(node) or state(node.value)
            elif isinstance(node, ast.Attribute) and node.attr not in _LEAVING and not (
                    node.attr in _TABLE_READERS and self._reach(node.value) == frozenset({'sys.modules'})):
                spoiled = spoiled or state(node.value) and not under(node.value, 'importlib') or (
                    node.attr in _WRITING and (under(node.value, 'importlib') or under(node.value, 'sys')))
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and builtin(node.value):
                found.add('*')  # a name bound to the namespace of builtins may rebind any reader (#4252)
            if held(node) and not read(node):
                found.add('*')  # written, passed on, held or returned, any reader may be rebound (#4252, #4267)
            if collecting(node):
                found.add('*')  # what gc finds, any namespace among it, may rebind any reader (#4290)
            spoiled = spoiled or siting(node)  # whose addsitedir and main add to sys.path, run .pth files (#4305)
            if not isinstance(node, ast.Call):
                continue
            method = _patch_method(node, patchers)
            target = _argument(node, 0, 'in_dict' if method == 'dict' else 'target')
            if method in ('object', 'multiple'):
                names = [keyword.arg or '*' for keyword in node.keywords if keyword.arg not in _PATCH_OPTIONS] if (
                    method == 'multiple') else [named(_argument(node, 1, 'attribute'))]
                pairs = [(target, name) for name in names]
            else:
                pairs = [(owner, named(name)) for owner, name in self._setting(node, setters)]
                if any(name == '*' and not foreign(owner) for owner, name in pairs):
                    found.add('*')  # a name the scan cannot spell may rebind any reader (#4252)
            if method == 'multiple' and id(node) not in decorating and system(target):
                spoiled = True  # in force as the module is imported, whatever it sets (#4302)
            for owner, name in pairs:
                if name != '*' or under(owner, 'importlib', unknown=True) or under(owner, 'builtins') or builtin(owner):
                    found.add(name)
                spoiled = spoiled or under(owner, 'importlib') or under(owner, f'sys.{name}') or (
                    (name == '*' or name in _PROBED) and under(owner, 'sys')) or owner is not None and (
                    machinery(owner, name) or isinstance(owner, ast.Constant) and machinery(None, name, named(owner)))
            if method in ('', 'dict'):  # patch.dict by a name bound once to a string too, as _written reads it (#4305)
                spelt = named(target if method == '' else _constant_of(target, bound))
                if spelt != '*':
                    found.add(spelt.rpartition('.')[2])
                where, _, name = spelt.rpartition('.')
                if method == '':
                    spoiled = spoiled or machinery(None, name, where)
                elif name == '__dict__':  # ``patch.dict`` of the namespace of builtins (#4292)
                    values = _argument(node, 1, 'values')
                    keys = [keyword.arg or '*' for keyword in node.keywords if keyword.arg != 'clear'] + (
                        [] if values is None else [named(key) for key in values.keys] if isinstance(
                            values, ast.Dict) else ['*'])
                    spoiled = spoiled or any(machinery(None, key, where) for key in keys)
                spoiled = (spoiled or method == '' and spelt == '*' or any(
                    head == 'importlib' or head == 'sys' and attribute in (*_SEARCHED, 'modules', '__dict__')
                    for head, _, attribute in (path.partition('.') for path in _also(frozenset({spelt}))))
                    or method == 'dict' and (state(target) or target is not None and under(
                        _namespace_of(target), 'sys')))
                if method == 'dict' and spelt == '*' and not _mapping(_constant_of(target, bound), bound, tables, tree):
                    spoiled = True  # a target it cannot spell may be sys.modules, whatever the module spells (#4312)
        if not spoiled:
            spoiled = self._used(tree, patchers, setters, frozenset(found))
        if not spoiled and self._code:
            spoiled = _runs_unread(self._tree, self._source, own)
        self._read = spoiled or bool(found & _SPOILERS), frozenset(found), rebound
        return self._read

    def __call__(self, call: 'ast.Call') -> 'bool':
        """Whether ``call`` calls the probe its name or chain names: one bound only by imports of it, or once by an
        assignment of such a name or chain (:func:`_probe_paths`), where the module rebinds none of the parts of
        either, on itself or on anything, nor a ``__class__``, a ``__code__`` or ``__import__``, writes no entry of
        ``sys.modules``, nothing under :mod:`importlib` and none of :data:`_SEARCHED`, and rebinds no name of its
        own it cannot read."""
        key = _probe_key(call.func)
        head, _, rest = key.partition('.')
        paths = _probe_paths(head, self._tree) if head else None
        if not paths:
            return False
        held = {f'{path}.{rest}' if rest else path for path in paths}
        spoiled, replaced, rebound = self._replaced()
        parts = {part for path in held for part in path.split('.')} | set(key.split('.'))
        return (held <= _PROBE_PATHS and not spoiled and not parts & replaced and head not in rebound
                and not _star_binds(self._tree, head))  # a star import may rebind its head (#4267)


def _scope_nodes(statements: 'Iterable[ast.AST]') -> 'Iterator[ast.AST]':
    """Each node of the scope whose statements are ``statements``: none of the body of a ``def``, ``lambda`` or
    ``class`` in it, nor a comprehension's target, which bind names of a scope of their own, but their name,
    decorators, defaults and bases, and a ``:=`` in a comprehension, which bind names of this one."""
    todo = list(statements)
    while todo:
        node = todo.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            todo.extend((*getattr(node, 'decorator_list', ()), *node.args.defaults,
                         *(default for default in node.args.kw_defaults if default is not None)))
        elif isinstance(node, ast.ClassDef):
            todo.extend((*node.decorator_list, *node.bases, *(keyword.value for keyword in node.keywords)))
        elif isinstance(node, ast.comprehension):
            todo.extend((node.iter, *node.ifs))
        else:
            todo.extend(ast.iter_child_nodes(node))


def _bindings(statements: 'list[ast.stmt] | list[ast.expr]') -> 'dict[str, list[_Binding]]':
    """Every binding of each name the scope of ``statements`` binds, in the order Python runs them.

    A plain assignment, annotated or not, binds its value, and a ``for`` loop the iterable it runs a plain name
    over. Any other binding binds nothing this scan reads: an import, a ``def`` or ``class``, an unpacking, an
    augmented assignment, a ``:=``, a ``with``, ``except`` or ``case`` capture, or a ``del``; a ``from ... import
    *`` binds ``*``. So does a ``global`` or ``nonlocal`` naming it anywhere within, in a nested scope too, since
    the binding it lets in is written in a scope this one does not read.

    """
    targets = {}  # type: dict[int, tuple[ast.expr, bool]]
    nodes = list(_scope_nodes(statements))
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    targets[id(target)] = (node.value, False)
        elif isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.target, ast.Name):
            targets[id(node.target)] = (node.iter, True)

    found = {}  # type: dict[str, list[_Binding]]

    def bind(name: 'str', node: 'ast.AST') -> 'None':
        value, iterates = targets.get(id(node), (None, False))
        position = (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0))
        found.setdefault(name, []).append(_Binding(position, node, value, iterates))

    for node in nodes:
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bind(node.id, node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bind(alias.asname or alias.name.partition('.')[0], node)
        elif isinstance(node, _NAMED_BINDERS):
            if node.name is not None:  # type: ignore[attr-defined]
                bind(node.name, node)  # type: ignore[attr-defined]
        elif isinstance(node, _MATCH_MAPPING) and node.rest is not None:  # type: ignore[attr-defined]
            bind(node.rest, node)  # type: ignore[attr-defined]
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    bind(name, node)
    for bound in found.values():
        bound.sort(key=lambda binding: binding.position)
    return found


def _parameter_names(spec: 'ast.arguments') -> 'list[str]':
    """Every parameter ``spec`` declares, its ``*args`` and ``**kwargs`` among them."""
    return [parameter.arg for parameter in (*spec.posonlyargs, *spec.args, *spec.kwonlyargs, spec.vararg, spec.kwarg)
            if parameter is not None]


def _scope_strings(bindings: 'dict[str, list[_Binding]]', outer: 'dict[str, tuple[str, ...]]',
                   parameters: 'Optional[dict[str, tuple[str, ...]]]' = None,
                   unsettled: 'Iterable[str]' = ()) -> 'dict[str, tuple[str, ...]]':
    """``outer``, with what each name of a scope's ``bindings``, and each of its ``parameters``, holds there.

    A name bound there once holds what that binding binds it to: for a plain assignment, a string, a tuple of
    them as a :class:`_Sequence`, or what a name holds; for a ``for`` loop, each string of the tuple or list it runs
    over; for a parameter, what ``parameters`` says the call passes it. One binding holds wherever Python reads the
    name, since a read before it raises. Any other name the scope binds, and each of ``unsettled``, holds nothing,
    so that a probe of it is :data:`_UNREAD`: bound twice, it may hold one string at a probe and another after.

    """
    parameters = parameters or {}
    scope = {**outer, **dict.fromkeys([*bindings, *parameters], ())}
    unsettled = frozenset(unsettled)
    for name, held in parameters.items():
        if name not in bindings and name not in unsettled:
            scope[name] = held
    single = [(bound[0], name) for name, bound in bindings.items()
              if len(bound) == 1 and name not in parameters and name not in unsettled and bound[0].value is not None]
    for binding, name in sorted(single, key=lambda pair: pair[0].position):
        assert binding.value is not None  # nosec: B101
        scope[name] = (_string_sequence(binding.value, scope) if binding.iterates
                       else _value(binding.value, scope))
    return scope


def _tables(tree: 'ast.Module', bound: 'Mapping[str, Iterable[Optional[ast.expr]]]') -> 'frozenset[str]':
    """The names of ``tree`` that may hold ``sys.modules``: each a binding of which, as ``bound`` reads them, is an
    attribute ``modules``, ``from sys import modules`` among them, or another spelling :func:`_modules_of` reads
    (#4325, #4333), and ``modules`` where it imports ``*`` from :mod:`sys`; with ``name.__dict__`` for a name bound
    to a :func:`namespace <_namespace>`, ``name()`` for one bound to a lookup of ``sys.modules`` (#4334),
    ``name.__dict__()`` for one bound to a lookup of a namespace, and ``name=modules`` for one bound to the string,
    a parameter's default a binding too (#4337)."""
    pairs = [*((name, value) for name, values in bound.items() for value in values), *(
        (arg.arg, value) for node in _walked(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        for arg, value in [*zip((*node.args.posonlyargs, *node.args.args)[::-1], node.args.defaults[::-1]),
                           *zip(node.args.kwonlyargs, node.args.kw_defaults)])]
    keys = frozenset(f'{name}=modules' for name, value in pairs
                     if isinstance(value, ast.Constant) and value.value == 'modules')
    spaces = keys | frozenset(f'{name}.__dict__' for name, value in pairs if _namespace(value, keys))
    tables = spaces | frozenset(name for name, value in pairs if _modules_of(value, spaces))
    lookups = [(name, *_method(value)) for name, value in pairs]
    return tables | frozenset(f'{name}()' for name, owner, method in lookups if method in _LOOKUPS
                              and _modules_of(owner, tables)) | frozenset(
        f'{name}.__dict__()' for name, owner, method in lookups if method in _LOOKUPS and _namespace(
            owner, tables)) | frozenset(
            {'modules'} if any(isinstance(node, ast.ImportFrom) and node.module == 'sys' and not node.level
                               and any(alias.name == '*' for alias in node.names) for node in _walked(tree))
            else ()) | _starred_tables(tree)


def _modules_of(node: 'Optional[ast.AST]', tables: 'frozenset[str]', own: 'str' = '',
                paths: 'Optional[Mapping[str, Iterable[str]]]' = None) -> 'bool':
    """Whether ``node`` may be ``sys.modules``: an attribute ``modules``, a name of ``tables``, ``getattr`` of one
    (:func:`_member` given ``paths``, #4325), or the item ``'modules'`` of a :func:`namespace <_namespace>`
    (#4333), got by ``get``, ``setdefault`` or ``__getitem__`` too (#4334), as a method ``getattr`` gets or a name
    ``tables`` holds as ``name.__dict__()``, by a name it holds as ``name=modules`` too (#4337)."""
    if isinstance(node, ast.Subscript) and _keyed(_key(node), tables, own):
        return _namespace(node.value, tables)  # as ``vars(sys)['modules']``
    if isinstance(node, ast.Call) and node.args and _keyed(node.args[0], tables, own):
        owner, method = _method(node.func)
        if method in _LOOKUPS and _namespace(owner, tables) or isinstance(
                node.func, ast.Name) and f'{node.func.id}.__dict__()' in tables:
            return True  # as ``vars(sys).get('modules')`` (#4334)
    return (isinstance(node, ast.Attribute) and node.attr == 'modules' or isinstance(node, ast.Name)
            and node.id in tables or 'modules' in _member(node, paths or {}, own))


def _keyed(key: 'Optional[ast.AST]', tables: 'frozenset[str]', own: 'str') -> 'bool':
    """Whether ``key`` spells ``'modules'`` (:func:`_spelt`), or is a name ``tables`` holds as ``name=modules``
    (#4337)."""
    return _spelt(key, own) == 'modules' or isinstance(key, ast.Name) and f'{key.id}=modules' in tables


def _method(func: 'Optional[ast.AST]') -> 'tuple[Optional[ast.AST], str]':
    """What ``func`` gets a method of and the method's name, as ``X.get`` or ``getattr(X, 'get')`` (#4337);
    :data:`None` and an empty name for anything else."""
    if isinstance(func, ast.Attribute):
        return func.value, func.attr
    if (isinstance(func, ast.Call) and _dotted(func.func) == 'getattr' and len(func.args) == 2
            and isinstance(func.args[1], ast.Constant) and isinstance(func.args[1].value, str)):
        return func.args[0], func.args[1].value
    return None, ''


def _namespace(node: 'Optional[ast.AST]', tables: 'frozenset[str]') -> 'bool':
    """Whether ``node`` may be a namespace whose item ``'modules'`` is ``sys.modules``: ``vars()`` of a name, a
    ``__dict__``, ``getattr`` of one, or a name ``tables`` holds as ``name.__dict__`` (#4333, #4334); through
    :mod:`builtins`, and a copy of one by ``dict()`` or ``copy()``, too (#4337)."""
    called = _dotted(node.func).replace('builtins.', '', 1) if isinstance(node, ast.Call) else ''
    if called in ('vars', 'getattr'):
        args = node.args  # type: ignore[union-attr]
        return bool(args) and isinstance(args[0], ast.Name) and (len(args) == 1 if called == 'vars' else len(
            args) == 2 and isinstance(args[1], ast.Constant) and args[1].value == '__dict__')
    if called == 'dict' and len(node.args) == 1 or isinstance(node, ast.Call) and not node.args and isinstance(
            node.func, ast.Attribute) and node.func.attr == 'copy':  # type: ignore[union-attr]
        return _namespace(node.args[0] if node.args else node.func.value, tables)  # type: ignore[union-attr]
    return (isinstance(node, ast.Attribute) and node.attr == '__dict__'
            or isinstance(node, ast.Name) and f'{node.id}.__dict__' in tables)


def _starred_tables(tree: 'ast.Module', seen: 'frozenset[pathlib.Path]' = frozenset()) -> 'frozenset[str]':
    """The names a star import in ``tree`` of a module of this repository binds to ``sys.modules``, as
    :func:`_tables` reads them there, through a star import of one there in turn, as ``from tests.b import *``
    binds ``modules`` where ``tests.b`` imports ``*`` or ``modules`` from :mod:`sys` (#4239)."""
    found = set()  # type: set[str]
    for node in _walked(tree):
        if (isinstance(node, ast.ImportFrom) and node.module and not node.level and node.module != 'sys'
                and any(alias.name == '*' for alias in node.names)):
            where = _repository(tuple(node.module.split('.')))
            if where is None or where[1]:
                continue
            path = where[0]
            parsed = None if path is None or path in seen else _parse(path)
            if path is not None and parsed is not None:
                inner = parsed[1]
                found.update(name for name in frozenset(name for name, values in _bindings_of(inner).items() if any(
                    isinstance(value, ast.Attribute) and value.attr == 'modules' for value in values)) | (
                        {'modules'} if any(isinstance(item, ast.ImportFrom) and item.module == 'sys'
                                           and any(alias.name == '*' for alias in item.names)
                                           for item in ast.walk(inner)) else set()) | _starred_tables(
                                               inner, seen | {path}) if not name.startswith('_'))
    return frozenset(found)


def _dotted(node: 'Optional[ast.AST]') -> 'str':
    """``node`` spelled as a name or a chain of attributes of one, as ``compile`` or ``unittest.mock``; empty for
    anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = _dotted(node.value)
        return f'{owner}.{node.attr}' if owner else ''
    return ''


def _compilers(tree: 'ast.Module', bound: 'dict[str, tuple[Optional[ast.expr], ...]]') -> 'frozenset[str]':
    """How ``tree``, whose names ``bound`` binds as :func:`~tests._tiers.name_bindings` reads them, calls the
    builtin ``compile`` and :func:`ast.parse`, whose mode names a runner and runs nothing: ``compile`` where no
    binding of it is written, ``ast.parse`` where each binding of ``ast`` is an ``import ast``, and each where no
    attribute of its name is stored on anything. One replaced from outside the module, or through a string, as
    ``mock.patch('builtins.compile')`` does, is not followed."""
    stored = {node.attr for node in _walked(tree)
              if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)}
    imports = [alias for node in _walked(tree) if isinstance(node, ast.Import) for alias in node.names
               if (alias.asname or alias.name.partition('.')[0]) == 'ast']
    found = set()  # type: set[str]
    if 'compile' not in bound and 'compile' not in stored:
        found.add('compile')
    if (imports and len(imports) == len(bound.get('ast', ())) and 'parse' not in stored
            and all(alias.name == 'ast' for alias in imports)):
        found.add('ast.parse')
    return frozenset(found)


def _namespace_written(tree: 'ast.Module', source: 'str' = '', own: 'Optional[str]' = None) -> 'bool':
    """Whether ``tree``, or the copy :func:`_getattrs` rewrites it to, may rebind a module-level name with no
    binding of it written (:func:`_namespace_written_in`), so that a ``setattr`` reached through a display item,
    ``functools.partial``, ``map``, a ``lambda`` called in place or a ``def`` returning it is read (#4239)."""
    rewritten = _getattrs(tree)
    return _namespace_written_in(tree, source, own) or rewritten is not tree and _namespace_written_in(
        rewritten, source, own)


def _namespace_written_in(tree: 'ast.Module', source: 'str' = '', own: 'Optional[str]' = None) -> 'bool':
    """Whether ``tree`` may rebind a module-level name with no binding of it written.

    The module's namespace is ``globals()``, ``locals()`` and a bare ``vars()``, the ``__globals__`` of any function
    but :func:`another module's <_foreign>`, a frame's ``f_globals`` and ``f_locals``, and the ``__dict__`` or
    ``vars()`` of :func:`the module itself <_the_module>`. It is written wherever one of those is used other than
    :func:`read <_read_only>`, as by a subscript stored, ``update()``, a name aliasing it or a call it is passed to;
    wherever ``setattr``, ``delattr``, ``__setattr__`` or ``__delattr__`` reaches the module, as
    ``builtins.setattr``, by a name bound to one, as ``sa = setattr``, a class's given it first, as
    ``type(module).__setattr__(module, ...)`` is, or ``super``'s bound to it, by any name; wherever either is
    reached but as a call, unless off a literal or a ``super`` bound to another object, or ``super`` is held but
    as a call or by a name bound to it, or bound to the module but as an attribute's owner; not a zero-argument
    ``super()``'s in a method of a class the module is made an instance of (#4239); wherever ``globals``
    or ``locals`` is named other than called by name, or a runner, ``exec`` or ``eval``, is named other than called
    by name with globals of its own, which are any but :data:`None` or a name a binding of which binds it; and
    wherever any of those names is imported, or is a string a call is given or a subscript takes, as ``getattr`` and
    ``__builtins__[...]`` take one, but for the mode the builtin ``compile`` or ``ast.parse`` is given, as
    :func:`_compilers` finds them. A function's ``__globals__`` given to ``unittest.mock.patch.dict`` with
    :func:`names it reads nowhere <_patched_unread>` is not written. The suite reads a frame's and another module's
    namespace, and runs code in namespaces of its own, which writes none of its names. What only a computation
    reaches is not followed: a string computed, or held in a name or a container, the module reached other than as
    :func:`_the_module` reads it, or a module the code a runner runs imports; what :mod:`gc` may find refuses every
    probe instead (:class:`_Trust`, #4290).

    """
    walked = list(_walked(tree))
    spelled = _NAMESPACE_WRITERS | _RUNNERS | _NAMESPACES | _OBJECT_WRITERS | _OBJECT_NAMESPACES
    if not any(isinstance(node, ast.Name) and node.id in spelled or isinstance(node, ast.Attribute)
               and node.attr in spelled or isinstance(node, (ast.Constant, ast.alias))
               and getattr(node, 'value', getattr(node, 'name', None)) in spelled for node in walked):
        return False  # most modules name none of them, and are not walked again

    parents = {id(child): node for node in walked for child in ast.iter_child_nodes(node)}
    bound = _bindings_of(tree)
    compilers = _compilers(tree, bound)
    tables = _tables(tree, bound)
    importers = _call_aliases(tree, _IMPORTERS)
    modules = frozenset(name for name, values in bound.items()
                        if any(_the_module(value, frozenset(), tables, importers, own) for value in values))
    others = _repository_modules(tree, bound, importers) if _others_write(tree, own) else None  # (#4239)

    def the(node: 'Optional[ast.AST]') -> 'bool':  # the module, or a module of this repository that may be it
        return _the_module(node, modules, tables, importers, own) or others is not None and _repository_module(
            node, others[0], others[1], importers)

    nothing = frozenset(name for name, values in bound.items()
                        if any(isinstance(value, ast.Constant) and value.value is None for value in values))
    sole = _sole_imports(walked, bound)
    named = _NAMESPACE_WRITERS | _RUNNERS

    def naming(node: 'ast.AST') -> 'bool':
        return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in spelled

    found = []  # type: list[Mapping[str, frozenset[str]]]

    def writers() -> 'Mapping[str, frozenset[str]]':
        if not found:
            found.append(_call_aliases(tree, _WRITERS))
        return found[0]

    def supers() -> 'Mapping[str, frozenset[str]]':
        if len(found) < 2:
            writers()
            found.append(_call_aliases(tree, _SUPER))
        return found[1]

    def called(node: 'ast.AST') -> 'Optional[ast.Call]':
        parent = parents.get(id(node))
        return parent if isinstance(parent, ast.Call) and parent.func is node else None

    def elsewhere(owner: 'ast.expr') -> 'bool':
        # an owner a held __setattr__ cannot bind to the module: a literal, or a super bound to another object
        if isinstance(owner, (ast.Constant, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.JoinedStr)):
            return True
        return bool(isinstance(owner, ast.Call) and len(owner.args) == 2
                    and _tiers.referenced(owner.func, _SUPER, supers()) and not isinstance(owner.args[1], ast.Starred)
                    and not the(owner.args[1]))

    def aliased(node: 'ast.AST') -> 'bool':
        # the value of a plain name call_aliases follows, as sp = super, sp: T = super or (sp := super); not one
        # bound any other way too, as by a bare sp: T, nor an augmented assignment, which it does not follow
        parent = parents.get(id(node))
        if isinstance(parent, ast.Assign):
            targets = parent.targets  # type: list[ast.expr]
        elif isinstance(parent, (ast.AnnAssign, ast.NamedExpr)):
            targets = [parent.target]
        else:
            return False
        return all(isinstance(target, ast.Name) and target.id in supers() for target in targets)

    for node in walked:
        if (isinstance(node, ast.ImportFrom) and any(alias.name in spelled for alias in node.names)
                or isinstance(node, ast.Attribute) and node.attr in named):
            return True
        if isinstance(node, ast.Subscript) and naming(_key(node)):
            return True
        if isinstance(node, ast.Name) and node.id in named:
            call = called(node)
            if call is None:
                return True
            if node.id in _RUNNERS:
                namespace = call.args[1] if len(call.args) > 1 else next(
                    (keyword.value for keyword in call.keywords if keyword.arg == 'globals'), None)
                if (namespace is None or any(isinstance(arg, ast.Starred) for arg in call.args[:2])
                        or isinstance(namespace, ast.Constant) and namespace.value is None
                        or isinstance(namespace, ast.Name) and namespace.id in nothing):
                    return True
            elif not _read_only(call, parents):
                return True
        elif isinstance(node, ast.Name) and node.id in _OBJECT_WRITERS:
            call = called(node)
            if call is None:
                continue
            if not call.args and node.id == 'vars':
                if not _read_only(call, parents):
                    return True
            elif any(the(arg) or isinstance(arg, ast.Starred)
                     for arg in call.args[:1]):
                if node.id != 'vars' or not _read_only(call, parents):
                    return True
        elif isinstance(node, ast.Attribute) and node.attr in _NAMESPACES:
            if node.attr == '__globals__' and (_foreign(node.value, sole, source)
                                               or _patched_unread(node, parents, sole, bound, spelled)):
                continue
            if not _read_only(node, parents):
                return True
        elif (isinstance(node, ast.Attribute) and node.attr in _OBJECT_NAMESPACES
              and the(node.value)):
            if node.attr != '__dict__' or not _read_only(node, parents):
                return True
        if (isinstance(node, ast.Call) and node.args
                and not (isinstance(node.func, ast.Name) and node.func.id in _OBJECT_WRITERS)
                and _tiers.referenced(node.func, _WRITERS, writers()) and (
                    isinstance(node.args[0], ast.Starred)
                    or the(node.args[0]))):
            return True  # builtins.setattr, or a name bound to it, as sa = setattr (#4239)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ('__setattr__', '__delattr__') and node.args and (
                    isinstance(node.args[0], ast.Starred)
                    or the(node.args[0]))):
            return True  # a class's, as type(module).__setattr__(module, ...) (#4239)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ('__setattr__', '__delattr__') and isinstance(node.func.value, ast.Call)
                and _tiers.referenced(node.func.value.func, _SUPER, supers()) and len(node.func.value.args) == 2 and (
                    isinstance(node.func.value.args[1], ast.Starred)
                    or the(node.func.value.args[1]))):
            return True  # super(type(module), module).__setattr__(...) (#4239)
        if (isinstance(node, ast.Attribute) and node.attr in ('__setattr__', '__delattr__') and called(node) is None
                and not elsewhere(node.value)):
            return True  # held, as f = type(module).__setattr__ or f = s.__setattr__ (#4239)
        if (isinstance(node, ast.Call) and len(node.args) == 2 and _tiers.referenced(node.func, _SUPER, supers())
                and not isinstance(parents.get(id(node)), ast.Attribute) and not elsewhere(node)):
            return True  # super bound to the module and held, as s = super(type(module), module) (#4239)
        if (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and _tiers.referenced(node, _SUPER, supers())
                and called(node) is None and not aliased(node)):
            return True  # super itself held, as sp = (super,) (#4239)
        if isinstance(node, ast.Call):
            compiling = _dotted(node.func) in compilers
            given = [arg for index, arg in enumerate(node.args) if not (compiling and index == 2)]
            given += [keyword.value for keyword in node.keywords if not (compiling and keyword.arg == 'mode')]
            if any(naming(value) for value in given):
                return True
    return False


#: The runners, and ``compile``, which makes a code object a runner may be given.
_CODE_RUNNERS = _RUNNERS | frozenset({'compile'})


def _runs_unread(tree: 'ast.Module', source: 'str', own: 'str') -> 'bool':
    """Whether code ``tree``, the module ``own`` is the last part of the name of, gives a runner called by name with
    a namespace of its own, or gives ``compile`` called by name or off ``builtins``, may change what a probe finds,
    as ``exec('sys.meta_path.clear()', {})`` does, the code read as :func:`_code_text` resolves it, at the module's
    top level beside its statements, as JarryShaw/DictDumper@e975208 reads it. The code calls the builtins its
    namespace, as globals or locals, may bind, so each it calls reads as rebound, unless that namespace is a display
    or ``dict()`` of constant keys naming none of them, nor ``__builtins__`` as globals (#4290), or a name bound once
    to one whose every load is a runner's namespace; code ``compile`` makes may run with any. Code that does not
    parse runs nothing, and each runner's code is read so in turn. A runner reached any other way, or given no
    namespace, :func:`_namespace_written` reads as writing the module's."""
    if not any(name in source for name in _CODE_RUNNERS):
        return False

    def compiling(node: 'Optional[ast.AST]') -> 'bool':  # off what may be builtins too, as ``print.__self__`` (#4292)
        return isinstance(node, ast.Call) and (_dotted(node.func) in ('compile', 'builtins.compile') or isinstance(
            node.func, ast.Attribute) and node.func.attr == 'compile'
            and trust._builtins_owner(node.func.value) is not False)

    def code_of(call: 'ast.Call') -> 'Optional[ast.expr]':
        return _argument(call, 0, 'source')

    def spaces(call: 'ast.Call') -> 'list[Optional[ast.expr]]':
        return [_argument(call, 1, 'globals'), _argument(call, 2, 'locals')]

    body, texts, todo = list(tree.body), [], [tree]  # type: list[ast.stmt], list[str], list[ast.Module]
    rebound = set()  # type: set[str]
    while todo:
        current = todo.pop()
        walked = _walked(current)
        trust = _Trust(current, source, own, code=False)
        parents = {id(child): node for node in walked for child in ast.iter_child_nodes(node)}
        if any(isinstance(node, ast.Attribute) and node.attr == 'compile' and isinstance(node.ctx, ast.Load)
               and not (isinstance(parents.get(id(node)), ast.Call) and parents[id(node)].func is node)
               and trust._builtins_owner(node.value) is not False for node in walked):
            return True  # ``compile`` off what may be builtins held, whose code the scan cannot follow (#4292)
        runs = [node for node in walked if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in _RUNNERS]
        compiles = [node for node in walked if compiling(node)]
        if not runs and not compiles:
            continue
        bound, stored = _bindings_of(current), _code_stores(current, own)
        handed = {id(space) for run in runs for space in spaces(run) if space is not None}
        loads = {}  # type: dict[str, list[ast.Name]]
        for node in walked:
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                loads.setdefault(node.id, []).append(node)

        def binding(space: 'Optional[ast.AST]', named: 'bool' = True) -> 'Optional[frozenset[str]]':
            if space is None:
                return frozenset()
            if isinstance(space, ast.Dict):
                keys = [key.value for key in space.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)]
                return frozenset(keys) if len(keys) == len(space.keys) else None
            if (isinstance(space, ast.Call) and isinstance(space.func, ast.Name) and space.func.id == 'dict'
                    and 'dict' not in bound and not space.args and all(item.arg for item in space.keywords)):
                return frozenset(item.arg for item in space.keywords if item.arg)
            values = bound.get(space.id, ()) if named and isinstance(space, ast.Name) else ()
            if (len(values) == 1 and values[0] is not None and not stored & {'*', space.id}  # type: ignore[union-attr]
                    and all(id(load) in handed for load in loads[space.id])):  # type: ignore[union-attr]
                return binding(values[0], False)
            return None

        codes = []  # type: list[tuple[Optional[ast.expr], Optional[frozenset[str]]]]
        given = set()  # type: set[int]
        for run in runs:
            code = code_of(run)
            given.add(id(code))
            binds = [binding(space) for space in spaces(run)]
            # globals holding builtins may bind any (#4290), as may locals given a runner the module binds, as a
            # ``def`` or an import, which may run the code with them as its globals (#4292)
            if any(given is not None and '__builtins__' in given for given in (
                    binds if run.func.id in bound else binds[:1])):  # type: ignore[attr-defined]
                binds[0] = None
            codes.append((code_of(code) if compiling(code) else code,  # type: ignore[arg-type]
                          None if None in binds else frozenset().union(*binds)))  # type: ignore[arg-type]
        codes.extend((code_of(node), None) for node in compiles if id(node) not in given)
        for code, binds in codes:
            text = _code_text(code, current, own)
            try:
                parsed = ast.parse(text) if text is not None else None
            except (SyntaxError, ValueError):
                parsed = None
            if parsed is None:
                continue
            called = {node.func.id for node in ast.walk(parsed)
                      if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            rebound.update(called if binds is None else called & binds)
            if text not in texts:
                texts.append(text)  # type: ignore[arg-type]
                body.extend(parsed.body)
                todo.append(parsed)
    if not texts:
        return False
    body += [ast.parse(f'{name} = None').body[0] for name in sorted(rebound)]
    joined = ast.Module(body=body, type_ignores=[])
    return _Trust(joined, '\n'.join((source, *texts)), own, code=False)._replaced()[0]


@functools.lru_cache(maxsize=None)
def _code_stores(tree: 'ast.Module', own: 'str') -> 'frozenset[str]':
    """The names ``tree``, the module ``own`` is the last part of the name of, may rebind with no binding of them
    written, which :func:`_code_text` and :func:`_runs_unread` do not follow: each stored as an attribute, given to
    ``setattr`` or ``delattr``, stored by item into ``globals()``, ``vars()``, ``locals()`` or a ``__dict__``, or
    patched (:func:`_patched_once`), ``*`` for one it cannot :func:`spell <_spelt>`."""
    found = set(_patched_once(tree, own))
    for node in _walked(tree):
        name = None  # type: Optional[ast.AST]
        if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
            found.add(node.attr)
            continue
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load) and (
                isinstance(node.value, ast.Attribute) and node.value.attr == '__dict__'
                or isinstance(node.value, ast.Call) and _dotted(node.value.func) in ('globals', 'vars', 'locals')):
            name = _key(node)
        elif isinstance(node, ast.Call) and _dotted(node.func).rpartition('.')[2] in _WRITERS:
            name = _argument(node, 1, 'name')
        else:
            continue
        found.add(_spelt(name, own) or '*')
    return frozenset(found)


def _code_text(node: 'Optional[ast.AST]', tree: 'ast.Module', own: 'str') -> 'Optional[str]':
    """The string ``node``, code a runner of ``tree``, the module ``own`` is the last part of the name of, is given,
    holds where it is a constant, as JarryShaw/DictDumper@e975208 reads it: what :func:`_spelt` spells of it, once
    each name in it bound once, by an assignment, to such a string and stored by nothing :func:`_code_stores` reads,
    each ``str()`` of one, ``str.join`` of a display of them, and each call, given nothing, of a ``def`` bound once,
    undecorated and taking nothing, whose body only returns one, or of a name bound once to a ``lambda`` taking
    nothing that returns one, is put as that string; a bytes constant, or a name bound once to one, given alone, as
    the UTF-8 it decodes to, since the runners take it so, and one that does not decode runs nothing; :data:`None`
    for anything else, as a parameter, a name bound twice, an item of a container, a class attribute,
    ``str.replace`` or any other call."""
    bound, stored = _bindings_of(tree), _code_stores(tree, own)
    defs = {}  # type: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    for item in _walked(tree):
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.setdefault(item.name, []).append(item)

    def kept(name: 'str', names: 'frozenset[str]') -> 'bool':
        return name not in names and not stored & {'*', name}

    def bare(spec: 'ast.arguments') -> 'bool':
        return not (spec.posonlyargs or spec.args or spec.kwonlyargs or spec.vararg or spec.kwarg)

    def string(value: 'Optional[ast.AST]', names: 'frozenset[str]') -> 'Optional[str | bytes]':
        found = None if value is None else put(copy.deepcopy(value), names)
        if isinstance(found, ast.Constant) and isinstance(found.value, bytes):
            return found.value
        return None if found is None else _spelt(found, own)

    def constant(item: 'ast.AST', names: 'frozenset[str]') -> 'Optional[str | bytes]':
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load) and kept(item.id, names):
            values = bound.get(item.id, ())
            return string(values[0], names | {item.id}) if len(values) == 1 and values[0] is not None else None
        if (isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr == 'join'
                and len(item.args) == 1 and not item.keywords and isinstance(item.args[0], (ast.List, ast.Tuple))):
            joint, parts = string(item.func.value, names), [string(part, names) for part in item.args[0].elts]
            return joint.join(parts) if isinstance(joint, str) and all(  # type: ignore[arg-type]
                isinstance(part, str) for part in parts) else None  # a str.join of strings
        if not (isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and not item.keywords
                and kept(item.func.id, names)):
            return None
        called = item.func.id
        if called == 'str' and called not in bound and len(item.args) == 1:
            found = string(item.args[0], names)
            return found if isinstance(found, str) else None
        made = bound.get(called, ())
        if not item.args and len(made) == 1 and isinstance(made[0], ast.Lambda):
            return string(made[0].body, names | {called}) if bare(made[0].args) else None
        if item.args or made != (None,) or len(defs.get(called, ())) != 1:
            return None
        function = defs[called][0]
        statements = list(function.body)
        if statements and isinstance(statements[0], ast.Expr) and isinstance(statements[0].value, ast.Constant):
            statements = statements[1:]  # its docstring
        if (function.decorator_list or not bare(function.args) or len(statements) != 1
                or not isinstance(statements[0], ast.Return)):
            return None
        return string(statements[0].value, names | {called})

    def put(item: 'ast.AST', names: 'frozenset[str]') -> 'ast.AST':
        class Put(ast.NodeTransformer):
            def visit_Name(self, node: 'ast.Name') -> 'ast.AST':
                found = constant(node, names)
                return node if found is None else ast.Constant(value=found)

            def visit_Call(self, node: 'ast.Call') -> 'ast.AST':
                found = constant(node, names)
                return self.generic_visit(node) if found is None else ast.Constant(value=found)
        return Put().visit(item)

    found = string(node, frozenset())
    if not isinstance(found, bytes):
        return found
    try:
        return found.decode('utf-8')
    except UnicodeDecodeError:
        return None


def _given_settled(call: 'ast.Call', tree: 'ast.Module', own: 'str') -> 'bool':
    """Whether ``call``, of one of :data:`_MATCHING` in ``tree``, the module ``own`` is the last part of the name of,
    is given only constants, displays of them or names bound once to a string the scan spells that nothing stores
    (:func:`_code_stores`), since the method of what it is given runs on each item or key, as
    ``sys.meta_path.count(E())`` gives ``E.__eq__`` each finder (JarryShaw/DictDumper@e975208, #4287)."""
    def settled(node: 'Optional[ast.AST]') -> 'bool':
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(map(settled, node.elts))
        if isinstance(node, ast.Dict):
            return all(map(settled, (*node.keys, *node.values)))
        if isinstance(node, ast.Name):
            values = _bindings_of(tree).get(node.id, ())
            return (len(values) == 1 and values[0] is not None and _spelt(values[0], own) is not None
                    and not _code_stores(tree, own) & {'*', node.id})
        return isinstance(node, ast.Constant)

    return not call.keywords and all(map(settled, call.args))


@functools.lru_cache(maxsize=None)
def _hooked(tree: 'ast.Module', own: 'str') -> 'bool':
    """Whether ``tree``, the module ``own`` is the last part of the name of, may give a class one of :data:`_HOOKS`:
    where it names one anywhere, by a ``def``, a name, an attribute, a keyword or an import, or in a string; stores
    an attribute or an item by a name the scan cannot spell (:func:`_code_stores`); or makes a class by ``type``
    given anything but a display of strings as its namespace, or by ``new_class`` given a body, as
    JarryShaw/DictDumper@e975208 reads it (#4287)."""
    if '*' in _code_stores(tree, own):
        return True
    for node in _walked(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            named = {node.name}
        elif isinstance(node, ast.alias):
            named = {*node.name.split('.'), node.asname}
        else:
            named = {getattr(node, field, None) for field in ('id', 'attr', 'arg')}
        if named & _HOOKS or isinstance(node, ast.Constant) and isinstance(node.value, str) and any(
                hook in node.value for hook in _HOOKS):
            return True
        if not isinstance(node, ast.Call):
            continue
        called = _dotted(node.func).rpartition('.')[2]
        spread = any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            keyword.arg in (None, 'exec_body') for keyword in node.keywords)
        if called == 'new_class' and (spread or len(node.args) > 3):
            return True
        if called == 'type' and len(node.args) == 3 and not (isinstance(node.args[2], ast.Dict) and all(
                isinstance(key, ast.Constant) and isinstance(key.value, str) for key in node.args[2].keys)):
            return True
    return False


def _sole_imports(walked: 'list[ast.AST]',
                  bound: 'dict[str, tuple[Optional[ast.expr], ...]]') -> 'dict[str, tuple[str, bool]]':
    """Each name every binding of which imports one thing, with what it imports and whether that is a module an
    ``import`` binds, as ``import a.b as x`` binds ``x`` to the module ``a.b``, ``import a.b`` binds ``a`` to the
    module ``a``, and ``from unittest import mock`` binds ``mock`` to ``unittest.mock``, which is not read as a
    module."""
    held = {}  # type: dict[str, set[tuple[str, bool]]]
    counts = collections.Counter()  # type: collections.Counter[str]
    for node in walked:
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                held.setdefault(name, set()).add((alias.name if alias.asname else name, True))
                counts[name] += 1
        elif isinstance(node, ast.ImportFrom) and node.module is not None and not node.level:
            for alias in node.names:
                name = alias.asname or alias.name
                held.setdefault(name, set()).add((f'{node.module}.{alias.name}', False))
                counts[name] += 1
    return {name: next(iter(modules)) for name, modules in held.items()
            if len(modules) == 1 and counts[name] == len(bound.get(name, ()))}


def _chain(node: 'ast.expr') -> 'tuple[Optional[str], list[str]]':
    """The name ``node`` is an attribute chain of, if any, and the attributes taken from it in order."""
    attributes = []  # type: list[str]
    while isinstance(node, ast.Attribute):
        attributes.insert(0, node.attr)
        node = node.value
    return (node.id if isinstance(node, ast.Name) else None), attributes


def _foreign(node: 'Optional[ast.AST]', sole: 'dict[str, tuple[str, bool]]', source: 'str',
             owners: 'Optional[_Owners]' = None, own: 'str' = '', chain: 'tuple[str, ...]' = (),
             seen: 'frozenset[str]' = frozenset()) -> 'bool':
    """Whether ``node`` is another module's, so far as this scan can tell.

    Without ``owners``, ``node`` is a function whose ``__globals__`` are read: an attribute chain, as
    ``family.build``, rooted in a name bound only by ``import ... as family`` of a module of :func:`_sole_imports`,
    no prefix of which is a module of the tree whose source is ``source`` or cannot be read. A name, a parameter, an
    alias, a loop variable, a call's result, a subscript and a module importing itself are its own.

    Given the module's :class:`_Owners`, ``own`` the last part of its name, ``node`` is a ``patch.object`` owner,
    then the attributes ``chain`` names: a ``def`` or ``class`` of :attr:`~_Owners.defined`, not an attribute of
    one; or, where no store the scan follows sets an attribute of the name it starts at (:attr:`~_Owners.stored`),
    a chain none of whose parts names the module, joined to the dotted name it starts at, off what a :func:`clean
    <_clean>` helper returns, or, where ``sys.modules`` is not :attr:`~_Owners.written`, off a name only imports
    bind, an entry a string :func:`spells <_spelt>` of ``sys.modules``, of an imported ``sys``, by ``getattr`` or
    a name of :attr:`~_Owners.tables`, subscripted or looked up by :data:`_LOOKUPS`, or what :data:`_IMPORTERS`
    return given one; or a name bound once to such a value. Anything else may be the module.

    """
    if owners is not None:
        return _foreign_owner(node, own, owners, chain, seen)
    root, attributes = _chain(node)  # type: ignore[arg-type]
    held = sole.get(root) if root is not None and attributes else None
    if held is None or not held[1]:
        return False
    parts = [*held[0].split('.'), *attributes]
    for end in range(1, len(parts) + 1):
        stem = '/'.join(parts[:end])
        for candidate in (f'{stem}.py', f'{stem}/__init__.py'):
            if (_tiers.ROOT / candidate).is_file():
                parsed = _parse(_tiers.ROOT / candidate)
                if parsed is None or parsed[0] == source:
                    return False
    return True


def _held_module(parts: 'tuple[str, ...]', own: 'str', seen: 'frozenset[str]' = frozenset()) -> 'bool':
    """Whether what the dotted ``parts`` reach, off a module of this repository, may be the module itself, as that
    module binds it: a name or attribute it binds to what :func:`_the_module` reads as the module; one that cannot
    be read refuses already, as a module that does not parse does (#4325, #4334). A name bound to another, an item
    of a display by a constant, ``setattr`` by a constant, a keyword of a call, and a re-export count too (#4337),
    a relative one and one through an attribute of an import as well (#4345)."""
    found = _repository(parts) if parts and parts[0] else None
    parsed = _parse(found[0]) if found is not None and found[0] is not None and found[1] else None
    if found is None or parsed is None or str(found[0]) in seen:
        return False
    tree, rest, seen = parsed[1], found[1], seen | {str(found[0])}
    bound, paths = _bindings_of(tree), _imported(tree)
    package = found[0].relative_to(_tiers.ROOT).parent.parts
    exported = {name: [tuple(path.split('.')) for path in found] for name, found in paths.items()}
    for node in _walked(tree):
        if isinstance(node, ast.ImportFrom) and 0 < node.level <= len(package) + 1:  # as ``from .p import mod``
            base = (*package[:len(package) - node.level + 1], *(node.module.split('.') if node.module else ()))
            for alias in node.names:
                exported.setdefault(alias.asname or alias.name, []).append((*base, alias.name))  # (#4345)
    if rest[0] in exported:  # a re-export, read where it is bound (#4337)
        return any(_held_module((*path, *rest[1:]), own, seen) for path in exported[rest[0]])
    tables, importers = _tables(tree, bound), _call_aliases(tree, _IMPORTERS)
    # NOTE: a binding in any scope counts, and a store by its attribute name on any owner: both refuse in the safe
    # direction, as ``mod`` bound only in a ``def``, or ``B.mod`` beside a patch of ``o.A.mod``, does (#4334).
    values = [*bound.get(rest[0], ()), *(node.value for node in _walked(tree) if isinstance(node, (
        ast.Assign, ast.AnnAssign)) and node.value is not None for target in (
            node.targets if isinstance(node, ast.Assign) else [node.target])
        if isinstance(target, ast.Attribute) and target.attr in rest[1:]), *(
            node.args[2] for node in _walked(tree) if isinstance(node, ast.Call) and _dotted(node.func) == 'setattr'
            and len(node.args) == 3 and isinstance(node.args[1], ast.Constant) and node.args[1].value in rest[1:])]
    names = set()  # type: set[str]
    while values:
        value = values.pop()
        if isinstance(value, ast.Name) and value.id not in names:
            names.add(value.id)
            values.extend(bound.get(value.id, ()))
        elif isinstance(value, ast.Subscript) and isinstance(value.value, (ast.Tuple, ast.List)) and isinstance(
                _key(value), ast.Constant) and isinstance(_key(value).value, int):
            values.extend(value.value.elts[_key(value).value:][:1])  # type: ignore[attr-defined]
        elif isinstance(value, ast.Call) and len(rest) > 1:
            values.extend(keyword.value for keyword in value.keywords if keyword.arg == rest[1])
        elif isinstance(value, ast.Attribute) and _dotted(value).partition('.')[0] in exported and any(
                _held_module((*path, *_dotted(value).split('.')[1:]), own, seen)
                for path in exported[_dotted(value).partition('.')[0]]):
            return True  # as ``mod = q.mod`` beside ``import tests.p as q`` (#4345)
        if value is not None and _the_module(value, frozenset(), tables, importers, own):
            return True
    # NOTE: a function's return is not followed, as no reader here follows one into a call (#4337).
    return False


def _held_foreign(source: 'Any', name: 'str', own: 'str', owners: '_Owners', chain: 'tuple[str, ...]',
                  seen: 'frozenset[str]') -> 'bool':
    """Whether what a binding of ``name`` gives it, a source of :func:`_sources`, then ``chain``, is
    :func:`another module's <_foreign>`: an expression that is; each element a ``for`` gives, each value a
    parameter is passed or defaults to, each value stored on ``self`` or ``cls`` under the first attribute of
    ``chain``, where any is; an exception; an import of another module; or a plain ``def`` or ``class``."""
    if isinstance(source, ast.expr):
        return _foreign_owner(source, own, owners, chain, seen)
    if source == 'foreign':
        return True
    if source == 'self':
        if not chain:
            return True
        stored = owners.attributes.get(chain[0], []) + owners.attributes.get('*', [])
        return all(value is not None and _foreign_owner(value, own, owners, chain[1:], seen) for value in stored)
    if not isinstance(source, tuple):
        return False
    if source[0] == 'elements':
        values = _iterated(source[1], source[2], owners, seen)  # type: Optional[list[ast.expr]]
    elif source[0] == 'param':
        values = _passed(source[1], source[2], name, source[3], owners)
    elif source[0] == 'path':
        return not _affected(source[1], owners.written) and own not in (*source[1].split('.'), *chain)
    else:
        node = source[1]
        return not chain and (isinstance(node, ast.ClassDef) and not (node.decorator_list or node.bases
                                                                      or node.keywords)
                              or not isinstance(node, ast.ClassDef) and not node.decorator_list)
    return values is not None and all(_foreign_owner(value, own, owners, chain, seen) for value in values)


def _foreign_owner(node: 'Optional[ast.AST]', own: 'str', owners: '_Owners', chain: 'tuple[str, ...]',
                   seen: 'frozenset[str]') -> 'bool':
    """:func:`_foreign` given :class:`_Owners`."""
    if isinstance(node, ast.Attribute):
        return _foreign_owner(node.value, own, owners, (node.attr, *chain), seen)
    if '*' in owners.loose or owners.loose & {*chain, *([node.id] if isinstance(node, ast.Name) else [])}:
        return False
    if chain and node is not None and _root(node, owners.values) in owners.stored:
        return False
    if isinstance(node, ast.Name):
        name = node.id
        if name in owners.paths:
            return not any(own in (*path.split('.'), *chain) or _affected(path, owners.written)
                           or _held_module((*path.split('.'), *chain), own) for path in owners.paths[name])
        if name in owners.defined:
            return not chain
        value = owners.values.get(name)
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in owners.helpers:
            return own not in chain and _clean(value, own, owners)
        held = owners.sources.get(node)
        if name in seen or not held:
            return False
        return all(_held_foreign(source, name, own, owners, chain, seen | {name}) for source in held)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in owners.helpers:
        return own not in chain and _clean(node, own, owners)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == '__new__'
            and isinstance(node.func.value, ast.Name) and node.func.value.id == 'object' and not chain
            and 'object' not in owners.bound):
        return True  # an instance, which is no module
    if isinstance(node, ast.Subscript):
        key, table = _key(node), node.value  # type: Optional[ast.AST], Optional[ast.AST]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _LOOKUPS:
        key, table = (node.args[0] if node.args else None), node.func.value
        if len(node.args) > 1 and not _foreign_owner(node.args[1], own, owners, chain, seen):
            return False
    elif isinstance(node, ast.Call) and _tiers.referenced(node.func, _IMPORTERS, owners.importers):
        key, table = (node.args[0] if node.args else None), None
    else:
        return False
    if (isinstance(table, ast.Call) and isinstance(table.func, ast.Name) and table.func.id == 'getattr'
            and len(table.args) == 2 and isinstance(table.args[1], ast.Constant) and table.args[1].value == 'modules'):
        table = ast.Attribute(value=table.args[0], attr='modules', ctx=ast.Load())
    if table is not None and not (
            isinstance(table, ast.Attribute) and table.attr == 'modules' and isinstance(table.value, ast.Name)
            and set(owners.paths.get(table.value.id, ())) == {'sys'}
            or isinstance(table, ast.Name) and table.id in owners.tables):
        return False
    if isinstance(key, ast.Name) and isinstance(owners.values.get(key.id), ast.Constant):
        key = owners.values[key.id]  # a name bound once, to a constant
    spelt = _spelt(key, own)
    return spelt is not None and own not in (*spelt.split('.'), *chain) and not _affected(spelt, owners.written)


#: The builtins the scan reads a gate through, which a patched namespace may not shadow.
_READ_BUILTINS = frozenset({'all', 'any', 'bool', '__import__', '__builtins__'})


def _patched_unread(node: 'ast.Attribute', parents: 'dict[int, ast.AST]', sole: 'dict[str, tuple[str, bool]]',
                    bound: 'dict[str, tuple[Optional[ast.expr], ...]]', spelled: 'frozenset[str]') -> 'bool':
    """Whether ``node`` is the namespace a ``unittest.mock.patch.dict`` call patches with literal names only, none
    of which the module binds anywhere, or the scan reads as a builtin or a namespace, as
    ``mock.patch.dict(family.build.__globals__, {'dict': hand_on})`` patches ``dict``; one clearing it, or given
    names that are not literal, as ``**names``, writes any of its names."""
    call = parents.get(id(node))
    if not (isinstance(call, ast.Call) and call.args and call.args[0] is node):
        return False
    root, attributes = _chain(call.func)
    if root is None or '.'.join([sole.get(root, ('', False))[0], *attributes]) != 'unittest.mock.patch.dict':
        return False
    values, names = list(call.args[1:]), set()  # type: list[ast.expr], set[str]
    for keyword in call.keywords:
        if keyword.arg == 'values':
            values.append(keyword.value)
        elif keyword.arg == 'clear':
            if not (isinstance(keyword.value, ast.Constant) and keyword.value.value is False):
                return False
        elif keyword.arg is None:
            return False
        else:
            names.add(keyword.arg)
    if len(values) > 1:
        return False
    for value in values:
        if not (isinstance(value, ast.Dict) and all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                                    for key in value.keys)):
            return False
        names.update(key.value for key in value.keys)  # type: ignore[union-attr]
    return not names & (set(bound) | _READ_BUILTINS | spelled)


def _key(node: 'ast.Subscript') -> 'ast.AST':
    """What ``node`` is subscripted with, unwrapped from the ``ast.Index`` Python 3.8 holds it in."""
    key = node.slice
    return key.value if isinstance(key, getattr(ast, 'Index', ())) else key  # type: ignore[attr-defined]


#: The methods of a namespace that read it and leave it as it is.
_READERS = frozenset({'get', 'keys', 'values', 'items', 'copy', '__contains__', '__getitem__'})


def _read_only(node: 'ast.AST', parents: 'dict[int, ast.AST]') -> 'bool':
    """Whether the namespace ``node`` evaluates to is only read where it is: subscripted to load, tested ``in``, or
    one of :data:`_READERS` taken from it."""
    parent = parents.get(id(node))
    if isinstance(parent, ast.Subscript) and parent.value is node:
        return isinstance(parent.ctx, ast.Load)
    if isinstance(parent, ast.Compare) and node in parent.comparators:
        return all(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops)
    return isinstance(parent, ast.Attribute) and parent.attr in _READERS


#: The functions importing a module by its name, which ``import_module(__name__)`` asks of the module itself.
_IMPORTERS = frozenset({'import_module', '__import__'})
#: What runs a module given its name: :data:`_IMPORTERS` and ``runpy.run_module`` (#4342).
_MODULE_RUNNERS = _IMPORTERS | {'run_module'}
#: The keywords of :func:`unittest.mock.patch.multiple` that name no attribute it patches.
_PATCH_OPTIONS = frozenset({'target', 'spec', 'create', 'spec_set', 'autospec', 'new_callable'})


def _own_name(path: 'pathlib.Path') -> 'str':
    """The last part of the dotted name the module at ``path`` is imported as: its package's, for an
    ``__init__.py``."""
    return path.parent.name if path.stem == '__init__' else path.stem


def _names_module(text: 'object', own: 'str') -> 'bool':
    """Whether ``text`` is a dotted module name whose last part is ``own``, and no :data:`_RAISES` string."""
    return isinstance(text, str) and '\0' not in text and (text == own or text.endswith(f'.{own}'))


#: What :func:`_spelt` gives for a string Python cannot build, as one formatted with a spec it rejects: it raises,
#: so it names no module, and holds a character no module name does.
_RAISES = '\0'


def _converted(value: 'str', conversion: 'Optional[str]') -> 'str':
    """``value`` as the ``!`` ``conversion`` of a replacement field turns it."""
    if conversion in (None, 's'):
        return value
    return repr(value) if conversion == 'r' else ascii(value)


def _field(value: 'Optional[str]', conversion: 'Optional[str]', spec: 'Optional[str]') -> 'Optional[str]':
    """``value`` as a replacement field of ``conversion`` and format ``spec`` places it: ``value`` itself where the
    field leaves any string at least as long as it, and its spec's width, as it is, since ``value`` may stand for the
    module's full name, of which only the last part is known here; what the field makes of ``value`` where it
    changes every such string, as ``!r``, ``!a`` and a shorter precision do; :data:`_RAISES` where it raises."""
    if value is None or spec is None:
        return None
    width = re.match(r'(?:.?[<>=^])?[-+ ]?z?#?0?(\d*)', spec, re.DOTALL)
    stand_in = 'x' * max(len(value), int(width.group(1) or 0) if width else 0)
    try:
        if format(_converted(stand_in, conversion), spec) == stand_in:
            return value
        return format(_converted(value, conversion), spec)
    except (KeyError, TypeError, ValueError):
        return _RAISES


def _spelt(node: 'Optional[ast.AST]', own: 'str') -> 'Optional[str]':
    """The string ``node`` spells, ``own`` standing for ``__name__``, ``__spec__.name`` and ``__loader__.name``: a
    constant, or an f-string or a ``+`` of such parts, each field :func:`placed <_field>`, a ``%`` or
    ``str.format`` of them, by position or keyword, fields named plainly, or a ``join`` of a list or tuple of them
    (#4325); :data:`None` for anything else, an attribute among them, which may hold any string."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if (isinstance(node, ast.Name) and node.id == '__name__'
            or isinstance(node, ast.Attribute) and node.attr == 'name'
            and isinstance(node.value, ast.Name) and node.value.id in ('__spec__', '__loader__')):
        return own
    if isinstance(node, ast.JoinedStr):
        parts = []  # type: list[Optional[str]]
        for value in node.values:
            if not isinstance(value, ast.FormattedValue):
                parts.append(_spelt(value, own))
                continue
            spec = '' if value.format_spec is None else _spelt(value.format_spec, own)
            conversion = None if value.conversion == -1 else chr(value.conversion)
            parts.append(_field(_spelt(value.value, own), conversion, spec))
        return None if None in parts else ''.join(parts)  # type: ignore[arg-type]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _spelt(node.left, own), _spelt(node.right, own)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template = _spelt(node.left, own)
        items = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        values = [_spelt(item, own) for item in items]
        try:
            return None if template is None or None in values else template % tuple(values)
        except (TypeError, ValueError, KeyError):
            return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        template = _spelt(node.func.value, own)
        args = [_spelt(arg, own) for arg in node.args]
        keywords = {keyword.arg: _spelt(keyword.value, own) for keyword in node.keywords}
        try:
            if (template is None or None in args or None in keywords or None in keywords.values() or not all(
                    re.fullmatch(r'\w*', field) for _, field, _, _ in string.Formatter().parse(template)
                    if field is not None)):
                return None
            return template.format(*args, **keywords)
        except (IndexError, KeyError, ValueError):
            return None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'join'
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], (ast.List, ast.Tuple))):
        glue, pieces = _spelt(node.func.value, own), [_spelt(item, own) for item in node.args[0].elts]
        return None if glue is None or None in pieces else glue.join(pieces)  # type: ignore[arg-type]
    return None


def _lead(node: 'Optional[ast.AST]', own: 'str') -> 'Optional[str]':
    """How the string ``node`` holds starts, as far as the first piece :func:`_spelt` cannot spell: all of one it
    spells, and the start of an f-string or a ``+``, ``%`` or ``str.format`` of pieces; :data:`None` for anything
    else, as a name or ``n + 1``, which builds no string here (#4312)."""
    spelt = _spelt(node, own)
    if spelt is not None:
        return spelt
    if isinstance(node, ast.JoinedStr):
        lead = ''
        for value in node.values:
            piece = _spelt(ast.JoinedStr(values=[value]), own)
            if piece is None:
                break
            lead += piece
        return lead
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _lead(node.left, own), _lead(node.right, own)
        if left is None and right is None:
            return None
        return (left or '') + (right or '') if _spelt(node.left, own) is not None else left or ''
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template, field = _spelt(node.left, own), '%'
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        template, field = _spelt(node.func.value, own), '{'
    else:
        return None
    return None if template is None else template.partition(field)[0]


class _Resolved(ast.NodeTransformer):
    """A string's pieces with a ``:=`` read as its value and each name as :func:`_constant_of` reads it, ``seen``
    holding the names followed to get here (#4315); a ``join`` joins the list of :func:`_listed` at ``pick``, and
    ``width`` counts the most any one of them may join, names resolved (#4325)."""

    def __init__(self, bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]',
                 seen: 'frozenset[str]' = frozenset(), pick: 'int' = 0) -> 'None':
        self.bound, self.seen, self.pick, self.width = bound, seen, pick, 1

    def visit_NamedExpr(self, node: 'ast.NamedExpr') -> 'ast.AST':  # noqa: N802
        return self.visit(node.value)

    def visit_Name(self, node: 'ast.Name') -> 'ast.AST':  # noqa: N802
        found = _constant_of(node, self.bound, self.seen)
        if found is node:
            return node
        inner = _Resolved(self.bound, self.seen | {node.id}, self.pick)
        resolved = inner.visit(copy.deepcopy(found))
        self.width = max(self.width, inner.width)
        return resolved

    def visit_Call(self, node: 'ast.Call') -> 'ast.AST':  # noqa: N802
        listed = _listed(node, self.bound)  # a join of a list a name holds or a generator runs over (#4325)
        if listed:
            self.width = max(self.width, len(listed))
            node.args = [copy.deepcopy(listed[min(self.pick, len(listed) - 1)])]
        return self.generic_visit(node)


def _joins(node: 'Optional[ast.AST]') -> 'bool':
    """Whether ``node`` is a call of a ``join`` given one argument (#4325)."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'join'
            and len(node.args) == 1 and not node.keywords)


def _listed(node: 'ast.AST', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'tuple[ast.expr, ...]':
    """The lists or tuples a ``join`` ``node`` may join where it is given a name bound to one, as ``''.join(L)``,
    each such binding of one bound more than once, or a generator yielding its plain target over one, as
    ``''.join(s for s in L)``; none otherwise (#4325)."""
    if not _joins(node):
        return ()
    given = node.args[0] if isinstance(node, ast.Call) else None  # type: Optional[ast.expr]
    if (isinstance(given, ast.GeneratorExp) and len(given.generators) == 1 and not given.generators[0].ifs
            and isinstance(given.elt, ast.Name) and isinstance(given.generators[0].target, ast.Name)
            and given.elt.id == given.generators[0].target.id):
        given = given.generators[0].iter
    found = bound.get(given.id, ()) if isinstance(given, ast.Name) else (given,)
    return tuple(item for item in found if isinstance(item, (ast.List, ast.Tuple)) and item is not node.args[0])


def _may_name(node: 'Optional[ast.AST]', module: 'str', own: 'str',
              bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]', loose: 'frozenset[str]' = frozenset(),
              rebinding: 'Optional[_Rebinding]' = None) -> 'bool':
    """Whether the string ``node`` holds may name ``module`` or one under it, a ``:`` read as a ``.``, its names and
    any ``:=`` :class:`resolved <_Resolved>`, as ``f'{S}'`` beside ``S = 'site'`` (#4315): one the scan spells heads at
    it, and one it spells only the start of (:func:`_lead`) may where that start, not empty, may begin such a name, as
    ``f's{k}'`` may name :mod:`site`; one it spells none of is read as naming none (#4312). One holding a name of
    ``loose`` that it would resolve may name any, since that name may hold any string (:func:`_own_attributes`),
    ``*`` among them standing for every name, and given ``rebinding``, so may one :func:`_unsettled` reads (#4319)."""
    if node is not None and loose and any(isinstance(sub, ast.Name) and (sub.id in loose or '*' in loose)
                                          and _constant_of(sub, bound) is not sub for sub in ast.walk(node)):
        return True
    if rebinding is not None and _unsettled(node, module, own, bound, rebinding):
        return True
    variants = [node]
    if _spelt(node, own) is None and node is not None and any(isinstance(sub, ast.NamedExpr) or isinstance(
            sub, ast.Name) and _constant_of(sub, bound) is not sub or _listed(sub, bound) for sub in ast.walk(node)):
        first = _Resolved(bound)
        variants = [first.visit(copy.deepcopy(node))]  # then each other list a join may join (#4325)
        variants += [_Resolved(bound, pick=pick).visit(copy.deepcopy(node)) for pick in range(1, first.width)]
    for variant in variants:
        spelt = _spelt(variant, own)
        if spelt is not None and spelt.replace(':', '.').partition('.')[0] == module:
            return True
        lead = '' if spelt is not None else (_lead(variant, own) or '').replace(':', '.')
        if lead and (module.startswith(lead) or lead.startswith(f'{module}.')):
            return True
    return False


def _the_module(node: 'Optional[ast.AST]', modules: 'frozenset[str]' = frozenset(),
                tables: 'frozenset[str]' = frozenset(),
                importers: 'Optional[Mapping[str, frozenset[str]]]' = None, own: 'Optional[str]' = None) -> 'bool':
    """Whether ``node`` may be the module itself, ``own`` the last part of its name: a dotted name :func:`naming
    <_names_module>` it, as an import binds it; its entry in ``sys.modules``, reached as :func:`_modules_of` reads
    it (#4325, #4333) or as a name of ``tables``, those a binding of which binds it, subscripted, got or got by
    ``__getitem__``, or a call of :data:`_IMPORTERS` as an attribute or by a name of ``importers``, their
    :func:`~tests._tiers.call_aliases`, given a string :func:`spelling <_spelt>` its name, ``__name__``,
    ``__spec__.name`` or ``__loader__.name``; or a name of ``modules``, those a binding of which binds one. Without
    ``own`` only ``__name__`` and ``__spec__.name`` name it."""
    if isinstance(node, ast.Name):
        return node.id in modules
    if isinstance(node, ast.Attribute):
        return own is not None and _names_module(_dotted(node), own)
    if isinstance(node, ast.Subscript):
        table, key = node.value, _key(node)  # type: Optional[ast.AST], Optional[ast.AST]
    elif isinstance(node, ast.Call) and _method(node.func)[1] in _LOOKUPS:  # as ``sys.modules.__getitem__(...)``
        table, key = _method(node.func)[0], (node.args[0] if node.args else None)  # (#4333, #4334, #4337)
    elif isinstance(node, ast.Call) and _dotted(node.func) == 'operator.getitem' and len(node.args) == 2:
        table, key = node.args  # (#4337)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and f'{node.func.id}()' in tables:
        table, key = ast.Name(id=node.func.id, ctx=ast.Load()), (node.args[0] if node.args else None)  # (#4334)
        tables = tables | {node.func.id}
    elif isinstance(node, ast.Call):
        key = node.args[0] if node.args else next(
            (keyword.value for keyword in node.keywords if keyword.arg == 'name'), None)
        table = None
    else:
        return False
    if table is None:
        found = bool(_tiers.referenced(node.func, _IMPORTERS, importers or {}))  # type: ignore[union-attr]
    else:
        found = _modules_of(table, tables, own or '')  # as getattr(sys, 'modules') (#4325)
    if own is not None:
        return found and _names_module(_spelt(key, own), own)
    return found and (isinstance(key, ast.Name) and key.id == '__name__'
                      or isinstance(key, ast.Attribute) and key.attr == 'name'
                      and isinstance(key.value, ast.Name) and key.value.id == '__spec__')


@functools.lru_cache(maxsize=None)
def _own_attributes(tree: 'ast.Module', own: 'str') -> 'frozenset[str]':
    """The names ``tree`` may write as attributes of the module itself, ``own`` the last part of its name: those it
    :func:`patches <_patched>`, and those it stores, augments or deletes on anything but a name only ``import``
    statements bind, each to a top-level module but this one, and none of these writes, as ``json`` beside
    ``import json``; so ``M.S`` beside ``M = sys.modules[__name__]``, ``L[0].S`` beside ``L = [M]``, ``m.S`` in a def
    given ``M`` and ``xml.dom.S``, which ``setattr(xml, 'dom', M)`` may make the module, count; and each name bound
    once to a string or name holding one of them, in turn (#4317); and those another module may set on it
    (:func:`_others_set`), ``*`` standing for any (#4319)."""
    walked, bound = _walked(tree), _bindings_of(tree)
    loose = set(_patched_once(tree, own)) - {'*'}  # a '*' spoils every probe (_Trust._replaced)
    stores = [node for node in walked if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)]
    if stores:
        imports = {}  # type: dict[str, list[str]]
        for node in walked:
            for alias in node.names if isinstance(node, ast.Import) else ():
                top = alias.name.partition('.')[0]  # `import a.b as c` binds c to a.b as it then is: no proof
                imports.setdefault(alias.asname or top, []).append('' if alias.asname and top != alias.name else top)
        written = frozenset(node.attr for node in stores) | loose
        others = {name for name, tops in imports.items()
                  if name not in written and len(tops) == len(bound.get(name, ()))
                  and all(top and not _names_module(top, own) for top in tops)}
        loose.update(node.attr for node in stores if not (isinstance(node.value, ast.Name) and node.value.id in others))
    loose |= _others_set(tree, own)
    if '*' in loose:
        return frozenset({'*'})
    while loose:
        more = {name for name, values in bound.items() if name not in loose and len(values) == 1
                and isinstance(values[0], (ast.Name, *_STRINGS))
                and any(isinstance(sub, ast.Name) and sub.id in loose for sub in ast.walk(values[0]))}
        if not more:
            break
        loose |= more
    return frozenset(loose)


#: A text that may spell in pieces the module an item or a ``get`` of ``sys.modules``, an importer or a ``patch``
#: reaches: one given a string that is not a lone constant, nor ``__name__`` (:func:`_spellings`, #4325).
_PIECED = re.compile(r'''(?:\bmodules['"]?\s*[\])]?\s*(?:\[|\.\s*(?:get|setdefault|pop|__getitem__)\s*\()'''
                     r'''|\bmodules['"]\s*,[^()\n]*\)\s*\[|\bgetitem\s*\(\s*(?:\w+\s*\.\s*)?modules\s*,'''
                     r'''|\bmodules\s*,\s*['"](?:get|setdefault|pop|__getitem__)['"]\s*\)\s*\('''
                     r'''|\b(?:vars\s*\(\s*\w+\s*\)|__dict__)\s*\[[^\[\]\n]*\]\s*\['''
                     r'''|\bpatch(?:\s*\.\s*multiple)?\s*\(|\b(?:import_module|__import__)\s*\()'''
                     r'''\s*(?![rRuU]?(?P<q>['"])[^'"\\\n]*(?P=q)\s*[\]),])'''
                     r'''(?!__name__\s*[\]),])''')
#: A text binding ``sys.modules`` to a name, as ``m = sys.modules``, searched only where it holds ``modules`` (#4325).
_ALIASED = re.compile(r'''=\s*(?:\w+\s*\.\s*)?modules\b(?!\s*[\[.(])'''
                      r'''|=\s*getattr\s*\(\s*\w+\s*,\s*['"]modules['"]\s*\)'''
                      r'''|=\s*vars\s*\(\s*\w+\s*\)\s*\[\s*['"]modules['"]\s*\](?!\s*[\[.(])'''
                      r'''|=\s*\w+\s*\.\s*__dict__\s*\[\s*['"]modules['"]\s*\](?!\s*[\[.(])'''
                      r'''|=\s*(?:\w+\s*\.\s*)?modules\s*\.\s*(?:get|setdefault|__getitem__)\b(?!\s*\()''')
#: What a text binds ``sys.modules``, an importer or ``patch`` to another name by, as ``patch as p`` (#4325).
_ALIASING = ('modules as ', 'import_module as ', '__import__ as ', 'patch as ')
#: A text binding an importer or ``patch`` to a name, as ``imp = __import__`` (#4325).
_BOUND = re.compile(r'=[ \t]*(?:\w+\.)*(?:import_module|__import__|patch)[ \t]*(?:#|$)', re.M)


def _entry(node: 'Optional[ast.AST]', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]',
           tables: 'frozenset[str]', importers: 'Mapping[str, frozenset[str]]') -> 'Optional[str]':
    """The module ``node`` is where it is an item or a ``get`` of ``sys.modules``, or a call of
    :data:`_IMPORTERS`, given a string that is not a constant, as :func:`_spelt` spells it, its names
    :class:`resolved <_Resolved>`; :data:`None` for one it cannot spell, ``__name__`` or anything else (#4325)."""
    if isinstance(node, ast.Subscript):
        table, key = node.value, _key(node)  # type: Optional[ast.AST], Optional[ast.AST]
    elif isinstance(node, ast.Call) and _method(node.func)[1] in _LOOKUPS:  # by ``getattr`` too (#4337)
        table, key = _method(node.func)[0], (node.args[0] if node.args else None)
    elif isinstance(node, ast.Call) and _dotted(node.func) == 'operator.getitem' and len(node.args) == 2:
        table, key = node.args  # (#4337)
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and f'{node.func.id}()' in tables:
        return None if not node.args or isinstance(node.args[0], ast.Constant) else _whole(node.args[0], bound)
    elif isinstance(node, ast.Call) and _tiers.referenced(node.func, _IMPORTERS, importers):
        table, key = None, _argument(node, 0, 'name')
    else:
        return None
    if table is not None and not _modules_of(table, tables):
        return None
    if key is None or isinstance(key, ast.Constant):
        return None
    return _whole(key, bound)


def _whole(node: 'ast.AST', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'Optional[str]':
    """The string ``node`` spells (:func:`_spelt`), its names :class:`resolved <_Resolved>`, ``:`` read as ``.``;
    :data:`None` for one it cannot spell or one holding ``__name__`` (#4325)."""
    spelt = _spelt(_Resolved(bound).visit(copy.deepcopy(node)), _RAISES)
    return None if spelt is None or _RAISES in spelt else spelt.replace(':', '.')


@functools.lru_cache(maxsize=None)
def _pieced(path: 'pathlib.Path') -> 'frozenset[str]':
    """The modules the module at ``path``, its text :data:`_PIECED`, reaches by a name it spells only in pieces
    (:func:`_entry`), or patches by such a ``patch`` or ``patch.multiple`` target, anywhere in it (#4325)."""
    parsed = _parse(path)
    if parsed is None:
        return frozenset()  # :func:`_spellings` counts it under ``*``
    tree = parsed[1]
    bound = _bindings_of(tree)
    tables, importers = _tables(tree, bound), _call_aliases(tree, _IMPORTERS)
    patchers = _call_aliases(tree, frozenset({'patch'}))
    found = set()  # type: set[str]
    for node in _walked(tree):
        name = _entry(node, bound, tables, importers)
        if name is None and isinstance(node, ast.Call) and _patch_method(node, patchers) in ('', 'multiple'):
            target = _argument(node, 0, 'target')
            name = _whole(target, bound) if target is not None and not isinstance(target, ast.Constant) else None
        if name is not None:
            found.add(name)
    return frozenset(found)


@functools.lru_cache(maxsize=None)
def _set_on(path: 'pathlib.Path', own: 'str') -> 'frozenset[str]':
    """The names the module of this repository at ``path`` may set, as it is imported, on the module ``own`` is the
    last part of the name of, ``*`` standing for any: an attribute it stores or deletes on what :func:`_the_module` reads as that
    module, one ``patch.object``, ``setattr`` or ``delattr`` is given with it, a keyword ``patch.multiple`` is, and the
    last part of a string target of ``patch`` naming an attribute of it; any where it cannot be read, reaches that
    module's namespace or ``patch.dict`` of it, or gives one of these a name it cannot spell, through ``**`` too, as
    JarryShaw/DictDumper@ef0b736 reads it (#4319)."""
    parsed = _parse(path)
    if parsed is None:
        return frozenset({'*'})
    tree = parsed[1]
    bound = _bindings_of(tree)
    tables, importers = _tables(tree, bound), _call_aliases(tree, _IMPORTERS)
    walked = _walked(_import_time(tree))  # what runs before the module's flags are read
    modules = {alias.asname for node in walked if isinstance(node, ast.Import) for alias in node.names
               if alias.asname and _names_module(alias.name, own)}
    pieced = _pieced(path)
    patchers, setters = _call_aliases(tree, frozenset({'patch'})), _call_aliases(tree, _WRITERS)

    def entry(node: 'Optional[ast.AST]') -> 'bool':  # one it spells in pieces (#4325)
        return bool(pieced) and _names_module(_entry(node, bound, tables, importers), own)

    modules |= {name for name, values in bound.items() if any(value is not None and (_the_module(
        value, frozenset(), tables, importers, own) or entry(value)) for value in values)}

    def module(node: 'Optional[ast.AST]') -> 'bool':
        return _the_module(node, frozenset(modules), tables, importers, own) or entry(node)

    def named(node: 'Optional[ast.AST]') -> 'str':
        spelt = _spelt(_Resolved(bound).visit(copy.deepcopy(node)) if pieced and node is not None else node, own)
        return '*' if spelt is None else spelt

    found = set()  # type: set[str]
    for node in walked:
        if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load) and module(node.value):
            found.add(node.attr)
        if isinstance(node, ast.Attribute) and node.attr == '__dict__' and module(node.value) or isinstance(
                node, ast.Call) and _dotted(node.func) == 'vars' and node.args and module(node.args[0]):
            found.add('*')  # its namespace, written any way
        if not isinstance(node, ast.Call):
            continue
        method = _patch_method(node, patchers)
        target = _argument(node, 0, 'in_dict' if method == 'dict' else 'target')
        if method == 'object' and module(target):
            found.add(named(_argument(node, 1, 'attribute')))
        elif method == 'multiple' and (module(target) or _names_module(named(target), own)):
            found.update(keyword.arg or '*' for keyword in node.keywords if keyword.arg not in _PATCH_OPTIONS)
        elif method == 'dict' and module(target):
            found.add('*')
        elif method == '':
            where, _, name = named(target).replace(':', '.').rpartition('.')
            if name == '*' or where == '*' or _names_module(where, own):
                found.add(name)
        elif _tiers.referenced(node.func, _WRITERS, setters) and module(_argument(node, 0, 'obj')):
            found.add(named(_argument(node, 1, 'name')))
    return frozenset(found)


def _fromlist(node: 'ast.Call', own: 'str', runners: 'Mapping[str, frozenset[str]]') -> 'Optional[tuple[str, ...]]':
    """The names of the ``fromlist`` ``node`` gives ``__import__``, by position or keyword, as :func:`_spelt` spells
    them, as JarryShaw/DictDumper@620ae67 reads them (#4360): ``()`` for none, a false constant or a call of another
    runner (``runners``, the :func:`~tests._tiers.call_aliases` of :data:`_MODULE_RUNNERS`); :data:`None` where it
    is given ``*`` or ``**``, a ``level`` but ``0``, or a ``fromlist`` other than a list or tuple display of names it
    spells, ``'*'`` not among them."""
    if '__import__' not in _tiers.referenced(node.func, _MODULE_RUNNERS, runners):
        return ()
    if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
            keyword.arg is None for keyword in node.keywords):
        return None
    level, listed = _argument(node, 4, 'level'), _argument(node, 3, 'fromlist')
    if level is not None and not (isinstance(level, ast.Constant) and level.value == 0):
        return None
    if listed is None or isinstance(listed, ast.Constant) and not listed.value:
        return ()
    if not isinstance(listed, (ast.List, ast.Tuple)):
        return None
    names = tuple(name for name in (_spelt(element, own) for element in listed.elts)
                  if name is not None and name != '*')
    return names if len(names) == len(listed.elts) else None


@functools.lru_cache(maxsize=None)
def _others_set(tree: 'ast.Module', own: 'Optional[str]') -> 'frozenset[str]':
    """The names of the module ``tree`` is, ``own`` the last part of its name, that another module of this
    repository it runs may set on it (:func:`_set_on`), ``*`` standing for any, as JarryShaw/DictDumper@ef0b736
    reads them (#4319): one an absolute import or a string naming a module of this repository runs, a target of
    ``patch``, ``patch.multiple`` or ``patch.dict`` and what :data:`_IMPORTERS` or ``runpy.run_module`` is given
    :func:`spelt in place <_spelt>` too, as JarryShaw/DictDumper@34a23e8 reads them (#4342), each name of
    ``__import__``'s ``fromlist`` under it too (:func:`_fromlist`, #4360), and one those import in turn
    (:func:`_imported_files`), counted where its text spells ``own`` (:func:`_spellings`); every one spelling it
    where a relative import, whose package is not known here, ``__import__`` given a ``level`` or a ``fromlist``
    :func:`_fromlist` cannot read, or an import as the module is imported by a name the scan cannot spell or a
    relative one runs, or an import outside any package on the way that :func:`_imported_files` cannot read, one
    inside a package running any module of it (:func:`_package_files`, #4376). Any where :func:`_blind` holds and an
    import or a string (:func:`_string_imports`) reaches this repository, where a module an import runs cannot be
    read, or, where a module spells ``own``, where one on the way cannot (#4325); so one only a string names, unread,
    sets nothing where none spells it."""
    if own is None:
        return frozenset()
    spelling = _spellings(_tiers.ROOT)
    spelt = spelling.get(own, frozenset()) | spelling.get('*', frozenset())
    imported, named = _repository_imports(tree), _string_imports(tree, own)
    if (imported or named) and _blind(tree, own) or imported and not all(
            _readable(path) for path in sorted(imported)):
        return frozenset({'*'})  # one it runs that cannot be read may set any (#4325)
    pieced = frozenset(path for path in sorted(spelling.get('?', frozenset())) if any(
        _names_module(name, own) or _names_module(name.rpartition('.')[0], own)
        for name in _pieced(path)))  # one spelling it in pieces (#4325)
    spelt |= pieced
    if not spelt:
        return frozenset()  # most modules no other module names
    roots, unread = set(), False  # type: set[pathlib.Path], bool
    bound, runners = _bindings_of(tree), _call_aliases(tree, _MODULE_RUNNERS)
    patchers = _call_aliases(tree, frozenset({'patch'}))
    for node in _walked(tree):  # a target spelt in place, as JarryShaw/DictDumper@34a23e8 reads it (#4342)
        if isinstance(node, ast.Call) and _tiers.referenced(node.func, _MODULE_RUNNERS, runners):
            named = _spelt(_constant_of(_argument(node, 0, 'name') or _argument(node, 0, 'mod_name'), bound), own)
            listed = _fromlist(node, own, runners) or ()
        elif isinstance(node, ast.Call) and _patch_method(node, patchers) in ('', 'multiple', 'dict'):
            named = _spelt(_argument(node, 0, 'in_dict' if _patch_method(node, patchers) == 'dict' else 'target'), own)
            listed = ()
        else:
            continue
        if named is not None and re.fullmatch(r'\w+(?:[.:]\w+)*', named):
            parts = tuple(named.replace(':', '.').split('.'))
            roots |= _module_files(parts)
            for name in listed:
                roots |= _module_files((*parts, *name.split('.')))  # each name of __import__'s fromlist (#4360)
    unread = any(isinstance(node, ast.Call) and _tiers.referenced(node.func, _MODULE_RUNNERS, runners) and ((_spelt(
        _constant_of(_argument(node, 0, 'name') or _argument(node, 0, 'mod_name'), bound), own) or '.').startswith(
            '.') or _fromlist(node, own, runners) is None)  # or given a level or a fromlist unread (#4360)
        for node in _import_walk(tree))  # one unspelt or relative (#4342)
    for node in _walked(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots |= _module_files(tuple(alias.name.split('.')))
        elif isinstance(node, ast.ImportFrom) and node.level:
            unread = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            base = tuple(node.module.split('.'))
            roots |= _module_files(base)
            for alias in node.names:
                roots |= _module_files((*base, alias.name))
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
              and re.fullmatch(r'\w+(?:[.:]\w+)*', node.value)):
            roots |= _module_files(tuple(node.value.replace(':', '.').split('.')))
    todo, seen = ([] if unread else sorted(roots)), set(roots)
    while todo:
        current = todo.pop()
        found, complete = _imported_files(current)
        if not complete and not _readable(current):
            return frozenset({'*'})  # it may set any (#4325)
        package = None if complete else _package_files(current)  # as _files_write reads it (#4376)
        unread |= not complete and package is None
        found |= package or frozenset()
        todo.extend(found - seen)
        seen |= found
    names = set()  # type: set[str]
    for path in sorted(spelt if unread else spelt & seen):
        parsed = _parse(path)
        if not (parsed is not None and parsed[1] is tree):
            names |= _set_on(path, own)
    return frozenset(names)


@functools.lru_cache(maxsize=None)
def _repository_imports(tree: 'ast.Module') -> 'frozenset[pathlib.Path]':
    """The files of this repository an ``import`` or an absolute ``from`` import in ``tree`` runs, a namespace
    package's directory standing for one with no ``__init__.py`` (#4325)."""
    found = set()  # type: set[pathlib.Path]
    for node in _walked(tree):
        if isinstance(node, ast.Import):
            names = [tuple(alias.name.split('.')) for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            base = tuple(node.module.split('.'))
            names = [base, *((*base, alias.name) for alias in node.names)]
        else:
            continue
        for parts in names:
            found |= _module_files(parts)
            if (_tiers.ROOT / parts[0]).is_dir() and not (_tiers.ROOT / parts[0] / '__init__.py').is_file():
                found.add(_tiers.ROOT / parts[0])
    return frozenset(found)


@functools.lru_cache(maxsize=None)
def _string_imports(tree: 'ast.Module', own: 'str') -> 'dict[Optional[str], frozenset[tuple[str, ...]]]':
    """The dotted names of this repository a call of :data:`_IMPORTERS` in ``tree`` is given a string spelling
    (:func:`_spelt`), by the name an assignment binds its result to, :data:`None` for none, as ``pcapkit =
    importlib.import_module('pcapkit')`` (#4325); ``__import__``, by another name too (#4360), gives the first part."""
    bound, importers = _bindings_of(tree), _call_aliases(tree, _IMPORTERS)
    found = {}  # type: dict[Optional[str], set[tuple[str, ...]]]
    for node in _walked(tree):
        call = node.value if isinstance(node, ast.Assign) else node
        if not (isinstance(call, ast.Call) and _tiers.referenced(call.func, _IMPORTERS, importers)):
            continue
        spelt = _spelt(_constant_of(_argument(call, 0, 'name'), bound), own)
        parts = tuple((spelt or '').split('.'))
        if not (spelt and re.fullmatch(r'\w+(?:\.\w+)*', spelt) and (
                (_tiers.ROOT / parts[0]).is_dir() or (_tiers.ROOT / f'{parts[0]}.py').is_file())):
            continue
        given = parts[:1] if '__import__' in _tiers.referenced(call.func, _IMPORTERS, importers) else parts
        targets = [target.id for target in node.targets if isinstance(target, ast.Name)] if call is not node else []
        for name in targets or [None]:
            found.setdefault(name, set()).add(given)
    return {name: frozenset(parts) for name, parts in found.items()}


@functools.lru_cache(maxsize=None)
def _import_walk(tree: 'ast.Module') -> 'tuple[ast.AST, ...]':
    """What :func:`_import_time` keeps of ``tree``, walked once (#4325)."""
    return _walked(_import_time(tree))


@functools.lru_cache(maxsize=None)
def _readable(path: 'pathlib.Path') -> 'bool':
    """Whether the module at ``path`` can be read (:func:`_parse`), read off the disk once (#4325)."""
    return path.is_dir() or _parse(path) is not None


@functools.lru_cache(maxsize=None)
def _blind(tree: 'ast.Module', own: 'str') -> 'bool':
    """Whether the module ``tree`` does, as it is imported, what may set any name on it, as
    JarryShaw/DictDumper@ef0b736 reads it (#4325): calls an attribute of a namespace package of this repository it
    imports, under another name too, by a string too (:func:`_string_imports`), or gives ``patch.dict`` such an
    attribute or a module of this repository. A module a namespace package holds reads as that module."""
    def module(parts: 'tuple[str, ...]') -> 'bool':
        path = _tiers.ROOT.joinpath(*parts)
        return path.with_suffix('.py').is_file() or (path / '__init__.py').is_file()

    def spaced(parts: 'tuple[str, ...]') -> 'bool':
        base = _tiers.ROOT
        for index, part in enumerate(parts):
            if not (base / part).is_dir() or (base / part / '__init__.py').is_file():
                return bool(index) and not (base / part).is_dir() and not (base / f'{part}.py').is_file()
            base = base / part
        return False

    names = {}  # type: dict[str, tuple[str, ...]]
    for node in _walked(tree):
        for alias in node.names if isinstance(node, ast.Import) else ():
            parts = tuple(alias.name.split('.'))
            if (_tiers.ROOT / parts[0]).is_dir() and not module(parts[:1]):
                names[alias.asname or parts[0]] = parts if alias.asname else parts[:1]
    for name, given in _string_imports(tree, own).items():
        for parts in sorted(given) if name is not None else ():
            if (_tiers.ROOT / parts[0]).is_dir() and not module(parts[:1]):
                names[name] = parts  # as ``ns = importlib.import_module('ns')``

    def reach(node: 'Optional[ast.AST]') -> 'tuple[str, ...]':
        dotted = tuple(_dotted(node).split('.')) if isinstance(node, (ast.Name, ast.Attribute)) else ('',)
        return (*names[dotted[0]], *dotted[1:]) if dotted[0] in names else ()

    patchers = _call_aliases(tree, frozenset({'patch'}))
    for node in _import_walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = _argument(node, 0, 'in_dict') if _patch_method(node, patchers) == 'dict' else None
        parts = tuple(_dotted(target).split('.')) if isinstance(target, (ast.Name, ast.Attribute)) else ()
        if len(parts) > 1 and module(parts) or spaced(reach(target)) or spaced(reach(node.func)):
            return True
    return False


def _roots(node: 'ast.AST') -> 'Iterator[ast.AST]':
    """The parts of ``node`` a string it holds may be: itself, or the elements of a display, a dict's keys and
    values among them, the arms of a
    conditional, ``and`` or ``or``, what an item, a star or a ``:=`` is of, and the pieces of a ``+`` or an
    f-string (#4319); what a comprehension builds, and what a method of :data:`_HOLDING` is called on (#4325)."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        parts = list(node.elts)  # type: list[ast.AST]
    elif isinstance(node, ast.Dict):
        parts = [part for part in (*node.keys, *node.values) if part is not None]
    elif isinstance(node, ast.IfExp):
        parts = [node.body, node.orelse]
    elif isinstance(node, ast.BoolOp):
        parts = list(node.values)
    elif isinstance(node, (ast.Subscript, ast.Starred, ast.NamedExpr)):
        parts = [node.value]
    elif isinstance(node, ast.BinOp):
        parts = [node.left, node.right]
    elif isinstance(node, ast.JoinedStr):
        parts = [value.value for value in node.values if isinstance(value, ast.FormattedValue)]
    elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        parts = [node.elt]
    elif isinstance(node, ast.DictComp):
        parts = [node.key, node.value]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _HOLDING:
        parts = [node.func.value]  # what it is called on (#4325)
    else:
        yield node
        return
    for part in parts:
        yield from _roots(part)


#: The methods :func:`_roots` reads a value out of what they are called on by (#4325).
_HOLDING = frozenset({'get', 'values', 'items', 'keys', 'pop', 'popitem', 'setdefault', 'copy'})


#: What :func:`_unsettled` follows a binding of beside a string: a name, and what :func:`_roots` reads through.
_FOLLOWED = (ast.Name, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.IfExp, ast.BoolOp, ast.Subscript, ast.Starred,
             ast.NamedExpr, ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp, ast.Call)


class _Rebinding(NamedTuple):
    """What :func:`_unsettled` reads of a name's bindings beyond :func:`_bindings_of` (#4319)."""

    #: Each name a ``for`` loop or a comprehension binds as its plain target, and the displays it runs over, by a
    #: name bound to one too; the subject of a ``match`` a capture is in, as a display of it (#4325).
    loops: 'dict[str, tuple[ast.expr, ...]]'
    #: The displays an augmented assignment extends each name by, as ``L += ['site']`` (#4325).
    extended: 'dict[str, tuple[ast.expr, ...]]'
    #: Each name a loop over a name bound to pairs of constants unpacks, and what it takes from each, read only
    #: where the name is all of what a call is given, as ``__import__(k)`` (#4325).
    paired: 'dict[str, tuple[ast.expr, ...]]'
    #: The names an augmented assignment rebinds, as ``S += 'te'``.
    augmented: 'frozenset[str]'
    #: The names a parameter binds, of a scope of their own unless a name bound otherwise reaches one.
    parameters: 'frozenset[str]'


@functools.lru_cache(maxsize=None)
def _rebinding(tree: 'ast.Module') -> '_Rebinding':
    """The :class:`_Rebinding` of ``tree``."""
    displays, bound = (ast.List, ast.Tuple, ast.Set), _bindings_of(tree)
    loops, extended = {}, {}  # type: dict[str, list[ast.expr]], dict[str, list[ast.expr]]
    paired = {}  # type: dict[str, list[ast.expr]]
    augmented, parameters = set(), set()  # type: set[str], set[str]
    walked = _walked(tree)
    for node in walked:
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, displays):
            extended.setdefault(node.target.id, []).append(node.value)

    def over(node: 'Optional[ast.expr]', seen: 'frozenset[str]' = frozenset(),
             part: 'str' = 'keys') -> 'list[ast.expr]':
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return [ast.Tuple(elts=[node.elt], ctx=ast.Load())]
        if isinstance(node, ast.Dict):  # its keys, values or both, as ``for S in D`` (#4325)
            held = {'keys': node.keys, 'values': node.values}.get(part, [node])  # type: list[Optional[ast.expr]]
            return [ast.Tuple(elts=[item for item in held if item is not None], ctx=ast.Load())]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and not node.args and (
                node.func.attr in ('keys', 'values', 'items', 'copy')):
            return over(node.func.value, seen, part if node.func.attr == 'copy' else node.func.attr)
        if isinstance(node, ast.Subscript) and isinstance(_key(node), ast.Slice):
            return over(node.value, seen, part)  # as ``L[:]``
        if not isinstance(node, ast.Name) or node.id in seen:
            return [node] if isinstance(node, displays) else []
        values = (*bound.get(node.id, ()), *extended.get(node.id, ()))  # as ``L = ['site']`` then ``for S in L``
        return [found for value in values for found in over(value, seen | {node.id}, part)]

    def pairs(target: 'ast.expr', rows: 'ast.expr') -> 'bool':
        # NOTE: through a name, only where a call is given it bare; an f-string's pieces would each read alone.
        return (isinstance(target, (ast.Tuple, ast.List)) and all(isinstance(name, ast.Name) for name in target.elts)
                and isinstance(rows, displays) and all(isinstance(row, (ast.Tuple, ast.List)) and len(row.elts) == len(
                    target.elts) and all(isinstance(item, ast.Constant) for item in row.elts) for row in rows.elts))

    def items(node: 'ast.expr') -> 'bool':
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'items'

    for node in walked:
        if isinstance(node, ast.arg):
            parameters.add(node.arg)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            augmented.add(node.target.id)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and isinstance(node.target, ast.Name):
            loops.setdefault(node.target.id, []).extend(over(node.iter))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and items(node.iter):
            for name in ast.walk(node.target):  # as ``for k, v in D.items()``, each of both (#4325)
                if isinstance(name, ast.Name):
                    loops.setdefault(name.id, []).extend(over(node.iter))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and pairs(node.target, node.iter):
            for index, name in enumerate(node.target.elts):  # type: ignore[attr-defined]
                loops.setdefault(name.id, []).append(ast.Tuple(  # as ``for k, v in [('site', 1)]`` (#4325)
                    elts=[row.elts[index] for row in node.iter.elts], ctx=ast.Load()))  # type: ignore[attr-defined]
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)) and isinstance(node.iter, ast.Name):
            for rows in (value for value in bound.get(node.iter.id, ()) if value is not None and pairs(
                    node.target, value)):
                for index, name in enumerate(node.target.elts):  # type: ignore[attr-defined]
                    paired.setdefault(name.id, []).append(ast.Tuple(  # as ``P = [('site', 1)]``, ``for k, v in P``
                        elts=[row.elts[index] for row in rows.elts], ctx=ast.Load()))  # type: ignore[attr-defined]
        elif isinstance(node, getattr(ast, 'Match', ())):
            captures = (getattr(ast, 'MatchAs'), getattr(ast, 'MatchStar'))
            for case in node.cases:  # type: ignore[attr-defined]
                for part in ast.walk(case.pattern):  # any capture, as ``case S``, ``case 'x' as S`` or ``[*S]``
                    if isinstance(part, captures) and part.name:  # type: ignore[attr-defined]
                        loops.setdefault(part.name, []).append(  # type: ignore[attr-defined]
                            ast.Tuple(elts=[node.subject], ctx=ast.Load()))  # type: ignore[attr-defined]
    return _Rebinding({name: tuple(found) for name, found in loops.items() if found},
                      {name: tuple(found) for name, found in extended.items()},
                      {name: tuple(found) for name, found in paired.items()}, frozenset(augmented),
                      frozenset(parameters))


def _unsettled(node: 'Optional[ast.AST]', module: 'str', own: 'str',
               bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]', rebinding: '_Rebinding',
               seen: 'Optional[set[str]]' = None, strict: 'bool' = False) -> 'bool':
    """Whether a name the string ``node`` holds may be, and :func:`_constant_of` leaves, may name ``module``: one bound
    once to a display or a conditional, as ``S2 = [S]`` or ``S2 = S if N else S``, or as a loop's plain target over
    a display, reads through it (:func:`_roots`); one bound more than once reads each binding that is a string, a
    name or such a display, a ``global``'s in a ``def`` too, and may name any where an augmented assignment rebinds
    one bound to a string, as ``S += 'te'``, or where it is a parameter such a binding names, as ``S = v`` beside ``global S`` in a
    ``def`` given ``v`` (#4319); any other binding reads as one that cannot be spelt (#4312). Each name is followed
    once, so the reading ends."""
    seen = set() if seen is None else seen
    for root in _roots(node) if node is not None else ():
        if root is not node and isinstance(root, _STRINGS) and _may_name(root, module, own, bound):
            return True
        if not isinstance(root, ast.Name) or root.id in seen:
            continue
        resolved = _constant_of(root, bound)
        if resolved is not root:
            if root is not node and _may_name(root, module, own, bound):
                return True
            seen.add(root.id)
            if isinstance(resolved, ast.BinOp) and any(isinstance(part, (ast.List, ast.Tuple, ast.Set)) for part in (
                    ast.walk(resolved))) and _unsettled(resolved, module, own, bound, rebinding, seen):
                return True  # a concatenation of displays, as ``T = ('json',) + ('site',)`` (#4325)
            continue
        seen.add(root.id)
        values = bound.get(root.id, ())
        loops = (*rebinding.loops.get(root.id, ()), *(rebinding.paired.get(root.id, ()) if root is node else ()))
        many = strict or len(values) > 1
        followed = [value for value in (*values, *rebinding.extended.get(root.id, ()))
                    if isinstance(value, (*_STRINGS, *_FOLLOWED))]
        if many and root.id in rebinding.augmented and any(_lead(value, own) is not None for value in values) or (
                strict and root.id in rebinding.parameters):
            return True
        for value in (*followed, *(element for loop in loops for element in loop.elts)):  # type: ignore[attr-defined]
            if (isinstance(value, _STRINGS) or _joins(value)) and _may_name(value, module, own, bound) or _unsettled(
                    value, module, own, bound, rebinding, seen, many and isinstance(value, ast.Name)):
                return True
    return False


def _maybe_module(node: 'Optional[ast.AST]', own: 'str') -> 'bool':
    """Whether the string ``node`` holds may name the module itself: it :func:`spells <_spelt>` its name, or it is
    one the scan cannot spell, which may hold any."""
    spelt = _spelt(node, own)
    return _names_module(spelt, own) if spelt is not None else node is not None


#: The methods of ``sys.modules`` that look an entry up.
_LOOKUPS = frozenset({'get', '__getitem__', 'setdefault', 'pop'})
#: The methods of ``sys.modules`` that set no entry.
_TABLE_READERS = frozenset({'get', '__getitem__', '__contains__', 'pop'})
#: What a helper whose result owns a ``patch.object`` may not read, by name, attribute or string, since each may
#: reach the module itself.
_REACHING = frozenset({'__name__', '__spec__', '__package__', '__loader__', '__builtins__', '__import__', 'inspect',
                       'globals', 'vars', 'locals', 'eval', 'exec', 'modules', '_getframe', 'f_globals', 'f_locals',
                       'f_back', '__dict__', '__globals__', '__getattribute__', 'attrgetter', 'methodcaller',
                       '__module__', 'resolve_name', 'locate', '_importer', '_dot_lookup', 'load_module'})
#: The modules a helper whose result owns a ``patch.object`` may not read a name bound to, or to an attribute of,
#: since each holds ways to reach a module by name.
_SYSTEM = frozenset({'sys', 'importlib', 'unittest', 'mock', 'builtins'})
#: The builtin that sets an attribute of what it is given.
_SETTERS = frozenset({'setattr'})


class _Owners(NamedTuple):
    """What :func:`_foreign` and :func:`_clean` read of a module to tell a ``patch.object`` owner from it."""

    #: The names bound to the module itself, as :func:`_patched` finds them.
    modules: 'frozenset[str]'
    #: The names bound to ``sys.modules``.
    tables: 'frozenset[str]'
    #: The names bound to one of :data:`_IMPORTERS`, as :func:`~tests._tiers.call_aliases` finds them.
    importers: 'dict[str, frozenset[str]]'
    #: Every name bound anywhere in the module.
    bound: 'frozenset[str]'
    #: Each name only imports bind, and the dotted names they bind it to: ``a`` for ``import a.b``, ``a.b`` for
    #: ``import a.b as c``, ``from a import b`` and ``from .a import b``.
    paths: 'dict[str, tuple[str, ...]]'
    #: Each undecorated ``def``, and ``class`` with no decorator, base or keyword, of the module bound once.
    defined: 'frozenset[str]'
    #: Each module-level ``def``, or ``lambda`` a name is bound to, bound once: what a call of it runs.
    helpers: 'dict[str, ast.AST]'
    #: What each other name bound once holds.
    values: 'dict[str, ast.expr]'
    #: The names an attribute of which is set, or whose ``__dict__`` or ``vars`` is reached, as :func:`_root` finds
    #: them.
    stored: 'frozenset[str]'
    #: The entries of ``sys.modules`` the module may set, ``*`` standing for any, as :func:`_written` reads them.
    written: 'frozenset[str]'
    #: What each name read is given by each of its bindings in the scope it is read from, as :func:`_sources`
    #: reads them.
    sources: 'Any' = None
    #: Each attribute stored on anything, or bound in a class body, and the values it is given.
    attributes: 'dict[str, list[Optional[ast.expr]]]' = {}
    #: The calls of each name, called by it or as an attribute.
    calls: 'dict[str, list[ast.Call]]' = {}
    #: The names that may be :func:`changed in place <_mutated>`.
    mutated: 'frozenset[str]' = frozenset()
    #: The names read other than as the callee of a call, by name or as an attribute, which another may call.
    escaped: 'frozenset[str]' = frozenset()
    #: The attributes the module may set, on any object, to what may be the module itself, as :func:`_loose` reads
    #: them.
    loose: 'frozenset[str]' = frozenset()


def _chained(node: 'Optional[ast.AST]') -> 'Optional[ast.AST]':
    """What a chain of attributes and items ``node`` is starts at."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node


def _root(node: 'ast.AST', values: 'dict[str, ast.expr]') -> 'Optional[str]':
    """The name a chain of attributes and items ``node`` is starts at, through a name ``values`` binds to such a
    chain too; :data:`None` where it starts at anything else."""
    seen = set()  # type: set[str]
    while True:
        node = _chained(node)  # type: ignore[assignment]
        if not isinstance(node, ast.Name):
            return None
        if node.id in seen or not isinstance(_chained(values.get(node.id)), ast.Name):
            return node.id
        seen.add(node.id)
        node = values[node.id]


def _argument(node: 'ast.Call', index: 'int', name: 'str') -> 'Optional[ast.expr]':
    """What ``node`` passes at position ``index``, or as ``name=``."""
    return node.args[index] if len(node.args) > index else next(
        (keyword.value for keyword in node.keywords if keyword.arg == name), None)


def _patch_method(node: 'ast.Call', patchers: 'Mapping[str, frozenset[str]]') -> 'Optional[str]':
    """The attribute of :mod:`unittest.mock`'s ``patch`` ``node`` calls, ``''`` for ``patch`` itself, as
    ``patchers``, its :func:`~tests._tiers.call_aliases`, read it; :data:`None` where it calls neither."""
    patch = frozenset({'patch'})
    if isinstance(node.func, ast.Attribute) and _tiers.referenced(node.func.value, patch, patchers):
        return node.func.attr
    return '' if _tiers.referenced(node.func, patch, patchers) else None


#: The attribute of each module a ``getattr`` of it by a name the scan cannot spell is read as: the one of its
#: attributes that sets most, a store or an entry of ``sys.modules``.
_WORST = {'builtins': 'setattr', 'sys': 'modules'}


def _member(node: 'Optional[ast.AST]', paths: 'Mapping[str, Iterable[str]]', own: 'str') -> 'frozenset[str]':
    """The attributes a ``getattr`` call ``node``, called by that name, may get: the name it :func:`spells
    <_spelt>`, or, for one it cannot spell, the attribute of :data:`_WORST` of the module an import binds what it
    is off to, or an importer is given by a name it spells (#4239), as of ``__builtins__``; none for anything
    else."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
            and len(node.args) > 1):
        return frozenset()
    spelt = _spelt(node.args[1], own)
    if spelt is not None:
        return frozenset({spelt})
    owner = node.args[0]
    if isinstance(owner, ast.Call) and _dotted(owner.func).rpartition('.')[2] in _IMPORTERS:  # #4239
        named = _spelt(owner.args[0], own) if owner.args else None
        return frozenset({_WORST.get(named or '', '')}) - {''}
    head, _, rest = _got_dotted(owner).partition('.')
    found = {_WORST.get(_as_sys('.'.join(part for part in (path, rest) if part)), '') for path in paths.get(head, ())}
    return frozenset(found | ({'setattr'} if head == '__builtins__' and not rest else set())) - {''}


def _got_dotted(node: 'Optional[ast.AST]') -> 'str':
    """``node`` spelled as :func:`_dotted` spells it, a ``getattr`` given a constant identifier read as that
    attribute, as ``getattr(os, 'sys')`` is ``os.sys``."""
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
            and len(node.args) == 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)
            and node.args[1].value.isidentifier()):
        owner = _got_dotted(node.args[0])
        return f'{owner}.{node.args[1].value}' if owner else ''
    if isinstance(node, ast.Attribute):
        owner = _got_dotted(node.value)
        return f'{owner}.{node.attr}' if owner else ''
    return _dotted(node)


def _as_sys(path: 'str') -> 'str':
    """The dotted ``path``, ``sys`` where it is an attribute ``sys`` of another module, as ``os.sys`` is."""
    return 'sys' if path.rpartition('.')[2] == 'sys' else path


#: The callables :func:`_getattrs` reads a call through.
_GETATTRS = ('getattr', 'partial', 'reduce', 'map', 'attrgetter', 'methodcaller', '__getattribute__')


#: ``inspect.getattr_static``, which :func:`_getattrs` reads as ``getattr``.
_STATIC = frozenset({'getattr_static'})


def _statics(bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'frozenset[str]':
    """The names every binding of which, a from-import too, binds ``inspect.getattr_static`` (#4239)."""
    return frozenset(name for name, values in bound.items() if values and all(
        isinstance(value, ast.Attribute) and value.attr in _STATIC for value in values))


#: The names a tree :func:`_getattrs` rewrites holds one of, beside a subscript of a display or a patch alias.
_REWRITTEN = frozenset({*_GETATTRS, 'vars', '__dict__', '__builtins__', 'getattr_static'})


def _getattr(args: 'list[ast.expr]', keywords: 'list[ast.keyword]' = []) -> 'ast.Call':  # noqa: B006
    """A ``getattr`` call by that name given ``args`` and ``keywords``, a name it is given that :func:`_spelt`
    spells as an identifier, ``__name__`` aside, given as that constant."""
    if len(args) > 1:
        spelt = _spelt(args[1], _RAISES)
        if spelt is not None and spelt.isidentifier() and not isinstance(args[1], ast.Constant):
            args = [args[0], ast.Constant(value=spelt), *args[2:]]
    return ast.Call(func=ast.Name(id='getattr', ctx=ast.Load()), args=args, keywords=keywords)


def _attrgot(node: 'ast.expr', name: 'ast.expr') -> 'ast.expr':
    """What ``operator.attrgetter`` given ``name`` gets off ``node``: a ``getattr`` of each part of the dotted
    name :func:`_spelt` spells, in turn, or one by ``name`` itself where it spells none."""
    spelt = _spelt(name, _RAISES)
    if spelt is None or _RAISES in spelt:
        return _getattr([node, name])
    for part in spelt.split('.'):
        node = _getattr([node, ast.Constant(value=part)])
    return node


def _displayed(node: 'ast.AST') -> 'bool':
    """Whether ``node`` is a list or tuple display holding no ``*``."""
    return isinstance(node, (ast.List, ast.Tuple)) and not any(isinstance(item, ast.Starred) for item in node.elts)


def _namespace_of(node: 'ast.AST') -> 'Optional[ast.expr]':
    """What ``node`` is the namespace of, an item of which reads as that attribute of it: the object a ``__dict__``
    or ``vars`` call is of, and ``__builtins__``, reached by name, attribute or ``getattr``, itself."""
    if isinstance(node, ast.Attribute):
        return node.value if node.attr == '__dict__' else node if node.attr == '__builtins__' else None
    if isinstance(node, ast.Name):
        return node if node.id == '__builtins__' else None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
        if node.func.id == 'vars' and len(node.args) == 1:
            return node.args[0]
        if (node.func.id == 'getattr' and len(node.args) == 2 and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in ('__dict__', '__builtins__')):
            return node.args[0] if node.args[1].value == '__dict__' else node
    return None


def _spaced(node: 'ast.AST', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'Optional[ast.AST]':
    """What ``node`` is the namespace of (:func:`_namespace_of`), through a name ``bound`` binds to one too; a
    constant where that name is bound more than once, whose module the scan cannot tell (#4267)."""
    seen = set()  # type: set[str]
    while isinstance(node, ast.Name) and node.id not in seen and _namespace_of(node) is None:
        seen.add(node.id)
        values = bound.get(node.id, ())
        if len(values) != 1 or values[0] is None:
            return ast.Constant(None) if any(value is not None and _namespace_of(value) is not None
                                             for value in values) else None
        node = values[0]
    return _namespace_of(node)


def _item(node: 'ast.Subscript') -> 'Optional[ast.expr]':
    """The item of a list or tuple display holding no ``*`` that the load ``node`` takes by a non-negative integer
    constant, as ``[getattr][0]`` does; :data:`None` for any other subscript, as ``(len, getattr)[-1]`` is."""
    index = node.slice.value if isinstance(node.slice, ast.Index) else node.slice  # type: ignore[attr-defined]
    if (isinstance(node.ctx, ast.Load) and _displayed(node.value) and isinstance(index, ast.Constant)
            and isinstance(index.value, int) and not isinstance(index.value, bool)
            and 0 <= index.value < len(node.value.elts)):  # type: ignore[attr-defined]
        return node.value.elts[index.value]  # type: ignore[attr-defined]
    return None


def _owner(node: 'ast.AST') -> 'list[ast.expr]':
    """What ``node`` is an attribute of, as a list; empty where it is no attribute."""
    return [node.value] if isinstance(node, ast.Attribute) else []


class _Keeping(ast.NodeTransformer):
    """A rewrite that keeps what it drops: each expression a rewritten node no longer holds, a literal aside, as
    the other items of a display an item is read as, an argument an inlined ``lambda`` never reads or a default of
    one made in place (#4520), or what a call it reads as another is an attribute of, stands as a statement of its
    own just ahead of the statement it sat in, so the scan still reads it, a patch through it too (#4511). Each such
    statement is marked ``kept``, so that :meth:`_Getattrs.wrapper` still reads a ``def`` it sits in as the one
    ``return`` it was (#4516)."""

    def __init__(self) -> 'None':
        self.dropped = []  # type: list[ast.expr]

    def drop(self, nodes: 'Iterable[ast.expr]') -> 'None':
        """Keep ``nodes``, already rewritten, as statements ahead of the one being rewritten."""
        self.dropped.extend(node for node in nodes if not _literal(node))

    def visit(self, node: 'ast.AST') -> 'Any':
        if not isinstance(node, ast.stmt):
            return super().visit(node)
        outer, self.dropped = self.dropped, []
        try:
            found = super().visit(node)
            kept = [ast.copy_location(ast.Expr(value=value), node) for value in self.dropped]
            for part in kept:
                part.kept = True  # type: ignore[attr-defined]
        finally:
            self.dropped = outer
        if not kept:
            return found
        return [*kept, *(() if found is None else found if isinstance(found, list) else (found,))]


class _Items(_Keeping):
    """A tree with each :func:`_item` of a display read as that item, which :func:`_getattrs` reads its aliases
    from, so that a name bound to one, as ``g = [getattr][0]``, is bound to it (#4511)."""

    def visit_Subscript(self, node: 'ast.Subscript') -> 'ast.AST':  # noqa: N802
        """The :func:`_item` ``node`` takes, the other items kept; ``node`` itself where it takes none."""
        self.generic_visit(node)
        item = _item(node)
        if item is None:
            return node
        self.drop(other for other in node.value.elts if other is not item)  # type: ignore[attr-defined]
        return item


def _call_given(spec: 'ast.arguments',
                call: 'ast.Call') -> 'Optional[tuple[dict[str, ast.expr], dict[str, ast.expr]]]':
    """What ``call`` gives each parameter of ``spec``, by position or keyword, and the default of each it gives
    none; :data:`None` where it gives any through ``*`` or ``**``, one ``spec`` does not take, or too few, or where
    ``spec`` takes ``*`` or ``**`` (#4520)."""
    positional = [arg.arg for arg in (*spec.posonlyargs, *spec.args)]
    if (spec.vararg or spec.kwarg or len(call.args) > len(positional) or _starred_call(call)):
        return None
    given = dict(zip(positional, call.args))
    named = {arg.arg for arg in (*spec.args, *spec.kwonlyargs)}
    for keyword in call.keywords:
        if keyword.arg not in named or keyword.arg in given:
            return None
        given[keyword.arg] = keyword.value  # type: ignore[index]
    defaults = dict(zip(positional[len(positional) - len(spec.defaults):], spec.defaults))
    defaults.update((arg.arg, default) for arg, default in zip(spec.kwonlyargs, spec.kw_defaults)
                    if default is not None)
    missing = [name for name in (*positional, *(arg.arg for arg in spec.kwonlyargs)) if name not in given]
    if any(name not in defaults for name in missing):
        return None
    return given, {name: defaults[name] for name in missing}


class _Substituted(ast.NodeTransformer):
    """A ``lambda``'s body with each of its parameters, by name, replaced by what a call in place gives it or by
    its default (:func:`_call_given`), the names it replaces in :attr:`used`."""

    def __init__(self, given: 'dict[str, ast.expr]') -> 'None':
        self.given = given
        self.used = set()  # type: set[str]

    def visit_Name(self, node: 'ast.Name') -> 'ast.AST':  # noqa: N802
        if node.id not in self.given:
            return node
        self.used.add(node.id)
        return copy.deepcopy(self.given[node.id])

    def visit_Lambda(self, node: 'ast.Lambda') -> 'ast.AST':  # noqa: N802
        return node  # its own parameters may shadow them


class _Getattrs(_Keeping):
    """What :func:`_getattrs` rewrites a tree with."""

    def __init__(self, tree: 'ast.Module') -> 'None':
        super().__init__()
        self.aliases = _call_aliases(tree, frozenset({*_GETATTRS, 'patch'}))
        self.patchers = {name: held & {'patch'} for name, held in self.aliases.items() if 'patch' in held}
        bound = _bindings_of(tree)
        self.bound = {name: values[0] for name, values in bound.items() if len(values) == 1 and (
            isinstance(values[0], ast.Call) and self.made(values[0])
            or isinstance(values[0], ast.Attribute) and values[0].attr == '__getattribute__'  # as called so (#4511)
            or isinstance(values[0], ast.Attribute) and _patch_method(
                ast.Call(func=values[0], args=[], keywords=[]), self.patchers))}  # type: dict[str, ast.expr]
        found = True
        while found:  # a def forwarding to one defined below it too (#4520)
            found = False
            for statement in tree.body:
                name, made = self.wrapper(statement)
                if made is not None and len(bound.get(name, ())) == 1 and name not in self.bound:
                    self.bound[name] = made
                    found = True
        self.expanding = set()  # type: set[str]
        self.statics = _statics(bound)
        self.spaces = {name: values[0] for name, values in bound.items()
                       if len(values) == 1 and values[0] is not None and _namespace_of(values[0]) is not None}

    def wrapper(self, statement: 'ast.stmt') -> 'tuple[str, Optional[ast.Lambda]]':
        """The name ``statement`` binds and, where it binds that name to a ``lambda`` or a ``def`` whose whole body
        returns ``getattr`` or a call of it, or ``setattr`` or ``delattr`` (#4239), or another such callable, by a
        name :attr:`bound` already holds, or a call of it (#4520), that callable as a ``lambda``, which
        :meth:`called` inlines; a statement :class:`_Keeping` kept in the body stays there, where the scan reads it
        (#4516)."""
        if isinstance(statement, ast.FunctionDef) and not statement.decorator_list:
            body = [part for part in statement.body if not getattr(part, 'kept', False)
                    and not (isinstance(part, ast.Expr) and isinstance(part.value, ast.Constant))]
            name, made = statement.name, ast.Lambda(args=statement.args, body=body[0].value) if (
                len(body) == 1 and isinstance(body[0], ast.Return) and body[0].value is not None) else None
        elif (isinstance(statement, ast.Assign) and len(statement.targets) == 1
              and isinstance(statement.targets[0], ast.Name) and isinstance(statement.value, ast.Lambda)):
            name, made = statement.targets[0].id, statement.value
        else:
            return '', None
        value = getattr(made, 'body', None)  # type: Optional[ast.expr]
        returned = value.func if isinstance(value, ast.Call) else value
        if made is None or returned is None or not (self.held(returned, 'getattr') or _dotted(
                made.body).rpartition('.')[2] in ('setattr', 'delattr') or isinstance(returned, ast.Name)
                and isinstance(self.bound.get(returned.id), ast.Lambda)):
            return name, None
        return name, copy.deepcopy(made)

    def held(self, node: 'ast.AST', name: 'str') -> 'bool':
        """Whether ``node`` evaluates to ``name``, as :func:`~tests._tiers.referenced` reads it."""
        return name in _tiers.referenced(node, frozenset({name}), self.aliases)

    def made(self, node: 'ast.Call') -> 'str':
        """Which of a ``partial``, ``attrgetter`` and ``methodcaller`` the call ``node`` makes."""
        if self.held(node.func, 'partial') and node.args and not isinstance(node.args[0], ast.Starred):
            return 'partial'
        return next((name for name in ('attrgetter', 'methodcaller') if self.held(node.func, name) and node.args),
                    '')

    def visit_Subscript(self, node: 'ast.Subscript') -> 'ast.AST':  # noqa: N802
        self.generic_visit(node)
        item = _item(node)
        if item is not None:
            self.drop(other for other in node.value.elts if other is not item)  # type: ignore[attr-defined]
            return item
        if not isinstance(node.ctx, ast.Load):
            return node
        index = node.slice.value if isinstance(node.slice, ast.Index) else node.slice  # type: ignore[attr-defined]
        spelt = _spelt(index, _RAISES)
        space = node.value
        if isinstance(space, ast.Name) and space.id in self.spaces:
            space = copy.deepcopy(self.spaces[space.id])
        owner = _namespace_of(space)
        if spelt is None or not spelt.isidentifier() or owner is None:
            return node
        return ast.fix_missing_locations(ast.copy_location(_getattr([owner, ast.Constant(value=spelt)]), node))

    def visit_Call(self, node: 'ast.Call') -> 'ast.AST':  # noqa: N802
        self.generic_visit(node)
        maker = node.func  # type: ast.AST
        named = maker.id if isinstance(maker, ast.Name) and maker.id not in self.expanding else ''
        if named in self.bound:
            maker = copy.deepcopy(self.bound[named])
        if isinstance(maker, ast.Attribute) and named:
            found = ast.Call(func=maker, args=node.args, keywords=node.keywords)  # type: ast.expr
        else:
            found = self.called(node, maker)
            if found is node:
                return node
        if named:
            self.expanding.add(named)
        try:
            found = self.visit(found) if isinstance(found, ast.Call) else found
        finally:
            self.expanding.discard(named)
        return ast.fix_missing_locations(ast.copy_location(found, node))

    def called(self, node: 'ast.Call', maker: 'ast.AST') -> 'ast.expr':
        """What ``node``, calling ``maker``, calls, rewritten; ``node`` itself where nothing is. What the callable
        read through, in place, is an attribute of is kept (:class:`_Keeping`), as are the items of ``map`` given an
        empty display, whose callable it calls on none (#4516)."""
        if isinstance(maker, ast.Lambda):
            parameters = _call_given(maker.args, node)  # a default, a keyword or a keyword-only one too (#4520)
            if parameters is None:
                return node
            given, defaulted = parameters
            substituted = _Substituted({**given, **defaulted})
            found = substituted.visit(copy.deepcopy(maker.body))
            self.drop(arg for name, arg in given.items() if name not in substituted.used)
            if maker is node.func:  # made in place, so each default is read here, or nowhere (#4520)
                used = {id(value) for name, value in defaulted.items() if name in substituted.used}
                self.drop(value for value in (*maker.args.defaults, *maker.args.kw_defaults)
                          if value is not None and id(value) not in used)
            return found
        made = self.made(maker) if isinstance(maker, ast.Call) else ''
        owner = _owner(maker.func) if made and maker is node.func else []  # type: ignore[attr-defined]
        if made == 'partial':
            self.drop(owner)
            return ast.Call(func=maker.args[0], args=[*maker.args[1:], *node.args],  # type: ignore[attr-defined]
                            keywords=[*maker.keywords, *node.keywords])  # type: ignore[attr-defined]
        if made == 'attrgetter' and len(node.args) == 1 and not node.keywords:
            self.drop(owner)
            return _attrgot(node.args[0], maker.args[0]) if len(maker.args) == 1 else ast.Tuple(  # type: ignore
                elts=[_attrgot(copy.deepcopy(node.args[0]), name) for name in maker.args],  # type: ignore
                ctx=ast.Load())
        if made == 'methodcaller' and len(node.args) == 1 and not node.keywords:
            self.drop(owner)
            spelt = _spelt(maker.args[0], _RAISES)  # type: ignore[attr-defined]
            method = ast.Attribute(value=node.args[0], attr=spelt, ctx=ast.Load()) if (
                spelt is not None and spelt.isidentifier()) else _getattr([node.args[0], maker.args[0]])  # type: ignore
            return ast.Call(func=method, args=maker.args[1:], keywords=maker.keywords)  # type: ignore[attr-defined]
        reduced = [*node.args, *(keyword.value for keyword in node.keywords if keyword.arg == 'initial')]
        if (self.held(node.func, 'reduce') and len(reduced) in (2, 3) and self.held(reduced[0], 'getattr')
                and all(keyword.arg == 'initial' for keyword in node.keywords)):  # initial= too (#4239)
            self.drop([*_owner(node.func), *_owner(reduced[0])])
            names = reduced[1]
            if _displayed(names) and (len(reduced) == 3 or names.elts):  # type: ignore[attr-defined]
                found = reduced[2] if len(reduced) == 3 else names.elts[0]  # type: ignore[attr-defined]
                for name in names.elts[len(reduced) == 2:]:  # type: ignore[attr-defined]
                    found = _getattr([found, name])
                return found
            return _getattr([reduced[2] if len(reduced) == 3 else copy.deepcopy(names), names])
        if (self.held(node.func, 'map') and isinstance(node.func, (ast.Name, ast.Attribute)) and len(node.args) > 1
                and all(_displayed(items) for items in node.args[1:]) and not node.keywords
                and len({len(items.elts) for items in node.args[1:]}) == 1):  # type: ignore[attr-defined]
            self.drop([*_owner(node.func), *(() if node.args[1].elts else node.args[:1])])  # type: ignore
            return ast.Tuple(elts=[ast.Call(func=copy.deepcopy(node.args[0]), args=list(items), keywords=[])
                                   for items in zip(*(items.elts for items in node.args[1:]))],  # type: ignore
                             ctx=ast.Load())
        if (isinstance(node.func, ast.Attribute) and node.func.attr == '__getattribute__' and len(node.args) in (1, 2)
                and not node.keywords and not any(isinstance(arg, ast.Starred) for arg in node.args)):
            if len(node.args) == 2:
                self.drop([node.func.value])
            return _getattr([node.func.value, node.args[0]] if len(node.args) == 1 else list(node.args))
        if ((_dotted(node.func).rpartition('.')[2] in _STATIC or _dotted(node.func) in self.statics)
                and len(node.args) in (2, 3) and not node.keywords
                and not any(isinstance(arg, ast.Starred) for arg in node.args)):
            self.drop(_owner(node.func))
            return _getattr(list(node.args))  # inspect.getattr_static, as getattr (#4239)
        if self.held(node.func, 'getattr'):
            spelt = _spelt(node.args[1], _RAISES) if len(node.args) > 1 else None
            if not (isinstance(node.func, ast.Name) and node.func.id == 'getattr') or (
                    spelt is not None and spelt.isidentifier() and not isinstance(node.args[1], ast.Constant)):
                self.drop(_owner(node.func))
                return _getattr(node.args, node.keywords)
        return node


#: What :func:`_getattr_loose` reads a module for: the callables whose result it cannot read when not called.
_MAKERS = ('getattr', 'attrgetter', 'methodcaller')


def _getattr_loose(tree: 'ast.Module') -> 'bool':
    """Whether ``tree``, as :func:`_getattrs` rewrites it, still reaches ``getattr``, ``operator.attrgetter`` or
    ``operator.methodcaller`` any way but a call of it that rewrite reads, so that what it gets is not read, as
    JarryShaw/DictDumper@f0fe965 does: as anything but what a call calls or the value an assignment outside a
    ``class`` body binds a name bound only to it to, as a default, an argument, an element, through ``map`` or
    ``*``; or, for ``getattr``, what ``functools.partial`` given no keyword is given first where such an assignment
    binds a name once to it; a call of ``attrgetter`` or ``methodcaller`` but as such a value; a name bound once so
    to one of these reached any way but called; ``getattr`` given anything through ``*`` or ``**``; and
    ``__builtins__`` reached at all. So does, beyond DictDumper, what :func:`_getter_unread` finds (#4239)."""
    if _getter_unread(tree):
        return True
    if not any(isinstance(node, ast.Name) and node.id in (*_MAKERS, '__builtins__')
               or isinstance(node, ast.Attribute) and node.attr in _MAKERS
               or isinstance(node, ast.alias) and node.name in _MAKERS for node in _walked(tree)):
        return False
    reader = _Getattrs(tree)
    names = {*reader.bound, *(name for name, held in reader.aliases.items() if held & set(_MAKERS))}
    parents = _parents(tree)

    def bound_value(node: 'ast.AST') -> 'bool':
        parent = parents.get(id(node))
        if not (isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is node and all(
                isinstance(target, ast.Name) and target.id in names
                for target in (parent.targets if isinstance(parent, ast.Assign) else [parent.target]))):
            return False
        while id(parent) in parents:
            parent = parents[id(parent)]
            if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                return not isinstance(parent, ast.ClassDef)
        return True

    calls = [node for node in _walked(tree) if isinstance(node, ast.Call)]
    allowed = {id(node.func) for node in calls if reader.made(node) in ('', 'partial') or bound_value(node)}
    todo = [node for node in calls if reader.made(node) == 'partial' and bound_value(node)]
    while todo:
        node = todo.pop()
        if reader.made(node) == 'partial' and not node.keywords:
            allowed.add(id(node.args[0]))
            if isinstance(node.args[0], ast.Call):
                todo.append(node.args[0])
    return any(isinstance(node, ast.expr) and isinstance(getattr(node, 'ctx', ast.Load()), ast.Load)
               and (id(node) not in allowed and not bound_value(node)
                    and (any(reader.held(node, maker) for maker in _MAKERS)
                         or isinstance(node, ast.Name) and node.id in reader.bound)
                    or isinstance(node, ast.Name) and node.id == '__builtins__'
                    or isinstance(node, ast.Call) and reader.held(node.func, 'getattr') and _starred_call(node))
               for node in _walked(tree))


def _getter_unread(tree: 'ast.Module', original: 'Optional[ast.Module]' = None) -> 'bool':
    """Whether ``tree``, as :func:`_getattrs` rewrites it, still reaches a getter it reads nowhere:
    ``inspect.getattr_static``, by any name, not called with two or three arguments; a ``getattr`` of
    :data:`_GETTERS` or of ``getattr`` itself; an item or ``get`` keyed by one of their names, as
    ``globals()['getattr']`` is; or, in ``original``, a ``:=`` binding ``getattr``, ``operator.attrgetter`` or
    ``methodcaller`` (#4239)."""
    makers = frozenset(_MAKERS) | _GETTERS
    if original is not None and any(isinstance(node, ast.NamedExpr) and _dotted(node.value).rpartition('.')[2]
                                    in _MAKERS for node in ast.walk(original)):
        return True
    statics = _statics(_bindings_of(tree)) | _STATIC
    for node in _walked(tree):
        if (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in statics
                or isinstance(node, ast.Attribute) and node.attr in _STATIC):
            return True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
                and len(node.args) > 1 and _spelt(node.args[1], _RAISES) in makers):
            return True
        key = _key(node) if isinstance(node, ast.Subscript) else node.args[0] if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get'
            and node.args) else None
        if key is not None and _spelt(key, _RAISES) in makers:
            return True
    return False


def _starred_call(node: 'ast.Call') -> 'bool':
    """Whether the call ``node`` is given anything through ``*`` or ``**``, which this scan does not read."""
    return any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords)


@functools.lru_cache(maxsize=None)
def _getattrs(tree: 'ast.Module') -> 'ast.Module':
    """``tree``, or a copy of it where it calls ``getattr`` any other way, each such call rewritten as one of
    ``getattr`` by that name, as the rest of this scan reads one (:func:`_getattr`): by a name
    :func:`~tests._tiers.call_aliases` binds to it or as an attribute ``getattr``, as ``builtins.getattr``; through
    ``functools.partial`` of it called in place or by a name bound once to one; ``inspect.getattr_static``, beyond
    DictDumper (#4239); ``functools.reduce`` of it, given ``initial=`` too, over a list or tuple display, as a
    ``getattr`` of each name in turn, over anything else as one by that, which the scan
    cannot spell; ``operator.attrgetter``, as a ``getattr`` of each part of a dotted name in turn, a tuple of those
    for several; ``operator.methodcaller``, as the method ``getattr`` gets, called; and ``__getattribute__``, by a
    name bound once to it too. A ``getattr`` given a name it spells reads as one given that constant. A name is bound
    to what an :func:`_item` of a list or tuple display holds, as ``g = [getattr][0]`` binds ``g`` to
    ``getattr``, so a call by it is rewritten as a call by that name is (#4511). It is read once per tree, as
    :func:`_bindings_of` is, since no reader changes one: each rewrite works on a copy."""
    if not any(isinstance(node, ast.Name) and node.id in _REWRITTEN or isinstance(node, ast.Attribute)
               and node.attr in _REWRITTEN or isinstance(node, ast.alias) and node.name in _REWRITTEN
               or isinstance(node, ast.Subscript) and _displayed(node.value)
               or isinstance(node, ast.Call) and isinstance(node.func, ast.Lambda)
               or isinstance(node, (ast.Return, ast.Lambda)) and _dotted(getattr(node, 'value', getattr(
                   node, 'body', None))).rpartition('.')[2] in ('setattr', 'delattr')
               or isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
               and isinstance(node.value, ast.Attribute) and 'patch' in _dotted(node.value)
               for node in _walked(tree)):
        return tree
    if any(isinstance(node, ast.Subscript) and _item(node) is not None for node in _walked(tree)):
        tree = _Items().visit(copy.deepcopy(tree))  # its aliases read through the items (#4511)
    return _Getattrs(tree).visit(copy.deepcopy(tree))


def _mapping_keys(values: 'Optional[ast.expr]', keywords: 'Iterable[ast.keyword]') -> 'set[str]':
    """The keys a mapping ``values`` and ``keywords`` set, as ``dict.update`` takes them: each keyword, and each
    string key of a dict display; ``*`` for any other ``values``, and for a ``**``."""
    keys = {keyword.arg or '*' for keyword in keywords}
    if isinstance(values, ast.Dict):
        keys.update(key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else '*'
                    for key in values.keys)
    elif values is not None:
        keys.add('*')
    return keys


def _constant_of(node: 'Optional[ast.AST]', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]',
                 seen: 'frozenset[str]' = frozenset()) -> 'Optional[ast.AST]':
    """``node``, or the constant or string built in place, as an f-string, a name ``node`` is bound to where it is
    bound once, to one or to a name so bound in turn, as ``S2 = S`` beside ``S = 'site'``: a string target of
    ``patch.dict`` or ``patch.multiple``, or one naming :mod:`gc` or :mod:`site` a call is given, is read through
    such a name (#4302, #4305, #4312)."""
    values = bound.get(node.id, ()) if isinstance(node, ast.Name) and node.id not in seen else ()
    if len(values) != 1 or not isinstance(node, ast.Name):
        return node
    if isinstance(values[0], ast.Name):
        found = _constant_of(values[0], bound, seen | {node.id})
        return node if found is values[0] else found
    joined = isinstance(values[0], ast.Call) and isinstance(values[0].func, ast.Attribute) and (
        values[0].func.attr == 'join') and len(values[0].args) == 1 and isinstance(
        values[0].args[0], (ast.List, ast.Tuple))  # as ``S = ''.join(['si', 'te'])`` (#4325)
    return values[0] if isinstance(values[0], _STRINGS) or joined else node


@functools.lru_cache(maxsize=None)
def _written(tree: 'ast.Module', tables: 'frozenset[str]', own: 'str' = '',
             importing: 'bool' = False) -> 'frozenset[str]':
    """The entries ``tree`` may set in ``sys.modules``, ``*`` standing for any. It is reached as an attribute
    ``modules``, through ``getattr`` (:func:`_member`), as a name of ``tables``, or as the string ``patch.dict`` is
    given naming an attribute ``modules``; each sets the key, as :func:`_spelt` spells it, of an item set, ``del``
    or ``setdefault``, the keys of ``update`` (:func:`_mapping_keys`) and those ``patch.dict`` sets
    (:func:`_dict_keys`), and any other reach any. None is set by a reach that :func:`_blocks` passes, a subscript
    read, a method of :data:`_TABLE_READERS`, a comparison, or the attribute ``modules`` a name of ``tables`` is
    bound to, and, where ``importing``, a ``del`` or a loop over it, as a later import reads them."""
    paths = _imported(tree)
    bound = _bindings_of(tree)
    patchers = _call_aliases(tree, frozenset({'patch'}))
    setters = _call_aliases(tree, _SETTERS)
    parents = {id(child): parent for parent in _walked(tree) for child in ast.iter_child_nodes(parent)}
    keys = set()  # type: set[str]
    for node in _walked(tree):
        if isinstance(node, ast.Call) and _patch_method(node, patchers) == 'dict':
            given = _argument(node, 0, 'in_dict')
            target = _constant_of(given, bound)
            named = _spelt(target, own)
            if ((named is not None and named.rpartition('.')[2] == 'modules'
                 or named is None and given is not None and not _mapping(target, bound, tables, tree))
                    and not (given is not None and _blocks(given, node, parents, tree))):
                keys.update(_dict_keys(node))
        if isinstance(node, (ast.Call, ast.Subscript, ast.AugAssign)) and _replaced(
                node, patchers, setters, paths, own, bound):
            keys.add('*')
        if not _modules_of(node, tables, own, paths) or isinstance(node, ast.Name) and not isinstance(
                node.ctx, ast.Load):
            continue  # reached as :func:`_modules_of` reads it (#4333)
        parent = parents.get(id(node))
        call = parents.get(id(parent))
        if _blocks(node, parent, parents, tree):
            continue
        if (isinstance(parent, ast.Subscript) and isinstance(parent.ctx, ast.Load)
                or isinstance(parent, ast.Attribute) and parent.attr in _TABLE_READERS
                or isinstance(parent, ast.Compare)
                or isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and parent.value is node
                and isinstance(node, ast.Attribute)):
            continue
        if isinstance(parent, ast.Subscript) and parent.value is node:
            if not (importing and isinstance(parent.ctx, ast.Del)):
                keys.add(_spelt(_key(parent), own) or '*')
        elif importing and isinstance(parent, (ast.comprehension, ast.For, ast.AsyncFor)) and parent.iter is node:
            continue
        elif (isinstance(parent, ast.Attribute) and parent.attr == 'setdefault' and isinstance(call, ast.Call)
              and call.func is parent and call.args):
            keys.add(_spelt(call.args[0], own) or '*')
        elif (isinstance(parent, ast.Attribute) and parent.attr == 'update' and isinstance(call, ast.Call)
              and call.func is parent and len(call.args) < 2):
            keys.update(_mapping_keys(call.args[0] if call.args else None, call.keywords))
        elif (isinstance(parent, ast.Call) and _patch_method(parent, patchers) == 'dict'
              and _argument(parent, 0, 'in_dict') is node):
            keys.update(_dict_keys(parent))
        else:
            keys.add('*')
    return frozenset(keys)


def _replaced(node: 'ast.AST', patchers: 'Mapping[str, frozenset[str]]', setters: 'Mapping[str, frozenset[str]]',
              paths: 'Mapping[str, Iterable[str]]', own: 'str',
              bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'bool':
    """Whether ``node`` may replace ``sys.modules`` whole, beyond DictDumper: a ``setattr``, ``__setattr__`` or
    ``patch.object`` of :mod:`sys`, reached through an import, by ``'modules'`` or a name the scan cannot spell;
    ``patch.multiple`` of it, of a string naming it, ``'os.sys'`` too, through a name bound once to one, or of a
    string the scan cannot spell, a name it cannot trace to an import, a ``:=`` or a starred target, given
    ``modules`` or ``**``; ``patch`` given the string ``sys.modules``; or an item store, ``operator.setitem`` or
    ``dict.__setitem__``, by a name bound once to it too, ``update``, ``|=``, ``__ior__``, ``setdefault`` or
    ``patch.dict`` of its ``__dict__`` or ``vars``, or a name bound once to one, setting ``modules`` or any key."""
    def system(given: 'Optional[ast.AST]', untraced: 'bool' = False) -> 'bool':  # a name not traced too (#4312)
        name = isinstance(given, (ast.Name, ast.NamedExpr))  # a := as untraced (#4315)
        if isinstance(given, ast.Name) and len(bound.get(given.id, ())) == 1:
            given = bound[given.id][0] if isinstance(bound[given.id][0], (ast.Name, ast.Attribute, ast.Call)) else given
        if isinstance(given, ast.Call) and _dotted(given.func).rpartition('.')[2] in ('import_module', '__import__'):
            spelt = _spelt(given.args[0], own) if given.args else None
            return spelt == 'sys' or untraced and name and spelt is None
        head, _, rest = _got_dotted(given).partition('.')
        return any(_as_sys('.'.join(part for part in (path, rest) if part)) == 'sys' for path in paths.get(
            head, ())) or untraced and name and head not in paths

    def space(given: 'Optional[ast.AST]') -> 'bool':
        if isinstance(given, ast.Name) and len(bound.get(given.id, ())) == 1:
            given = bound[given.id][0]
        owner = _namespace_of(given) if given is not None else None
        return owner is not None and owner is not given and system(owner)

    if isinstance(node, ast.Subscript):
        return not isinstance(node.ctx, ast.Load) and space(node.value) and _spelt(_key(node), own) in (
            'modules', None)
    if isinstance(node, ast.AugAssign):
        return isinstance(node.op, ast.BitOr) and space(node.target) and bool(
            {'modules', '*'} & _mapping_keys(node.value, ()))
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    setter = bound[func.id][0] if isinstance(func, ast.Name) and len(bound.get(func.id, ())) == 1 and isinstance(
        bound[func.id][0], (ast.Name, ast.Attribute)) else func
    if _dotted(setter).rpartition('.')[2] in ('setitem', '__setitem__') and len(node.args) > 1 and space(node.args[0]):
        return _spelt(node.args[1], own) in ('modules', None)
    if (isinstance(func, ast.Attribute) and func.attr in ('update', '__ior__', 'setdefault', '__setitem__')
            and space(func.value)):
        keys = _mapping_keys(node.args[0] if node.args else None, node.keywords) if func.attr in (
            'update', '__ior__') else {_spelt(node.args[0], own) or '*' if node.args else '*'}
        return bool({'modules', '*'} & keys)
    if isinstance(func, ast.Attribute) and func.attr == '__setattr__':
        args = node.args if len(node.args) == 2 else node.args[1:] if len(node.args) == 3 else []
        owner = func.value if len(node.args) == 2 else node.args[0] if len(node.args) == 3 else None
        return bool(args) and system(owner) and _spelt(args[0], own) in ('modules', None)
    method = _patch_method(node, patchers)
    target, name = _argument(node, 0, 'target'), _argument(node, 1, 'attribute')
    if method == 'object' or method is None and _tiers.referenced(func, _SETTERS, setters):
        return system(target) and _spelt(name, own) in ('modules', None)
    if method == 'multiple':  # a string naming sys, as 'os.sys', by a name too, or one not spelt or traced (#4302)
        given = _constant_of(target, bound)
        spelt = None if isinstance(given, ast.Starred) else _spelt(given, own) if isinstance(given, _STRINGS) else ''
        return (system(given, untraced=True) or spelt is None or _as_sys(spelt.replace(':', '.')) == 'sys') and any(
            keyword.arg in ('modules', None) for keyword in node.keywords)
    if method == '':
        return _spelt(target, own) == 'sys.modules'
    if method == 'dict':
        return space(_argument(node, 0, 'in_dict')) and bool({'modules', '*'} & _dict_keys(node))
    return False


def _mapping(node: 'Optional[ast.AST]', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]',
             tables: 'frozenset[str]', module: 'Optional[ast.Module]' = None) -> 'bool':
    """Whether ``node``, given ``patch.dict`` as its target, is plainly a mapping rather than a string that may name
    ``sys.modules``: a dict display or comprehension, a call of ``globals``, ``vars``, ``locals`` or ``dict``, a
    name of ``tables`` or bound once to such a value, or a chain of attributes off a root ``module`` provably keeps a
    mapping: an import, as ``os.environ``, ``self``, beyond DictDumper, or a ``class`` :func:`_class_mapping` takes,
    as ``K.t`` where ``K``'s body binds ``t = {}``; any other root may be ``sys.modules`` (#4239). Any other call, as
    ``collections.OrderedDict()``, ``os.environ.copy()`` or ``dict.fromkeys(...)``, may give such a string, as may a
    name ``from os import environ`` binds where ``os`` is not imported too, so none reads as a mapping, and each
    refuses (#4315)."""
    if isinstance(node, (ast.Dict, ast.DictComp)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return node.func.id in ('globals', 'vars', 'locals', 'dict')
    if isinstance(node, ast.Name):
        values = bound.get(node.id, ())
        return node.id in tables or len(values) == 1 and not isinstance(values[0], ast.Name) and _mapping(
            values[0], {}, tables, module)
    head, _, rest = _dotted(node).partition('.')
    if not rest or module is None:
        return False
    return head in _imported(module) or head == 'self' or head in _top_bindings(module) and _class_mapping(
        module, head, rest, tables)  # any other root may hold a class, as a parameter or a loop target (#4239)


def _class_mapping(module: 'ast.Module', head: 'str', rest: 'str', tables: 'frozenset[str]') -> 'bool':
    """Whether the attribute ``rest`` of the module-level name ``head`` of ``module`` is plainly a mapping: ``head``
    bound only by a ``class`` of no bases, whose body binds ``rest`` by name alone, each time to a value
    :func:`_mapping` takes that is no ``sys.modules``, and which nothing else in ``module`` stores, as
    ``K.t = ...`` and ``setattr`` may (#4239)."""
    classes = [node for node in module.body if isinstance(node, ast.ClassDef) and node.name == head]
    if len(classes) != 1 or len(_bindings_of(module)[head]) != 1 or '.' in rest or classes[0].bases or classes[
            0].keywords:
        return False
    values = []  # type: list[ast.expr]
    for statement in classes[0].body:
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target] if isinstance(
            statement, (ast.AnnAssign, ast.AugAssign)) else []
        for target in targets:
            if any(isinstance(name, ast.Name) and name.id == rest for name in ast.walk(target)):
                value = getattr(statement, 'value', None)  # type: Optional[ast.expr]
                if not isinstance(target, ast.Name) or isinstance(statement, ast.AugAssign) or value is None:
                    return False
                values.append(value)
    if any(isinstance(node, ast.Attribute) and node.attr == rest and not isinstance(node.ctx, ast.Load)
           or isinstance(node, ast.Call) and _dotted(node.func).rpartition('.')[2] in (
               'setattr', 'delattr', '__setattr__', '__delattr__') for node in ast.walk(module)):
        return False
    return bool(values) and all(_mapping(value, {}, tables) and _dotted(value).rpartition('.')[2] != 'modules'
                                for value in values)


def _affected(name: 'str', written: 'frozenset[str]') -> 'bool':
    """Whether an import of the dotted ``name`` may find an entry of ``written``: one under its first part."""
    return '*' in written or name.partition('.')[0] in {key.partition('.')[0] for key in written}


#: What reaches an attribute by a name it is given, as ``getattr`` does, by name or as an attribute.
_GETTERS = frozenset({'__getattribute__', 'attrgetter', 'methodcaller'})
#: The attributes setting which changes how any attribute of what holds them is looked up.
_LOOKUP = frozenset({'__getattr__', '__getattribute__', '__class__', '__bases__', '__mro__', '__dict__', '__get__',
                     '__set__', '__delete__'})
#: The values that are a new object, never one that is the module.
_NEW = (ast.Constant, ast.JoinedStr, ast.Dict, ast.List, ast.Set, ast.Tuple, ast.DictComp, ast.ListComp,
        ast.SetComp, ast.GeneratorExp, ast.Lambda)


def _plain(value: 'Optional[ast.AST]', own: 'str', paths: 'Mapping[str, Iterable[str]]',
           values: 'dict[str, ast.expr]', written: 'frozenset[str]') -> 'bool':
    """Whether ``value`` is plainly not the module itself: one of :data:`_NEW`, or a chain of attributes off a name
    only absolute imports bind, none of whose parts names the module nor an entry of ``written``
    (:func:`_affected`), through a name ``values`` binds to such a value too."""
    seen = set()  # type: set[str]
    dotted = '' if isinstance(value, _NEW) else _dotted(value)
    while dotted:
        head, _, rest = dotted.partition('.')
        if head in paths:
            return all(own not in (*path.split('.'), *rest.split('.')) and not _affected(path, written)
                       for path in paths[head])
        if head not in values or head in seen:
            return False
        seen.add(head)
        if not rest and isinstance(values[head], _NEW):
            return True
        inner = _dotted(values[head])
        dotted = '.'.join(part for part in (inner, rest) if part) if inner else ''
    return isinstance(value, _NEW)


#: The calls that read what they are given, keep none of it and give back nothing holding it.
_READING_CALLS = frozenset({'len', 'any', 'all', 'sum', 'print', 'repr', 'str', 'isinstance', 'bool', 'dict'})


def _kept(node: 'ast.AST', parents: 'dict[int, ast.AST]') -> 'bool':
    """Whether the namespace ``node`` reaches may be written through: anything but an item read, an ``in`` test, a
    method of :data:`_READERS` called, and a call of :data:`_READING_CALLS` or an ``assert`` method of ``self``
    given it. Bound, placed in a display or returned, it may be written, since what holds it is not followed."""
    parent = parents.get(id(node))
    call = parents.get(id(parent))
    if isinstance(parent, ast.Subscript):
        return not (parent.value is node and isinstance(parent.ctx, ast.Load))
    if isinstance(parent, ast.Compare):
        return not (node in parent.comparators and all(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops))
    if isinstance(parent, ast.Attribute):
        return not (parent.attr in _READERS and parent.attr != 'copy' and isinstance(call, ast.Call)
                    and call.func is parent)
    if isinstance(parent, ast.Call):
        return not (node in parent.args and (isinstance(parent.func, ast.Name) and parent.func.id in _READING_CALLS
                                             or isinstance(parent.func, ast.Attribute)
                                             and parent.func.attr.startswith('assert')
                                             and isinstance(parent.func.value, ast.Name)
                                             and parent.func.value.id == 'self'))
    return True


def _looped(node: 'Optional[ast.AST]', scope: 'ast.AST', tree: 'ast.Module', own: 'str') -> 'Optional[frozenset[str]]':
    """The strings the name ``node`` takes where its one binding in ``scope`` is a ``for`` over a tuple display of
    constants, or over a name the module binds once to one; :data:`None` for any other."""
    if not (isinstance(node, ast.Name)
            and len(_bindings_of(scope).get(node.id, ())) == 1):  # type: ignore[arg-type]
        return None
    for loop in ast.walk(scope):
        if isinstance(loop, ast.For) and isinstance(loop.target, ast.Name) and loop.target.id == node.id:
            iterable = loop.iter  # type: Optional[ast.AST]
            if isinstance(iterable, ast.Name):
                bound = _bindings_of(tree).get(iterable.id, ())
                iterable = bound[0] if len(bound) == 1 else None
            if isinstance(iterable, ast.Tuple):
                spelt = [_spelt(item, own) for item in iterable.elts]
                if all(text is not None for text in spelt):
                    return frozenset(spelt)  # type: ignore[arg-type]
            return None
    return None


def _given_names(node: 'Optional[ast.AST]', parents: 'dict[int, ast.AST]', tree: 'ast.Module',
                 own: 'str') -> 'frozenset[str]':
    """The names ``node`` may hold where it names an attribute: the string it :func:`spells <_spelt>`; the strings
    a loop gives it (:func:`_looped`); for a parameter of a module-level ``def`` bound once, that binds it no other
    way, the string each call of the ``def`` passes it, or its default; ``*`` for any other, and where the ``def``
    is reached but by a call, or a call passes ``*`` or ``**``."""
    spelt = _spelt(node, own)
    if spelt is not None:
        return frozenset({spelt})
    function = node
    while function is not None and not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        function = parents.get(id(function))
    looped = _looped(node, function or tree, tree, own)
    if looped is not None:
        return looped
    if not (isinstance(node, ast.Name) and isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
            and function in tree.body and len(_bindings_of(tree).get(function.name, ())) == 1
            and len(_bindings_of(function).get(node.id, ())) == 1):  # type: ignore[arg-type]
        return frozenset({'*'})
    spec = function.args
    positional = [arg.arg for arg in (*spec.posonlyargs, *spec.args)]
    defaults = dict(zip(positional[len(positional) - len(spec.defaults):], spec.defaults))
    defaults.update((arg.arg, default) for arg, default in zip(spec.kwonlyargs, spec.kw_defaults)
                    if default is not None)
    if node.id not in positional and node.id not in (arg.arg for arg in spec.kwonlyargs):
        return frozenset({'*'})
    found = set()  # type: set[str]
    for use in _walked(tree):
        if not (isinstance(use, ast.Name) and use.id == function.name and isinstance(use.ctx, ast.Load)):
            continue
        call = parents.get(id(use))
        if not (isinstance(call, ast.Call) and call.func is use) or any(
                isinstance(arg, ast.Starred) for arg in call.args) or any(
                keyword.arg is None for keyword in call.keywords):
            return frozenset({'*'})
        given = _argument(call, positional.index(node.id) if node.id in positional else len(call.args), node.id)
        text = _spelt(defaults.get(node.id) if given is None else given, own)
        if text is None:
            return frozenset({'*'})
        found.add(text)
    return frozenset(found)


def _loose(tree: 'ast.Module', own: 'str', values: 'dict[str, ast.expr]',
           written: 'frozenset[str]') -> 'frozenset[str]':
    """The attributes ``tree`` may set, on any object, to what may be the module itself, ``*`` standing for any.

    An attribute store sets the attribute it names, as do ``setattr``, also as a ``getattr`` of :mod:`builtins` by
    a name the scan cannot spell gets it (:func:`_member`), ``patch.object`` and ``patch.multiple`` where
    :func:`_patch_stores` reads a store, and ``patch`` given ``new``, ``new_callable`` or a ``*`` or ``**`` that may
    pass it, the last part of its target; each but to a value :func:`plainly not the module <_plain>`. A name of
    :data:`_LOOKUP`, which changes how every attribute is found, or one the scan cannot spell sets any, whatever it
    is set to. ``patch.dict`` given a string sets the keys it sets (:func:`_dict_keys`). A reach of ``__dict__``,
    ``vars``, ``__setattr__`` or one of :data:`_GETTERS` sets any, but for the keys a ``patch.dict`` of it sets.

    """
    paths = _imported(tree)
    patchers = _call_aliases(tree, frozenset({'patch'}))
    setters = _call_aliases(tree, _SETTERS)
    parents = {id(child): parent for parent in _walked(tree) for child in ast.iter_child_nodes(parent)}
    assigned = {id(target): node.value for node in _walked(tree)
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target])}
    loose = set()  # type: set[str]

    def store(name: 'Optional[ast.AST]', value: 'Optional[ast.AST]') -> 'None':
        names = {'*' if found in _LOOKUP else found for found in _given_names(name, parents, tree, own)}
        if '*' in names and not isinstance(value.body if isinstance(value, ast.Lambda) else value, ast.Constant):
            loose.add('*')
        elif not _plain(value, own, paths, values, written):
            loose.update(names - {'*'})

    for node in _walked(tree):
        parent = parents.get(id(node))
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            store(ast.Constant(node.attr), assigned.get(id(node)))
        if (isinstance(node, ast.Attribute) and node.attr in ('__dict__', '__setattr__', *_GETTERS)
                or isinstance(node, ast.Name) and node.id in _GETTERS
                or isinstance(node, ast.ImportFrom) and any(alias.name in _GETTERS for alias in node.names)
                or isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'vars'
                or '__dict__' in _member(node, paths, own)):
            if (isinstance(parent, ast.Call) and _patch_method(parent, patchers) == 'dict'
                    and _argument(parent, 0, 'in_dict') is node):
                loose.update(_dict_keys(parent))
            elif (isinstance(node, ast.Attribute) and node.attr == '__setattr__' and isinstance(parent, ast.Call)
                  and parent.func is node):
                bound = not (isinstance(node.value, ast.Name) and node.value.id == 'object')
                store(_argument(parent, 1 - bound, ''), _argument(parent, 2 - bound, ''))
            elif (isinstance(parent, ast.Subscript) and parent.value is node and not isinstance(parent.ctx, ast.Load)
                  and getattr(node, 'attr', None) != '__setattr__'):
                store(_key(parent), assigned.get(id(parent)))
            elif getattr(node, 'attr', None) == '__setattr__' or _kept(node, parents):
                loose.add('*')
        if not isinstance(node, ast.Call):
            continue
        method = _patch_method(node, patchers)
        if _tiers.referenced(node.func, _SETTERS, setters) or 'setattr' in _member(node.func, paths, own):
            store(_argument(node, 1, ''), _argument(node, 2, ''))
        elif method == 'object' and node.args:
            for _, name, value in _patch_stores(node):
                store(_argument(node, 1, 'attribute') if name == '*' else ast.Constant(name), value)
        elif method == 'object' and any(keyword.arg in ('new', 'new_callable', None) for keyword in node.keywords):
            store(_argument(node, 1, 'attribute'), _argument(node, 2, 'new'))
        elif method == 'multiple':
            for keyword in node.keywords:
                if keyword.arg not in _PATCH_OPTIONS:
                    store(None if keyword.arg is None else ast.Constant(keyword.arg), keyword.value)
        elif method == '':
            new = _argument(node, 1, 'new')
            if new is not None or any(isinstance(arg, ast.Starred) for arg in node.args) or any(
                    keyword.arg in ('new_callable', None) for keyword in node.keywords):
                target = _spelt(_argument(node, 0, 'target'), own)
                store(None if target is None else ast.Constant(target.rpartition('.')[2]), new)
        elif method == 'dict':
            in_dict = _argument(node, 0, 'in_dict')
            in_dict = values.get(in_dict.id) if isinstance(in_dict, ast.Name) else in_dict
            if (isinstance(in_dict, ast.Constant) and isinstance(in_dict.value, str)
                    or in_dict is not None and _stringy(in_dict)):
                loose.update(_dict_keys(node))
    return frozenset(loose)


#: The callables a ``sys.modules`` entry may be set to the result of, given only constants, and still enter no
#: module of the tree.
_FRESH = frozenset({'types.ModuleType', 'types.SimpleNamespace', 'unittest.mock.Mock', 'unittest.mock.MagicMock',
                    'unittest.mock.NonCallableMock', 'mock.Mock', 'mock.MagicMock', 'mock.NonCallableMock'})
#: The builtins a container may be given to and stay as it is.
_KEEPING = frozenset({'len', 'list', 'tuple', 'sorted', 'set', 'frozenset', 'enumerate', 'zip', 'iter', 'reversed',
                      'any', 'all', 'min', 'max', 'sum', 'print', 'repr', 'str', 'isinstance', 'bool', 'dict'})
#: The methods that change the container they are called on.
_MUTATORS = frozenset({'append', 'extend', 'insert', 'add', 'update', 'setdefault', '__setitem__', '__iadd__',
                       'appendleft', 'extendleft', '__ior__'})

#: The methods that write a list or a mapping, as a namespace's ``__dict__``: one called on anything under
#: :mod:`importlib` or :mod:`sys` writes it.
_WRITING = _MUTATORS | frozenset({'__delitem__', 'clear', 'pop', 'popitem', 'remove'})


@functools.lru_cache(maxsize=None)
def _walked(tree: 'ast.AST') -> 'tuple[ast.AST, ...]':
    """Every node of ``tree``, in :func:`ast.walk`'s order, walked once however many readers ask, as
    :func:`_bindings_of` is read once, since no reader changes a tree (#4244)."""
    return tuple(ast.walk(tree))


@functools.lru_cache(maxsize=None)
def _bindings_of(tree: 'ast.Module') -> 'dict[str, tuple[Optional[ast.expr], ...]]':
    """:func:`~tests._tiers.name_bindings` of ``tree``, a module or a scope in one, read once; not to be changed."""
    return _tiers.name_bindings(tree)


@functools.lru_cache(maxsize=None)
def _call_aliases(tree: 'ast.Module', functions: 'frozenset[str]',
                  source: 'Optional[str]' = None) -> 'dict[str, frozenset[str]]':
    """:func:`~tests._tiers.call_aliases` of ``tree`` for ``functions``, read once per tree, set of functions and
    ``source``, over the bindings :func:`_bindings_of` reads once, however many readers ask (#4244); not to be
    changed."""
    return _tiers.call_aliases(tree, functions, source, _bindings_of(tree))


@functools.lru_cache(maxsize=None)
def _imported(tree: 'ast.Module') -> 'dict[str, frozenset[str]]':
    """Each name only imports bind in ``tree``, and the dotted names they bind it to."""
    bound = _bindings_of(tree)
    imports = {}  # type: dict[str, list[str]]
    for node in _walked(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.partition('.')[0]
                imports.setdefault(alias.asname or top, []).append(alias.name if alias.asname else top)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            for alias in node.names:
                imports.setdefault(alias.asname or alias.name, []).append(f'{node.module}.{alias.name}')
    return {name: frozenset(found) for name, found in imports.items() if len(found) == len(bound.get(name, ()))}


def _named(node: 'Optional[ast.AST]') -> 'str':
    """The name a chain of attributes and items ``node`` starts at; empty where it starts at anything else."""
    chain = _chained(node)
    return chain.id if isinstance(chain, ast.Name) else ''


def _held(value: 'Optional[ast.AST]', bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]') -> 'set[str]':
    """The names an alias of ``value`` may hold the value of: the name a chain off it starts at, each name of a
    list, tuple or set display, or a starred item, of it, and, where that name is bound to such a display, each
    name of that, as a ``for`` over ``[a, b]`` or over a name bound to one binds its target to each in turn."""
    if isinstance(value, ast.Starred):
        value = value.value
    if isinstance(value, ast.NamedExpr):
        value = value.value
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return {name for item in value.elts for name in _held(item, bound)}
    if isinstance(value, ast.Dict):
        return {name for item in value.values for name in _held(item, bound)}
    name = _named(value)
    if not name:
        return set()
    return {name, *(found for held in bound.get(name, ()) if isinstance(held, (ast.List, ast.Tuple, ast.Set, ast.Dict))
                    for found in _held(held, {}))}


@functools.lru_cache(maxsize=None)
def _mutated(tree: 'ast.Module') -> 'frozenset[str]':
    """The names ``tree`` may change the value of in place: one an item or attribute of which is stored, other
    than to a constant, deleted or augmented, a method of :data:`_MUTATORS` of which is called, or that is given to
    a call other than of :data:`_KEEPING`; and, as JarryShaw/DictDumper@d8266f7 reads it, the name one changed by
    an item, an attribute or a method is assigned, or a chain off it. Beyond it, a chain may start at a walrus or
    a call of a ``def`` returning a name, and an alias holds what :func:`_held` reads; a ``for``, comprehension or
    ``with`` target is no alias, since names are read across scopes here and a loop's would reach every list it
    shares a name with."""
    found, given = set(), set()  # type: set[str], set[str]
    keeping = {id(arg) for node in _walked(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
               and node.func.id in _KEEPING for arg in node.args}
    constant = set()  # type: set[int]
    for node in _walked(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            constant.update(id(target) for target in node.targets)
    returned = {}  # type: dict[str, set[str]]
    for node in _walked(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            returned.setdefault(node.name, set()).update(
                _named(part.value) for part in ast.walk(node) if isinstance(part, ast.Return) and part.value)

    def roots(chain: 'Optional[ast.AST]') -> 'set[str]':
        chain = _chained(chain)
        if isinstance(chain, ast.Name):
            return {chain.id}
        if isinstance(chain, ast.NamedExpr):
            return {chain.target.id, *roots(chain.value)}
        if isinstance(chain, ast.Call) and isinstance(chain.func, ast.Name):
            return returned.get(chain.func.id, set()) - {''}
        return set()

    for node in _walked(tree):
        if isinstance(node, (ast.Subscript, ast.Attribute)) and not isinstance(node.ctx, ast.Load):
            if id(node) not in constant:
                found.update(roots(node))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATORS:
                found.update(roots(node.func.value))
            for arg in (*node.args, *(keyword.value for keyword in node.keywords)):
                value = arg.value if isinstance(arg, ast.Starred) else arg
                if isinstance(value, ast.Name) and id(arg) not in keeping:
                    given.add(value.id)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            found.add(node.target.id)
    bound = _bindings_of(tree)
    aliases = {}  # type: dict[str, set[str]]
    for node in _walked(tree):
        value = getattr(node, 'value', None)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
            node, (ast.AnnAssign, ast.NamedExpr)) else []
        for target in targets:
            for name in ast.walk(target) if target is not None else ():
                if isinstance(name, ast.Name):
                    aliases.setdefault(name.id, set()).update(_held(value, bound))
    while True:
        more = {root for name, roots in aliases.items() if name in found for root in roots} - found
        if not more:
            return frozenset(found | given)
        found |= more


@functools.lru_cache(maxsize=None)
def _filled(tree: 'ast.Module') -> 'frozenset[str]':
    """The names ``tree`` calls a method of given other than constants, as ``configure_mock``, ``attach_mock`` or
    ``__setattr__`` fill a new object."""
    return frozenset(_chained(node.func.value).id for node in _walked(tree)  # type: ignore[union-attr]
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                     and isinstance(_chained(node.func.value), ast.Name)
                     and not all(isinstance(arg, ast.Constant) for arg in (*node.args, *(k.value for k in
                                                                                         node.keywords))))


def _none(node: 'Optional[ast.AST]', tree: 'Optional[ast.Module]' = None,
          seen: 'frozenset[str]' = frozenset()) -> 'bool':
    """Whether ``node`` holds no module of the tree: :data:`None`, a new object of an imported :data:`_FRESH` given
    only constants, a dict display or comprehension each value of which is one, or a name each binding of which in
    ``tree`` is one and that is not :func:`changed in place <_mutated>` or :func:`filled <_filled>`."""
    if isinstance(node, ast.Dict):
        return all(key is not None and _none(value, tree, seen) for key, value in zip(node.keys, node.values))
    if isinstance(node, ast.DictComp):
        return _none(node.value, tree, seen)
    if isinstance(node, ast.Call) and tree is not None:
        head, _, rest = _dotted(node.func).partition('.')
        paths = _imported(tree).get(head, ())
        return (bool(paths) and all('.'.join(part for part in (path, rest) if part) in _FRESH for path in paths)
                and all(isinstance(arg, ast.Constant) for arg in (*node.args, *(k.value for k in node.keywords))))
    if (isinstance(node, ast.Name) and tree is not None and node.id not in seen and node.id not in _mutated(tree)
            and node.id not in _filled(tree)):
        bound = _bindings_of(tree)
        return bool(bound.get(node.id)) and all(_none(value, tree, seen | {node.id}) for value in bound[node.id])
    return isinstance(node, ast.Constant) and node.value is None


def _blocks(node: 'ast.AST', parent: 'Optional[ast.AST]', parents: 'dict[int, ast.AST]',
            bound: 'ast.Module') -> 'bool':
    """Whether ``node``, ``sys.modules`` or a name of it, is reached only to set entries to what :func:`holds no
    module <_none>`: an item of it assigned one, or ``patch.dict``, ``update`` called on it or ``dict.update``
    given it, otherwise given only such values, as ``mock.patch.dict(sys.modules, {'pcap': None})``; a starred
    target of ``patch.dict`` blocks nothing (#4302)."""
    if isinstance(parent, ast.Subscript) and isinstance(parent.ctx, ast.Store) and parent.value is node:
        statement = parents.get(id(parent))
        return (isinstance(statement, ast.Assign) and statement.targets == [parent]
                and _none(statement.value, bound))
    if isinstance(parent, ast.Attribute) and parent.attr == 'update' and parent.value is node:
        call, given = parents.get(id(parent)), 0
    else:
        call, given = parent, 1
    if not (isinstance(call, ast.Call) and (
            given == 0 and call.func is parent
            or given and call.args and call.args[0] is node and not isinstance(node, ast.Starred)
            and isinstance(call.func, ast.Attribute)
            and (call.func.attr == 'dict' and _dotted(call.func).endswith('patch.dict')
                 or call.func.attr == 'update' and _dotted(call.func) == 'dict.update'))):
        return False
    return (all(_none(arg, bound) for arg in call.args[given:])
            and all(keyword.arg is not None and _none(keyword.value, bound) for keyword in call.keywords))


def _unpacked(target: 'ast.AST', source: 'Any', found: 'dict[str, list[Any]]', path: 'tuple[int, ...]' = ()) -> None:
    """Record in ``found`` what each name ``target`` binds takes of ``source``: an expression, or an
    ``('elements', iterable, path)`` source, the item at ``path`` of each element; ``None`` where it cannot be read."""
    if isinstance(target, ast.Name):
        found.setdefault(target.id, []).append(source if not path or source is None else (*source[:2], path))
    elif isinstance(target, (ast.Tuple, ast.List)):
        if isinstance(source, (ast.Tuple, ast.List)) and len(source.elts) == len(target.elts) and not any(
                isinstance(item, ast.Starred) for item in (*source.elts, *target.elts)):
            for item, value in zip(target.elts, source.elts):
                _unpacked(item, value, found)
            return
        for index, item in enumerate(target.elts):
            _unpacked(item, None if isinstance(item, ast.Starred) or not isinstance(source, tuple)
                      else source, found, (*path, index))
    elif isinstance(target, ast.Starred):
        _unpacked(target.value, None, found)


def _sources(tree: 'ast.Module') -> 'tuple[dict[str, list[Any]], dict[str, list[Optional[ast.expr]]], frozenset[str]]':
    """What each binding of each name of ``tree`` gives it, in any scope: the expression an assignment gives;
    ``('elements', iterable, path)`` for a ``for`` or comprehension target; ``('param', function, index, default)``
    for a parameter; ``'self'`` for a method's first; ``'foreign'`` for an ``except`` capture; ``('path', name)``
    for an import; ``('defined', node)`` for a ``def`` or ``class``; :data:`None` for anything else, as a ``with``
    target. With them, the values each attribute of anything is stored, or a class body binds, and the names of
    ``self`` and ``cls`` parameters."""
    attributes = {}  # type: dict[str, list[Optional[ast.expr]]]
    selves = set()  # type: set[str]
    methods = {id(node) for klass in _walked(tree) if isinstance(klass, ast.ClassDef) for node in klass.body
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not any(
                   _dotted(decorator) == 'staticmethod' for decorator in node.decorator_list)}
    classes = {}  # type: dict[int, ast.AST]
    scoped = {}  # type: dict[tuple[int, str], list[Any]]
    scope_of = {}  # type: dict[int, int]
    outer = {0: 0}  # type: dict[int, int]
    declared = {}  # type: dict[int, set[str]]
    todo = [(child, 0) for child in tree.body]  # type: list[tuple[ast.AST, int]]
    while todo:
        node, scope = todo.pop()
        scope_of[id(node)] = scope
        inner = scope
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.ListComp,
                             ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            inner = id(node)
            enclosing = scope
            while isinstance(classes.get(enclosing), ast.ClassDef) and not isinstance(node, ast.ClassDef):
                enclosing = outer[enclosing]
            outer[inner] = enclosing if not isinstance(node, ast.ClassDef) else scope
            classes[inner] = node
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.setdefault(scope, set()).update(node.names)
        for child in ast.iter_child_nodes(node):
            body = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and (
                child in node.body or child is getattr(node, 'args', None)) or isinstance(node, ast.Lambda) and (
                child is node.body or child is node.args) or isinstance(
                node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp))
            todo.append((child, inner if body else scope))
    for node in _walked(tree):
        found = _Scoped(scoped, scope_of.get(id(node), 0), declared)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            found = _Scoped(scoped, id(node), declared)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                _unpacked(target, node.value, found)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            _unpacked(node.target, node.value, found)
        elif isinstance(node, ast.AugAssign):
            _unpacked(node.target, None, found)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            _unpacked(node.target, ('elements', node.iter), found, ())
            if isinstance(node.target, ast.Name):
                found[node.target.id][-1] = ('elements', node.iter, ())
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            _unpacked(node.optional_vars, None, found)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if not isinstance(node, ast.Lambda):
                _Scoped(scoped, scope_of.get(id(node), 0), declared).setdefault(node.name, []).append(
                    ('defined', node))
            arguments = node.args
            positional = [*arguments.posonlyargs, *arguments.args]
            defaults = [None] * (len(positional) - len(arguments.defaults)) + list(arguments.defaults)
            for index, (argument, default) in enumerate(zip(positional, defaults)):
                if index == 0 and id(node) in methods:
                    found.setdefault(argument.arg, []).append('self')
                    selves.add(argument.arg)
                else:
                    found.setdefault(argument.arg, []).append(('param', node, index, default))
            for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults):
                found.setdefault(argument.arg, []).append(('param', node, None, default))
            for argument in (arguments.vararg, arguments.kwarg):
                if argument is not None:
                    found.setdefault(argument.arg, []).append(None)
        elif isinstance(node, ast.ClassDef):
            found.setdefault(node.name, []).append(('defined', node))
            found = _Scoped(scoped, id(node), declared)
            for statement in node.body:
                if isinstance(statement, ast.Assign):
                    for target in statement.targets:
                        if isinstance(target, ast.Name):
                            attributes.setdefault(target.id, []).append(statement.value)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            found.setdefault(node.name, []).append('foreign')
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or alias.name.partition('.')[0]
                path = alias.name if isinstance(node, ast.Import) and (alias.asname or '.' not in alias.name) else (
                    alias.name.partition('.')[0] if isinstance(node, ast.Import) else
                    '.'.join(part for part in (node.module, alias.name) if part))
                found.setdefault(name, []).append(('path', path))
        elif isinstance(node, (getattr(ast, 'MatchAs', ()), getattr(ast, 'MatchStar', ()))) and node.name:
            found.setdefault(node.name, []).append(None)
        elif isinstance(node, getattr(ast, 'MatchMapping', ())) and node.rest:
            found.setdefault(node.rest, []).append(None)
    for node in _walked(tree):
        stores = []  # type: list[tuple[ast.AST, str, Optional[ast.expr]]]
        if isinstance(node, ast.Assign):
            stores = [(target.value, target.attr, node.value) for target in node.targets
                      if isinstance(target, ast.Attribute)]
            stores += [(item.value, item.attr, None) for target in node.targets if isinstance(target, ast.Tuple)
                       for item in target.elts if isinstance(item, ast.Attribute)]
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Attribute):
            stores = [(node.target.value, node.target.attr, getattr(node, 'value', None)
                       if isinstance(node, ast.AnnAssign) else None)]
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'setattr'
              and len(node.args) == 3):
            name = node.args[1].value if isinstance(node.args[1], ast.Constant) else None
            stores = [(node.args[0], name if isinstance(name, str) else '*', node.args[2])]
        elif (isinstance(node, ast.Call) and node.args
              and _dotted(node.func).endswith(('patch.object', 'patch.multiple'))):
            stores = [store for store in _patch_stores(node) if store[1] != '*'
                      and not (isinstance(store[0], ast.Name) and store[0].id in _imported(tree))]
        for owner, attribute, value in stores:
            attributes.setdefault(attribute, []).append(value)
    return _Resolver(scoped, scope_of, outer, classes), attributes, frozenset(selves)


def _patch_stores(node: 'ast.Call') -> 'list[tuple[ast.AST, str, Optional[ast.expr]]]':
    """Each attribute a ``patch.object`` or ``patch.multiple`` call sets on its target, and to what: the value it
    is given, :data:`None` for one ``new_callable`` builds, and none for the mock it builds itself; an attribute
    not spelt is ``*``. :func:`_sources` keeps only a spelt one set on other than a name only imports bind, another
    module's object."""
    if _dotted(node.func).endswith('patch.multiple'):
        return [(node.args[0], keyword.arg or '*', keyword.value if keyword.arg else None)
                for keyword in node.keywords if keyword.arg not in _MULTIPLE]
    name = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else None
    attribute = name if isinstance(name, str) else '*'
    keywords = {keyword.arg: keyword.value for keyword in node.keywords}
    if len(node.args) > 2 or 'new' in keywords:
        return [(node.args[0], attribute, node.args[2] if len(node.args) > 2 else keywords['new'])]
    if 'new_callable' in keywords or None in keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
        return [(node.args[0], attribute, None)]
    return []


#: The keywords of ``patch.multiple`` that set no attribute.
_MULTIPLE = frozenset({'spec', 'create', 'spec_set', 'autospec', 'new_callable'})


class _Scoped:
    """The bindings of one scope of :func:`_sources`, a name declared ``global`` or ``nonlocal`` there read as
    bound in the module, where :class:`_Resolver` reads it."""

    def __init__(self, scoped: 'dict[tuple[int, str], list[Any]]', scope: 'int',
                 declared: 'dict[int, set[str]]') -> None:
        self.scoped, self.scope, self.declared = scoped, scope, declared

    def setdefault(self, name: 'str', default: 'list[Any]') -> 'list[Any]':
        scope = 0 if name in self.declared.get(self.scope, ()) else self.scope
        return self.scoped.setdefault((scope, name), default)

    def __getitem__(self, name: 'str') -> 'list[Any]':
        return self.setdefault(name, [])


class _Resolver:
    """What :func:`_sources` finds each name read holds: its bindings in the innermost scope around the read that
    binds it, a class body only for reads in it."""

    def __init__(self, scoped: 'dict[tuple[int, str], list[Any]]', scope_of: 'dict[int, int]',
                 outer: 'dict[int, int]', kinds: 'dict[int, ast.AST]') -> None:
        self.scoped, self.scope_of, self.outer, self.kinds = scoped, scope_of, outer, kinds

    def get(self, node: 'Any', default: 'Any' = None) -> 'Any':
        """The bindings of the name ``node`` reads, a node or a name read at module level."""
        name = node.id if isinstance(node, ast.Name) else node
        scope = self.scope_of.get(id(node), 0) if isinstance(node, ast.Name) else 0
        while True:
            if (scope, name) in self.scoped:
                return self.scoped[(scope, name)]
            if scope == 0:
                return default
            scope = self.outer.get(scope, 0)


def _iterated(node: 'Optional[ast.AST]', path: 'tuple[int, ...]', owners: '_Owners',
              seen: 'frozenset[str]') -> 'Optional[list[ast.expr]]':
    """Each value a ``for`` over ``node`` gives the item at ``path`` of: the elements of a tuple, list or set display,
    of a name bound only to such displays, or to elements of them, in turn; :data:`None` where the scan cannot tell."""
    if isinstance(node, ast.Name):
        bindings = owners.sources.get(node)
        if node.id in seen or not bindings or node.id in owners.mutated:
            return None
        held = []  # type: list[ast.expr]
        for source in bindings:
            if isinstance(source, ast.expr):
                inner = _iterated(source, path, owners, seen | {node.id})
            elif isinstance(source, tuple) and source[0] == 'elements':
                outer = _iterated(source[1], source[2], owners, seen | {node.id})
                inner = None if outer is None else []
                for value in outer or ():
                    more = _iterated(value, path, owners, seen | {node.id})
                    if more is None:
                        inner = None
                        break
                    inner.extend(more)  # type: ignore[union-attr]
            else:
                inner = None
            if inner is None:
                return None
            held.extend(inner)
        return held
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return None
    found = []  # type: list[ast.expr]
    for element in node.elts:
        for index in path:
            if not isinstance(element, (ast.Tuple, ast.List)) or index >= len(element.elts):
                return None
            element = element.elts[index]
        if isinstance(element, ast.Starred):
            return None
        found.append(element)
    return found


#: The decorators that call the function they wrap with the arguments its own calls give.
_PASSING = frozenset({'contextmanager', 'contextlib.contextmanager'})


def _passed(function: 'ast.AST', index: 'Optional[int]', name: 'str', default: 'Optional[ast.expr]',
            owners: '_Owners') -> 'Optional[list[ast.expr]]':
    """What the calls of ``function`` by its name pass its parameter ``name``, at ``index`` or by keyword, its
    ``default`` among them; :data:`None` where a call passes ``*`` or ``**``, nothing is found, or ``function`` is
    decorated other than by :data:`_PASSING` or its name is read other than to call it, so that it may be given
    anything."""
    found = [] if default is None else [default]  # type: list[ast.expr]
    title = getattr(function, 'name', None)
    if title is None or title in owners.escaped or any(
            _dotted(decorator) not in _PASSING for decorator in getattr(function, 'decorator_list', ())):
        return None
    for call in owners.calls.get(title, ()) if title else ():
        shift = int(isinstance(call.func, ast.Attribute) and bool(function.args.args)  # type: ignore[attr-defined]
                    and 'self' in owners.sources.scoped.get((id(function), function.args.args[0].arg), ()))
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
                keyword.arg is None for keyword in call.keywords):
            return None
        given = [keyword.value for keyword in call.keywords if keyword.arg == name]
        if index is not None and 0 <= index - shift < len(call.args):
            given.append(call.args[index - shift])
        found.extend(given)
    return found or None


def _owners(tree: 'ast.Module', bound: 'dict[str, tuple[Optional[ast.expr], ...]]', modules: 'frozenset[str]',
            tables: 'frozenset[str]', importers: 'dict[str, frozenset[str]]', own: 'str' = '') -> '_Owners':
    """The :class:`_Owners` of ``tree``, which binds each name to what ``bound`` holds, ``own`` the last part of
    its name."""
    imports = {}  # type: dict[str, list[str]]
    for node in _walked(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.partition('.')[0]
                imports.setdefault(alias.asname or top, []).append(alias.name if alias.asname else top)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports.setdefault(alias.asname or alias.name, []).append(
                    '.'.join(part for part in (node.module, alias.name) if part))
    paths = {name: tuple(found) for name, found in imports.items() if len(found) == len(bound.get(name, ()))}
    once = frozenset(name for name, values in bound.items() if len(values) == 1)
    helpers = {node.name: node for node in tree.body
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}  # type: dict[str, ast.AST]
    helpers.update((target.id, node.value) for node in tree.body if isinstance(node, ast.Assign)
                   and isinstance(node.value, ast.Lambda) for target in node.targets if isinstance(target, ast.Name))
    defined = once & {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                      and not node.decorator_list or isinstance(node, ast.ClassDef)
                      and not (node.decorator_list or node.bases or node.keywords)}
    values = {name: found[0] for name, found in bound.items() if name in once and found[0] is not None}
    targets = [node.value for node in _walked(tree) if isinstance(node, ast.Attribute)
               and (isinstance(node.ctx, ast.Store) or node.attr == '__dict__')]
    targets += [node.args[0] for node in _walked(tree) if isinstance(node, ast.Call) and node.args
                and isinstance(node.func, ast.Name) and node.func.id == 'vars']
    setters = _call_aliases(tree, _SETTERS)
    targets += [node.args[0] for node in _walked(tree) if isinstance(node, ast.Call) and node.args
                and _tiers.referenced(node.func, _SETTERS, setters)]
    sources, attributes, selves = _sources(tree)
    written = _written(tree, tables, own)
    calls = {}  # type: dict[str, list[ast.Call]]
    for node in _walked(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)):
            calls.setdefault(getattr(node.func, 'id', getattr(node.func, 'attr', '')), []).append(node)
    callees = {id(call.func) for found in calls.values() for call in found}
    escaped = frozenset(getattr(node, 'id', getattr(node, 'attr', '')) for node in _walked(tree)
                        if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
                        and id(node) not in callees)
    return _Owners(modules, tables, importers, frozenset(bound), paths, defined,
                   {name: node for name, node in helpers.items() if name in once}, values,
                   frozenset(filter(None, (_root(target, values) for target in targets))) - selves,
                   written, sources, attributes, calls, _mutated(tree), escaped, _loose(tree, own, values, written))


def _given(helper: 'ast.AST', call: 'Optional[ast.Call]') -> 'ast.AST':
    """``helper`` as ``call`` runs it: each parameter bound only as one, given a constant by ``call``, replaced by
    it."""
    if call is None:
        return helper
    given = dict(zip((arg.arg for arg in (*helper.args.posonlyargs, *helper.args.args)),  # type: ignore[attr-defined]
                     call.args))
    given.update((keyword.arg, keyword.value) for keyword in call.keywords if keyword.arg is not None)
    once = _bindings_of(helper)  # type: ignore[arg-type]
    strings = {name: value.value for name, value in given.items() if len(once.get(name, ())) == 1
               and isinstance(value, ast.Constant)}

    class Given(ast.NodeTransformer):
        def visit_Name(self, node: 'ast.Name') -> 'ast.AST':
            if node.id in strings:
                return ast.copy_location(ast.Constant(strings[node.id]), node)
            return node

    return Given().visit(copy.deepcopy(helper)) if strings else helper


def _stringy(node: 'ast.AST') -> 'bool':
    """Whether ``node`` builds a string: an f-string, a ``+`` or ``%`` with a string on its left or right, or
    ``str.format`` or ``str.join`` called on a string or on ``str``."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(side, ast.JoinedStr) or isinstance(side, ast.Constant) and isinstance(side.value, str)
                   for side in (node.left, node.right))
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ('format', 'join')
            and (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)
                 or isinstance(node.func.value, ast.Name) and node.func.value.id == 'str'))


def _own_locals(node: 'ast.AST') -> 'frozenset[str]':
    """The names a ``def`` or ``lambda`` binds in its own scope, its parameters among them, but none it declares
    ``global`` or ``nonlocal``; none for anything else, whose names are the module's. A name bound in a scope
    within, of a ``def``, ``lambda``, ``class`` or comprehension, is not one of them."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        return frozenset()
    names = set(_parameter_names(node.args))
    declared = set()  # type: set[str]
    for inner in _scope_nodes(node.body if isinstance(node.body, list) else [node.body]):
        if isinstance(inner, ast.Name) and not isinstance(inner.ctx, ast.Load):
            names.add(inner.id)
        elif isinstance(inner, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.partition('.')[0] for alias in inner.names)
        elif isinstance(inner, (ast.Global, ast.Nonlocal)):
            declared.update(inner.names)
        elif isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler, *_NAMED_BINDERS)
                          ) and getattr(inner, 'name', None) is not None:
            names.add(inner.name)  # type: ignore[union-attr]
        elif isinstance(inner, _MATCH_MAPPING) and inner.rest is not None:  # type: ignore[union-attr]
            names.add(inner.rest)  # type: ignore[union-attr]
    return frozenset(names - declared)


#: What a helper whose result owns a ``patch.object`` may call, by the dotted name an import binds it to or by a
#: builtin's name: each gives a new object, a string, a module a string names, or nothing.
_CALLS = frozenset({'str', 'repr', 'int', 'bool', 'len', 'tuple', 'list', 'dict', 'set', 'frozenset', 'sorted',
                    'pathlib.Path', 'importlib.import_module', 'importlib.util.find_spec',
                    'importlib.util.spec_from_file_location', 'importlib.util.module_from_spec',
                    'types.SimpleNamespace', 'sys.path.insert', 'sys.path.append', 'sys.path.remove',
                    'os.fspath', 'os.path.join'})
#: The methods such a helper may call on what it builds, by name: a loader's, and a path's.
_METHODS = frozenset({'exec_module', 'resolve'})


def _callable(call: 'ast.Call', local: 'frozenset[str]', owners: '_Owners') -> 'bool':
    """Whether a helper whose locals are ``local`` may make ``call``: one building a string (:func:`_stringy`); of a
    helper of ``owners``, which is read in turn, or ``getattr``; of one of :data:`_CALLS`, a builtin the module does
    not bind or the dotted name an import binds a name to, with the attributes off it (:func:`_got_dotted`); or of a
    method of :data:`_METHODS` on what is not an import."""
    func = call.func
    if _stringy(call):
        return True
    if isinstance(func, ast.Name):
        if func.id in local:
            return False
        if func.id in owners.paths:
            return all(path in _CALLS for path in owners.paths[func.id])
        return func.id in owners.helpers or func.id == 'getattr' or func.id in _CALLS and func.id not in owners.bound
    head, _, rest = _got_dotted(func).partition('.')
    if rest and head not in local and head in owners.paths:
        return all(f'{path}.{rest}' in _CALLS for path in owners.paths[head])
    return isinstance(func, ast.Attribute) and func.attr in _METHODS


@functools.lru_cache(maxsize=None)
def _repository_owners(path: 'pathlib.Path', own: 'str') -> 'Optional[_Owners]':
    """The :class:`_Owners` of the module of this repository at ``path``, read as another module than ``own``'s;
    :data:`None` where it cannot be read."""
    parsed = _parse(path)
    if parsed is None:
        return None
    tree = parsed[1]
    bound = _bindings_of(tree)
    return _owners(tree, bound, frozenset(), _tables(tree, bound), _call_aliases(tree, _IMPORTERS, parsed[0]),
                   own)


def _where_bound(parts: 'tuple[str, ...]', own: 'str', seen: 'frozenset[str]') -> 'bool':
    """Whether what the dotted ``parts`` reach, an import reaching the first, is :func:`clean <_clean>`: anything
    off a module of no package of this repository is, and a module of one; an attribute of one is read in its
    module, where no cycle leads back to it. None is where a module of this repository along ``parts``
    :func:`may write sys.modules <_repository_writes>`."""
    found = _repository(parts)
    if found is not None and any(file is not None and _repository_writes(file) for file in {
            (_repository(parts[:index]) or (None,))[0] for index in range(1, len(parts) + 1)}):
        return False
    if found is None or not found[1]:
        return True
    path, rest = found
    owners = None if path is None else _repository_owners(path, own)
    key = f'{path}:{rest[0]}'
    return owners is not None and key not in seen and _clean(ast.Name(id=rest[0], ctx=ast.Load()), own, owners,
                                                             seen | {key})


def _clean_import(name: 'ast.Name', own: 'str', owners: '_Owners', chain: 'tuple[str, ...]',
                  seen: 'frozenset[str]') -> 'bool':
    """Whether a helper reading the ``chain`` of attributes off the import ``name`` reads nothing that may be the
    module itself: no relative import, no import with a part naming the module or one of :data:`_REACHING`, and,
    off a module of this repository, an attribute :func:`clean <_clean>` where it is bound (:func:`_where_bound`)."""
    for path in owners.paths[name.id]:
        parts = tuple(path.split('.'))
        if path.startswith('.') or own in parts or _REACHING & set(parts) or not _where_bound(
                (*parts, *chain), own, seen):
            return False
    return True


def _clean(node: 'ast.AST', own: 'str', owners: '_Owners', seen: 'frozenset[str]' = frozenset()) -> 'bool':
    """Whether ``node``, and each helper of ``owners`` it calls by name, gives nothing that is the module itself or
    holds it, so far as the scan can tell: it reads none of :data:`_REACHING`, no name of ``owners.modules``, no
    attribute, string or dotted name an import binds a name to with a part naming the module, and of the module's
    names only one an import binds, a helper it calls, or one bound once to what is clean, read in turn; it reads
    an attribute through ``getattr`` only by a string it :func:`spells <_spelt>`, every string it builds is spelt
    and neither of these, it asks :data:`_PROBES` and :data:`_IMPORTERS` only for a module a string names, and,
    where ``sys.modules`` is :attr:`~_Owners.written`, imports nothing. Its own locals are :func:`_own_locals`; a
    name of the module bound once that is :attr:`changed in place <_Owners.mutated>` is not clean, an import is
    read as :func:`_clean_import` reads it, and a call only as :func:`_callable` allows."""
    local = _own_locals(node)
    parents = {id(child): parent for parent in ast.walk(node) for child in ast.iter_child_nodes(parent)}
    calls = {id(inner.func): inner for inner in ast.walk(node) if isinstance(inner, ast.Call)}
    for inner in ast.walk(node):
        if (isinstance(inner, ast.Name) and (inner.id in _REACHING or inner.id in owners.modules)
                or isinstance(inner, ast.Attribute) and (inner.attr in _REACHING or inner.attr == own)
                or isinstance(inner, ast.Constant) and isinstance(inner.value, str)
                and (_REACHING & set(inner.value.split('.')) or own in inner.value.split('.'))):
            return False
        if _stringy(inner):
            spelt = _spelt(inner, own)
            if spelt is None or _REACHING & set(spelt.split('.')) or own in spelt.split('.'):
                return False
        if isinstance(inner, ast.Attribute) and ('*' in owners.loose or inner.attr in owners.loose):
            return False
        if isinstance(inner, ast.Name) and inner.id not in local:
            name, call = inner.id, calls.get(id(inner))
            chain, above = [], parents.get(id(inner))  # type: list[str], Optional[ast.AST]
            while isinstance(above, ast.Attribute):
                chain.append(above.attr)
                above = parents.get(id(above))
            if name in owners.values and name in owners.mutated:
                return False
            if name in owners.paths:
                if not _clean_import(inner, own, owners, tuple(chain), seen):
                    return False
            elif name in owners.values and any(path.partition('.')[0] in _SYSTEM for path in owners.paths.get(
                    getattr(_chained(owners.values[name]), 'id', ''), ())):
                return False
            elif name in owners.helpers and call is not None or name in owners.values:
                read = _given(owners.helpers[name], call) if name in owners.helpers else owners.values[name]
                if name not in seen and not _clean(read, own, owners, seen | {name}):
                    return False
            elif name in owners.bound:
                return False
            elif name == 'getattr':
                if call is None or len(call.args) < 2 or _spelt(call.args[1], own) is None:
                    return False
        if isinstance(inner, ast.Call) and not _callable(inner, local, owners):
            return False
        asking = isinstance(inner, ast.Call) and _tiers.referenced(inner.func, _PROBES | _IMPORTERS, owners.importers)
        if asking and not (inner.args and isinstance(inner.args[0], ast.Constant)  # type: ignore[union-attr]
                           and isinstance(inner.args[0].value, str)):  # type: ignore[union-attr]
            return False
        if owners.written and (isinstance(inner, (ast.Import, ast.ImportFrom)) or isinstance(inner, ast.Call)
                               and _tiers.referenced(inner.func, _IMPORTERS, owners.importers)):
            return False
    return True


#: The dotted names of :mod:`unittest.mock`.
_MOCKS = frozenset({'unittest.mock', 'mock'})


def _mocked(node: 'Optional[ast.AST]', paths: 'Mapping[str, Iterable[str]]') -> 'bool':
    """Whether ``node`` is a dotted name off an import that spells one of :data:`_MOCKS`."""
    head, _, rest = _dotted(node).partition('.')
    return any('.'.join(part for part in (path, rest) if part) in _MOCKS for path in paths.get(head, ()))


def _private(name: 'object') -> 'bool':
    """Whether ``name`` is an attribute of :mod:`unittest.mock` other than ``patch`` that may patch, one holding
    ``patch`` as ``_patch_object`` does, or one the scan cannot spell."""
    return not isinstance(name, str) or 'patch' in name and name != 'patch'


def _all_touched(tree: 'ast.Module', package: 'str') -> 'bool':
    """Whether ``__all__`` may change after its one binding in ``tree``: ``tree`` names it again, by name or as a
    string, as ``__all__.extend`` and ``globals()['__all__']`` do, or a module of the top-level ``package`` reaches
    it as an attribute."""
    return sum(word == '__all__' for word in _words(tree)) != 1 or _all_reached(package)


@functools.lru_cache(maxsize=None)
def _all_reached(package: 'str') -> 'bool':
    """Whether a module of the top-level package ``package`` of this repository reaches an ``__all__`` as an
    attribute, or cannot be read."""
    base = _tiers.ROOT / package
    parsed = [_parse(path) for path in base.rglob('*.py')] if base.is_dir() else []
    return any(found is None or any(isinstance(node, ast.Attribute) and node.attr == '__all__'
                                    for node in _walked(found[1])) for found in parsed)


@functools.lru_cache(maxsize=None)
def _binds(path: 'pathlib.Path', name: 'str', seen: 'frozenset[pathlib.Path]' = frozenset()) -> 'bool':
    """Whether the module at ``path`` may bind ``name`` at its top level: it binds it, or cannot be read, or
    imports ``*`` from what may bind it. A star import of an absolute module of this repository whose ``__all__`` is
    bound once to a display of strings, and :func:`touched <_all_touched>` nowhere else, binds only those; one of
    anything else may bind any name."""
    parsed = _parse(path)
    if parsed is None:
        return True
    return name in _bindings_of(parsed[1]) or _star_binds(parsed[1], name, seen)


def _star_binds(tree: 'ast.Module', name: 'str', seen: 'frozenset[pathlib.Path]' = frozenset()) -> 'bool':
    """Whether a star import at the top level of ``tree`` may bind ``name``, as :func:`_binds` reads one."""
    for node in _scope_nodes(tree.body):
        if not (isinstance(node, ast.ImportFrom) and any(alias.name == '*' for alias in node.names)):
            continue
        stem = _tiers.ROOT.joinpath(*(node.module or '').split('.'))
        found = next((candidate for candidate in (stem / '__init__.py', stem.with_suffix('.py'))
                      if not node.level and node.module and candidate.is_file()), None)
        parsed = None if found is None or found in seen else _parse(found)
        names = None if parsed is None else _bindings_of(parsed[1]).get('__all__')
        if not names or len(names) != 1 or not isinstance(names[0], (ast.List, ast.Tuple)) or not all(
                isinstance(entry, ast.Constant) and isinstance(entry.value, str) for entry in names[0].elts
        ) or _all_touched(parsed[1], node.module.partition('.')[0]):  # type: ignore[union-attr]
            return True
        if name in {entry.value for entry in names[0].elts}:  # type: ignore[attr-defined]
            return True
    return False


def _repository(parts: 'tuple[str, ...]') -> 'Optional[tuple[Optional[pathlib.Path], tuple[str, ...]]]':
    """Where the dotted ``parts`` lead where the first names a package or module at :data:`~tests._tiers.ROOT`:
    the file of the deepest module they name, as an import finds it, :data:`None` for a package with no
    ``__init__.py``, and the attributes of it the rest name; :data:`None` where the first names neither. A name a
    package's ``__init__.py`` :func:`binds <_binds>` is an attribute of it, not its submodule."""
    base, found, package = _tiers.ROOT, None, True  # type: pathlib.Path, Optional[pathlib.Path], bool
    for index, part in enumerate(parts):
        if index and found is not None and package:
            if _binds(found, part):
                return found, parts[index:]
        if package and part and (base / part).is_dir():
            base = base / part
            found = base / '__init__.py' if (base / '__init__.py').is_file() else None
        elif package and part and (base / f'{part}.py').is_file():
            found, package = base / f'{part}.py', False
        elif index:
            return found, parts[index:]
        else:
            return None
    return found, ()


@functools.lru_cache(maxsize=None)
def _repository_writes(path: 'pathlib.Path') -> 'bool':
    """Whether the module of this repository at ``path`` may set an entry of ``sys.modules``: by its own
    statements (:func:`_own_writes`), or through a module of this repository an import in it, or in one it imports
    so in turn, may run (:func:`_imported_files`, :func:`_package_files`), through a cycle too."""
    return _files_write(frozenset({path}))


@functools.lru_cache(maxsize=None)
def _quiet() -> 'set[pathlib.Path]':
    """The modules none of which, nor any module they run, may set an entry of ``sys.modules``, as
    :func:`_files_write` finds them, forgotten with the caches (#4239)."""
    return set()


@functools.lru_cache(maxsize=None)
def _files_write(paths: 'frozenset[pathlib.Path]') -> 'bool':
    """Whether a module of this repository at one of ``paths``, or one they run, may set an entry of
    ``sys.modules``, as :func:`_repository_writes` reads it; a module found to set none is not followed again."""
    quiet = _quiet()
    todo, seen = sorted(paths - quiet), set(paths)
    while todo:
        current = todo.pop()
        found, complete = _imported_files(current)
        package = None if complete else _package_files(current)
        if not complete and package is None or _own_writes(current):
            return True
        found |= package or frozenset()
        todo.extend(found - seen - quiet)
        seen |= found
    quiet.update(seen)
    return False


@functools.lru_cache(maxsize=None)
def _package_files(path: 'pathlib.Path') -> 'Optional[frozenset[pathlib.Path]]':
    """Every module of the top-level package of this repository holding ``path``, which an import there
    :func:`_imported_files` cannot read is read as running any of, beyond DictDumper, as :mod:`pcapkit`'s lazy
    importers are; :data:`None` for a module outside any package."""
    try:
        parts = path.relative_to(_tiers.ROOT).parts
    except ValueError:
        return None
    top = _tiers.ROOT / parts[0]
    return frozenset(top.rglob('*.py')) if len(parts) > 1 and (top / '__init__.py').is_file() else None


@functools.lru_cache(maxsize=None)
def _own_writes(path: 'pathlib.Path') -> 'bool':
    """Whether the module of this repository at ``path`` may set an entry of ``sys.modules`` by its own
    statements, as :func:`_written` reads them, :func:`getattr spellings <_getattrs>` among them, or cannot be
    read. Beyond DictDumper, a ``del`` of an entry or a loop over them sets none, since the next import runs the
    module's own file; a module none of whose text names :data:`_REACHES` reaches none."""
    parsed = _parse(path)
    if parsed is None:
        return True
    text = parsed[0] if parsed[0].isascii() else unicodedata.normalize('NFKC', parsed[0])
    if not any(name in text for name in _REACHES):
        return False
    tree = _getattrs(parsed[1])
    if _written(tree, _tables(tree, _bindings_of(tree)), importing=True):
        return True
    for node in _walked(tree):  # a runner given a constant runs it, as exec("sys.modules[...] = ...") (#4239)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _RUNNERS and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            try:
                ran = ast.parse(node.args[0].value)
            except SyntaxError:
                continue
            if _written(ran, _tables(ran, _bindings_of(ran)), importing=True):
                return True
    return False


#: What a module's text names where it may reach ``sys.modules``, as :func:`_written` reads a reach.
_REACHES = ('modules', 'sys', 'patch', *_REWRITTEN)


def _module_files(parts: 'tuple[str, ...]') -> 'frozenset[pathlib.Path]':
    """The files of this repository an import of the dotted ``parts`` runs: each package's ``__init__.py`` on the
    way and the module they name, as far as they lead at :data:`~tests._tiers.ROOT`."""
    return _files_under(_tiers.ROOT, parts)


@functools.lru_cache(maxsize=None)
def _files_under(root: 'pathlib.Path', parts: 'tuple[str, ...]') -> 'frozenset[pathlib.Path]':
    """What :func:`_module_files` reads, at ``root``."""
    base, found = root, set()  # type: pathlib.Path, set[pathlib.Path]
    for part in parts:
        if part and (base / part).is_dir():
            base = base / part
            if (base / '__init__.py').is_file():
                found.add(base / '__init__.py')
        else:
            if part and (base / f'{part}.py').is_file():
                found.add(base / f'{part}.py')
            break
    return frozenset(found)


class _Imports(NamedTuple):
    """What :func:`_imported_files` reads of a module's imports."""

    #: The files of this repository the imports it read run.
    files: 'frozenset[pathlib.Path]'
    #: Whether it read every import; an unread one may run any module.
    complete: 'bool'


@functools.lru_cache(maxsize=None)
def _imported_files(path: 'pathlib.Path') -> '_Imports':
    """The files of this repository an import anywhere in the module at ``path`` may run: an ``import``, a
    ``from`` import, a relative one against its package, and one of :data:`_IMPORTERS` given a string it spells,
    first or as ``name``, for ``__import__`` each name of a ``fromlist`` display under it too, against its package
    where it is given a ``level`` and ``globals()`` second, as JarryShaw/DictDumper@3c6e2ac and
    JarryShaw/DictDumper@21fa1d9 read them (#4376). It is not complete where the module cannot be read, imports by
    a name, ``fromlist`` or ``level`` it cannot spell, or relatively given ``globals()`` by keyword or other
    globals, gives ``__import__`` ``*`` or ``**``, or a ``fromlist`` holding ``'*'``, which may run any; the files
    its other imports run, and the module such a call names, are still given."""
    parsed = _parse(path)
    if parsed is None:
        return _Imports(frozenset(), False)
    try:
        package = path.relative_to(_tiers.ROOT).with_suffix('').parts[:-1]
    except ValueError:
        package = ()
    importers = _call_aliases(parsed[1], _IMPORTERS, parsed[0])
    found, complete = set(), True  # type: set[pathlib.Path], bool
    for node in _walked(parsed[1]):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found |= _module_files(tuple(alias.name.split('.')))
        elif isinstance(node, ast.ImportFrom):
            base = (package[:len(package) - node.level + 1] if node.level else ()) + tuple(
                node.module.split('.') if node.module else ())
            found |= _module_files(base)
            for alias in node.names:
                found |= _module_files((*base, alias.name))
        elif isinstance(node, ast.Call) and _tiers.referenced(node.func, _IMPORTERS, importers):
            named = _spelt(_argument(node, 0, 'name'), _RAISES)
            if named is None or _RAISES in named or named.startswith('.'):
                complete = False
                continue
            parts = tuple(part for part in named.split('.') if part)  # ``__import__('', ...)`` names its package
            found |= _module_files(parts)  # the module it names, however the rest is given
            if '__import__' not in _tiers.referenced(node.func, _IMPORTERS, importers):
                continue
            if any(isinstance(arg, ast.Starred) for arg in node.args) or any(
                    keyword.arg is None for keyword in node.keywords):
                complete = False
                continue
            level, listed = _argument(node, 4, 'level'), _argument(node, 3, 'fromlist')
            if level is not None and not (isinstance(level, ast.Constant) and level.value == 0):
                if not (isinstance(level, ast.Constant) and type(level.value) is int and level.value > 0
                        and len(node.args) > 1 and isinstance(node.args[1], ast.Call) and not node.args[1].args
                        and isinstance(node.args[1].func, ast.Name) and node.args[1].func.id == 'globals'):
                    complete = False
                    continue
                parts = (*package[:len(package) - level.value + 1], *parts)
            found |= _module_files(parts)
            if listed is None or isinstance(listed, ast.Constant) and not listed.value:
                continue
            names = [_spelt(element, _RAISES) for element in listed.elts] if isinstance(
                listed, (ast.List, ast.Tuple)) else [None]
            for name in names:
                if name is None or _RAISES in name or name == '*':
                    complete = False
                    continue
                found |= _module_files((*parts, *name.split('.')))
    return _Imports(frozenset(found - {path}), complete)


#: The modules a module of this repository imports nothing of where a ``getattr`` of it is read as no patcher.
_PATCHING = frozenset({'unittest', 'mock', 'sys', 'importlib', 'builtins'})


def _top_bindings(tree: 'ast.Module') -> 'dict[str, list[ast.AST]]':
    """Each name ``tree`` binds at its top level, and each statement or value binding it: a ``def`` or ``class``,
    an ``import``, the value of an assignment, or the statement binding it any other way."""
    scope = list(_scope_nodes(tree.body))
    statements = {id(child): node for node in scope if isinstance(node, ast.stmt) for child in ast.walk(node)}
    assigned = {id(target): node.value for node in scope if isinstance(node, (ast.Assign, ast.AnnAssign))
                and node.value is not None
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target])}
    top = {}  # type: dict[str, list[ast.AST]]
    for node in scope:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top.setdefault(node.name, []).append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                top.setdefault(alias.asname or alias.name.partition('.')[0], []).append(node)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            top.setdefault(node.id, []).append(assigned.get(id(node)) or statements.get(id(node), node))
    return top


@functools.lru_cache(maxsize=None)
def _patcher_free(path: 'pathlib.Path', name: 'Optional[str]' = None,
                  seen: 'frozenset[tuple[pathlib.Path, Optional[str]]]' = frozenset()) -> 'bool':
    """Whether the name ``name`` the module of this repository at ``path`` binds, or every name it binds where
    ``name`` is :data:`None`, may be no patcher nor reach one, so far as its own top-level statements tell: the
    module reads, binds no module ``__getattr__`` or alias of ``setattr`` and reaches no namespace
    (:func:`_namespace_written`), and each binding of the name is a ``def`` or ``class``; an ``import`` of no
    module of :data:`_PATCHING` binding no name holding ``patch``; a ``from`` import, absolute and of no module of
    :data:`_PATCHING`, of a module of this repository, of a name of one free so in turn, or of another name not
    holding ``patch``; or an assigned value reading no import of :data:`_PATCHING` nor ``__import__``, ``exec`` or
    ``eval``, of :data:`_NEW` or a call of
    :data:`_KEEPING` where the name holds ``patch``, and that :func:`reaches none <_reaches_free>`. A star import of
    a module of this repository is free where that module is, for the name or for every name, and never of
    another module."""
    parsed = _parse(path)
    if parsed is None:
        return False
    tree = parsed[1]
    top = _top_bindings(tree)
    if '__getattr__' in top or _namespace_written(tree) or set(_call_aliases(tree, _SETTERS)) - _SETTERS:
        return False
    patching = {alias for alias, bindings in top.items() for node in bindings if isinstance(node, ast.Import)
                and any((entry.asname or entry.name.partition('.')[0]) == alias
                        and entry.name.partition('.')[0] in _PATCHING for entry in node.names)}
    for alias, bindings in top.items() if name is None else [(name, [*top.get(name, []), *top.get('*', [])])]:
        for node in bindings:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Import):
                if alias in patching or 'patch' in alias:
                    return False
            elif isinstance(node, ast.ImportFrom) and any(entry.name == '*' for entry in node.names) and (
                    alias == '*' or not any((entry.asname or entry.name) == alias for entry in node.names)):
                star = None if node.level or not node.module else _repository(tuple(node.module.split('.')))
                key = None if star is None or star[1] else (star[0], None if alias == '*' else alias)
                if key is None or key in seen or key[0] is not None and not _patcher_free(
                        key[0], key[1], seen | {(path, alias)}):
                    return False
            elif isinstance(node, ast.ImportFrom):
                entry = next(entry for entry in node.names if (entry.asname or entry.name) == alias)
                found = None if node.level or not node.module else _repository(
                    (*node.module.split('.'), entry.name))
                key = (found[0], found[1][0]) if found is not None and found[0] is not None and found[1] else None
                if (node.level or (node.module or '').partition('.')[0] in _PATCHING
                        or found is None and 'patch' in alias or found is not None and found[1] and (
                            key is None or key in seen or not _patcher_free(key[0], key[1], seen | {(path, alias)}))):
                    return False
            elif not isinstance(node, ast.expr) or any(
                    isinstance(read, ast.Name) and (read.id in patching or read.id in _RUNNERS | {'__import__'})
                    for read in ast.walk(node)
            ) or not _reaches_free(node, path, alias, top, seen) or 'patch' in alias and not (
                    isinstance(node, _NEW) or isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in _KEEPING):
                return False
    return True


#: What a value or a ``def`` a module of this repository binds may not read, by name or attribute, for
#: :func:`_patcher_free` to take it for no patcher, since each may reach one by a string.
_FETCHING = frozenset({'__import__', 'eval', 'exec', '__builtins__', 'modules', 'import_module', 'globals', 'vars',
                       'locals', '__dict__', '__getattribute__', '__getattr__', 'attrgetter', 'methodcaller'})


def _reaches_free(node: 'ast.AST', path: 'pathlib.Path', alias: 'str', top: 'dict[str, list[ast.AST]]',
                  seen: 'frozenset[tuple[pathlib.Path, Optional[str]]]') -> 'bool':
    """Whether the value ``node`` the module of this repository at ``path`` binds ``alias`` to, or the body of a
    ``def`` it calls, reaches no patcher, as JarryShaw/DictDumper@956cf7a reads one: it reads no name or attribute
    holding ``patch`` or of :data:`_FETCHING`, calls ``getattr`` by no name but a constant, and imports nothing of
    :data:`_PATCHING`, nothing relatively and no name of a module of this repository not free in turn; each name
    of the module it reads is free in turn, each ``def`` of it called reaching none so in turn, and a chain of
    attributes off an ``import`` of a module of this repository leads to a name free in turn."""
    parents = {id(child): parent for parent in ast.walk(node) for child in ast.iter_child_nodes(parent)}
    within = seen | {(path, alias)}
    for read in ast.walk(node):
        if isinstance(read, ast.Import) and any(entry.name.partition('.')[0] in _PATCHING for entry in read.names):
            return False
        if isinstance(read, ast.ImportFrom):
            if read.level or (read.module or '').partition('.')[0] in _PATCHING:
                return False
            for entry in read.names:
                found = _repository((*read.module.split('.'), entry.name))  # type: ignore[union-attr]
                if found is not None and found[1] and (found[0] is None or (found[0], found[1][0]) in seen
                                                       or not _patcher_free(found[0], found[1][0], within)):
                    return False
        if (isinstance(read, ast.Call) and isinstance(read.func, ast.Name) and read.func.id == 'getattr'
                and not (len(read.args) > 1 and isinstance(read.args[1], ast.Constant))):
            return False
        named = read.id if isinstance(read, ast.Name) else read.attr if isinstance(read, ast.Attribute) else ''
        if 'patch' in named or named in _FETCHING:
            return False
        if not isinstance(read, ast.Name) or read.id not in top or read.id == alias:
            continue
        if (path, read.id) in seen or not _patcher_free(path, read.id, within):
            return False
        chain = read  # type: ast.AST
        while isinstance(parents.get(id(chain)), ast.Attribute):
            chain = parents[id(chain)]
        found = _repository(tuple(_dotted(chain).split('.'))) if any(
            isinstance(bound, ast.Import) for bound in top[read.id]) else None
        if found is not None and found[1] and (found[0] is None or (found[0], found[1][0]) in seen
                                               or not _patcher_free(found[0], found[1][0], within)):
            return False
        if isinstance(parents.get(id(read)), ast.Call) and parents[id(read)].func is read and any(  # type: ignore
                isinstance(bound, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not _reaches_free(bound, path, read.id, top, within) for bound in top[read.id]):
            return False
    return True


#: A word that may name or reach a patcher: ``mock``, or ``patch`` other than inside a word, as in ``dispatch``.
_PATCH_WORD = re.compile(r'(?<![A-Za-z])(?:mock|patch)')


def _words(tree: 'ast.Module', spell: 'bool' = False) -> 'Iterator[str]':
    """Each name, attribute, imported module and name, and string but a docstring that ``tree`` holds, and, where
    ``spell`` says so, each string it builds that :func:`_spelt` spells."""
    docstrings = {id(node.value) for node in _walked(tree) if isinstance(node, ast.Expr)
                  and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)}
    for node in _walked(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.alias):
            yield from (node.name, node.asname or '')
        elif isinstance(node, ast.ImportFrom):
            yield node.module or ''
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield node.value
        elif spell and (isinstance(node, (ast.BinOp, ast.JoinedStr)) or _stringy(node)):
            yield _spelt(node, '') or ''


@functools.lru_cache(maxsize=None)
def _patchless(package: 'str') -> 'bool':
    """Whether the top-level package ``package`` of this repository is a directory whose every module reads and
    holds no :func:`word <_words>` with a :data:`_PATCH_WORD`, so that none of its names may be a patcher by what
    its own modules say. A string it builds is read as the scan :func:`spells <_spelt>` it, and one naming
    :mod:`unittest` counts too; a name an importer is given that the scan cannot spell is not read."""
    base = _tiers.ROOT / package
    parsed = [_parse(path) for path in base.rglob('*.py')] if base.is_dir() else [None]
    return all(found is not None and not any(_PATCH_WORD.search(word) or word.partition('.')[0] == 'unittest'
                                             for word in _words(found[1], spell=True)) for found in parsed)


def _repository_name(path: 'str', name: 'object', written: 'frozenset[str]') -> 'bool':
    """Whether the attribute ``name`` of what an absolute import of the dotted ``path`` binds is no patcher: the
    import not hidden by ``written`` and a module of this repository (:func:`_repository`), and ``name`` a module
    of it too, or :func:`free of one <_patcher_free>` there. A ``name`` the scan cannot spell may be any name of
    that module, so is no patcher only where the whole module is free of one. Any name of a :func:`_patchless`
    package is none; an attribute of one of its modules, as a class, is no patcher only so. Only an entry of
    ``sys.modules`` written for ``path`` or a package above it hides the import, as does a module along ``path``
    that :func:`writes one itself <_repository_writes>`; one by a key the scan cannot spell does not."""
    found = None if path.startswith('.') or any(path == key or path.startswith(f'{key}.') for key in written) else (
        _repository(tuple(path.split('.'))))
    parts = tuple(path.split('.'))
    if found is not None and any(file is not None and _repository_writes(file) for file in {
            (_repository(parts[:index]) or (None,))[0] for index in range(1, len(parts) + 1)}):
        return False
    if found is not None and _patchless(parts[0]):
        return True
    if found is None or found[1]:
        return False
    if not isinstance(name, str):
        return found[0] is None or _patcher_free(found[0])
    inner = _repository((*path.split('.'), name))
    if inner is not None and not inner[1]:
        return True
    return found[0] is not None and inner == (found[0], (name,)) and _patcher_free(found[0], name)


def _unpatching(node: 'Optional[ast.AST]', name: 'object', paths: 'Mapping[str, Iterable[str]]',
                written: 'frozenset[str]') -> 'bool':
    """Whether the attribute ``name`` off ``node`` is no patcher, as :func:`_repository_name` reads it: ``node`` a
    dotted chain off a name only imports bind, each import a module of this repository with the chain."""
    head, _, rest = _dotted(node).partition('.')
    return head in paths and all(_repository_name('.'.join(part for part in (path, rest) if part), name, written)
                                 for path in paths[head])


def _dict_reaches(node: 'Optional[ast.AST]', own: 'str', owners: '_Owners',
                  bound: 'dict[str, tuple[Optional[ast.expr], ...]]') -> 'bool':
    """Whether the ``in_dict`` ``node`` given ``patch.dict`` may be the namespace of the module itself: a constant
    string, or one :func:`_stringy` builds, naming it in a part or that the scan cannot spell, or a name any binding
    of which is one; a ``__dict__``, or what ``vars`` gives, of what is not :func:`another module's <_foreign>`; or
    ``globals()`` and ``locals()``. Any other target is read as another namespace."""
    values = list(bound.get(node.id, ())) if isinstance(node, ast.Name) else [node]
    for value in values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str) or value is not None and _stringy(value):
            spelt = _spelt(value, own)
            if spelt is None or own in spelt.split('.') or _affected(spelt, owners.written):
                return True
    if isinstance(node, ast.Attribute) and node.attr == '__dict__':
        return not _foreign(node.value, {}, '', owners, own)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _NAMESPACE_WRITERS | {'vars'}:
        return not node.args or not _foreign(node.args[0], {}, '', owners, own)
    return False


def _dict_keys(call: 'ast.Call') -> 'frozenset[str]':
    """The keys ``patch.dict`` ``call`` sets: each keyword but its options, and each string key of a dict display
    given as ``values``; ``*`` for any other ``values``, a ``**``, a ``clear`` that may be true, or a starred
    argument, which may give either (#4302)."""
    values = call.args[1] if len(call.args) > 1 else next(
        (keyword.value for keyword in call.keywords if keyword.arg == 'values'), None)
    keys = _mapping_keys(values, (keyword for keyword in call.keywords
                                  if keyword.arg not in ('in_dict', 'values', 'clear')))
    clear = call.args[2] if len(call.args) > 2 else next(
        (keyword.value for keyword in call.keywords if keyword.arg == 'clear'), None)
    if clear is not None and not (isinstance(clear, ast.Constant) and not clear.value) or any(
            isinstance(arg, ast.Starred) for arg in call.args):
        keys.add('*')
    return frozenset(keys)


#: The nodes a ``patch.multiple`` target is read as a string of, rather than as an object.
_STRINGS = (ast.Constant, ast.JoinedStr, ast.BinOp)


def _placings(node: 'ast.AST', owners: '_Owners') -> 'Optional[list[str]]':
    """Each string a field placing the name ``node`` bare gives, where each of its bindings in the scope it is read
    from is a string or integer constant, or a ``for`` over displays of them; :data:`None` otherwise."""
    held = owners.sources.get(node) if isinstance(node, ast.Name) else None
    found = []  # type: list[str]
    for source in held or [None]:
        values = [source] if isinstance(source, ast.expr) else (
            _iterated(source[1], source[2], owners, frozenset())
            if isinstance(source, tuple) and source[0] == 'elements' else None)
        if values is None or not all(isinstance(value, ast.Constant) and type(value.value) in (str, int)
                                     for value in values):
            return None
        found.extend(str(value.value) for value in values)  # type: ignore[attr-defined]
    return found


def _expanded(node: 'ast.expr', owners: 'Optional[Callable[[], _Owners]]') -> 'list[ast.expr]':
    """The f-string ``node`` with each field that places a name bare given each value it :func:`takes
    <_placings>`."""
    if not isinstance(node, ast.JoinedStr) or owners is None:
        return [node]
    fields = [value for value in node.values if isinstance(value, ast.FormattedValue) and value.conversion == -1
              and value.format_spec is None and isinstance(value.value, ast.Name)]
    if not fields:
        return [node]
    taken = {id(field): _placings(field.value, owners()) for field in fields}
    fields = [field for field in fields if taken[id(field)] is not None]
    found = []  # type: list[ast.expr]
    for combination in itertools.product(*(taken[id(field)] for field in fields)):  # type: ignore[misc]
        given = {id(field): value for field, value in zip(fields, combination)}
        found.append(ast.JoinedStr([ast.Constant(given[id(value)]) if id(value) in given else value
                                    for value in node.values]))
    return found


def _targets(node: 'ast.expr', own: 'str', bound: 'dict[str, tuple[Optional[ast.expr], ...]]',
             owners: 'Optional[Callable[[], _Owners]]' = None) -> 'list[tuple[Optional[str], str]]':
    """Each owner and attribute the ``patch`` target ``node`` may name, split at its last dot, as :func:`_spelt`
    spells it, through each binding of a name too, and each value an f-string field :func:`takes <_placings>`. An
    f-string whose last literal part holds its last dot is split there, its owner spelt or :data:`None`; one with a
    field after it names any attribute. Where the scan cannot spell a target, its owner is :data:`None`, which may
    be the module, and its attribute the last part of a ``+``'s right, or empty where it cannot be read, which
    stands for any."""
    values = list(bound.get(node.id, ())) if isinstance(node, ast.Name) else [node]
    found = []  # type: list[tuple[Optional[str], str]]
    for value in (expanded for value in values for expanded in _expanded(value, owners)):
        spelt = _spelt(value, own)
        if spelt is not None:
            owner, _, attribute = spelt.rpartition('.')
            found.append((owner, attribute))
            continue
        dots = [index for index, part in enumerate(getattr(value, 'values', ())) if isinstance(part, ast.Constant)
                and isinstance(part.value, str) and '.' in part.value] if isinstance(value, ast.JoinedStr) else []
        if dots and dots[-1] == len(value.values) - 1:  # type: ignore[attr-defined]
            parts = value.values  # type: ignore[attr-defined]
            head, _, rest = parts[dots[-1]].value.rpartition('.')
            owner = _spelt(ast.JoinedStr([*parts[:dots[-1]], ast.Constant(head)]), own)
            if owner is None and '.' in head:  # its last part is literal, whatever comes before it
                owner = head.rpartition('.')[2]
            attribute = _spelt(ast.JoinedStr([ast.Constant(rest), *parts[dots[-1] + 1:]]), own)
            found.append((owner, attribute if attribute is not None and '.' not in attribute else ''))
            continue
        tail = value.values[-1] if isinstance(value, ast.JoinedStr) and value.values else (
            value.right if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add) else None)
        text = _spelt(tail, own) if isinstance(tail, ast.Constant) else None
        found.append((None, text.rpartition('.')[2] if text and '.' in text else ''))
    return found


@functools.lru_cache(maxsize=None)
def _parents(tree: 'ast.Module') -> 'dict[int, ast.AST]':
    """The parent of each node of ``tree``, by ``id``, read once."""
    return {id(child): node for node in _walked(tree) for child in ast.iter_child_nodes(node)}


def _got_patcher(call: 'ast.Call', own: 'str', tree: 'ast.Module', tables: 'frozenset[str]') -> 'bool':
    """Whether the ``getattr`` ``call`` may get a patcher: one by a name the scan cannot spell, or one holding
    ``patch`` but :mod:`unittest.mock`'s own ``patch`` given as a constant, off a name only imports bind, each of a
    module of :data:`_PATCHING` or of this repository, unless :func:`_unpatching` reads it as holding none. A name
    a ``for`` over a tuple of strings binds, and no ``global`` or ``nonlocal`` of the module declares, is read as
    each of them (:func:`_looped`)."""
    paths = _imported(tree)
    name = _spelt(call.args[1], own)
    mocked = _mocked(call.args[0], paths) and isinstance(call.args[1], ast.Constant)
    if isinstance(name, str) and ('patch' not in name or name == 'patch' and mocked):
        return False
    if name is None:
        parents = _parents(tree)
        scope = parents.get(id(call))
        while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            scope = parents.get(id(scope))
        looped = _looped(call.args[1], scope or tree, tree, own)
        declared = {name for node in _walked(tree) if isinstance(node, (ast.Global, ast.Nonlocal))
                    for name in node.names}
        if (looped is not None and call.args[1].id not in declared  # type: ignore[attr-defined]
                and not any('patch' in text for text in looped)):
            return False
    head = _dotted(call.args[0]).partition('.')[0]
    if head not in paths or all(path.partition('.')[0] not in _PATCHING and _repository(tuple(path.split('.'))) is None
                                for path in paths[head]):
        return False  # #4237 reads a getattr off anything else
    return not _unpatching(call.args[0], name, paths, _written(tree, tables, own))


#: What gets an object by the dotted name it is given, importing what that names, each with the keyword of that
#: name: ``pkgutil.resolve_name`` and ``pydoc.locate`` (#4242).
_RESOLVERS = {'pkgutil.resolve_name': 'name', 'pydoc.locate': 'path'}
#: What gets every attribute of the object it is given: ``inspect.getmembers`` and ``getmembers_static`` (#4242).
_LISTERS = frozenset({'inspect.getmembers', 'inspect.getmembers_static'})
#: The last parts of :data:`_RESOLVERS` and :data:`_LISTERS`, which :func:`_patched` walks a module for.
_RESOLVING = frozenset(path.rpartition('.')[2] for path in (*_RESOLVERS, *_LISTERS))


def _dotted_name(node: 'Optional[ast.AST]') -> 'str':
    """The dotted name of identifiers ``node`` :func:`spells <_spelt>`, a ``:`` read as a ``.``; empty for any
    other."""
    text = (_spelt(node, '') or '').replace(':', '.')
    return text if all(part.isidentifier() for part in text.split('.')) else ''


def _resolved_as(node: 'Optional[ast.AST]', imports: 'Mapping[str, frozenset[str]]',
                 bound: 'Mapping[str, tuple[Optional[ast.expr], ...]]', seen: 'frozenset[str]' = frozenset()) -> 'str':
    """The dotted path ``node`` evaluates to: a name one import binds, or every binding of which evaluates to one
    path; an attribute, a ``getattr`` by a name it spells, or an item of ``vars()`` or ``__dict__`` keyed by one,
    off one; an ``importlib.import_module`` or one-argument ``__import__`` call, or an item of ``sys.modules``,
    given a name it spells; empty for anything else (#4242)."""
    def resolved(value: 'Optional[ast.AST]') -> 'str':
        return _resolved_as(value, imports, bound, seen)

    if isinstance(node, ast.Attribute):
        owner = resolved(node.value)
        return f'{owner}.{node.attr}' if owner else ''
    if isinstance(node, ast.Call) and node.args and not _starred_call(node):
        func, name = resolved(node.func), _dotted_name(node.args[-1])
        if (_dotted(node.func) == 'getattr' and 'getattr' not in bound and len(node.args) == 2 and not node.keywords
                and '.' not in name):
            owner = resolved(node.args[0])
            return f'{owner}.{name}' if owner and name else ''
        if func == 'importlib.import_module' and len(node.args) == 1 and not node.keywords:
            return name
        if (_dotted(node.func) == '__import__' and '__import__' not in bound and len(node.args) == 1
                and not node.keywords):
            return name.partition('.')[0]
        return ''
    if isinstance(node, ast.Subscript):
        key, space = _dotted_name(_key(node)), _namespace_of(node.value)
        if space is None:
            return key if key and resolved(node.value) == 'sys.modules' else ''
        path = resolved(space)
        return f'{path}.{key}' if path and key and '.' not in key else ''
    if not isinstance(node, ast.Name) or node.id in seen:
        return ''
    if node.id in imports:
        return next(iter(imports[node.id])) if len(imports[node.id]) == 1 else ''
    found = {_resolved_as(value, imports, bound, seen | {node.id}) for value in bound.get(node.id, ())}
    return found.pop() if len(found) == 1 and None not in bound[node.id] else ''


def _resolver_chains(tree: 'ast.Module', own: 'str') -> 'tuple[ast.Module, bool]':
    """``tree``, or a copy of it where it calls a function of :data:`_RESOLVERS` given a dotted name it
    :func:`spells <_spelt>`, a ``:`` read as a ``.``, each such call rewritten as that chain of attributes, as the
    rest of :func:`_patched` reads one; and whether ``tree`` reaches one of them or of :data:`_LISTERS` any other
    way that may get a patcher: one of :data:`_RESOLVERS` reached but as a call or a name's one value, as through
    ``map``, or called with a name it cannot spell, where the call is called, its attribute or item taken, or bound
    to a name that is; one of :data:`_LISTERS` reached but as a call or a name's one value, or given what a
    ``getattr`` by a name not read may get a patcher off (:func:`_got_patcher`), as ``getmembers(mock)`` is (#4242).
    A function is one of them through an import or a name every binding of which binds it
    (:func:`_resolved_as`)."""
    if not any(isinstance(node, ast.Attribute) and node.attr in _RESOLVING
               or isinstance(node, ast.alias) and node.name in _RESOLVING
               or isinstance(node, ast.Constant) and node.value in _RESOLVING for node in _walked(tree)):
        return tree, False
    imports, bound, parents = _imported(tree), _bindings_of(tree), _parents(tree)
    called = {node.id for node in _walked(tree) if isinstance(node, ast.Name) and isinstance(
        parents.get(id(node)), (ast.Call, ast.Attribute, ast.Subscript)) and getattr(
            parents[id(node)], 'func', getattr(parents[id(node)], 'value', None)) is node}
    chains = {}  # type: dict[int, str]
    for node in _walked(tree):
        if not isinstance(node, (ast.Name, ast.Attribute, ast.Call, ast.Subscript)) or not isinstance(
                getattr(node, 'ctx', ast.Load()), ast.Load):
            continue
        path = _resolved_as(node, imports, bound)
        if path not in _RESOLVERS and path not in _LISTERS:
            continue
        parent = parents.get(id(node))
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is node and all(
                isinstance(target, ast.Name)
                for target in (parent.targets if isinstance(parent, ast.Assign) else [parent.target])):
            continue  # an alias, read where it is called
        if not (isinstance(parent, ast.Call) and parent.func is node):
            return tree, True
        given = parent.args[0] if parent.args else next(
            (keyword.value for keyword in parent.keywords if keyword.arg == _RESOLVERS.get(path, 'object')), None)
        if path in _LISTERS:
            if given is None or _starred_call(parent) or _got_patcher(
                    _getattr([given, ast.Constant(value=None)]), own, tree, _tables(tree, bound)):
                return tree, True
            continue
        spelt = None if given is None or _starred_call(parent) else _spelt(given, own)
        text = (spelt or '').replace(':', '.')
        if all(part.isidentifier() for part in text.split('.')):
            chains[id(parent)] = text
            continue
        user = parents.get(id(parent))
        if (isinstance(user, (ast.Call, ast.Attribute, ast.Subscript))
                and getattr(user, 'func', getattr(user, 'value', None)) is parent
                or isinstance(user, (ast.Assign, ast.AnnAssign)) and any(
                    isinstance(target, ast.Name) and target.id in called
                    for target in (user.targets if isinstance(user, ast.Assign) else [user.target]))):
            return tree, True
    if not chains:
        return tree, False

    copied = copy.deepcopy(tree)
    chains = {id(twin): chains[id(node)] for node, twin in zip(_walked(tree), ast.walk(copied)) if id(node) in chains}

    class Chained(ast.NodeTransformer):
        def visit_Call(self, node: 'ast.Call') -> 'ast.AST':  # noqa: N802
            text = chains.get(id(node))
            if text is None:
                return self.generic_visit(node)
            head, *rest = text.split('.')
            chain = ast.Name(id=head, ctx=ast.Load())  # type: ast.expr
            for part in rest:
                chain = ast.Attribute(value=chain, attr=part, ctx=ast.Load())
            return ast.copy_location(chain, node)

    return ast.fix_missing_locations(Chained().visit(copied)), False


def _answering(tree: 'ast.Module', patchers: 'Mapping[str, frozenset[str]]') -> 'frozenset[int]':
    """The ``id`` of each statement or call by which ``tree`` may replace ``importlib.import_module``, which a
    string target and an ``import_module`` call then find the module through, whatever name either gives: a store
    to what :func:`evaluates <_resolved_as>` to it, as an attribute or an item of ``vars()`` or ``__dict__``; a
    ``patch`` given it as a string target it :func:`spells <_spelt>`, a ``:`` read as a ``.``; ``patch.object`` or
    ``setattr`` of ``import_module``, or ``patch.multiple`` given it, on :mod:`importlib`; and ``patch.dict`` setting
    it in the namespace of :mod:`importlib`. A string target finds the real one, so that ``patch`` names no name of
    the module (#4242)."""
    if not any(isinstance(node, ast.Attribute) and node.attr == 'import_module'
               or isinstance(node, ast.Constant) and 'import_module' in str(node.value) for node in _walked(tree)):
        return frozenset()
    imports, bound, patch = _imported(tree), _bindings_of(tree), frozenset({'patch'})

    def importlib(node: 'Optional[ast.AST]') -> 'bool':  # importlib, by an import or a string naming it
        return _resolved_as(node, imports, bound) == 'importlib' or _dotted_name(node) == 'importlib'

    found = set()  # type: set[int]
    for node in _walked(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if any(_resolved_as(target, imports, bound) == 'importlib.import_module'
                   for target in (node.targets if isinstance(node, ast.Assign) else [node.target])):
                found.add(id(node))
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func, first = node.func, node.args[0]
        method = func.attr if isinstance(func, ast.Attribute) and _tiers.referenced(
            func.value, patch, patchers) else 'setattr' if _dotted(func) == 'setattr' else ''
        if _tiers.referenced(func, patch, patchers) and _dotted_name(first) == 'importlib.import_module':
            found.add(id(node))
        elif method in ('object', 'setattr') and len(node.args) > 1 and _spelt(
                node.args[1], '') == 'import_module' and importlib(first):
            found.add(id(node))
        elif method == 'multiple' and importlib(first) and any(
                keyword.arg in ('import_module', None) for keyword in node.keywords):
            found.add(id(node))
        elif method == 'dict' and _dict_keys(node) & {'import_module', '*'} and (
                importlib(_namespace_of(first)) or _dotted_name(first) == 'importlib.__dict__'):
            found.add(id(node))
    return frozenset(found)


#: The getters :func:`_patched` walks a module for however it reaches them, since one reached any way but a call
#: of ``getattr`` by that name may get a patcher by a name the module never spells (#4511).
_HELD = frozenset({*_MAKERS, *_GETTERS, *_STATIC, '__builtins__'})


def _patched(tree: 'ast.Module', own: 'str') -> 'frozenset[str]':
    """The names of the module itself, ``own`` the last part of its name, that ``tree`` patches through
    :mod:`unittest.mock`, ``*`` standing for any: the attribute ``patch.object`` is given with :func:`the module
    <_the_module>`, each keyword ``patch.multiple`` is given with it or a string naming it, and the last part of a
    string ``patch`` is given whose rest names it, called, entered or decorating alike, a string :func:`spelt
    <_spelt>` with ``__name__`` too. The module is reached through a name as well: one an ``import`` of it binds, or
    one a binding of which binds it, through a chain of such names too. An attribute or keyword it cannot read
    patches any name, as do a target ``patch`` or ``patch.multiple`` is given that cannot be spelt, and a
    ``patch.object`` or ``patch.multiple`` owner that is not :func:`another module's <_foreign>`; another module or
    object the scan can tell from the module patches none. ``patch.dict`` of what :func:`may be the module's
    namespace <_dict_reaches>` patches the keys it sets, and an attribute of :mod:`unittest.mock` :func:`that may
    patch <_private>` any name. ``__main__`` is not taken for the module, which pytest
    never runs as a script. A ``getattr`` called any other way reads as called by that name, on a copy of ``tree``
    :func:`_getattrs` spells so; reached any way that does not read, as ``operator.attrgetter`` and
    ``operator.methodcaller`` too (:func:`_getattr_loose`), it patches any name, in a module that never spells
    ``patch`` too, as ``{'g': getattr}['g'](mock, 'pa' + 'tch')`` does not (#4511)."""
    original, tree = tree, _getattrs(tree)
    tree, resolving = _resolver_chains(tree, own)
    walked = list(_walked(tree))
    if not any(isinstance(node, ast.Attribute) and 'patch' in node.attr
               or isinstance(node, (ast.Name, ast.alias, ast.Constant))
               and 'patch' in str(getattr(node, 'id', getattr(node, 'name', getattr(node, 'value', None))))
               or isinstance(node, ast.Name) and node.id in _HELD or isinstance(node, ast.Attribute)
               and node.attr in _HELD or isinstance(node, ast.alias) and node.name in _HELD  # held too (#4511)
               or isinstance(node, ast.Attribute) and node.attr == 'modules'  # handed on (#4239)
               or isinstance(node, ast.Call) and _dotted(node.func).rpartition('.')[2] in _IMPORTERS
               for node in walked) and not resolving and not _getter_unread(tree, original):
        return frozenset()  # most modules patch nothing, and are not walked again

    patch = frozenset({'patch'})
    bound = _bindings_of(tree)
    patchers = _call_aliases(tree, patch)
    importers = _call_aliases(tree, _IMPORTERS)
    tables = _tables(tree, bound)
    others = _others_write(original, own)  # another module may set sys.modules[x] to the module (#4239)
    imports = _imported(tree)
    modules = frozenset(alias.asname or alias.name for node in walked if isinstance(node, ast.Import)
                        for alias in node.names
                        if alias.asname and _names_module(alias.name, own) or alias.name == own) | (
                            _module_names(imports) if others else frozenset())
    while True:
        found = modules | {alias for alias, values in bound.items()
                           if any(_the_module(value, modules, tables, importers, own) for value in values)}
        if found == modules:
            break
        modules = found
    found = []  # type: list[_Owners]

    def owned() -> '_Owners':  # the module's owners, read only where a call needs them
        if not found:
            found.append(_owners(tree, bound, modules, tables, importers, own))
        return found[0]

    answering = _answering(tree, patchers)  # import_module may answer any name with the module (#4242)
    unanswered = _written(tree, tables, own) | (frozenset({'*'}) if others else frozenset())
    written = unanswered | (frozenset({'*'}) if answering else frozenset())

    def answered(target: 'Optional[ast.expr]') -> 'bool':  # an import_module call, where it may answer so (#4242)
        return bool(answering) and isinstance(target, ast.Call) and bool(
            _tiers.referenced(target.func, frozenset({'import_module'}), importers))

    def imported(target: 'Optional[ast.expr]') -> 'bool':  # a module an import binds, as that entry may be (#4239)
        head, _, rest = _dotted(target).partition('.')
        return others and head in imports and all(
            not rest if found is None else not found[1] for found in (
                _repository(tuple(f'{path}.{rest}'.strip('.').split('.'))) for path in imports[head]))

    held = {}  # type: dict[str, bool]
    reaching = _reacher(imports, bound, _repository_path)

    def holding(node: 'ast.AST') -> 'bool':  # the module anywhere in node, or in what a name in it is bound to
        for sub in ast.walk(node):
            if _the_module(sub, modules, tables, importers, own):
                return True
            if isinstance(sub, ast.Name):
                if sub.id not in held:
                    held[sub.id] = False
                    held[sub.id] = any(value is not None and holding(value) for value in bound.get(sub.id, ()))
                if held[sub.id]:
                    return True
        return False

    def handed(call: 'ast.Call') -> 'bool':  # the module given to what a module of this repository binds (#4239)
        return reaching(call.func) and any(holding(value) for value in (
            *call.args, *(keyword.value for keyword in call.keywords)))

    patched = {'*'} if resolving or _getattr_loose(tree) or original is not tree and _getter_unread(
        tree, original) or _patcher_held(tree, patchers) or any(
        isinstance(node, ast.Call) and handed(node) or
        isinstance(node, ast.Attribute) and _private(node.attr) and _mocked(node.value, _imported(tree))
        or isinstance(node, ast.ImportFrom) and node.module in _MOCKS
        and any(_private(alias.name) for alias in node.names)
        or isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr'
        and len(node.args) > 1 and _got_patcher(node, own, tree, tables)
        for node in walked) else set()  # type: set[str]
    for node in walked:
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        target = node.args[0] if node.args else next(
            (keyword.value for keyword in node.keywords if keyword.arg == 'target'), None)
        method = func.attr if isinstance(func, ast.Attribute) and _tiers.referenced(func.value, patch, patchers) else ''
        if method == 'object':
            if imported(target) or answered(target) or _the_module(
                    target, modules, tables, importers, own) or not _foreign(target, {}, '', owned(), own):
                attribute = node.args[1] if len(node.args) > 1 else next(
                    (keyword.value for keyword in node.keywords if keyword.arg == 'attribute'), None)
                given = attribute.value if isinstance(attribute, ast.Constant) else None
                patched.add(given if isinstance(given, str) else '*')
        elif method == 'dict':
            in_dict = node.args[0] if node.args else next(
                (keyword.value for keyword in node.keywords if keyword.arg == 'in_dict'), None)
            string = _spelt(in_dict, own) if isinstance(in_dict, _STRINGS) else None
            if string is not None and string.endswith('.__dict__'):
                string = string[:-len('.__dict__')]
            if _dict_reaches(in_dict, own, owned(), bound) or string is not None and (
                    _names_module(string.replace(':', '.'), own) or not _string_foreign(string, own, owned())):
                patched.update(_dict_keys(node))
        elif method == 'multiple':
            string = _spelt(target, own) if isinstance(target, _STRINGS) else None
            if imported(target) or answered(target) or _the_module(target, modules, tables, importers, own) or (
                    _maybe_module(target, own) or string is not None and (
                        _affected(string, written) or not _string_foreign(string, own, owned()))
                    if isinstance(target, _STRINGS) else not _foreign(target, {}, '', owned(), own)):
                patched.update(keyword.arg or '*' for keyword in node.keywords if keyword.arg not in _PATCH_OPTIONS)
        elif _tiers.referenced(func, patch, patchers) and target is not None:
            for owner, attribute_name in _targets(target, own, bound, owned):
                if (owner is None or _names_module(owner.replace(':', '.'), own)
                        or _affected(owner, unanswered if id(node) in answering else written)
                        or not _string_foreign(owner, own, owned())):
                    patched.add(attribute_name or '*')
    return frozenset(patched)


def _repository_module(node: 'Optional[ast.AST]', imports: 'Mapping[str, frozenset[str]]', names: 'frozenset[str]',
                       importers: 'Mapping[str, frozenset[str]]') -> 'bool':
    """Whether ``node`` may be a module of this repository: a name of ``names``, a chain off an import naming one
    (:func:`_module_names`), a ``:=`` of one, or ``importlib.import_module`` or ``__import__`` given its name or a
    name not spelt (#4239)."""
    if isinstance(node, ast.NamedExpr):
        return _repository_module(node.value, imports, names, importers)
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.Attribute):
        head, _, rest = _dotted(node).partition('.')
        return head in imports and _module_names({head: frozenset(
            f'{path}.{rest}'.strip('.') for path in imports[head])}) == {head}
    if isinstance(node, ast.Call) and _tiers.referenced(node.func, _IMPORTERS, importers):
        given = node.args[0] if node.args else None
        return not (isinstance(given, ast.Constant) and isinstance(given.value, str)) or bool(
            _module_names({'': frozenset({given.value})}))
    return False


def _repository_modules(tree: 'ast.Module', bound: 'Mapping[str, Iterable[Optional[ast.expr]]]',
                        importers: 'Mapping[str, frozenset[str]]'
                        ) -> 'tuple[dict[str, frozenset[str]], frozenset[str]]':
    """The imports of ``tree`` and the names that may hold a module of this repository, as the module's own aliases
    are followed: one an import binds (:func:`_module_names`), one bound to what :func:`_repository_module` reads,
    and a parameter of a ``def`` called here with one, through a chain of such names too (#4239)."""
    imports = _imported(tree)
    names = _module_names(imports)
    defs = {node.name: [arg.arg for arg in (*node.args.posonlyargs, *node.args.args)] for node in _walked(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    calls = [(defs[node.func.id], node) for node in _walked(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id in defs]
    while True:
        found = set(names)
        found.update(name for name, values in bound.items() if any(
            value is not None and _repository_module(value, imports, names, importers) for value in values))
        for params, call in calls:
            found.update(params[index] for index, arg in enumerate(call.args)
                         if index < len(params) and _repository_module(arg, imports, names, importers))
            found.update(keyword.arg for keyword in call.keywords if keyword.arg
                         and _repository_module(keyword.value, imports, names, importers))
        if found == names:
            return imports, names
        names = frozenset(found)


def _module_names(imports: 'Mapping[str, frozenset[str]]') -> 'frozenset[str]':
    """The names of ``imports``, as :func:`_imported` reads them, each import of which binds a module of this
    repository rather than an attribute of one (#4239)."""
    return frozenset(name for name, paths in imports.items() if all(map(_repository_module_path, paths)))


@functools.lru_cache(maxsize=None)
def _patched_once(tree: 'ast.Module', own: 'str') -> 'frozenset[str]':
    """:func:`_patched`, read once per tree for :func:`_settled` and :class:`_Trust`."""
    return _patched(tree, own)


@functools.lru_cache(maxsize=None)
def _repository_path(path: 'str') -> 'bool':
    """Whether the dotted ``path`` leads into this repository (:func:`_repository`)."""
    return _repository(tuple(path.split('.'))) is not None


@functools.lru_cache(maxsize=None)
def _repository_module_path(path: 'str') -> 'bool':
    """Whether the dotted ``path`` names a module of this repository, not an attribute of one (:func:`_repository`)."""
    found = _repository(tuple(path.split('.')))
    return found is not None and found[0] is not None and not found[1]


def _reacher(imports: 'Mapping[str, frozenset[str]]', bound: 'Mapping[str, Iterable[Optional[ast.expr]]]',
             accept: 'Callable[[str], bool]') -> 'Callable[[ast.AST], bool]':
    """What reads whether a node may hold what a module of this repository binds, one whose dotted path
    ``accept`` takes: an attribute chain off an import, any name in it an import binds to one, or one bound to what
    does, held in a container, a default, a call or through ``getattr`` too (#4239)."""
    reached = {}  # type: dict[str, bool]

    def reaching(node: 'ast.AST') -> 'bool':
        for sub in ast.walk(node):  # an attribute chain off an import, as tests.o.reg, reads its dotted path
            head, _, rest = _dotted(sub).partition('.') if isinstance(sub, ast.Attribute) else ('', '', '')
            if rest and head in imports and any(accept(f'{path}.{rest}') for path in imports[head]):
                return True
        for name in {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}:
            if name not in reached:
                reached[name] = False  # a cycle reaches nothing more
                reached[name] = name in imports and any(accept(path) for path in imports[name]) or any(
                    value is not None and reaching(value) for value in bound.get(name, ()))
            if reached[name]:
                return True
        return False
    return reaching


@functools.lru_cache(maxsize=None)
def _writing_path(path: 'str') -> 'bool':
    """Whether an import of the dotted ``path`` runs a module of this repository that may set an entry of
    ``sys.modules`` (:func:`_files_write`) (#4239)."""
    parts = tuple(path.split('.'))
    files = frozenset(found[0] for found in map(_repository, (parts[:index] for index in range(1, len(parts) + 1)))
                      if found is not None and found[0] is not None)
    return bool(files) and _files_write(files)


@functools.lru_cache(maxsize=None)
def _others_write(tree: 'ast.Module', own: 'Optional[str]') -> 'bool':
    """Whether a module of this repository that ``tree``, the test module ``own`` the last part of its name, runs may
    set an entry of ``sys.modules`` to it, which may then be under any name, so that any object a patch is given may
    be it (#4239). It runs one an absolute import names, or one along its name, and one ``importlib.import_module``,
    ``__import__`` (its ``fromlist`` too) or ``runpy.run_module`` is given by a string. One of those, or one it
    imports in turn, that :func:`may set an entry <_own_writes>` sets the module's at import where its text spells
    ``own`` (:func:`_spellings`, :func:`_reaches`), and in a function where a call here of what it binds is given what
    may be the module or its name; any other entry it sets is not the module's."""
    if own is None:
        return False
    runs = {}  # type: dict[str, pathlib.Path]
    for node in _walked(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif (isinstance(node, ast.Call) and _dotted(node.func).rpartition('.')[2] in (*_IMPORTERS, 'run_module')
              and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            listed = next((keyword.value for keyword in node.keywords if keyword.arg == 'fromlist'), None)
            names = [node.args[0].value, *(f'{node.args[0].value}.{item.value}' for item in getattr(
                listed, 'elts', ()) if isinstance(item, ast.Constant) and isinstance(item.value, str))]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module, *(f'{node.module}.{alias.name}' for alias in node.names if alias.name != '*')]
        else:
            continue
        for name in names:
            parts = tuple(name.split('.'))
            for index in range(1, len(parts) + 1):
                found = _repository(parts[:index])
                if found is not None and found[0] is not None:
                    runs['.'.join(parts[:index])] = found[0]
    if not _files_write(frozenset(runs.values())):
        return False  # most modules run no module of this repository that may set an entry
    spelt = _spellings(_tiers.ROOT)
    for file in sorted(spelt.get(own, frozenset()) | spelt.get('*', frozenset())):
        if ((_own_writes(file) or not _imported_files(file).complete and _package_files(file) is None)
                and any(_reaches(path, file) for path in runs.values())):
            return True  # it sets one at import, perhaps the module's
    imports = _imported(tree)
    bound = _bindings_of(tree)
    reaching = _reacher(imports, bound, _writing_path)  # as the module given to a repository binding is read
    calls = [node for node in _walked(tree) if isinstance(node, ast.Call) and (node.args or node.keywords)
             and reaching(node.func)]
    if not calls:
        return False  # most modules call nothing of a module that may set an entry
    tables, importers = _tables(tree, bound), _call_aliases(tree, _IMPORTERS)
    selves = frozenset(name for name, values in bound.items()
                       if any(_the_module(value, frozenset(), tables, importers, own) for value in values))
    named = set()  # type: set[str]

    def given(node: 'ast.AST') -> 'bool':  # what may be the module or its name, anywhere in node
        return any(_the_module(sub, selves, tables, importers, own)
                   or isinstance(sub, ast.Name) and (sub.id == '__name__' or sub.id in named)
                   or isinstance(sub, ast.Constant) and isinstance(sub.value, str) and _names_module(sub.value, own)
                   or isinstance(sub, (ast.BinOp, ast.JoinedStr)) and _names_module(_spelt(sub, own) or '', own)
                   for sub in ast.walk(node))

    while True:  # a name bound to what may be the module's name, through a chain of such names too
        more = {name for name, values in bound.items() if name not in named
                and any(value is not None and given(value) for value in values)}
        if not more:
            break
        named |= more
    return any(given(value) for node in calls for value in (*node.args, *(keyword.value for keyword in node.keywords)))


@functools.lru_cache(maxsize=None)
def _spellings(root: 'pathlib.Path') -> 'dict[str, frozenset[pathlib.Path]]':
    """Each word the text of a module under ``root`` that an import may run spells, and the modules that spell it,
    as Python reads an identifier, ``*`` for one that cannot be read (#4239), and ``?`` for one that may spell a
    module's name in pieces (:data:`_PIECED`, #4325). An import runs no module under a directory whose name starts
    with a dot, which no dotted name spells."""
    index = {}  # type: dict[str, set[pathlib.Path]]
    for entry in sorted(root.iterdir()):
        if entry.name.startswith('.'):
            continue
        for file in sorted(entry.rglob('*.py')) if entry.is_dir() else [entry] if entry.suffix == '.py' else []:
            if any(part.startswith('.') for part in file.relative_to(entry).parts[:-1]):
                continue  # under a dot directory deeper down (#4319)
            try:
                text = file.read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError):
                words = {'*'}
            else:
                words = set(re.findall(r'\w+', text if text.isascii() else unicodedata.normalize('NFKC', text)))
                if (_PIECED.search(text) or 'modules' in text and _ALIASED.search(text)
                        or any(alias in text for alias in _ALIASING) or any(
                            name in text for name in ('import_module', '__import__', 'patch')) and _BOUND.search(text)):
                    words.add('?')
            for word in words:
                index.setdefault(word, set()).add(file)
    return {word: frozenset(files) for word, files in index.items()}


@functools.lru_cache(maxsize=None)
def _reaches(path: 'pathlib.Path', target: 'pathlib.Path') -> 'bool':
    """Whether the module at ``path`` is ``target``, or runs it as :func:`_repository_writes` follows its imports
    (#4239)."""
    todo, seen = [path], {path}
    while todo:
        current = todo.pop()
        if current == target:
            return True
        found, complete = _imported_files(current)
        found |= frozenset() if complete else _package_files(current) or frozenset()
        todo.extend(found - seen)
        seen |= found
    return False


#: The methods of ``patch`` that patch, beside ``patch`` itself.
_PATCH_METHODS = frozenset({'object', 'dict', 'multiple'})


def _patcher_held(tree: 'ast.Module', patchers: 'Mapping[str, frozenset[str]]') -> 'bool':
    """Whether ``tree`` reaches a patcher, :mod:`unittest.mock`'s ``patch`` or one of :data:`_PATCH_METHODS`, any
    way but as what a call calls, the owner of an attribute of ``patch``, or the value an assignment outside a
    ``class`` body binds names to, a name counting only where each binding of it, a from-import too, binds a patcher,
    as in a tuple, a ``class`` attribute, a ``def``'s return value or an argument, so
    that what it patches is not read (#4239)."""
    patch = frozenset({'patch'})
    parents = _parents(tree)
    bound = _bindings_of(tree)
    for node in _walked(tree):
        if not (isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)) or isinstance(
                node, ast.Name) and not (bound.get(node.id) and all(  # a from-import binds an attribute too
                    isinstance(value, ast.Attribute) and _tiers.referenced(value, patch, patchers)
                    for value in bound[node.id])):
            continue
        whole = bool(_tiers.referenced(node, patch, patchers))
        if not whole and not (isinstance(node, ast.Attribute) and node.attr in _PATCH_METHODS
                              and _tiers.referenced(node.value, patch, patchers)):
            continue
        parent = parents.get(id(node))
        if isinstance(parent, ast.Call) and parent.func is node or whole and isinstance(parent, ast.Attribute):
            continue
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and parent.value is node and all(
                isinstance(target, ast.Name)
                for target in (parent.targets if isinstance(parent, ast.Assign) else [parent.target])):
            scope = parents.get(id(parent))
            while scope is not None and not isinstance(scope, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                scope = parents.get(id(scope))
            if not isinstance(scope, ast.ClassDef):
                continue
        return True
    return False


def _string_foreign(text: 'str', own: 'str', owners: '_Owners') -> 'bool':
    """Whether the owner ``text`` of a string ``patch``, ``patch.multiple`` or ``patch.dict`` target is another
    module's, read the way :func:`pkgutil.resolve_name` finds it, a ``:`` parting two parts as a ``.`` does: as
    the chain of its other parts off an import of its first, through the check a ``patch.object`` owner off an
    import gets (:func:`_foreign`), as JarryShaw/DictDumper@48f1121 does. So a part a store may set to the module,
    or one naming the module, makes it the module's. The import is the module's own where it binds the first part
    by importing that module alone, so stores through it count; otherwise one this scan supplies, since
    :func:`pkgutil.resolve_name` reads no local name, unless a store goes through another import of that module,
    which may make it the module's. A target of no owner, which :mod:`unittest.mock` refuses, and one with a part
    that is no word of :func:`pkgutil.resolve_name`'s pattern, ``\\w`` characters not led by a digit, which it
    refuses, name none; a letter and a superscript digit make such a word, though no identifier (#4239)."""
    parts = text.replace(':', '.').split('.')
    if not all(re.fullmatch(r'(?!\d)\w+', part) for part in parts):
        return True
    first = name = parts[0]
    if set(owners.paths.get(first, ())) != {first}:
        if any(path.partition('.')[0] == first for stored in owners.stored for path in owners.paths.get(stored, ())):
            return False
        name = f'{first}\0'  # no name the module binds
        owners = owners._replace(paths={**owners.paths, name: (first,)})
    node = ast.Name(id=name, ctx=ast.Load())  # type: ast.expr
    for part in parts[1:]:
        node = ast.Attribute(value=node, attr=part, ctx=ast.Load())
    return _foreign(node, {}, '', owners, own)


def _settled(tree: 'ast.Module', bindings: 'dict[str, list[_Binding]]', source: 'str' = '',
             own: 'Optional[str]' = None) -> 'frozenset[str]':
    """The names ``bindings`` binds once at module level and nothing rebinds: no ``global`` elsewhere, no attribute
    of anything, no :func:`patch <_patched>` of the module, ``own`` the last part of its name, nor anything another
    module may set on it (:func:`_others_set`, #4319), and no namespace :func:`_namespace_written` finds reached or ``from ... import *``."""
    rebound = {node.attr for node in _walked(tree)
               if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)}
    patched = frozenset() if own is None else _patched_once(tree, own) | _others_set(tree, own)
    if '*' in bindings or '*' in patched or _namespace_written(tree, source, own):
        rebound.update(bindings)
    rebound.update(patched)
    return frozenset(name for name, bound in bindings.items() if len(bound) == 1 and name not in rebound)


class _Around(collections.abc.Mapping):
    """Each ``def`` and ``class`` of a module, by ``id``, and the names bound in the scopes around it short of the
    module: a ``class`` body's, as its methods' decorators read them, and a function's, its parameters too. Each
    scope's names are read the first time a gate inside it asks."""

    def __init__(self, tree: 'ast.Module') -> None:
        self._enclosing = {}  # type: dict[int, tuple[ast.AST, ...]]
        self._own = {}  # type: dict[int, frozenset[str]]
        todo = [(statement, ()) for statement in tree.body]  # type: list[tuple[ast.AST, tuple[ast.AST, ...]]]
        while todo:
            node, enclosing = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                self._enclosing[id(node)] = enclosing
                body = node.body if isinstance(node.body, list) else [node.body]
                todo.extend((child, (*enclosing, node)) for child in body)
            else:
                todo.extend((child, enclosing) for child in ast.iter_child_nodes(node))

    def _names(self, scope: 'ast.AST') -> 'frozenset[str]':
        if id(scope) not in self._own:
            body = scope.body if isinstance(scope.body, list) else [scope.body]  # type: ignore[attr-defined]
            own = set(_bindings(body))
            if not isinstance(scope, ast.ClassDef):
                own.update(_parameter_names(scope.args))  # type: ignore[attr-defined]
            self._own[id(scope)] = frozenset(own)
        return self._own[id(scope)]

    def __getitem__(self, key: 'int') -> 'frozenset[str]':
        return frozenset().union(*(self._names(scope) for scope in self._enclosing[key]))

    def __iter__(self) -> 'Iterator[int]':
        return iter(self._enclosing)

    def __len__(self) -> 'int':
        return len(self._enclosing)


#: The sources :func:`_scan` is reading, so that a cycle of imports reads nothing rather than recursing.
_SCANNING = set()  # type: set[str]


def _origins(tree: 'ast.Module') -> 'tuple[tuple[str, str], ...]':
    """Each module of the suite that ``tree`` imports names from at the top of the module, and its source, what an
    imported name holds being read there. A module of :mod:`pcapkit` is not followed: it binds no dependency a gate
    probes."""
    found = []  # type: list[tuple[str, str]]
    for node in tree.body:
        if not (isinstance(node, ast.ImportFrom) and node.module is not None and not node.level
                and node.module.split('.')[0] == 'tests'):
            continue
        stem = node.module.replace('.', '/')
        path = next((_tiers.ROOT / candidate for candidate in (f'{stem}.py', f'{stem}/__init__.py')
                     if (_tiers.ROOT / candidate).is_file()), None)
        parsed = None if path is None else _parse(path)
        if parsed is not None:
            found.append((node.module, parsed[0]))
    return tuple(found)


def _imported_strings(tree: 'ast.Module', settled: 'frozenset[str]',
                      origins: 'tuple[tuple[str, str], ...]') -> 'dict[str, tuple[str, ...]]':
    """What each name ``tree`` imports by name at the top of the module, from one of its :func:`_origins`, holds
    there, where the import is the name's one binding and nothing rebinds it in either module, as
    ``from tests.x import VENDOR_DEPS`` binds what ``VENDOR_DEPS = ('requests', 'bs4')`` binds in ``tests.x``."""
    found = {}  # type: dict[str, tuple[str, ...]]
    sources = dict(origins)
    for node in tree.body:
        if not (isinstance(node, ast.ImportFrom) and node.module in sources and not node.level):
            continue
        if sources[node.module] in _SCANNING:
            continue
        origin = _scanned(sources[node.module], node.module.rpartition('.')[2])
        for alias in node.names:
            name = alias.asname or alias.name
            if name in settled and alias.name in origin.settled and origin.names.get(alias.name):
                found[name] = origin.names[alias.name]
    return found


def _scan(tree: 'ast.Module', source: 'str', own: 'str',
          origins: 'tuple[tuple[str, str], ...]' = ()) -> '_Module':
    """What the gates of ``tree``, the module ``own`` is the last part of the name of, are read through.

    A module-level name holds what :func:`_scope_strings` reads of its one binding, where it is :attr:`settled
    <_Module.settled>`, and a name it imports, what :func:`_imported_strings` reads of it in ``origins``. A helper
    is a ``def`` without decorators, or a ``lambda`` a plain assignment binds, at the top of the module, where that
    is the name's one binding there and it is settled; any other ``def``, ``class`` or ``lambda`` a module-level
    name is bound to maps to :data:`None`.

    """
    bindings = _bindings(tree.body)
    settled = _settled(tree, bindings, source, own)
    _SCANNING.add(source)
    try:
        imported = _imported_strings(tree, settled, origins)
    finally:
        _SCANNING.discard(source)
    names = _scope_strings({name: bound for name, bound in bindings.items() if name not in imported}, imported,
                           unsettled=set(bindings) - settled - set(imported))

    top = {id(statement) for statement in tree.body if isinstance(statement, ast.FunctionDef)}
    top.update(id(target) for statement in tree.body if isinstance(statement, (ast.Assign, ast.AnnAssign))
               for target in (statement.targets if isinstance(statement, ast.Assign) else [statement.target]))
    helpers = {}  # type: dict[str, Optional[_Helper]]
    for name, bound in bindings.items():
        defined = [binding for binding in bound
                   if isinstance(binding.node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                   or isinstance(binding.value, ast.Lambda) and not binding.iterates]
        if not defined:
            continue
        node = defined[0].value if isinstance(defined[0].value, ast.Lambda) else defined[0].node
        followed = (name in settled and id(defined[0].node) in top
                    and (isinstance(node, ast.Lambda) or isinstance(node, ast.FunctionDef) and not node.decorator_list))
        helpers[name] = _Helper(node, _defaults(node.args, names)) if followed else None  # type: ignore[arg-type]
    return _Module(names, helpers, _Probes(tree, source), settled, _Around(tree), _Trust(tree, source, own))


def _defaults(spec: 'ast.arguments', names: 'dict[str, tuple[str, ...]]') -> 'dict[str, tuple[str, ...]]':
    """Each defaulted parameter of ``spec``, and what its default holds, read through ``names``."""
    positional = [*spec.posonlyargs, *spec.args]
    pairs = [*zip(positional[len(positional) - len(spec.defaults):], spec.defaults),
             *((parameter, default) for parameter, default in zip(spec.kwonlyargs, spec.kw_defaults)
               if default is not None)]
    return {parameter.arg: _value(default, names) for parameter, default in pairs}


def _shadowed(helpers: 'dict[str, Optional[_Helper]]', names: 'Iterable[str]') -> 'dict[str, Optional[_Helper]]':
    """``helpers``, each a scope binds a name of its own over mapped to :data:`None`, since a call of that name
    calls what the scope binds, which this scan does not follow."""
    names = frozenset(names)
    return {name: None if name in names else helper for name, helper in helpers.items()}


def _bound(target: 'ast.expr', iterable: 'ast.expr',
           names: 'dict[str, tuple[str, ...]]') -> 'dict[str, tuple[str, ...]]':
    """``names`` with a comprehension's variables bound: a plain name to each string of what it runs over, the
    names of a target it unpacks into to nothing."""
    scope = {**names, **{name.id: () for name in ast.walk(target) if isinstance(name, ast.Name)}}
    if isinstance(target, ast.Name):
        scope[target.id] = _string_sequence(iterable, names)
    return scope


def _strings(node: 'ast.expr', names: 'dict[str, tuple[str, ...]]') -> 'tuple[str, ...]':
    """The string ``node`` is, or any one of several: a constant, what a name holding no tuple holds, or any string
    of the tuple a name holds, for an element or a slice of it. Nothing for anything else: a part of a string, or a
    tuple where a string is asked for."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
        held = names.get(node.value.id, ())
        return tuple(held) if isinstance(held, _Sequence) else ()
    if isinstance(node, ast.Name):
        held = names.get(node.id, ())
        return () if isinstance(held, _Sequence) else held
    return ()


def _value(node: 'ast.expr', names: 'dict[str, tuple[str, ...]]') -> 'tuple[str, ...]':
    """What binding a name to ``node`` makes it hold: a tuple of strings as a :class:`_Sequence`, what a name
    holds, else the :func:`strings <_strings>` of it. A list holds nothing, since it may change after."""
    if isinstance(node, ast.Tuple):
        return _Sequence(_elements(node, names))
    if isinstance(node, ast.Name):
        return names.get(node.id, ())
    return _strings(node, names)


def _elements(node: 'ast.Tuple | ast.List', names: 'dict[str, tuple[str, ...]]') -> 'tuple[str, ...]':
    """The strings of a tuple or list literal, an element it cannot read as :data:`_UNREAD`."""
    return tuple(name for element in node.elts for name in _strings(element, names) or (_UNREAD,))


def _string_sequence(node: 'ast.expr', names: 'dict[str, tuple[str, ...]]') -> 'tuple[str, ...]':
    """The strings a loop over ``node`` runs a name through: the :func:`elements <_elements>` of a tuple or list
    literal, or of the tuple a name holds; nothing for anything else, a string among them."""
    if isinstance(node, (ast.Tuple, ast.List)):
        return _elements(node, names)
    held = names.get(node.id, ()) if isinstance(node, ast.Name) else ()
    return tuple(held) if isinstance(held, _Sequence) else ()


def _string_args(node: 'ast.Call', names: 'dict[str, tuple[str, ...]]') -> 'Iterator[str]':
    """String arguments of ``node`` passed by position, a name resolved through ``names``."""
    for arg in node.args:
        yield from _strings(arg, names)


def _probed_names(node: 'ast.Call', names: 'dict[str, tuple[str, ...]]') -> 'tuple[str, ...]':
    """The modules a probe asks for, passed first or as ``name=``, never its ``package``; :data:`_UNREAD` where
    that cannot be read, as through a ``*``."""
    module = node.args[0] if node.args else next(
        (keyword.value for keyword in node.keywords if keyword.arg == 'name'), None)
    return (() if module is None else _strings(module, names)) or (_UNREAD,)


def _parameters(helper: '_Helper', call: 'ast.Call',
                names: 'dict[str, tuple[str, ...]]') -> 'dict[str, tuple[str, ...]]':
    """What each parameter of ``helper`` holds where ``call`` calls it: the :func:`value <_value>` of the argument
    passed to it by position or by keyword, read in the caller's ``names``, else its :attr:`~_Helper.defaults`
    entry. A ``*args`` holds the arguments left over, as a :class:`_Sequence`, one it cannot read as
    :data:`_UNREAD`. A parameter a ``*`` or ``**`` argument may fill, a ``*args`` then too, and a ``**kwargs``,
    holds nothing, so a probe of it yields :data:`_UNREAD`."""
    spec = helper.node.args
    positional = [*spec.posonlyargs, *spec.args]
    unpacked = (any(isinstance(arg, ast.Starred) for arg in call.args)
                or any(keyword.arg is None for keyword in call.keywords))

    passed = {}  # type: dict[str, ast.expr]
    for parameter, arg in zip(positional, call.args):
        if isinstance(arg, ast.Starred):
            break
        passed[parameter.arg] = arg
    keywords = {keyword.arg: keyword.value for keyword in call.keywords}
    for parameter in [*spec.args, *spec.kwonlyargs]:
        if parameter.arg in keywords:
            passed.setdefault(parameter.arg, keywords[parameter.arg])

    held = {}  # type: dict[str, tuple[str, ...]]
    for parameter in [*positional, *spec.kwonlyargs]:
        if parameter.arg in passed:
            held[parameter.arg] = _value(passed[parameter.arg], names)
        else:
            held[parameter.arg] = () if unpacked else helper.defaults.get(parameter.arg, ())
    if spec.vararg is not None:
        held[spec.vararg.arg] = () if unpacked else _Sequence(
            name for arg in call.args[len(positional):] for name in _strings(arg, names) or (_UNREAD,))
    if spec.kwarg is not None:
        held[spec.kwarg.arg] = ()
    return held


def _compared_with_none(node: 'ast.AST') -> 'Optional[tuple[ast.expr, bool]]':
    """The operand ``node`` compares with :data:`None`, and whether the comparison negates it.

    ``x is None`` and ``x == None`` negate ``x``, as ``not x`` does; ``x is not None``
    and ``x != None`` do not. A test for membership of a tuple, list or set of one
    element, or of a dict of one key, is ``==`` or ``is`` with it, so ``x in (None,)``
    and ``None in [x]`` negate ``x``, and the ``not in`` forms do not. The :data:`None`
    may stand on either side. Any other comparison, a container holding anything
    beside, or a chain of them, gives :data:`None`.

    """
    if not (isinstance(node, ast.Compare) and len(node.ops) == 1):
        return None
    left, right, op = node.left, node.comparators[0], node.ops[0]
    if isinstance(op, (ast.In, ast.NotIn)):
        elements = (right.elts if isinstance(right, (ast.Tuple, ast.List, ast.Set))
                    else right.keys if isinstance(right, ast.Dict) else [])  # type: list[Optional[ast.expr]]
        # A ``*x`` element, or the ``**x`` entry a dict holds as a key of None, may stand for any number.
        if len(elements) != 1 or elements[0] is None or isinstance(elements[0], ast.Starred):
            return None
        right, negates = elements[0], isinstance(op, ast.In)
    elif isinstance(op, (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)):
        negates = isinstance(op, (ast.Is, ast.Eq))
    else:
        return None
    if isinstance(right, ast.Constant) and right.value is None:
        return left, negates
    if isinstance(left, ast.Constant) and left.value is None:
        return right, negates
    return None


def _falsy(value: 'Optional[ast.expr]') -> 'bool':
    """Whether ``return value`` certainly returns something falsy: a bare ``return``, a falsy constant, or an
    empty tuple, list or dict."""
    if value is None:
        return True
    if isinstance(value, ast.Constant):
        return not value.value
    if isinstance(value, (ast.Tuple, ast.List)):
        return not value.elts
    return isinstance(value, ast.Dict) and not value.keys


def _escapes(node: 'ast.AST', looped: 'bool' = False) -> 'bool':
    """Whether ``node`` may leave the code around it other than by a falsy return or by running on: by a truthy
    or computed return, a ``raise``, or a ``break`` or ``continue`` of a loop outside ``node``, ``looped`` once
    inside one. A nested ``def`` is not entered, since its ``return`` is not the helper's; a ``lambda`` holds none."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    if isinstance(node, ast.Return):
        return not _falsy(node.value)
    if isinstance(node, ast.Raise):
        return True
    if isinstance(node, (ast.Break, ast.Continue)):
        return not looped
    if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
        # An ``else`` runs after the loop, so its ``break`` is the enclosing loop's.
        return (any(_escapes(child, True) for child in node.body)
                or any(_escapes(child, looped) for child in node.orelse))
    return any(_escapes(child, looped) for child in ast.iter_child_nodes(node))


def _ends_falsy(body: 'list[ast.stmt]') -> 'bool':
    """Whether every way through ``body`` ends in a falsy return: its last statement is one, or an ``if``
    whose branches both end so, and nothing before it :func:`escapes <_escapes>`."""
    if not body or any(_escapes(statement) for statement in body[:-1]):
        return False
    last = body[-1]
    if isinstance(last, ast.If):
        return _ends_falsy(last.body) and _ends_falsy(last.orelse)
    return isinstance(last, ast.Return) and _falsy(last.value)


def _early_out(node: 'ast.If') -> 'bool':
    """Whether ``node`` is an early-out guard, ``if T:`` over a body that :func:`ends in a falsy return
    <_ends_falsy>` every way through it, as ``return False`` does: past it a helper runs only where ``T``
    does not hold, and the helper is falsy wherever ``T`` holds."""
    return _ends_falsy(node.body)


def _assigned(node: 'ast.AST') -> 'frozenset[str]':
    """The names a plain, annotated or augmented assignment, or a ``:=``, binds a value in ``node``'s own scope."""
    found = set()  # type: set[str]
    for inner in _scope_nodes([node]):
        if isinstance(inner, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = inner.targets if isinstance(inner, ast.Assign) else [inner.target]
            found.update(name.id for target in targets for name in ast.walk(target) if isinstance(name, ast.Name))
    return frozenset(found)


def _loaded(body: 'list[ast.stmt] | list[ast.expr]') -> 'frozenset[str]':
    """The names ``body`` reads anywhere, in a scope nested in it too."""
    return frozenset(node.id for statement in body for node in ast.walk(statement)
                     if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load))


def _exits(body: 'list[ast.stmt]') -> 'bool':
    """Whether every way through ``body`` leaves it by a ``return``, a ``raise``, a ``break`` or a ``continue``: its
    last statement does, or is an ``if`` whose branches both do."""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, ast.If):
        return _exits(last.body) and _exits(last.orelse)
    return isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue))


def _probe_value(node: 'ast.expr', module: '_Module') -> 'bool':
    """Whether ``node`` is built of probes alone, by ``not``, ``and``, ``or`` and comparisons with :data:`None`, so
    that whatever would make it false is a probe this scan reads, as ``find_spec('b') is not None`` is."""
    compared = _compared_with_none(node)
    if compared is not None:
        return _probe_value(compared[0], module)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _probe_value(node.operand, module)
    if isinstance(node, ast.BoolOp):
        return all(_probe_value(value, module) for value in node.values)
    return _module_probes(node, module.probes)


def _leaves(node: 'ast.AST', module: '_Module') -> 'list[ast.Call]':
    """The probes the :func:`probe value <_probe_value>` ``node`` is built of."""
    compared = _compared_with_none(node)
    if compared is not None:
        return _leaves(compared[0], module)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _leaves(node.operand, module)
    if isinstance(node, ast.BoolOp):
        return [probe for value in node.values for probe in _leaves(value, module)]
    return [node] if isinstance(node, ast.Call) and _module_probes(node, module.probes) else []


def _asked(probe: 'ast.Call') -> 'str':
    """The module ``probe`` asks for, where a string passed first names it, else ``*``."""
    given = probe.args[0] if probe.args else None
    return given.value if isinstance(given, ast.Constant) and isinstance(given.value, str) else '*'


def _guards(nodes: 'Iterable[ast.AST]', module: '_Module') -> 'frozenset[str]':
    """The modules the probes in ``nodes`` ask for, by :func:`_asked`, other than one a ``return`` gives as its
    :func:`probe value <_probe_value>`: what the way to a ``return`` may already have settled."""
    every = [inner for node in nodes for inner in ast.walk(node)]
    returned = {id(probe) for node in every if isinstance(node, ast.Return) and node.value is not None
                and _probe_value(node.value, module) for probe in _leaves(node.value, module)}
    return frozenset(_asked(node) for node in every
                     if isinstance(node, ast.Call) and _module_probes(node, module.probes) and id(node) not in returned)


def _may_hold(body: 'list[ast.stmt]', module: '_Module', guards: 'frozenset[str]' = frozenset()) -> 'bool':
    """Whether the helper may be true by a way through ``body``, the arm a test picks with the statements it runs on
    into, so far as this scan reads it: a ``return`` there of a true constant, or of a :func:`probe value
    <_probe_value>` asking for none of ``guards``, where no other probe in ``body`` may have settled it first. An
    arm leaving by ``break`` or ``continue``, to code this scan does not follow, running off the helper's end, which
    returns :data:`None`, or returning anything else, as ``bool(0)`` or ``not True``, may never be true, so the test
    before it may hold one way only, which this scan does not tell."""
    nodes = list(_walk_scope(body))
    if any(isinstance(node, (ast.Break, ast.Continue)) for node in nodes):
        return False
    returns = [node for node in nodes if isinstance(node, ast.Return) and node.value is not None]
    if any(not _falsy(node.value) and isinstance(node.value, (ast.Constant, ast.Tuple, ast.List, ast.Dict))
           for node in returns):
        return True
    returned = {id(probe) for node in returns if _probe_value(node.value, module)
                for probe in _leaves(node.value, module)}
    if '*' in guards or any(isinstance(node, ast.Call) and _module_probes(node, module.probes)
                            and id(node) not in returned for node in nodes):
        return False
    return any(_probe_value(node.value, module) and not _never_true(node.value, module)
               and not {_asked(probe) for probe in _leaves(node.value, module)} & (guards | {'*'}) for node in returns)


def _never_true(node: 'ast.expr', module: '_Module') -> 'bool':
    """Whether ``node`` is never true: ``import_module`` under a ``not`` or compared ``is None``, since it raises
    rather than return :data:`None` and a module is never false, or an ``and`` holding one, or an ``or`` of them."""
    if isinstance(node, ast.BoolOp):
        found = [_never_true(value, module) for value in node.values]
        return any(found) if isinstance(node.op, ast.And) else all(found)
    compared = _compared_with_none(node)
    if compared is None and isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        compared = node.operand, True
    return compared is not None and compared[1] and isinstance(compared[0], ast.Call) and (
        'import_module' in _tiers.referenced(compared[0].func, _PROBES, module.probes))


def _walk_scope(body: 'list[ast.stmt]') -> 'Iterator[ast.AST]':
    """Every node of ``body`` outside the ``def``, ``class`` and ``lambda`` in it."""
    todo = list(body)  # type: list[ast.AST]
    while todo:
        node = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        todo.extend(ast.iter_child_nodes(node))


def _catches_import(handler: 'ast.ExceptHandler') -> 'bool':
    """Whether ``handler`` may catch the :exc:`ImportError` of an absent module: a bare ``except``, or one naming
    :data:`_IMPORT_ERRORS`, alone or in a tuple."""
    kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return handler.type is None or any(
        isinstance(kind, ast.Name) and kind.id in _IMPORT_ERRORS
        or isinstance(kind, ast.Attribute) and kind.attr in _IMPORT_ERRORS for kind in kinds)


def _caught_falsy(body: 'list[ast.stmt]', module: '_Module',
                  tail: 'Optional[tuple[ast.stmt, ...]]' = ()) -> 'frozenset[int]':
    """The ``import_module`` probes of ``body``, by ``id``, in a ``try`` each of whose handlers :func:`catching
    <_catches_import>` it ends the helper falsy: every way through it ends in a :func:`falsy return <_ends_falsy>`,
    or, where ``tail``, the statements after it to the helper's end, is known, none of it, of ``tail`` or of the
    ``finally`` may :func:`escape <_escapes>`, so it runs off the end. A loop's body runs on into its next pass, so
    its ``tail`` is unknown, as is a ``try``'s inside another."""
    found = set()  # type: set[int]
    for index, statement in enumerate(body):
        after = None if tail is None else (*body[index + 1:], *tail)
        if isinstance(statement, _TRY):
            catching = [handler for handler in statement.handlers if _catches_import(handler)]
            final = any(_escapes(part) for part in statement.finalbody)
            if catching and not final and all(
                    _ends_falsy(handler.body) or after is not None
                    and not any(_escapes(part) for part in [*handler.body, *after]) for handler in catching):
                found.update(id(node) for node in _walk_scope(statement.body) if isinstance(node, ast.Call)
                             and 'import_module' in _tiers.referenced(node.func, _PROBES, module.probes))
            for part in (statement.body, *(handler.body for handler in statement.handlers),
                         statement.orelse, statement.finalbody):
                found.update(_caught_falsy(part, module, None))
        elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            found.update(_caught_falsy(statement.body, module, None))
            found.update(_caught_falsy(statement.orelse, module, after))
        elif isinstance(statement, (ast.If, ast.With, ast.AsyncWith)):
            found.update(_caught_falsy(statement.body, module, after))
            found.update(_caught_falsy(getattr(statement, 'orelse', []), module, after))
        elif isinstance(statement, _MATCH):
            for case in statement.cases:
                found.update(_caught_falsy(case.body, module, after))
    return frozenset(found)


def _nullable(node: 'ast.expr', module: '_Module') -> 'bool':
    """Whether ``node`` is :data:`None` wherever it is false, so that ``node is None`` is ``not node``: a probe, or
    :data:`None` itself; an ``and`` of such operands; or an ``or`` whose last operand is one, as any operand before
    it is the value only where true."""
    if isinstance(node, ast.Constant):
        return node.value is None
    if isinstance(node, ast.Call):
        return _module_probes(node, module.probes)
    if isinstance(node, ast.BoolOp):
        operands = node.values if isinstance(node.op, ast.And) else node.values[-1:]
        return all(_nullable(value, module) for value in operands)
    return False


def _probed_modules(node: 'ast.AST', names: 'dict[str, tuple[str, ...]]', helpers: 'dict[str, Optional[_Helper]]',
                    module: '_Module', negated: 'bool' = False, seen: 'frozenset[str]' = frozenset(),
                    *, want_negated: 'bool' = False, used: 'frozenset[str]' = frozenset(),
                    against_none: 'bool' = False, rest: 'tuple[ast.stmt, ...]' = (),
                    guards: 'frozenset[str]' = frozenset(),
                    caught: 'frozenset[int]' = frozenset()) -> 'Iterator[str]':
    """Module names ``node`` requires to be importable, or requires *absent*, its names holding what ``names``
    says and its calls reaching ``helpers``.

    Walked by hand rather than with :func:`ast.walk` for one reason: polarity.
    ``HAS_PYPCAP = _importable('pcap') and not _importable('pcap._pcap')``
    requires the first and requires the *absence* of the second, and a flat walk
    cannot tell them apart -- it would report ``HAS_PYPCAP`` as needing a module
    whose presence makes it false. A probe is a call of ``find_spec`` or
    ``import_module`` as an attribute, through ``getattr``, or by a name of
    :attr:`~_Module.probes`, its module passed first or as ``name=``. A ``not``,
    and a comparison ``is None`` or ``== None``, negates what it holds, as a test
    ``in`` a container holding :data:`None` alone does; ``is not None``, ``!= None``
    and ``not in`` leave it as it is, so ``not (find_spec('b') is None)`` needs
    ``b``. Which way any other comparison turns what it holds is not read, as
    ``x is False`` negates a :class:`bool` ``x`` and ``x is True`` does not, so a
    probe in one reads as needed and as absent alike. ``import_module`` raises
    where its module is absent, so a probe through it is needed whichever way it
    is read, but one of ``caught``, in a ``try`` whose handlers catching the
    :exc:`ImportError` :func:`end the helper falsy <_caught_falsy>`, reads as
    ``find_spec`` does, and either way with ``against_none``, as the handler may
    return a false value other than :data:`None`. A comparison with :data:`None` turns a probe as ``not`` does,
    since a probe is :data:`None` or true, but an ``and`` or ``or`` is whichever
    operand settles it, perhaps a false :class:`bool`; so with ``against_none``,
    set where the value walked is what such a comparison holds, each operand reads
    either way unless the chain is :func:`None wherever false <_nullable>`.

    ``want_negated`` picks which side this call collects: :data:`False`, the
    default, yields the positively-required modules. :data:`True` yields the
    mirror image -- the modules a negated probe asks to be absent -- which is
    what :func:`module_flag_exclusions` asks for. A probe reached once is yielded
    by exactly one of the two calls on the same expression, where
    ``negated == want_negated`` holds; one read either way is reached once per
    polarity.

    A call to a :class:`_Helper` contributes its positional string arguments
    (``_importable('pcap._pcap')``) and what its body probes, read in the module,
    as Python reads it, never in the caller, and under the call's own polarity, as
    though written in its place, so ``not g()`` needs ``b`` where ``g`` returns
    ``find_spec('b') is None``: each name it binds is its own, holding what
    :func:`_scope_strings` reads of it, a :func:`parameter <_parameters>` what the
    call passes it; one of a helper :data:`None` stands for is :data:`_UNREAD`, on
    the pass matching its call's polarity. In a helper an early-out guard, ``if T:``
    over a body every way through which ends in a falsy return, negates ``T``; that
    body, which ends the helper falsy, is not read, and its ``else`` reads as it
    stands, but not with ``against_none``, as ``False is not None`` holds. Under a
    negation ``T`` reads either way too, as the helper's other returns no longer
    settle it, and under a negation or with ``against_none`` so does the test of
    any other ``if``, ``while`` or ``case``, and a ``match`` subject always. Called
    plain, so does a test whose arm, run on into ``rest`` where it does not leave,
    may never :func:`hold <_may_hold>` given ``guards``, the modules the probes of
    the gate and of the helpers around it ask for. A conditional expression's test
    reads either way, as do an ``if``'s test and an assignment's value that bind a
    name of ``used``, the names the body around them reads, since which way they
    turn what is returned is not followed. ``seen`` stops a recursive helper. A
    ``def``, ``lambda`` or ``class`` met on the way is read as though it ran, every
    name it binds its own and holding nothing, and a comprehension's variable holds
    each string of what it runs over. A probe whose module cannot be read yields
    :data:`_UNREAD`.

    """
    def walk(child: 'ast.AST', scope: 'dict[str, tuple[str, ...]]' = names,
             inner: 'dict[str, Optional[_Helper]]' = helpers, flipped: 'bool' = negated,
             reached: 'frozenset[str]' = seen, read: 'frozenset[str]' = used,
             none: 'bool' = against_none, after: 'tuple[ast.stmt, ...]' = (),
             guarded: 'frozenset[str]' = guards, catching: 'frozenset[int]' = caught) -> 'Iterator[str]':
        return _probed_modules(child, scope, inner, module, flipped, reached, want_negated=want_negated, used=read,
                               against_none=none, rest=after, guards=guarded, caught=catching)

    def block(statements: 'list[ast.stmt]', then: 'tuple[ast.stmt, ...]' = (), **options: 'Any') -> 'Iterator[str]':
        for index, statement in enumerate(statements):
            yield from walk(statement, after=(*statements[index + 1:], *then), **options)

    def fields(skipped: 'Optional[ast.AST]' = None, then: 'tuple[ast.stmt, ...]' = ()) -> 'Iterator[str]':
        # An ``if``'s arms, and a loop's ``else``, run on into what follows the statement; a loop's body does not.
        for name, value in ast.iter_fields(node):
            if value is skipped:
                continue
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                loop = isinstance(node, (ast.For, ast.AsyncFor, ast.While))
                yield from block(value, then if isinstance(node, ast.If) or loop and name == 'orelse' else ())
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, ast.AST):
                        yield from walk(item)
            elif isinstance(value, ast.AST):
                yield from walk(value)

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        yield from walk(node.operand, flipped=not negated, none=False)
        return

    compared = _compared_with_none(node)
    if compared is not None:
        operand, negates = compared
        yield from walk(operand, flipped=negated != negates, none=True)
        return

    if isinstance(node, ast.Compare):
        for child in ast.iter_child_nodes(node):
            yield from walk(child, flipped=False, none=False)
            yield from walk(child, flipped=True, none=False)
        return

    if isinstance(node, ast.BoolOp) and against_none:
        ways = (negated,) if _nullable(node, module) else (False, True)
        for value in node.values:
            for way in ways:
                yield from walk(value, flipped=way, none=False)
        return

    if isinstance(node, ast.If) and _early_out(node) and not against_none:
        yield from walk(node.test, flipped=not negated, none=False)
        if negated:
            yield from walk(node.test, flipped=True, none=False)
        yield from block(node.orelse, rest)
        return

    unsettled = negated or against_none
    if (isinstance(node, (ast.IfExp, *_MATCH)) or isinstance(node, ast.If) and _assigned(node) & used
            or isinstance(node, (ast.If, ast.While)) and (
                unsettled or not _may_hold(node.body if _exits(node.body) else [*node.body, *rest], module, guards))
            or isinstance(node, _MATCH_CASE)
            or isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and _assigned(node) & used):
        held = (node.value if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) else
                node.subject if isinstance(node, _MATCH) else
                node.guard if isinstance(node, _MATCH_CASE) else node.test)
        if held is not None:
            yield from walk(held, flipped=False, none=False)
            yield from walk(held, flipped=True, none=False)
        yield from fields(held, rest)
        return

    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
        outside = ([*node.decorator_list, *node.bases, *(keyword.value for keyword in node.keywords)]
                   if isinstance(node, ast.ClassDef) else
                   [*getattr(node, 'decorator_list', ()), *node.args.defaults,
                    *(default for default in node.args.kw_defaults if default is not None)])
        for part in outside:
            yield from walk(part)
        body = node.body if isinstance(node.body, list) else [node.body]
        own = [*_bindings(body), *([] if isinstance(node, ast.ClassDef) else _parameter_names(node.args))]
        scope = {**names, **dict.fromkeys(own, ())}
        yield from block(body, scope=scope, inner=_shadowed(helpers, own), read=_loaded(body))
        return

    if isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp)):
        scope, inner = names, helpers
        for generator in node.generators:
            yield from walk(generator.iter, scope, inner)
            scope = _bound(generator.target, generator.iter, scope)
            inner = _shadowed(inner, (name.id for name in ast.walk(generator.target) if isinstance(name, ast.Name)))
            for test in generator.ifs:
                yield from walk(test, scope, inner)
        for part in (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,):
            yield from walk(part, scope, inner)
        return

    if isinstance(node, ast.Call):
        if _module_probes(node, module.probes) and not module.trust(node):
            yield _UNREAD  # a probe the module may rebind, or whose answer it may change, reads nothing (#4241)
            return
        if _module_probes(node, module.probes):
            raising = 'import_module' in _tiers.referenced(node.func, _PROBES, module.probes)
            held = raising and id(node) in caught
            if (not want_negated if raising and not held else
                    True if held and against_none else negated == want_negated):
                yield from _probed_names(node, names)
            return
        callee = node.func.id if isinstance(node.func, ast.Name) else None
        if callee is not None and callee in helpers and callee not in seen:
            helper = helpers[callee]
            if negated == want_negated:
                yield from _string_args(node, names)
                if helper is None:
                    yield _UNREAD
            if helper is not None:
                body = helper.node.body if isinstance(helper.node.body, list) else [helper.node.body]
                bindings = _bindings(body)
                parameters = _parameters(helper, node, names)
                scope = _scope_strings(bindings, module.names, parameters)
                inner = _shadowed(module.helpers, [*bindings, *parameters])
                yield from block(body, scope=scope, inner=inner, reached=seen | {callee}, read=_loaded(body),
                                 guarded=guards | _guards(body, module), catching=caught | _caught_falsy(body, module))
            return

    yield from fields(then=rest)


def _alternatives(expression: 'ast.expr', names: 'dict[str, tuple[str, ...]]',
                  helpers: 'dict[str, Optional[_Helper]]', module: '_Module') -> 'Optional[tuple[frozenset[str], ...]]':
    """The modules each side of a top-level ``or`` of probes requires, or :data:`None`.

    ``find_spec('dpkt') or find_spec('scapy')`` runs where either is importable,
    so it needs one side, where :func:`_probed_modules` reads both as needed. A
    side probing nothing could be true without any module, so it reads as none. A
    later side runs only where an earlier one is false, so a helper's return of a
    probe the ``or`` already asks for is never its true way there.

    """
    if not (isinstance(expression, ast.BoolOp) and isinstance(expression.op, ast.Or)):
        return None
    guards = _guards([expression], module)
    options = tuple(frozenset(_probed_modules(value, names, helpers, module, guards=guards))
                    for value in expression.values)
    return options if all(options) else None


class _Reading(NamedTuple):
    """What one flag definition or inline condition probes."""

    #: The modules it needs importable.
    requires: 'frozenset[str]'
    #: The modules it needs absent.
    excludes: 'frozenset[str]'
    #: The module sets any one of which suffices, for a top-level ``or``.
    alternatives: 'Optional[tuple[frozenset[str], ...]]'


#: What a gate this scan cannot read reads as: requiring nothing, so that the classification check refuses it.
_UNREAD_READING = _Reading(frozenset(), frozenset(), None)


def _read(expression: 'ast.expr', names: 'dict[str, tuple[str, ...]]', helpers: 'dict[str, Optional[_Helper]]',
          module: '_Module') -> '_Reading':
    """What ``expression`` probes; nothing at all where a probe it needs present or absent, on either side of an
    ``and`` or an ``or``, cannot be read, as though it probed nothing else."""
    guards = _guards([expression], module)
    requires = frozenset(_probed_modules(expression, names, helpers, module, guards=guards))
    excludes = frozenset(_probed_modules(expression, names, helpers, module, want_negated=True, guards=guards))
    if _UNREAD in requires or _UNREAD in excludes:
        return _UNREAD_READING
    return _Reading(requires, excludes, _alternatives(expression, names, helpers, module))


def _gate_scope(module: '_Module',
                node: 'ast.AST') -> 'tuple[dict[str, tuple[str, ...]], dict[str, Optional[_Helper]]]':
    """What the names and helpers of a decorator of ``node`` resolve to: the module's, but those a scope around
    ``node`` binds, which hold nothing, and a call of which cannot be read."""
    around = module.around[id(node)]
    return {**module.names, **dict.fromkeys(around, ())}, _shadowed(module.helpers, around)


def _parse(path: 'pathlib.Path') -> 'Optional[tuple[str, ast.Module]]':
    """The source of the module at ``path``, decoded by its encoding cookie as Python decodes it, and its tree;
    :data:`None` where it is gone, does not decode or does not parse, as JarryShaw/DictDumper@ef0b736 reads it,
    indentation nested past the tokenizer's limit among them, and brackets from Python 3.9; a source nested too deep
    otherwise, for :func:`ast.parse` or this scan, may raise, as a :exc:`RecursionError` or :exc:`MemoryError`."""
    try:
        with tokenize.open(path) as stream:
            source = stream.read()
        return source, _tree(source)
    except (OSError, SyntaxError, UnicodeDecodeError):
        return None


@functools.lru_cache(maxsize=None)
def _tree(source: 'str') -> 'ast.Module':
    """The tree of ``source``, parsed once however many readers ask, keyed by the text rather than by a path."""
    return ast.parse(source)


def _scanned(source: 'str', own: 'str') -> '_Module':
    """:func:`_scan` of ``source``, the module ``own`` is the last part of the name of, read once for its flags, its
    gates and its imports, for each text of every module it :func:`reaches <_reached>`."""
    return _scanned_with(source, own, _reached(source))


def _reached(source: 'str') -> 'tuple[tuple[str, str], ...]':
    """Each module of :func:`_origins` of ``source``, of theirs, and so on, with its source, read afresh: what a
    scan of ``source`` reads, and so what :func:`_scanned` keys it on."""
    found = {}  # type: dict[str, str]
    todo = [source]
    while todo:
        for module, text in _origins(_tree(todo.pop())):
            if module not in found:
                found[module] = text
                todo.append(text)
    return tuple(sorted(found.items()))


@functools.lru_cache(maxsize=None)
def _scanned_with(source: 'str', own: 'str', origins: 'tuple[tuple[str, str], ...]') -> '_Module':
    """:func:`_scan` of ``source``, named ``own``, where the modules it reaches hold ``origins``."""
    return _scan(_tree(source), source, own, origins)


def _module_readings(path: 'pathlib.Path') -> 'tuple[dict[str, _Reading], dict[str, _Reading]]':
    """The ``HAS_*`` flags a module defines, and its inline gates, each read once. A flag bound more than once, or
    rebound, and two inline gates of one source text reading differently, read as :data:`_UNREAD_READING`, since
    which binding a gate sees is not followed."""
    parsed = _parse(path)
    if parsed is None:
        return {}, {}
    source, tree = parsed

    flags = [(target.id, node.value) for node in tree.body if isinstance(node, ast.Assign)
             for target in node.targets if isinstance(target, ast.Name) and target.id.startswith('HAS_')]
    skippers = _skippers(tree, source)
    gated = [(node, conditions) for node, _ in _decorated(tree)
             for conditions in [list(_skip_unless_conditions(node, skippers))] if conditions]
    if not flags and not gated:  # most modules define and gate on none, and are never scanned
        return {}, {}

    module = _scanned(source, _own_name(path))
    definitions = {flag: _read(value, module.names, module.helpers, module) if flag in module.settled
                   else _UNREAD_READING for flag, value in flags}

    inline = {}  # type: dict[str, _Reading]
    for node, conditions in gated:
        names, helpers = _gate_scope(module, node)
        for condition in conditions:
            if _probes(condition, names, helpers, module):
                label, reading = _label(source, condition), _read(condition, names, helpers, module)
                inline[label] = reading if inline.get(label, reading) == reading else _UNREAD_READING
    return definitions, inline


def module_flag_requirements(path: 'pathlib.Path') -> 'dict[str, frozenset[str]]':
    """``HAS_*`` flags this module defines, and the modules each requires.

    Public for the same reason :func:`module_gates` is: the shapes it has to
    understand are best pinned against source written to exercise them one at a
    time, rather than against whichever of them the suite happens to use.

    """
    return {flag: reading.requires for flag, reading in _module_readings(path)[0].items()}


def module_flag_exclusions(path: 'pathlib.Path') -> 'dict[str, frozenset[str]]':
    """``HAS_*`` flags this module defines, and the modules each requires *absent*.

    The mirror of :func:`module_flag_requirements`, collecting exactly the
    negated probes that function drops. Dropping them there is safe --
    :func:`dependency_gate_gaps` only ever asks "is something installed that
    provides the positive requirement", and a job's install line cannot make a
    module *un*-importable, so the negative half never changes what that
    question needs. It stops being safe the moment two distributions can ship
    the same positive import name, because then *which* distribution is
    providing it decides the negative half's answer too -- which is exactly
    what :func:`ambiguous_satisfactions` uses this for (#762): ``HAS_PYPCAP``'s
    ``pcap`` requirement is satisfied by either ``pypcap`` or ``pcap-ct``, but
    only the first also leaves its own ``not importable('pcap._pcap')``
    requirement true, and this is what says so.

    Most flags have nothing here -- an empty result means "no negated probe",
    not "unresolved"; :func:`module_flag_requirements` is still what decides
    whether the flag was understood at all.

    """
    return {flag: reading.excludes for flag, reading in _module_readings(path)[0].items()}


def module_inline_requirements(path: 'pathlib.Path') -> 'dict[str, frozenset[str]]':
    """This module's inline gates, by source text, and the modules each requires.

    An inline gate is a ``skipUnless`` whose condition probes a module itself,
    as ``skipUnless(importlib.util.find_spec('dpkt') is not None, ...)`` does,
    rather than naming a flag. Its source text stands in for the flag name.

    """
    return {label: reading.requires for label, reading in _module_readings(path)[1].items()}


def module_flag_alternatives(path: 'pathlib.Path') -> 'dict[str, tuple[frozenset[str], ...]]':
    """Flags and inline gates of this module needing any one of several module sets."""
    definitions, inline = _module_readings(path)
    return {name: reading.alternatives for name, reading in {**definitions, **inline}.items()
            if reading.alternatives is not None}


def _flag_imports(path: 'pathlib.Path') -> 'dict[str, str]':
    """``HAS_*`` flags this module imports by name, without ``as``, at module level, and the path of the module file
    the import names, dots as slashes, where that import is the flag's one binding there and nothing rebinds it; so
    one imported relatively, or by name from a package, names no file read."""
    parsed = _parse(path)
    if parsed is None:
        return {}
    source, tree = parsed

    settled = _scanned(source, _own_name(path)).settled
    imported = {}  # type: dict[str, str]
    for node in _scope_nodes(tree.body):
        if isinstance(node, ast.ImportFrom) and node.module is not None and not node.level:
            for alias in node.names:
                if alias.name.startswith('HAS_') and alias.asname is None and alias.name in settled:
                    imported[alias.name] = node.module.replace('.', '/') + '.py'
    return imported


def _module_imports(path: 'pathlib.Path') -> 'dict[str, str]':
    """Names this module binds at module level to another module of the tree by an absolute ``from`` import or an
    ``import`` with ``as``, and that module's path, where that import is the name's one binding there and nothing
    rebinds it."""
    parsed = _parse(path)
    if parsed is None:
        return {}
    source, tree = parsed

    bound = {}  # type: dict[str, str]
    for node in _scope_nodes(tree.body):
        if isinstance(node, ast.ImportFrom) and node.module is not None and not node.level:
            for alias in node.names:
                bound[alias.asname or alias.name] = f'{node.module}.{alias.name}'
        elif isinstance(node, ast.Import):
            # A plain `import a.b` binds `a`, which holds no flag.
            bound.update((alias.asname, alias.name) for alias in node.names if alias.asname)

    settled = _scanned(source, _own_name(path)).settled if bound else frozenset()
    found = {}  # type: dict[str, str]
    for name, module in bound.items():
        if name not in settled:
            continue
        stem = module.replace('.', '/')
        for candidate in (f'{stem}.py', f'{stem}/__init__.py'):
            if (_tiers.ROOT / candidate).is_file():
                found[name] = candidate
                break
    return found


#: Where each suite-wide summary is kept between processes, under :func:`scan_key`, so that a process asking after
#: another kept it reads it rather than scanning (#4443); :data:`None` keeps none. It is used
#: only while it is under :data:`~tests._tiers.ROOT`, so a test pointing the scan at a throwaway suite neither reads
#: nor replaces it. git ignores ``.cache``, and the scan never reads a top-level dot directory.
SCAN_CACHE = _tiers.ROOT / '.cache' / 'dependency-gates'  # type: Optional[pathlib.Path]

#: Seconds :func:`_holding` sleeps between attempts at a lock another process holds.
SCAN_LOCK_POLL = 0.1

#: The suite-wide summaries :func:`_kept_on_disk` keeps, in the order :func:`prime` reads them.
SUMMARIES = ('_suite_readings', 'gated_scopes', 'flag_requirements', 'flag_exclusions', 'flag_alternatives')

_T = TypeVar('_T')


def scan_key() -> 'str':
    """A digest of everything a suite-wide scan reads, so that a summary kept under it is one of this very tree: the
    interpreter, :data:`~tests._tiers.ROOT`, and the path of every directory, and the path and bytes of every
    ``*.py`` file, under it outside a top-level dot directory and ``__pycache__``, which an import writes, this module
    and :mod:`tests._tiers` among them (#4443). Read afresh on every call, in a fraction of a second."""
    root = str(_tiers.ROOT)
    digest = hashlib.sha256(repr((sys.version, sys.implementation.cache_tag, root)).encode('utf-8'))
    for top, directories, files in os.walk(root):
        directories[:] = sorted(name for name in directories
                                if name != '__pycache__' and not (top == root and name.startswith('.')))
        digest.update(f'\0d{os.path.relpath(top, root)}\0'.encode('utf-8', 'surrogateescape'))
        for name in sorted(files):
            if not name.endswith('.py'):
                continue
            try:
                with open(os.path.join(top, name), 'rb') as file:
                    data = file.read()
            except OSError:
                digest.update(f'\0u{name}\0'.encode('utf-8', 'surrogateescape'))
                continue
            digest.update(f'\0f{name}\0{len(data)}\0'.encode('utf-8', 'surrogateescape'))
            digest.update(data)
    return digest.hexdigest()


@contextlib.contextmanager
def _holding(path: 'pathlib.Path') -> 'Iterator[None]':
    """Hold the lock file at ``path`` until the block ends, by :func:`fcntl.flock`, which the kernel drops with a
    process that dies holding it. Polled rather than waited on, so that no interpreter keeps the GIL while it waits,
    as GraalPy does in a blocking call (#1977); nothing is held where :mod:`fcntl` is missing or the lock cannot be
    taken."""
    with contextlib.ExitStack() as stack:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            stream = stack.enter_context(open(path, 'ab'))
        except OSError:
            stream = None
        while stream is not None and fcntl is not None:
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                time.sleep(SCAN_LOCK_POLL)
            except OSError:
                break
            else:
                break
        yield


def _scanning(compute: 'Callable[[], _T]') -> '_T':
    """``compute()``, with the cyclic collector paused while it runs: the scan holds every tree it parses in its
    caches, and each collection walks them all again. Measured locally, the gates of every test module took 95
    seconds with it paused, against about 135 with it running (#4443)."""
    paused = gc.isenabled()
    gc.disable()
    try:
        return compute()
    finally:
        if paused:
            gc.enable()


def _keep_on_disk(name: 'str', compute: 'Callable[[], _T]') -> '_T':
    """``compute()``, the suite-wide summary ``name``, as a process scanning this very tree kept it in
    :data:`SCAN_CACHE`, or kept there now (#4443). It is kept only where :func:`scan_key` reads the same tree after
    the scan as before it, so a file changed while it ran keeps nothing; a kept summary of any other tree is dropped,
    and so is a file a process left half-written. One that cannot be read is no summary, and is read afresh. Of two
    processes asking at once, the second waits for the first's rather than scanning too, where :func:`_holding` can
    take the lock."""
    if SCAN_CACHE is None or _tiers.ROOT not in SCAN_CACHE.parents:
        return _scanning(compute)
    key = scan_key()
    path = SCAN_CACHE / key / f'{name}.pickle'
    with _holding(path.with_suffix('.lock')):
        try:
            with open(path, 'rb') as file:
                return pickle.load(file)  # nosec: B301 -- see the import
        except Exception:  # nosec: B110 -- what pickle raises is open-ended (#4443)  # pylint: disable=broad-except
            pass
        value = _scanning(compute)
        if scan_key() == key:
            temporary = path.with_name(f'{path.name}.{os.getpid()}')
            try:
                for leftover in path.parent.glob(f'{path.name}.*'):  # a write a process died in (#4443)
                    leftover.unlink(missing_ok=True)
                with open(temporary, 'wb') as file:
                    pickle.dump(value, file, pickle.HIGHEST_PROTOCOL)
                os.replace(temporary, path)
                for stale in SCAN_CACHE.iterdir():
                    if stale.name != key and stale.is_dir():
                        for entry in stale.iterdir():
                            entry.unlink()
                        stale.rmdir()
            except OSError:
                with contextlib.suppress(OSError):
                    temporary.unlink()
    return value


def _kept_on_disk(summary: 'Callable[[], _T]') -> 'Callable[[], _T]':
    """``summary``, read through :func:`_keep_on_disk` under its own name."""
    @functools.wraps(summary)
    def kept() -> '_T':
        return _keep_on_disk(summary.__name__, summary)
    return kept


def prime() -> 'None':
    """Read every suite-wide summary, of :data:`SUMMARIES`, so that a test asking for one finds it ready rather than
    scanning inside its own time limit (#4443)."""
    _suite_readings()
    gated_scopes()
    flag_requirements()
    flag_exclusions()
    flag_alternatives()


@functools.lru_cache(maxsize=1)
@_kept_on_disk
def _suite_readings() -> 'dict[str, dict[str, _Reading]]':
    """Every module's flags and inline gates, keyed by path; the two never share a name."""
    readings = {}  # type: dict[str, dict[str, _Reading]]
    for path in sorted(_tiers.TESTS_ROOT.rglob('*.py')):
        definitions, inline = _module_readings(path)
        readings[path.relative_to(_tiers.ROOT).as_posix()] = {**definitions, **inline}
    return readings


def _resolved(field: 'str') -> 'dict[tuple[str, str], Any]':
    """``(module, flag)`` -> ``field`` of its :class:`_Reading`, through any import."""
    readings = _suite_readings()
    resolved = {(relative, name): getattr(reading, field)
                for relative, names in readings.items() for name, reading in names.items()}

    imports = {}  # type: dict[tuple[str, bool], dict[str, str]]
    for gate in gated_scopes():
        path = _tiers.ROOT / gate.module
        by_name = gate.via is None
        if (gate.module, by_name) not in imports and not (by_name and (gate.module, gate.flag) in resolved):
            imports[(gate.module, by_name)] = _flag_imports(path) if by_name else _module_imports(path)
        if by_name:
            if (gate.module, gate.flag) in resolved:
                continue
            origin = imports[(gate.module, by_name)].get(gate.flag)
        else:
            if gate.flag in readings.get(gate.module, {}):
                raise AssertionError(
                    f'{gate.module}:{gate.lineno} gates on {gate.via}.{gate.flag} and defines a '
                    f'{gate.flag} of its own, which one (module, flag) key cannot hold both of. '
                    f'Rename one of them.'
                )
            origin = imports[(gate.module, by_name)].get(gate.via)
        if origin is not None and gate.flag in readings.get(origin, {}):
            resolved[(gate.module, gate.flag)] = getattr(readings[origin][gate.flag], field)
    return resolved


@functools.lru_cache(maxsize=1)
@_kept_on_disk
def flag_requirements() -> 'dict[tuple[str, str], frozenset[str]]':
    """``(module, flag)`` -> the modules that flag needs importable.

    Resolved per file rather than per flag name, because one flag name can
    probe different modules in different files: ``HAS_RUNTIME`` names the core
    dependencies in most modules, and in
    :file:`tests/foundation/engines/test_runtime_engines.py` it names those
    plus ``dpkt``, ``scapy`` and ``pyshark``. Keyed on the name alone, one
    module's requirements would be demanded of every other module that gates on
    it, or they would excuse it.

    A module that gates on a flag it imports resolves through the import, so
    ``tests/integration/test_cli_subprocess.py`` gets ``HAS_EMOJI``'s
    requirements from :file:`tests/integration/_helpers.py` where it is defined,
    and ``edge.HAS_RUNTIME`` its own from the module bound to ``edge``; one
    imported relatively, by name from a package or with ``as``, or read off a
    name a plain ``import`` binds, as ``tests.HAS_X`` after ``import tests``,
    does not resolve. An inline gate's requirements are its own condition's. An
    ``or`` of probes lists every side's modules here; :func:`flag_alternatives`
    says which suffice.

    """
    return _resolved('requires')


@functools.lru_cache(maxsize=1)
@_kept_on_disk
def flag_exclusions() -> 'dict[tuple[str, str], frozenset[str]]':
    """``(module, flag)`` -> the modules that flag needs *not* importable.

    The mirror of :func:`flag_requirements`, built the same way and for the
    same per-file reason (see that function's own docstring) -- and empty for
    every ``(module, flag)`` pair :func:`flag_requirements` resolves at all,
    except the handful with a genuine negated probe. See
    :func:`module_flag_exclusions` for why that handful matters.

    """
    return _resolved('excludes')


@functools.lru_cache(maxsize=1)
@_kept_on_disk
def flag_alternatives() -> 'dict[tuple[str, str], tuple[frozenset[str], ...]]':
    """``(module, flag)`` -> the module sets any one of which the flag needs, for an ``or``.

    Only a flag or inline gate written as a top-level ``or`` of probes has an
    entry; :func:`dependency_gate_gaps` reads every other one as needing all of
    :func:`flag_requirements`.

    """
    return {key: value for key, value in _resolved('alternatives').items() if value is not None}


@functools.lru_cache(maxsize=1)
@_kept_on_disk
def gated_scopes() -> 'tuple[Gate, ...]':
    """Every ``skipUnless`` gate, on a flag or an inline probe, in a module :program:`pytest` collects.

    Restricted to ``test_*.py`` for the same reason
    :class:`~tests.test_tier_guard.FixtureTierSelectionTests` restricts its own
    scan: ``python_files`` in :file:`pyproject.toml` is what pytest collects, so
    a gate in a helper module gates only through what a test module takes from it, as a base class
    :class:`tests.protocols.undissected._ledger.CodesLedger` does, which is not read. Class-level and method-level
    decorators are both collected, and the class-level ones are the majority --
    when #745 was fixed, ``HAS_DPKT`` reached 20 methods through 6 class
    decorators and 8 through a method decorator -- counted by exact-match AST
    identifiers the way this function itself matches them, not by a substring
    search, which would (elsewhere) fold ``HAS_PYPCAP`` together with
    ``HAS_PYPCAPFILE``.

    """
    gates = []  # type: list[Gate]
    for path in sorted(_tiers.TESTS_ROOT.rglob('test_*.py')):
        gates.extend(module_gates(path, path.relative_to(_tiers.ROOT).as_posix()))
    return tuple(gates)


def module_gates(path: 'pathlib.Path', relative: 'Optional[str]' = None) -> 'tuple[Gate, ...]':
    """The gates of one module, in source order.

    Split out from :func:`gated_scopes` so it can be driven against a module
    written for the purpose, the way :func:`~tests._support.write_module`
    drives
    :func:`~tests._tiers.audit_module` -- a decorator written to be wrong cannot
    live in a module :program:`pytest` collects.

    """
    relative = relative if relative is not None else path.as_posix()
    parsed = _parse(path)
    if parsed is None:
        return ()
    source, tree = parsed

    skippers = _skippers(tree, source)
    _stray_skips(tree, source, relative, skippers)
    decorated = [(node, class_name) for node, class_name in _decorated(tree)
                 if next(_skip_unless(node, skippers), None)]
    module = _scanned(source, _own_name(path)) if decorated else None  # most modules gate on nothing, and are never scanned
    gates = []  # type: list[Gate]
    for node, class_name in decorated:
        gates.extend(_gates_of(node, relative, class_name, source, module, skippers))  # type: ignore[arg-type]
    return tuple(sorted(gates, key=lambda gate: (gate.lineno, gate.flag)))


def _decorated(tree: 'ast.Module') -> 'Iterator[tuple[ast.AST, Optional[str]]]':
    """Each class, method and module-level function, with the class it is in."""
    for node in _walked(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        yield node, node.name
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield child, node.name

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node, None


@functools.lru_cache(maxsize=None)
def _skippers(tree: 'ast.Module', source: 'str') -> 'Mapping[str, frozenset[str]]':
    """The names ``tree``, of ``source``, binds only to ``skipUnless``, its :func:`~tests._tiers.call_aliases`, as
    ``from unittest import skipUnless as su`` and ``su = unittest.skipUnless`` bind ``su``; not to be changed."""
    return _call_aliases(tree, _SKIPS, source)


def _skip_unless(node: 'ast.AST', skippers: 'Mapping[str, frozenset[str]]') -> 'Iterator[ast.Call]':
    """The ``skipUnless`` decorators of one definition: each a call of it as an attribute, through ``getattr`` of a
    string, or by a name of ``skippers``, as :func:`_skippers` reads them, as JarryShaw/DictDumper@48f1121 does."""
    for decorator in node.decorator_list:  # type: ignore[attr-defined]
        if isinstance(decorator, ast.Call) and _tiers.referenced(decorator.func, _SKIPS, skippers):
            yield decorator


def _stray_skips(tree: 'ast.Module', source: 'str', relative: 'str',
                 skippers: 'Mapping[str, frozenset[str]]') -> 'None':
    """Refuse ``skipUnless`` reached in ``tree``, of ``source``, a module pytest collects, any way but as
    :func:`_skip_unless` reads it, on what :func:`_decorated` yields, or as the binding of a name of ``skippers``:
    through ``functools.partial``, an element, called in place of ``@``, returned by a helper, decorating a nested
    ``def``, by such a name as an attribute of what holds it, as ``@H.s(...)`` after
    ``class H: s = unittest.skipUnless`` is, or by a name bound to it and to something else, as a ``try`` import
    with an ``except`` fallback binds one; since a gate it makes is read nowhere. The refusal names its line. A
    ``getattr`` by a name it cannot spell, one called by another name or through ``functools.partial``,
    ``operator.attrgetter``, and an item of ``vars()`` or ``__dict__`` are not read, and so neither gate nor are
    refused.
    Unlike JarryShaw/DictDumper@48f1121, a module pytest does not collect is not read, since a base class there,
    as :class:`tests.protocols.undissected._ledger.CodesLedger`, may gate the subclasses that are."""
    if not _tiers._may_alias(source, _SKIPS):  # pylint: disable=protected-access
        return
    allowed = {id(decorator.func) for node, _ in _decorated(tree) for decorator in _skip_unless(node, skippers)}
    allowed.update(id(value) for name, values in _bindings_of(tree).items() if name in skippers
                   for value in values if value is not None)
    held = frozenset(skippers) - _SKIPS
    partly = frozenset(name for name, values in _bindings_of(tree).items() if name not in skippers
                       and any(value is not None and _tiers.referenced(value, _SKIPS, skippers) for value in values))
    for node in _walked(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in partly:
            raise AssertionError(f'{relative}:{node.lineno} reaches {node.id}, bound to skipUnless and to something '
                                 f'else: this scan reads no gate it makes, so bind it to skipUnless alone')
        if (isinstance(node, ast.expr) and isinstance(getattr(node, 'ctx', ast.Load()), ast.Load)
                and id(node) not in allowed and _tiers.referenced(node, _SKIPS, skippers)):
            raise AssertionError(f'{relative}:{node.lineno} reaches skipUnless in what is no decorator of a class, a '
                                 f'method or a module-level function: this scan reads no gate it makes, so decorate '
                                 f'the test with it there')
        if held and isinstance(node, (ast.Attribute, ast.Call)) and _tiers.referenced(node, held, {}):
            raise AssertionError(f'{relative}:{node.lineno} reaches skipUnless as an attribute of what holds it: '
                                 f'this scan reads no gate it makes, so decorate the test with it by a name bound '
                                 f'to it')
    rewritten = _getattrs(tree)
    if rewritten is tree:
        return
    seen = {(node.lineno, node.col_offset) for node in _walked(tree)
            if isinstance(node, ast.expr) and _tiers.referenced(node, _SKIPS, skippers)}
    for node in ast.walk(rewritten):
        if (isinstance(node, ast.expr) and isinstance(getattr(node, 'ctx', ast.Load()), ast.Load)
                and _tiers.referenced(node, _SKIPS, skippers)
                and (getattr(node, 'lineno', 0), getattr(node, 'col_offset', 0)) not in seen):
            raise AssertionError(f'{relative}:{getattr(node, "lineno", 0)} reaches skipUnless through a getter: this '
                                 f'scan reads no gate it makes, so decorate the test with it as an attribute')


def _condition(decorator: 'ast.Call') -> 'Optional[ast.expr]':
    """The condition a ``skipUnless`` is given, first or as ``condition=``; :data:`None` where a ``*`` or ``**``
    argument hides it."""
    if decorator.args and not isinstance(decorator.args[0], ast.Starred):
        return decorator.args[0]
    return next((keyword.value for keyword in decorator.keywords if keyword.arg == 'condition'), None)


def _skip_unless_conditions(node: 'ast.AST', skippers: 'Mapping[str, frozenset[str]]') -> 'Iterator[ast.expr]':
    """The condition of each ``skipUnless`` decorating one definition."""
    for decorator in _skip_unless(node, skippers):
        condition = _condition(decorator)
        if condition is not None:
            yield condition


def _label(source: 'str', condition: 'ast.expr') -> 'str':
    """An inline condition's source text, on one line (:func:`ast.unparse` is 3.9+, #1899)."""
    return ' '.join((ast.get_source_segment(source, condition) or '').split())


def _probes(condition: 'ast.expr', names: 'dict[str, tuple[str, ...]]', helpers: 'dict[str, Optional[_Helper]]',
            module: '_Module') -> 'bool':
    """Whether ``condition`` itself asks for a module, rather than only naming a flag: one it needs, or one it asks
    to be absent that cannot be read."""
    return (next(_probed_modules(condition, names, helpers, module), None) is not None
            or _UNREAD in _probed_modules(condition, names, helpers, module, want_negated=True))


def _gates_of(node: 'ast.AST', relative: 'str', class_name: 'Optional[str]', source: 'str',
              module: '_Module', skippers: 'Mapping[str, frozenset[str]]') -> 'Iterator[Gate]':
    """The gates decorating one class or function definition.

    A flag is read by name, ``HAS_DPKT``, or through the module it lives in,
    ``edge.HAS_RUNTIME``; one, or the module it is read through, that a scope
    around the decorator binds as well is refused, since this scan reads only the
    module's. A condition that probes a module itself, as
    ``importlib.util.find_spec('dpkt') is not None`` does, is a gate of its own,
    named by its source text. It is read first or as ``condition=``, and one
    hidden behind a ``*`` or ``**`` is refused.

    """
    func_name = None if isinstance(node, ast.ClassDef) else node.name  # type: ignore[attr-defined]
    lineno = node.lineno  # type: ignore[attr-defined]
    names, helpers = _gate_scope(module, node)
    for decorator in _skip_unless(node, skippers):
        for inner in ast.walk(decorator):
            if isinstance(inner, ast.Name) and inner.id.startswith('HAS_'):
                flag, via = inner.id, None  # type: str, Optional[str]
            elif (isinstance(inner, ast.Attribute) and inner.attr.startswith('HAS_')
                  and isinstance(inner.value, ast.Name)):
                flag, via = inner.attr, inner.value.id
            else:
                continue
            if (via or flag) in module.around[id(node)]:
                raise AssertionError(f'{relative}:{lineno} gates on {via or flag}, which a scope around the gate '
                                     f'binds as well: this scan reads only the module\'s, so bind it there alone')
            yield Gate(flag, relative, lineno, class_name, func_name, via)
        condition = _condition(decorator)
        if condition is None:
            raise AssertionError(f'{relative}:{lineno} gives skipUnless no condition this scan can read: pass it '
                                 f'first or as condition=, not through * or **')
        if _probes(condition, names, helpers, module):
            yield Gate(_label(source, condition), relative, lineno, class_name, func_name)


def job_sections(text: 'str') -> 'dict[str, str]':
    """Every top-level job of the workflow, as name -> YAML body.

    A text slice rather than a YAML parse, for the reason
    :func:`~tests._steps.job_section` gives: a two-space-indented
    ``key:`` line is what marks a job boundary in this file however its body is
    written, and that function slices one job the same way. The two are checked
    against each other so the duplication cannot drift.

    """
    body = re.search(r'(?ms)^jobs:\n(.*)\Z', text)
    if body is None:
        raise AssertionError(f'{WORKFLOW} has no jobs: block')

    sections = {}  # type: dict[str, str]
    for match in re.finditer(r'(?m)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                             body.group(1), re.DOTALL):
        sections[match.group(1)] = match.group(2)
    return sections


def _engine_matrix_variants(name: 'str', section: 'str') -> 'Optional[tuple[Job, ...]]':
    """One :class:`Job` per ``matrix.engine`` cell, for a job shaped like ``engine-tests``.

    Returns :data:`None` when ``section`` shows no such structure, so
    :func:`pytest_jobs`'s caller falls back to its ordinary one-install-line
    reading. Detected on ``matrix.engine`` appearing at all, rather than on the
    job's name: this guard finds things by what a section *does*, the same
    rule :func:`pytest_jobs` already applies to the step that runs
    :program:`pytest`.

    ``engine-tests`` (#849) installs a shared baseline (``pip install -e
    '.[test]'``) and then, per cell, one more extra chosen by a ``case
    "$ENGINE" in ...`` block assigning ``EXTRA=``, and runs a *different*,
    explicit ``TEST_PATHS=`` list chosen by an identically-shaped ``case``
    in its pytest step. Modelling that as one :class:`Job` with every engine's
    extra and a ``'whole-suite'`` selection -- the reading a single static
    install-line/selection pair would produce -- is exactly the false
    confidence #745 exists to catch: it would credit the Scapy cell with
    PyPCAP's install and credit every cell with reaching every other engine's
    tests. One :class:`Job` per engine, sharing this job's ``name``, is what
    :func:`dependency_gate_gaps`'s ``(flag, job.name)`` aggregation expects --
    see :class:`Job`'s own docstring.

    Every regex below runs against a comment-stripped copy of ``section``
    (bare ``#``-prefixed lines dropped), not ``section`` itself. Without that,
    a *commented-out* ``ENGINE) TEST_PATHS="..."`` arm placed after the live
    one would silently win a later cell's entry -- ``dict()`` over
    ``re.findall()`` is last-wins -- which is the same comment-vs-code
    confusion #849's own cross-review found in this file's ``pip install -e``
    scan, relocated into this function's case-arm scan instead.

    This also, separately, asserts that the workflow's own ``engine:`` matrix
    list agrees with the ``case "$ENGINE" in ...`` arms it is supposed to
    describe: built purely from the case arms, the :class:`Job` entries would
    go on crediting an engine deleted from that list (the ordinary way to
    retire a cell) with coverage it does not have, silently.

    """
    code = '\n'.join(line for line in section.splitlines() if not line.strip().startswith('#'))

    if 'matrix.engine' not in code:
        return None

    declared_match = re.search(r'(?m)^[ \t]*engine:\n((?:[ \t]*-[ \t]*\w+[ \t]*\n)+)', code)
    if declared_match is None:
        raise AssertionError(
            f'the {name!r} job varies by matrix.engine but this guard found no '
            f"'engine:' matrix list of bare '- NAME' entries, and cannot tell which "
            f'engines the matrix itself declares'
        )
    declared_engines = frozenset(re.findall(r'-[ \t]*(\w+)', declared_match.group(1)))

    base_installs = EDITABLE_INSTALL.findall(code)
    if len(base_installs) != 1:
        raise AssertionError(
            f'the {name!r} job varies by matrix.engine but has {len(base_installs)} '
            f"baseline \"pip install -e '.[...]'\" lines, and this guard cannot tell "
            f'which extras every cell would always have'
        )
    base_extras = tuple(extra.strip() for extra in base_installs[0].split(','))

    engine_extra = dict(re.findall(r'(\w+)\)\s*EXTRA=(\w+);', code))
    engine_paths = {
        engine: tuple(paths.split())
        for engine, paths in re.findall(r'(\w+)\)\s*TEST_PATHS="([^"]+)"', code)
    }
    if not engine_paths:
        raise AssertionError(
            f'the {name!r} job varies by matrix.engine but this guard found no '
            f'\'ENGINE) TEST_PATHS="..."\' case mapping engine names to test paths, and '
            f'cannot tell what any cell runs'
        )

    case_engines = frozenset(engine_paths) | frozenset(engine_extra)
    if declared_engines != case_engines:
        only_declared = sorted(declared_engines - case_engines)
        only_case = sorted(case_engines - declared_engines)
        raise AssertionError(
            f'the {name!r} job\'s matrix.engine list ({sorted(declared_engines)}) does not '
            f'match the engines its \'case "$ENGINE" in ...\' arms cover '
            f'({sorted(case_engines)}): {only_declared} have no case arm, '
            f'{only_case} have a case arm but are not in the matrix list -- this guard '
            f'cannot tell which of the two is stale'
        )

    variants = []  # type: list[Job]
    for engine, paths in engine_paths.items():
        extra = engine_extra.get(engine)
        if extra is None:
            raise AssertionError(
                f'the {name!r} job runs {engine!r}\'s tests ({" ".join(paths)}) but this '
                f"guard found no matching 'ENGINE) EXTRA=...' case for it, and cannot tell "
                f'what that cell installs'
            )
        variants.append(Job(name, base_extras + (extra,), 'explicit', paths))
    return tuple(variants)


def pytest_jobs(workflow: 'Optional[pathlib.Path]' = None) -> 'tuple[Job, ...]':
    """The jobs of ``workflow`` that run :program:`pytest`.

    Keyed on running the suite, not on holding an install line: other
    workflows install ``.[all]`` somewhere, some as ``.[all,dev]`` -- which
    does carry ``pypcapfile``, through the ``dev`` extra #910 added when it
    narrowed ``all`` to core addons only -- and never invoke :program:`pytest`,
    so a guard that looked at install lines anywhere would pass vacuously. The
    exception, :file:`cron-vendor.yml`, runs only ``tests/const`` and
    ``tests/vendor``, over a freshly crawled tree, and a failure there discards
    modules rather than failing the job (#1853), so it is not read here either.
    Within this workflow the ``changelog`` job is excluded by the same rule; it
    installs nothing and runs a generator.

    The ``workflow`` argument exists so the guard can be pointed at a doctored
    copy and shown to fail; see
    :meth:`~tests.project.test_dependency_gates_745_a_coverage.DependencyGateFalsifiabilityTests\
.test_removing_crypto_from_the_test_job_is_caught`.

    """
    text = (workflow or WORKFLOW).read_text(encoding='utf-8')
    jobs = []  # type: list[Job]
    for name, section in job_sections(text).items():
        # A KTLO job (#1738) writes its steps as a YAML alias of its gating
        # twin's -- `steps: *test-steps` -- so its slice holds no pytest line and
        # is skipped here: it installs and selects what the twin does, so it
        # reaches no gate the twin does not. `test-latest-tier` (#2751) runs
        # `test`'s steps the same way, a part of what that step selects.
        if 'python -m pytest' not in section:
            continue

        variants = _engine_matrix_variants(name, section)
        if variants is not None:
            jobs.extend(variants)
            continue

        # Scoped to the step that runs pytest, not to the job, and found by what
        # the step does rather than by what it is called. Both matter: the
        # `gate` job's *comment* says "no --ignore, no tier selection" and the
        # `integration` job's names `fixture_tier_paths()`, so classifying on
        # the whole job section reads `gate` as an ignore-selection job and
        # credits it with reaching only the unit tier. Matching on the step name
        # would work only until a step is renamed.
        steps = re.findall(r'(?ms)^      - name: [^\n]*\n(.*?)(?=^      - name:|\Z)', section)

        # #1958: a step whose `if:` runs it on `latest` alone holds that leg's
        # install line, read apart from the one every leg runs.
        latest_steps = [step for step in steps if LATEST_LEG_CONDITION in step.partition('run:')[0]]
        latest_installs = [extras for step in latest_steps
                           for extras in EDITABLE_INSTALL.findall(step)]
        if len(latest_installs) > 1:
            raise AssertionError(
                f'the {name!r} job has {len(latest_installs)} latest-only '
                f"\"pip install -e '.[...]'\" lines, and this guard cannot tell which "
                f'extras that leg would have'
            )
        installs = EDITABLE_INSTALL.findall(section)
        installs = [extras for extras in installs if extras not in latest_installs] \
            if latest_installs else installs
        if len(installs) != 1:
            raise AssertionError(
                f'the {name!r} job runs pytest but has {len(installs)} '
                f"\"pip install -e '.[...]'\" lines, and this guard cannot tell which "
                f'extras the run would have'
            )
        running = [step for step in steps if 'python -m pytest' in step]
        if len(running) != 1:
            raise AssertionError(
                f'the {name!r} job runs pytest in {len(running)} of its steps, and this '
                f'guard reads the selection off exactly one of them'
            )

        run_block = running[0]
        tier = None  # type: Optional[str]
        if 'fixture_tier_paths' in run_block:
            selection = 'fixture-tier'
            # #1958: a step that asks for every tier on some leg reaches what that
            # leg runs; one that only ever asks for one tier reaches that tier.
            asked = set(re.findall(r"join\(fixture_tier_paths\(([^)]*)\)\)", run_block))
            if '' not in asked and len(asked) == 1:
                tier = ast.literal_eval(asked.pop())
        elif '--ignore' in run_block:
            selection = 'ignore'
        elif 'project_pin_half' in run_block:
            selection = 'project-pins'
        else:
            selection = 'whole-suite'

        jobs.append(Job(name, tuple(extra.strip() for extra in installs[0].split(',')),
                        selection, tier=tier,
                        latest_extras=tuple(extra.strip() for extra in latest_installs[0].split(','))
                        if latest_installs else ()))
    return tuple(jobs)


def _entry_reaches(entry: 'str', gate: 'Gate') -> 'bool':
    """Whether the pytest argument ``entry``, a path or a node ID, collects what ``gate`` guards."""
    module, _, scope = entry.partition('::')
    if not scope:
        return module == gate.module or ((_tiers.ROOT / module).is_dir()
                                         and gate.module.startswith(module.rstrip('/') + '/'))
    if module != gate.module:
        return False
    parts = scope.split('::')
    if gate.func_name is None:
        return parts[0] == gate.class_name
    if parts[-1] == gate.class_name:
        return True
    return parts[-1] == gate.func_name and (gate.class_name is None or gate.class_name in parts)


def job_reaches(job: 'Job', gate: 'Gate') -> 'bool':
    """Whether ``job``'s selection would collect the tests ``gate`` guards.

    Each selection shape is answered its own way, and none of them
    reimplements the workflow's own list:

    * ``'whole-suite'`` reaches everything under :file:`tests/`.
    * ``'ignore'`` is the unit tier less the project pins (#1954), so
      :func:`~tests._tiers.is_unit_tier` and :func:`~tests._tiers.is_project_pin`
      answer it -- and
      :meth:`~tests.project.test_tier_steps_1958.WorkflowAgreementTests\
.test_the_steps_select_by_tier`'s ``test_ignore_flags_match_the_fixture_tier_constants``
      subtest is what keeps that equivalence true. It is what the ``latest`` legs run
      between them, ``test``'s, which runs the ``ALL`` tier, and the halves of the
      ``LATEST`` one that ``test-latest-tier`` runs by ``test``'s steps (#2751); the
      other legs also leave out the ``LATEST`` test tier,
      :func:`~tests._tiers.latest_tier_paths` (#1958). That changes no answer,
      since every leg shares the job's one install line. The same holds for a
      ``'fixture-tier'`` job with a ``latest`` leg, whose other legs ask for the
      ``ALL`` tier alone.
    * ``'project-pins'`` is :func:`~tests._tiers.is_project_pin`, the job's cells
      running between them exactly what :func:`~tests._tiers.project_pin_paths`
      prints, a :func:`~tests._tiers.project_pin_half` each (#2798).
    * ``'explicit'`` is :attr:`Job.paths`, the literal ``TEST_PATHS`` list a
      ``matrix.engine`` cell of ``engine-tests`` (#849) runs.
    * ``'fixture-tier'`` is whatever
      :func:`~tests._tiers.fixture_tier_paths` returns for the job's
      :attr:`Job.tier`, which is what the job itself runs.

    The last two are lists of paths and node IDs, and a node ID is honoured at
    method granularity: one naming a method of a module does not reach a gate on
    a *different* method of it, and one naming a class reaches its methods'
    gates.

    "Reaches" means the job runs **at least one** test the gate guards, which is
    the question the guard is asking -- one missing extra makes every test under
    that gate skip, so one selected test is enough for the install line to
    matter. A node ID naming one method of a class therefore does reach a
    class-level gate on that class, even though the class's other methods run
    elsewhere; :class:`Gap` counts gate decorators rather than methods, so nothing
    is double-counted by that. The strict reading -- "every test the gate guards"
    -- would be the unsafe one, because it would let a job that runs one gated
    test out of three off the hook entirely.

    """
    if job.selection == 'whole-suite':
        return True
    if job.selection == 'ignore':
        return _tiers.is_unit_tier(gate.module) and not _tiers.is_project_pin(gate.module)
    if job.selection == 'project-pins':
        return _tiers.is_project_pin(gate.module)
    entries = job.paths if job.selection == 'explicit' else _tiers.fixture_tier_paths(job.tier)
    return any(_entry_reaches(entry, gate) for entry in entries)


def dependency_gate_gaps(workflow: 'Optional[pathlib.Path]' = None) -> 'tuple[Gap, ...]':
    """Every gated test a :program:`pytest` job reaches without its dependency.

    Aggregated per ``(flag, job)`` rather than per gate: one missing extra
    darkens every gate on that flag at once, and a reader wants "the ``test``
    job reaches N ``HAS_CRYPTO`` methods and installs no ``cryptography``",
    not one copy of it per method.

    """
    requirements = flag_requirements()
    alternatives = flag_alternatives()
    gaps = {}  # type: dict[tuple[str, str], tuple[set[str], list[Gate]]]

    for job in pytest_jobs(workflow):
        # #1958: a job's `latest` leg runs every test its other legs do, so a
        # gate it reaches runs there with that leg's extras too. The other legs
        # run the `ALL` tier with the job's own line, and skip what it lacks.
        available = frozenset(job.extras) | frozenset(job.latest_extras) | {CORE}
        for gate in gated_scopes():
            if gate.flag in NON_DISTRIBUTION_FLAGS:
                continue
            modules = requirements.get((gate.module, gate.flag))
            if not modules or not job_reaches(job, gate):
                continue

            # Dark only where every alternative misses something.
            unmet = [{module.partition('.')[0] for module in option
                      if not (extras_providing(module) & available)}
                     for option in alternatives.get((gate.module, gate.flag), (modules,))]
            if not all(unmet):
                continue
            missing = set().union(*unmet)
            entry = gaps.setdefault((gate.flag, job.name), (set(), []))
            entry[0].update(missing)
            entry[1].append(gate)

    return tuple(
        Gap(flag, job, tuple(sorted(missing)), tuple(gates))
        for (flag, job), (missing, gates) in sorted(gaps.items())
    )


def describe_gap(gap: 'Gap') -> 'str':
    """A failure message naming the flag, the job, the fix, and what goes dark."""
    extras = sorted(set().union(*(extras_providing(module) for module in gap.missing)))
    where = '\n'.join(
        f'    {gate.module}:{gate.lineno} '
        f'{gate.class_name or ""}{"::" if gate.class_name and gate.func_name else ""}'
        f'{gate.func_name or ""}'.rstrip()
        for gate in gap.gates
    )
    return (
        f"the {gap.job!r} job of .github/workflows/unit-tests.yml reaches {len(gap.gates)} "
        f'{gap.flag} gate(s), and nothing in its \"pip install -e \'.[...]\'\" line '
        f'provides: {", ".join(gap.missing)} -- so they skip, and `pytest -q` prints neither the '
        f'skip count against this flag nor its reason, which is how #729 and #738 stayed '
        f'invisible for months. Add one of the extras {extras} to that job\'s install '
        f'line, or record the gap in tests._dependency_gates.'
        f'DEPENDENCY_GATE_EXCLUSIONS with a reason.\n{where}'
    )


def pypy_dark_modules() -> 'dict[str, tuple[str, ...]]':
    """Each :data:`PYPY_EXCLUSIONS` distribution -> the ``ALL``-tier modules gated on it, sorted.

    A gate needs it when a module its flag probes has no other provider. A PyPy leg
    runs the ``ALL`` tier alone (#1958), so these are the modules whose gates skip
    there; a ``LATEST`` module runs on ``latest``, CPython, alone.

    """
    requirements = flag_requirements()
    alternatives = flag_alternatives()
    found = {name: set() for name in PYPY_EXCLUSIONS}  # type: dict[str, set[str]]
    for gate in gated_scopes():
        if gate.flag in NON_DISTRIBUTION_FLAGS or _tiers.module_tier(gate.module) != _tiers.TIER_ALL:
            continue
        key = (gate.module, gate.flag)
        dark = []  # type: list[set[str]]
        for option in alternatives.get(key, (requirements.get(key, frozenset()),)):
            names = set()  # type: set[str]
            for module in option:
                providers = {requirement_key(provider).name for provider in module_providers(module)}
                if providers <= set(PYPY_EXCLUSIONS):
                    names.update(providers)
            dark.append(names)
        if all(dark):
            for name in set().union(*dark):
                found[name].add(gate.module)
    return {name: tuple(sorted(modules)) for name, modules in found.items()}


def _disqualified_providers(excluded_modules: 'frozenset[str]') -> 'frozenset[str]':
    """Distributions a flag's own negation rules out, exact entries only.

    Deliberately does *not* fall back to a top-level entry the way
    :func:`module_providers` does for a *required* module: an excluded module
    with no entry of its own would otherwise borrow its top-level package's
    whole provider set, and if that top-level name is itself contested (in
    :data:`MUTUALLY_EXCLUSIVE_IMPORTS`) the borrowed set disqualifies *every*
    candidate rather than the one the negation names -- a finding
    with a wrong diagnosis rather than the right one, or none at all. Failing
    loudly and naming what is missing is the fix; a caller is only ever
    exposed to this for a module that is reached by a real gate,
    since :func:`ambiguous_satisfactions` only calls this once it has already
    confirmed the *required* module it is checking is contested -- an
    excluded module unrelated to any contested name never reaches here at
    all.

    """
    disqualified = set()  # type: set[str]
    for excluded in excluded_modules:
        exact = MODULE_PROVIDERS.get(excluded)
        if exact is None:
            top_level = excluded.partition('.')[0]
            if top_level in MUTUALLY_EXCLUSIVE_IMPORTS:
                raise AssertionError(
                    f'{excluded!r} is excluded by a negated probe but has no exact '
                    f'MODULE_PROVIDERS entry, and its top-level {top_level!r} is in '
                    f'MUTUALLY_EXCLUSIVE_IMPORTS -- falling back to that entry would '
                    f"disqualify more than the negation actually names. Add a "
                    f'dedicated MODULE_PROVIDERS[{excluded!r}] entry.'
                )
            continue  # not contested; module_providers()'s ordinary fallback is fine
        disqualified.update(exact)
    return frozenset(disqualified) - {CORE}


def ambiguous_satisfactions(
    workflow: 'Optional[pathlib.Path]' = None,
) -> 'tuple[AmbiguousProvider, ...]':
    """Every satisfied gate resolved through the wrong half of a contested import name.

    :func:`dependency_gate_gaps` only ever asks "does at least one distribution
    this job installs ship this module" -- which is blind to *which* one.
    ``pcap`` is shipped by both ``pypcap`` and ``pcap-ct``, and (via that
    function's own top-level truncation) so, as far as it can tell, is
    ``pcap._pcap``. A job that installed the wrong one of the two would still
    read as satisfied there; see this module's own docstring for the full
    shape of that gap (#762).

    This is the check that notices, scoped to exactly the names
    :data:`MUTUALLY_EXCLUSIVE_IMPORTS` declares genuinely contested --
    deliberately *not* every name :data:`MODULE_PROVIDERS` lists more than one
    requirement string for. ``html5lib`` also has two entries there, and is
    not this: both name the same one distribution reached two ways, not two
    distributions that could each independently win the import, so scoping on
    ``len(MODULE_PROVIDERS[...]) > 1`` instead would false-positive on it the
    moment some job gained the ``vendor`` extra.

    For a gated module in that set, the *true* set of distributions that would
    leave the flag true is :func:`module_providers`'s exact-path
    reading of the module (already narrower for ``pcap._pcap``, which only
    ``pcap-ct`` really ships) minus whatever :func:`module_flag_exclusions`
    says the same flag needs *absent* (which is how ``HAS_PYPCAP`` -- true
    only when ``pcap._pcap`` is *not* importable -- prunes ``pcap-ct`` back
    out of plain ``pcap``'s two-wide entry, with no table to hand-maintain).
    A finding is reported when what :func:`dependency_gate_gaps` would call
    "satisfied" disagrees with that true set: resolving to a distribution
    outside it (the #762 shape -- the job installed the wrong half), or to
    more than one distribution even inside it (genuinely still ambiguous).

    A module no installed extra resolves to any distribution for is what
    :func:`dependency_gate_gaps` already reports as a :class:`Gap`, so it is
    skipped here too rather than duplicated.

    """
    requirements = flag_requirements()
    exclusions = flag_exclusions()
    declared = declared_requirements()
    findings = []  # type: list[AmbiguousProvider]

    for job in pytest_jobs(workflow):
        available_extras = frozenset(job.extras) | {CORE}
        for gate in gated_scopes():
            if gate.flag in NON_DISTRIBUTION_FLAGS:
                continue
            modules = requirements.get((gate.module, gate.flag))
            if not modules or not job_reaches(job, gate):
                continue

            for module in modules:
                if module.partition('.')[0] not in MUTUALLY_EXCLUSIVE_IMPORTS:
                    continue

                # Only computed once the module above is confirmed contested,
                # not for every gate this job reaches: an excluded module with
                # no MODULE_PROVIDERS entry of its own raises here (see
                # _disqualified_providers), and a flag with nothing to do with
                # a contested name must never pay for that (#762).
                excluded_modules = exclusions.get((gate.module, gate.flag), frozenset())
                disqualified = _disqualified_providers(excluded_modules)

                providers = _top_level_providers(module)
                satisfied = frozenset(
                    provider for provider in providers
                    if provider == CORE or any(
                        provided_by(declared[extra], provider)
                        for extra in available_extras if extra in declared
                    )
                )
                if not satisfied:
                    continue  # dependency_gate_gaps already reports this as a Gap

                valid = module_providers(module) - disqualified
                if satisfied == (satisfied & valid) and len(satisfied) <= 1:
                    continue  # everything that resolved is legitimate, and unambiguous

                findings.append(AmbiguousProvider(gate.flag, job.name, module,
                                                  frozenset(providers), satisfied, valid))

    seen = set()  # type: set[tuple[str, str, str]]
    unique = []  # type: list[AmbiguousProvider]
    for finding in findings:
        key = (finding.flag, finding.job, finding.module)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    return tuple(sorted(unique, key=lambda finding: (finding.flag, finding.job, finding.module)))


def describe_ambiguous_satisfaction(finding: 'AmbiguousProvider') -> 'str':
    """A failure message naming the flag, the job, and why the satisfaction is untrusted."""
    illegitimate = sorted(finding.satisfied - finding.valid)
    if illegitimate:
        verdict = (
            f'it resolves to {illegitimate}, which the flag\'s own negated probe '
            f'excludes (module_flag_exclusions), not to {sorted(finding.valid)}'
        )
    else:
        verdict = (
            f'it resolves to more than one legitimate distribution at once, '
            f'{sorted(finding.satisfied)}'
        )
    return (
        f"the {finding.job!r} job reaches a {finding.flag} gate satisfied through "
        f'{finding.module!r}, which more than one distribution ships '
        f'({sorted(finding.providers)}) -- {verdict}. This is the #762 shape: a job '
        f'installing the wrong half of an ambiguous shared import name would read as '
        f'satisfied purely because it installs *some* distribution that ships the same '
        f'top-level module. Fix the job\'s install line, or -- if the flag\'s own probe '
        f'genuinely cannot distinguish the two -- correct '
        f'tests._dependency_gates.MODULE_PROVIDERS or the flag\'s negated probe so it can.'
    )
