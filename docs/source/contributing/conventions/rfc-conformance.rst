.. _rfc-conformance:

RFC Conformance
---------------

How closely a dissector follows the specification that defines it, what it does with
octets that break that specification, and how :envvar:`PCAPKIT_MIMIC` swaps the
specification for an engine's behaviour. A site that breaks a rule here is brought
into line by a change of its own.

The Default
~~~~~~~~~~~

**Every site follows its RFC or IANA registry exactly**, ruled in review of
:pr:`2874` (:issue:`2853`): each element is scoped as its specification defines it,
with no superset decoding for convenience. Where an engine such as Wireshark departs
from the RFC, :mod:`pcapkit` still follows the RFC unless `Engine Mimicry`_ says
otherwise.

**Where the SSL and TLS RFCs leave a question open, OpenSSL is the reference
implementation**, ruled by the owner on :issue:`3675`.

Refusals
~~~~~~~~

**Where an RFC says to refuse a format or a value, construction refuses it and
parsing reads past it where it can**, ruled by the owner on :issue:`3230`, with the
scope and the warning settled on :issue:`3234`:

*  **A format or value rule the parser can read past** -- a length cap, a reserved or
   must-be-zero field, an out-of-range value, a forbidden combination -- warns on
   parse and reads on. The warning is a
   :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, issued through
   :func:`~pcapkit.utilities.warnings.warn` once per offending field. A fresh
   construction raises, and a rebuild of parsed data passes, so a round trip stays
   byte-exact.
*  **A structural failure, where nothing more can be decoded** -- octets that run
   short, a Length that overruns its container, a missing field the rest depends on
   -- keeps refusing: the layer is kept as
   :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, without a warning, as for any
   handled refusal (:issue:`2588`).
*  **A version field whose other values name another layout counts as structural**
   (:issue:`3234`), since the octets after it cannot be read as this layout.
*  **Padding its specification calls zero is a value rule**, ruled by the owner on
   :issue:`3945`: other octets warn on a parse and are refused on a fresh
   construction, through :func:`~pcapkit.corekit.schema.padding.check_padding`.
*  **A reserved field is declared on the field**, ruled by the owner on
   :issue:`4323`: ``rule=must_be_zero(...)``, through
   :func:`~pcapkit.corekit.schema.value_rules.must_be_zero`, beside its cut
   policy, scoped to the bits its specification reserves and, where it reserves
   them only under a condition, to that condition. The reader reports each one
   set through :func:`~pcapkit.corekit.schema.value_rules.check_rules`, passing in
   its engine's verdict. A field a selection yields takes no rule yet.

A reader applies them through :mod:`pcapkit.utilities.conformance`:
:func:`~pcapkit.utilities.conformance.nonconforming` at a format or value rule, and
:func:`~pcapkit.utilities.conformance.anomalous` for what `Anomalies Outside the RFC`_
reports.

Engine Mimicry
~~~~~~~~~~~~~~

**One variable,** :envvar:`PCAPKIT_MIMIC`, **names the engine to follow**:
``wireshark``, ``dpkt`` or ``scapy``. It was ruled on :issue:`3230` over one boolean
per engine, since two engines could then claim the same site, and it covers every
site where its engine departs from an RFC that :mod:`pcapkit` honours, reassembly or
not (:issue:`3214`).

*  **An engine and a verdict are enumeration members, not strings**, ruled by the
   owner on :issue:`4368`: an engine is a
   :class:`~pcapkit.utilities.config.MimicEngine` member, as
   :data:`~pcapkit.utilities.config.MIMIC` holds it, and what an engine does at a
   site a :class:`~pcapkit.utilities.conformance.Verdict` member, one enumeration
   holding every value a record stores, layouts included. :mod:`pcapkit` writes
   members, ``Rule(site, MimicEngine.WIRESHARK, Verdict.FLAG)``, and compares
   against them; a :class:`str` a caller passes is read as the member it equals, as
   a ``Rule`` converts one. Each is a plain :class:`enum.StrEnum`, so it equals and
   hashes as its string. A verdict no member holds is refused as the ``Rule`` is
   made, so a new one is added to ``Verdict`` in the change that stores it. A call
   takes only the values it reads, by the owner's rule on :issue:`4368` that values
   of different namespaces are different enumerations:
   :func:`~pcapkit.utilities.conformance.report` takes a
   :class:`~pcapkit.utilities.conformance.ReportVerdict`, and
   :func:`~pcapkit.utilities.conformance.nonconforming` and
   :func:`~pcapkit.utilities.conformance.anomalous` a
   :class:`~pcapkit.utilities.conformance.MimicVerdict`, each reading a ``Verdict``
   as the member it equals. The
   engines ``Extractor(engine=...)`` takes are another enumeration,
   :class:`~pcapkit.foundation.engines.engine.ExtractorEngine`, which registering an
   engine extends.

*  **Unset, every site follows its RFC**, refusing as `Refusals`_ has it.
*  **A value is a full mimic of its engine, on read and on build**, at each site
   on the pages :ref:`mimic-mode` indexes (:issue:`3234`). Where that engine
   reads silently, :mod:`pcapkit` reads on without a warning; where it refuses,
   :mod:`pcapkit` refuses.
*  **A site that departs from its engine on purpose gives the reason**, in its
   Mimic Mode cell or on its protocol's page, not only that :mod:`pcapkit` does not
   follow it, ruled by the owner in review of :pr:`3298` (:issue:`3283`). A PCAP-NG
   Section Header Block whose Major Version is not 1 is refused under every value,
   and its page says why: following dpkt would read a later section in the wrong
   byte order, and following Scapy would end the read with only a warning.
*  **Where that engine reads a value on but flags it, the value is as unset**,
   ruled by the owner on :issue:`3316`, since the engine only tolerates it: one
   its RFC refuses warns on a parse and reads on, rebuilds byte-exactly, and is
   refused on a fresh construction. One its RFC allows but the engine flags
   instead warns on a parse, a rebuild and a construction, and is built, ruled by
   the owner in review of :pr:`3359` (:issue:`3354`). Wireshark's expert info
   flags a value at any severity, ``PI_NOTE`` included, and where the engine reads
   on and throws only once its reading runs past the octets it has, the value is
   refused there alone and is as unset elsewhere, both settled in review of
   :pr:`3333` (:issue:`3296`). A warning Scapy logs flags a value too. A note
   added whatever the value holds, as Wireshark's that it leaves a field
   undecoded, flags none.
*  **A fresh construction builds a value the RFC refuses only when a value is set
   and its engine accepts that value**; otherwise construction refuses
   (:issue:`3234`).
*  **A site's verdicts are one table, read through one path**, ruled by the owner on
   :issue:`3945`: a table gives each site its engines' verdicts, which
   :func:`~pcapkit.utilities.conformance.engine_verdict` reads, and
   :func:`~pcapkit.utilities.conformance.report` reports a value from that verdict
   and the specification's, the two cases above included. An option's Length is
   checked through :func:`~pcapkit.utilities.conformance.check_length`,
   which reads the engines' rules through ``engine_verdict`` from a site of a
   ``RuleSet`` table of its own, each verdict a Length's fields or ``'accept'``
   (:issue:`4229`), refuses a Length that leaves nothing to decode as a
   structural failure, and keeps its protocol's wording.
*  **A table is** :class:`~pcapkit.utilities.conformance.Rule` **records of a**
   :class:`~pcapkit.utilities.conformance.RuleSet` **table**, ruled by the owner on
   :issue:`4225`: ``Rule(site, engines, verdict, when=None)``, where the first record
   for a site and the engine set whose ``when`` holds gives the verdict. ``RuleSet``
   refuses, as its module is imported, an engine :envvar:`PCAPKIT_MIMIC` does not
   name and a record an earlier one that always holds would hide. A reader names a
   site through its table, ruled by the owner on :issue:`4320`: as an attribute,
   ``table.tlv_type``, or ``table.get(key)`` for a key read off the wire, never as a
   string, so a misspelt site fails rather than reads as no verdict;
   :file:`tests/project/test_mimic_sites_4320_unit.py` resolves each one. A site read
   on purpose with no record is declared ``RuleSet(..., empty=(...))``. A verdict worked
   out from the octets is a literal verdict under a ``when`` predicate, and only a
   named decider choosing among several verdicts stands as the ``verdict`` itself.
   A table lives in its package's ``mimic`` module (:issue:`4327`), and a ``when``
   there is a lambda or a named function, or a builtin or :mod:`operator` callable,
   as ``bool`` or ``operator.not_``. ``engine_verdict`` reads a site of a ``RuleSet``
   table alone, so a released ``{site: {engine: verdict}}`` mapping, as SNMP's, is read
   as ``RuleSet`` by its member.
*  **That path covers every verdict a site gives**, ruled by the owner on
   :issue:`4198`. ``engine_verdict`` calls a ``when`` and a decider with the
   octets its caller passes. A value its
   specification allows, ``report``'s ``refused=None``, reads silently unless its
   engine flags it, when it is warned of and built, or refuses it. A ``structural``
   refusal, the specification's or the engine's, is refused on a parse and a
   rebuild too, as such a Length is.
*  **The** ``scapy`` **rows follow Scapy 2.8.0**, the release CI installs: every
   workflow job that installs Scapy reads the ``scapy==2.8.*`` pin in
   :file:`.github/constraints.txt` through ``PIP_CONSTRAINT`` (:issue:`3404`). A
   row is checked against that release, and a bump of the pin, which Dependabot
   proposes, re-checks every row. The ``Scapy`` extra keeps its floor
   (:issue:`1572`). :file:`tests/project/test_scapy_pin_3404.py` fails on a job
   installing Scapy without the pin, and on a pin these pages do not name.
*  **The** ``wireshark`` **rows follow Wireshark 5.0.1**, ruled by the owner on
   :issue:`3820`: they move with Wireshark's releases, as the ``scapy`` rows move
   with Scapy's. A move re-checks every row against what the release changes in
   the files the rows cite, and a row naming a release names the one followed.
   :file:`tests/project/test_wireshark_release_3820_unit.py` fails where this page
   and :ref:`mimic-mode` name different releases, and where another page or a
   :mod:`pcapkit` module names another release or a Wireshark commit, but for
   the released changelogs and :mod:`pcapkit.toolkit.pyshark`, which reads the
   tshark installed rather than mimicking one (:issue:`3850`).
*  **A new site gets its rows in the Mimic Mode table of the page that owns it**,
   one per value, in the change that adds the site. A page's first site adds the
   section, under a ``mimic-mode-`` label naming the page, as ``mimic-mode-tcp``,
   and the label's entry in the :ref:`mimic-mode` index (:issue:`3337`).
   :file:`tests/project/test_docs_mimic_mode_pages_3337_unit.py` fails on a row
   left on the central page, a section the index misses, and a site short of a
   value.

Anomalies Outside the RFC
~~~~~~~~~~~~~~~~~~~~~~~~~

**A site that reads on where its RFC is silent still reports what it observed**, with
the same :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, as for a zero IPv4 Total
Length read as TCP segmentation offload. Ruled by the owner on :issue:`3234`.
