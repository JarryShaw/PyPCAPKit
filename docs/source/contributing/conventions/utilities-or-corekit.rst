.. _utilities-or-corekit:

Choosing Between ``utilities`` and ``corekit``
----------------------------------------------

Which of the two support packages a module belongs in. Settled by the owner on
:issue:`1712`, over sorting modules by packet knowledge or by who uses them: this rule
can be checked from the import graph alone, and needed the fewest moves.

The page's questions, as one decision:

.. image:: /_static/diagrams/utilities-or-corekit.svg
   :alt: Decision flowchart placing a new support module, helper, constant or ContextVar
      in corekit.const or its package's const module, corekit.schema, its own protocol
      or family, utilities.contextvars or a private name, corekit, utilities.compat or
      another utilities module
   :class: only-light

.. image:: /_static/diagrams/utilities-or-corekit-dark.svg
   :alt: Decision flowchart placing a new support module, helper, constant or ContextVar
      in corekit.const or its package's const module, corekit.schema, its own protocol
      or family, utilities.contextvars or a private name, corekit, utilities.compat or
      another utilities module
   :class: only-dark

:mod:`pcapkit.utilities` **is for cross-cutting services**: exceptions, warnings,
logging, the compatibility layer, configuration, and wrappers around third-party
libraries such as :mod:`~pcapkit.utilities.chardet`. Ask of a module: *could any code
use this service, and does it import nothing from* :mod:`pcapkit` *outside*
``utilities``? Both halves must hold, and *nothing* covers top-level, in-function and
``TYPE_CHECKING`` imports alike.
:file:`tests/project/test_utilities_import_boundary_1735_unit.py` checks every module
under :file:`pcapkit/utilities/`.

:mod:`pcapkit.utilities.compat` **holds compatibility implementations and re-exports
only**; at the 3.11 floor it holds version-gated ones, such as
:func:`~pcapkit.utilities.compat.scoped_set` and
:data:`~pcapkit.utilities.compat.THREAD_INHERIT_CONTEXT`, and the PyPy |aenum|_ fix
(:issue:`1958`). Where a name or behaviour differs by interpreter version, ``compat``
re-exports the right one behind a :data:`sys.version_info` gate rather than a
``getattr`` or ``hasattr`` probe. Ruled in review of the threading excepthook and
``AppType`` union fixes for :issue:`1691` and :issue:`1694`, whose threads do not hold
it, and applied to the other probes on :issue:`1709`.
:file:`tests/project/test_stdlib_feature_probes_1709_unit.py` fails on a ``getattr``
or ``hasattr`` call naming its attribute in a string literal, where the receiver is a
builtin class or a module the file binds with an ``import`` statement, or where the
attribute is one the test lists with the interpreter version that added it, unless the
test exempts the call. Each gate is one block per name, in ascending version order:
``if sys.version_info < (3, N):`` with the port first and the standard-library object
under ``else``, and its reason in a comment above the ``if``, as ruled in review of
the Python 3.10 ports for :issue:`4493`. Code needing
:class:`~pcapkit.utilities.compat.StrEnum`, :class:`~pcapkit.utilities.compat.IntEnum`,
:class:`~pcapkit.utilities.compat.IntFlag`,
:func:`~pcapkit.utilities.compat.localcontext` or
:func:`~pcapkit.utilities.compat.add_note` imports it from ``compat``, which gives
3.11's behaviour on 3.10 as well, except that ``IntFlag`` differs in ways that
include those its page lists (:issue:`4493`). A helper that must behave the same
on every platform is neither a compatibility implementation nor a re-export, so it
gets its own module: :func:`~pcapkit.utilities.datetime.fromtimestamp` is in
:mod:`pcapkit.utilities.datetime`, ruled in review of the timestamp fix for
:issue:`2099`, whose thread does not hold it.

:mod:`pcapkit.utilities` **stays flat**: a module there is named after the
standard-library module it extends, as :mod:`~pcapkit.utilities.inspect` and
:mod:`~pcapkit.utilities.datetime` are, or after its topic, as
:mod:`~pcapkit.utilities.config` is, and one holding a single function is fine. The
standard-library name tells a reader where to look; a ``helpers`` package nesting the
small modules would move their import paths without reducing their number; and
merging unrelated helpers into one module would break the one module per topic that
`Shared Helpers`_ asks for. Ruled by the owner in session and recorded on
:issue:`2908`.

:mod:`pcapkit.corekit` **is for the types the packet model is built from**: what
:mod:`pcapkit.protocols`, :mod:`pcapkit.const` and :mod:`pcapkit.foundation`
subclass, instantiate or decorate with. Ask: *is this part of what a protocol or its
schema is made of?* A support module that fails the ``utilities`` question belongs
here. :mod:`pcapkit.corekit.decorators` acts on a protocol's file and falls back to
protocol classes, so it moved out of ``utilities`` on :issue:`1735`. ``corekit`` may
import ``utilities``; the rule forbids the reverse.

:mod:`pcapkit.corekit.checksum`, settled on :issue:`2580`, fails the ``utilities``
question because :class:`~pcapkit.corekit.checksum.internet.ChecksumStatus` subclasses
:class:`~pcapkit.corekit.enum.EnumLookup`. The protocols compute and verify checksums
through it, so it imports :mod:`pcapkit` only from ``corekit`` and ``utilities``, never
from :mod:`pcapkit.protocols`, as
:file:`tests/corekit/test_checksum_import_boundary_2580_unit.py` checks. What needs IPv4
and IPv6 stays beside
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo`. The package has
a module per checksum family, so a new family sits beside
:mod:`~pcapkit.corekit.checksum.internet`.

Shared Schema Helpers
~~~~~~~~~~~~~~~~~~~~~

**A helper that code outside the schema layer calls lives in**
:mod:`pcapkit.corekit.schema`, one module per group, rather than in the module that
first needed it; the schema layer is :mod:`pcapkit.corekit.fields` and
:mod:`pcapkit.protocols.schema`. It keeps no re-export at its old path. Ruled by the
owner in session on :issue:`2674`, grouping these helpers in one package rather than
placing each by the questions above. So
:func:`~pcapkit.corekit.schema.padding.pad_length` is in
:mod:`pcapkit.corekit.schema.padding`, and
:func:`~pcapkit.corekit.schema.short_read.keep_short_read` and
:func:`~pcapkit.corekit.schema.short_read.replay_short_read` in
:mod:`pcapkit.corekit.schema.short_read`. The header schema framework stays
:mod:`pcapkit.protocols.schema` and its :class:`~pcapkit.protocols.schema.Schema`;
:mod:`pcapkit.corekit.schema` holds only the helpers shared across the layer.

**A capture cut belongs to the built-in short read of**
:class:`~pcapkit.protocols.schema.Schema`. :meth:`Schema.unpack
<pcapkit.protocols.schema.Schema.unpack>` records the field the data ends
inside, through :func:`~pcapkit.corekit.schema.short_read.record_cut`, as
``__short_read__``;
:meth:`~pcapkit.protocols.schema.Schema._cut_short_read` packs back only the
octets read; and :func:`~pcapkit.corekit.schema.short_read.keep_short_read` and
:func:`~pcapkit.corekit.schema.short_read.replay_short_read` carry the record through
``info`` and cut a rebuild back by it. A protocol reads and rebuilds a cut header
through them, never through an ``unpack`` override of its own or a length callable
clamped to the octets present, which hides the cut from the record. Ruled in review
of :pr:`2682` (:issue:`2680`), and applied to option areas on :issue:`2694`.

**Every cut is one record, read and made through one API, and configured on the
fields.** Ruled by the owner on :issue:`3890`, over a fix per protocol: a short-read
logic simply configured and shared across protocols.

*  :class:`~pcapkit.corekit.schema.short_read.Cut` holds where the data ended and
   why: ``'capture'`` where the parse was told its data ends where the capture does,
   through :func:`~pcapkit.corekit.schema.short_read.carry_cut`, ``'declared'``
   where it ends at a length declared around it, or ``'framing'`` where it ends at
   the length an IP layer around it declares, through
   :func:`~pcapkit.corekit.schema.short_read.carry_framing`. A schema and its packet
   hold the one record, a list item's or an option's as much as the header's, and the
   protocol's info its ``(field, count)`` pair, since a dump writes each value's type.
*  A protocol asks the core rather than the record's keys:
   :func:`~pcapkit.corekit.schema.short_read.cut_at` for the record,
   :func:`~pcapkit.corekit.schema.short_read.field_cut` for whether a check's own
   field was cut, :func:`~pcapkit.corekit.schema.short_read.record_cut` to
   record one on a schema, and :func:`~pcapkit.corekit.schema.short_read.keep_cut`
   to keep one on an info or a data model.
*  A field declares its policy: ``on_cut``, what it does with data ending inside it;
   ``sized_by``, the field whose check a cut inside it waives; and ``refused``,
   whether its layer refuses the value read
   (:class:`~pcapkit.corekit.fields.field.FieldBase`).
*  Every protocol holds a parse's warnings until it is kept, through
   :attr:`~pcapkit.protocols.protocol.ProtocolBase.__hold_warnings__`, which
   :meth:`Protocol.unpack <pcapkit.protocols.protocol.Protocol.unpack>` reads, rather
   than overriding ``unpack`` (:issue:`3945`). A class whose warnings must be
   reported as they are found opts out by setting it to :data:`False`.

**A rebuild is read at the width its parse read the header at.**
:func:`~pcapkit.corekit.schema.short_read.keep_short_read` records that width beside
the record, as ``__short_width__``, and :meth:`Protocol.from_data
<pcapkit.protocols.protocol.Protocol.from_data>` reads the rebuild at it, so it holds
the values and the next layer its parse did. Ruled by the owner on :issue:`2761`, over
a clamp inside :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`, whose
overrunning ``length`` showed the gap.

A field callback tells a zero the cut left from a zero read through the same record:
:meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>` passes it to the fields
after the one the data ends inside, as ``__short_read__`` in their packet. A callback
that would refuse such a zero leaves it to the short read, and refuses a read value
with a :exc:`~pcapkit.utilities.exceptions.ProtocolError`, as the ``Opt Data Len``
helpers of :mod:`pcapkit.protocols.internet.ipv6_ext.schema` do (:issue:`2727`).

**On its own, the end of the data is a cut; inside a frame, the frame's lengths say
where the message ends.** A layer parsed with no layer before it, as
:data:`~pcapkit.utilities.contextvars.frame_depth` tells, is given the octets
captured, so :meth:`Protocol.unpack <pcapkit.protocols.protocol.Protocol.unpack>`
unpacks its header through :func:`~pcapkit.corekit.schema.short_read.carry_cut`.
Past the cut, :meth:`Schema.unpack
<pcapkit.protocols.schema.Schema.unpack>` then warns nothing of ``__length__`` falling
below zero and resolves no length below zero from the zeros the cut left, so those
fields read nothing and the short read records the cut. Settled on :issue:`2880`,
completing :issue:`2848`. Inside a frame a field running past the length the enclosing
layer declares overruns it and warns, and the frame keeps a header its octets cannot
hold as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

A protocol's own check follows the same rule through
:func:`~pcapkit.corekit.schema.short_read.cut_on_its_own`. On its own, a version or
length the cut left as zero, or a header length the data ends before, is the short
read's, as such a zero is for a field callback (:issue:`2727`).
:func:`~pcapkit.corekit.schema.short_read.fill_short_options` rebuilds that header
length, which :issue:`1404` refused because the rebuild filled the zeros in. A check
the cut leaves nothing to decide by still refuses: the PCAP magic number, IGMP's
classification by length, the AP family's PER decoding, the TLS, DTLS and HTTP/2
framing, and BGP-4's, which delimits each message in its TCP stream by its Length
[:rfc:`4271#section-4.1`] (:issue:`3835`). A construction refuses data ending inside
an option of an ICMPv4 type 41 FMIPv4 message or an ICMPv6 type 150 FMIPv6 message
with a :exc:`~pcapkit.utilities.exceptions.ProtocolError` (:issue:`3958`).

**A helper in one protocol's own schema module moves there too once code outside that
protocol or its family uses it**, so other implementors can find it; a helper only its
own protocol calls stays beside the schema. Ruled on :issue:`2674`, and widened to the
rest of a protocol's own modules on :issue:`2897` (`Shared Helpers`_). A protocol's
own modules are its protocol, data, schema and const modules. So
:func:`~pcapkit.corekit.schema.jumbogram.jumbo_payload_length`, which the IPv6
pseudo-header and the Scapy toolkit read as well as IPv6 itself, is in
:mod:`pcapkit.corekit.schema.jumbogram`, while
:func:`~pcapkit.protocols.internet.ipv6.schema.jumbogram_errors`, which only IPv6
calls, stays in :mod:`pcapkit.protocols.internet.ipv6.schema`. The IPv6 option
helpers in :mod:`pcapkit.protocols.internet.ipv6_ext.schema` belong to the HOPOPT
and IPv6-Opts headers that share them, and stay there too.

**A header's length converts to and from a field counting 8-octet units not
including the first 8 octets** [:rfc:`6564#section-4`] through
:mod:`pcapkit.corekit.schema.ext_len`, MH's and HIP's included (:issue:`2854`).
AH counts 4-octet units with a bias of 2 [:rfc:`4302#section-2.2`], so it keeps
its own arithmetic. :file:`tests/project/test_ext_len_arithmetic_2854_unit.py`
fails on ``(field + 1) * 8``, split across a call or not, or its inverse written
out anywhere else in :mod:`pcapkit`.

The field modules and the protocols import these helpers, so a helper module imports
neither, nor :mod:`pcapkit.foundation`, outside an ``if TYPE_CHECKING:`` block. The
package's ``__init__.py`` imports none of its modules, so a field module loads only the
group it asks for.
:file:`tests/project/test_schema_helpers_boundary_2674_unit.py` fails on a helper
module that does, on a module outside the layer that refers to a function defined in
a field module or in :mod:`pcapkit.protocols.schema`, and on a module outside
a protocol that refers to a function defined in that protocol's schema module, by
import or as an attribute of the module.

Shared Constants
~~~~~~~~~~~~~~~~

**A constant the format or the RFCs fix that anything outside its own protocol
references lives in** :mod:`pcapkit.corekit.const`, in the module for its topic, not
in the protocol that first needed it. Ruled by the owner on :issue:`2883`, over a
constants module beside each protocol's schema, which adds a fourth module kind and
keeps the cross-layer imports. The package of topic modules, beside
:mod:`pcapkit.corekit.schema` since most of its readers are not schema code, was
ruled in review of :pr:`2895` (:issue:`2883`), over topic modules among the schema
helpers and over one module holding every topic. :mod:`pcapkit.const` is no home,
since :ref:`const-vendor-pairing` gives each of its modules a crawler; it holds the
enumerations generated from the vendor registries.

*  :mod:`pcapkit.corekit.const.capture` -- the PCAP and PCAP-NG values the
   engines, the dumpers and the ToolKit read: magic numbers, timestamp
   resolutions, the record header length, the Byte-Order Magic and the block
   minimums.
*  :mod:`pcapkit.corekit.const.domain_name` -- the largest compression pointer
   offset and the longest domain name, which the domain name codec, DNS, DHCP's
   Domain Search option, ICMPv4's Domain Name Reply, and ICMPv6's Trust Anchor and
   DNS Search List options and Node Information names read.
*  :mod:`pcapkit.corekit.const.ethernet_frame` -- the payload length Ethernet
   pads to and the Length/Type field's largest length, which VLAN reads as well.
*  :mod:`pcapkit.corekit.const.ip_header` -- the IPv4, IPv6 and IP
   Authentication Header lengths and offsets, and
   :data:`~pcapkit.corekit.const.ip_header.IP_MAX_LENGTH`.
*  :mod:`pcapkit.corekit.const.tcp_header` -- the TCP header's minimum length
   and the octet holding its Data Offset.

What counts as a reference was ruled in review of :pr:`2895` (:issue:`2883`) too. Any
module counts -- another protocol, the engines, the dumpers, IP reassembly and the
ToolKit alike -- but a protocol's own ``protocol``, ``schema``, ``data`` and
``const`` modules are one place, and so is a family. So a family base's constant
that its members reference stays with the family, as the IPv6 option helpers do
(:issue:`2674`): TLS and DTLS read SSL's record content types, and HTTP/1 and
HTTP/2 the HTTP base's patterns.

Every layer imports these modules, so they import nothing from :mod:`pcapkit` but
:mod:`pcapkit.const` outside an ``if TYPE_CHECKING:`` block, and the package's
``__init__.py`` imports none of them.
:file:`tests/project/test_shared_format_constants_2883_unit.py` fails on a module
there that does, and on a constant of a protocol's own modules that a module outside
that protocol or its family references, by import or as an attribute of the module.

**Every other constant of a protocol's own modules lives in its package's**
``const`` **module**, whichever of its ``protocol``, ``schema`` and ``data`` modules
reads it, and one a family shares in the family base's: SSL's for TLS and DTLS,
HTTP's for HTTP/1 and HTTP/2, but for a fact of an engine Mimic Mode follows, which
lives in its ``mimic`` module (below). Ruled by the owner in review of :pr:`2895`
(:issue:`2883`) and recorded on :issue:`2896`. So
:data:`~pcapkit.protocols.misc.pcap.header.const.GLOBAL_HEADER_LEN`, which only the
PCAP global header reads, is in :mod:`pcapkit.protocols.misc.pcap.header.const`.

A constant is a module-level name in capitals, such as ``LIMIT``, ``_LIMIT`` or each
name of a tuple bound at once, whose value is fixed when its module loads: a
number, a string, a compiled pattern, an enumeration member, or a table of them.
These are not constants, and stay beside their readers:

*  a :class:`~pcapkit.corekit.module.ModuleDescriptor`, a lazy import;
*  run-time state: a name a function rebinds under ``global``, as
   :data:`~pcapkit.protocols.internet.esp.protocol._CRYPTO` is, or a lock;
*  a value built from :mod:`pcapkit` beyond the registries and the constants -- a
   field, a schema or a class of its own module -- as
   :data:`~pcapkit.protocols.internet.esp.protocol.CIPHER_SUITES` is, which a
   ``const`` module could not import without importing its protocol back.

The modules that read a constant import it, so it stays reachable through them and
needs no ``versionremoved`` (:issue:`2896`); a released path whose module no longer
reads it records one, as ``pcapkit.protocols.application.ssl.protocol.TLS13_VERSION``
does. Those modules import a ``const`` module, so it imports nothing from
:mod:`pcapkit` but :mod:`pcapkit.const`, :mod:`pcapkit.corekit.const`, another
``const`` module and :mod:`pcapkit.utilities.conformance` outside an
``if TYPE_CHECKING:`` block, defines no function or class, and its ``__all__`` lists
its public constants. The same test fails on a
constant a ``protocol``, ``schema`` or ``data`` module binds, and on a ``const``
module that binds anything else or imports beyond these.

**A protocol's Mimic Mode tables live in its package's** ``mimic`` **module**, each a
:class:`~pcapkit.utilities.conformance.RuleSet` listed in its ``__all__``, the main one,
where it has one, ``MIMIC_RULES``, beside the functions its records call, but for a released
``{site: {engine: verdict}}`` mapping, as SNMP's ``SNMP_MIMIC``, which stays one
(:ref:`rfc-conformance`); one a family shares is in the
family base's, and one a layer's base module reads in that layer's package's, as
:data:`~pcapkit.protocols.link.mimic.MIMIC_UNREGISTERED_ETHERTYPES` is. Ruled by the owner
on :issue:`4327`.

**So is the rest of its Mimic Mode**, ruled by the owner on :issue:`4338`: its
``protocol``, ``schema``, ``const`` and ``data`` modules keep only ``engine_verdict`` and
the calls into the ``mimic`` module. An engine branch, a layout choice included, is a site
whose verdict may be any value; an engine's fact, such as the messages whose extension
structure an engine reads, sits beside the records that read it; and a function reached
only under an engine returns a value its reader reports. A ``schema`` module may import
its ``mimic`` module, which imports ``schema`` only under ``if TYPE_CHECKING:``. The
adapters of :mod:`pcapkit.toolkit` keep theirs in :mod:`pcapkit.toolkit.mimic`, and the
reassemblers theirs in :mod:`pcapkit.foundation.reassembly.mimic`. :mod:`pcapkit.corekit`
reads no engine: a helper there takes the verdict its caller asks of the caller's own
``mimic`` module, as :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` does, and an
:class:`~pcapkit.corekit.fields.collections.OptionField` asks ``engine_verdict`` at the
``length_site`` its schema names from that module (:issue:`4356`).
:file:`tests/project/test_mimic_placement_4338_unit.py` fails on a read of ``MIMIC``, as
an attribute, through ``getattr`` or imported from
:mod:`pcapkit.utilities.config`, an engine name, as a string or a
:class:`~pcapkit.utilities.config.MimicEngine` member, or a ``_mimic_*``, ``_wireshark_*``,
``_scapy_*`` or ``*_like_scapy`` function outside a ``mimic`` module, on a runtime
``schema`` import or a ``report`` call inside one, and on a ``*_length_mimic`` function
in either, but at a site its allowlist holds, which only shrinks.

Shared Helpers
~~~~~~~~~~~~~~

**A function or class of a protocol's own modules that anything outside its protocol
or family references lives in a common home**: the module of :mod:`pcapkit.utilities`
or :mod:`pcapkit.corekit` for its topic, as the questions above place it, and never a
generic helpers module. Ruled by the owner in review of :pr:`2895` (:issue:`2883`)
and recorded on :issue:`2897`. References and places count as for the constants, and
so does a :class:`~pcapkit.corekit.module.ModuleDescriptor` naming the helper, as a
lazy import does. So :func:`~pcapkit.corekit.schema.byteorder.family_byteorder`,
which the `DPKT`_ engine reads as well as
:class:`~pcapkit.protocols.link.loopback.protocol.Loopback`, is among the byte-order
helpers of :mod:`pcapkit.corekit.schema.byteorder`: it reads
:class:`~pcapkit.const.reg.linktype.LinkType`, so fails the ``utilities`` question.
The next-layer and link-address checks that
:class:`~pcapkit.protocols.link.linux_sll1.protocol.LinuxSLL1` and
:class:`~pcapkit.protocols.link.linux_sll2.protocol.LinuxSLL2` share stay in their
family base's :mod:`pcapkit.protocols.link.linux_sll.protocol`.

**A protocol's own structures are not helpers**: the dissector, header schema and data
model classes its modules hold (:ref:`protocol-family-grouping`), every subclass of
:class:`~pcapkit.protocols.protocol.ProtocolBase`,
:class:`~pcapkit.protocols.schema.Schema` or :class:`~pcapkit.corekit.infoclass.Info`
there, stay in its package whoever references them, as the framework bases do, unless
two protocols carry the structure, as below. A field class, an enumeration or a context
its modules define is a helper.

**The NTP timestamp and the CGA Parameters are the exceptions.** Ruled by the owner on
:issue:`2805`, :class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`, the 64-bit
timestamp format of :rfc:`5905#section-6`, which the Mobility Header and NTP both read,
is in :mod:`pcapkit.corekit.ntp_timestamp` rather than in either protocol's data module,
with no alias at its old path (:issue:`2968`). Under the owner's two-reader rule from
review of :pr:`2895`, the schemas and data models of the CGA Parameters data structure
[:rfc:`3972#section-3`], which the Mobility Header and ICMPv6 both carry, are in
:mod:`pcapkit.corekit.cga`, with no alias at their old paths (:issue:`4111`).

**The IP pseudo-header's functions stay beside it.**
:func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.compute_upper` and
:func:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.verify_upper`, which the IP
layers reach through a :class:`~pcapkit.corekit.module.ModuleDescriptor`, act on
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo` and through it
on IPv4 and IPv6, which is what :issue:`2580` keeps in
:mod:`pcapkit.protocols.misc.checksum`.

:file:`tests/project/test_shared_format_constants_2883_unit.py` fails on a helper a
module outside its protocol or family references, the pseudo-header functions aside,
and imports a class to tell a structure from a helper.

Context Variables
~~~~~~~~~~~~~~~~~

Where a :class:`~contextvars.ContextVar` lives depends on which modules use it.
Settled by the owner on :issue:`2616`:

*  **One that more than one module sets or reads lives in**
   :mod:`pcapkit.utilities.contextvars`, under a public name in its ``__all__``. No
   other module re-exports it, so every reader imports it from there.
*  **One that only its own module uses stays in that module**, private, as
   ``_exthdr_rebuilt`` does in :mod:`pcapkit.protocols.internet.internet`.

A shared variable kept in one of its users makes the others import a private name
and ties them to that module's place in the import graph. A module of bare
declarations importing nothing from :mod:`pcapkit` passes the ``utilities`` question,
so any module may import it -- :mod:`pcapkit.corekit.checksum` included, which must not
reach :mod:`pcapkit.protocols`. :file:`tests/project/test_shared_contextvars_2616_unit.py`
fails on a module that takes a context variable from anywhere else, by name or as an
attribute of an imported module, and on a variable there that is private, missing
from ``__all__``, or read by one module alone.

Module Names
~~~~~~~~~~~~

**A module whose name has several words separates them with underscores, unless the
joined name is a common one.** Ruled by the owner in review of :pr:`3142`
(:issue:`2934`), which named :mod:`pcapkit.corekit.schema.domain_name`, and applied on
:issue:`3153`, which renamed ``pcapkit.corekit.schema.shortread``,
``pcapkit.corekit.schema.extlen``, ``pcapkit.corekit.const.ipheader`` and
``pcapkit.corekit.const.tcpheader`` to :mod:`~pcapkit.corekit.schema.short_read`,
:mod:`~pcapkit.corekit.schema.ext_len`, :mod:`~pcapkit.corekit.const.ip_header` and
:mod:`~pcapkit.corekit.const.tcp_header`, with no alias at the old paths. These keep
their joined names, as settled on :issue:`3153`:

*  :mod:`pcapkit.corekit.schema.byteorder`, spelled as :data:`sys.byteorder` is;
*  :mod:`pcapkit.corekit.multidict`, :mod:`pcapkit.corekit.infoclass` and
   :mod:`pcapkit.corekit.protochain`, established names -- the ``multidict``
   package's, after :func:`~dataclasses.dataclass`, and the public
   :attr:`~pcapkit.protocols.protocol.Protocol.protochain` property's -- whose paths
   a pickle stores;
*  :mod:`pcapkit.foundation.traceflow`, whose name :issue:`2882` keeps;
*  a module named after the standard-library or third-party module it mirrors, as
   :mod:`pcapkit.corekit.schema.ipaddress` and :mod:`pcapkit.utilities.chardet` are;
*  a protocol's package, named after the protocol (:ref:`protocol-family-grouping`),
   as :mod:`pcapkit.protocols.internet.hopopt` is;
*  the modules of :mod:`pcapkit.const` and :mod:`pcapkit.vendor`, which their
   crawlers generate (:ref:`const-vendor-pairing`).

Annotation Spelling
~~~~~~~~~~~~~~~~~~~

**An annotation spells a union** ``X | Y`` **and an optional value** ``X | None``,
**and subscripts the built-in generic**, as in ``list[int]`` and ``dict[str, int]``,
rather than ``Optional``, ``Union``, ``List`` or the other :mod:`typing` aliases.
Ruled by the owner on :issue:`4269`; every interpreter the ``requires-python`` floor
of :file:`pyproject.toml` admits evaluates them at run time. The spelling sits inside
the package's idiom from :issue:`642`, as :issue:`4493` revised it: every module that
annotates opens with ``from __future__ import annotations`` (:pep:`563`), so an
annotation is stored as its source text and is written without quotes, and a name
only an annotation uses is imported under ``if TYPE_CHECKING:``. Below a module's
docstring the import goes on the next line, with no blank line between them and one
after it, as ruled by the owner in review of :pr:`4515` (:issue:`4493`). A module with
no docstring takes it as its first line, or one blank line below the comments that
open the module, with one blank line after it. The :mod:`pcapkit.vendor` templates
render the import so into each :mod:`pcapkit.const` module.
:file:`tests/project/test_future_annotations_4493_unit.py` checks the import, where it
sits, and that no annotation is quoted, and
:file:`tests/project/test_annotation_names.py` that every name an annotation uses is
one its module binds. The rule binds new and edited annotations; the existing ones
are rewritten on :issue:`4271`. One reader tells the spellings apart:
:meth:`Info.from_dict <pcapkit.corekit.infoclass.Info.from_dict>` resolves
annotations at run time, where a name imported only for type checking is absent, so
it rebuilds a nested :class:`~pcapkit.corekit.infoclass.Info` from ``X | None`` but
not from ``Optional[X]``, and from neither ``list[X]`` nor ``List[X]``. So changing
an :class:`~pcapkit.corekit.infoclass.Info` field's annotation between
``Optional[X]`` and ``X | None`` changes what ``from_dict`` returns for that field,
and such an edit must keep
:file:`tests/corekit/test_info_annotation_spelling_4269_unit.py`, which pins those
cases, and the field's own round-trip tests green. A class's own annotations are read
with :func:`inspect.get_annotations`, not off its ``__annotations__`` attribute, which
for a class annotating nothing under a metaclass that annotates is its base's dict;
the documentation build gives such a class a dict of its own
(``unshare_annotations`` in :file:`docs/source/conf.py`).
