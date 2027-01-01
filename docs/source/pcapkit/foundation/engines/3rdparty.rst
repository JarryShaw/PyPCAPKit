=================
3rd-Party Engines
=================

Scapy Support
=============

.. module:: pcapkit.foundation.engines.scapy

The `Scapy`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. note::

   Constructing this engine imports ``scapy.all``, whose layer modules fill
   `Scapy`_'s layer registries -- ``conf.l2types`` and the ``bind_layers``
   payload table -- as an import side effect. A narrower import leaves them
   empty, and :class:`~scapy.utils.PcapReader` then returns every frame as one
   opaque :class:`~scapy.packet.Raw` layer without raising, saying so only on
   :data:`sys.stderr`. Importing the layer modules by name repairs the link
   layer but leaves the payload table short, so :file:`dhcp.pcapng` still reads
   as ``Ethernet / IP / UDP / Raw``, and such a list goes stale as `Scapy`_ gains
   layer types.

   ``scapy.all`` also loads :mod:`scapy.layers.dcerpc`, which reaches `Scapy`_'s
   TLS layer and there triggers a ``CryptographyDeprecationWarning`` from
   |cryptography|_ about finite-field Diffie-Hellman. :mod:`pcapkit` never runs
   that key-exchange path, but the warning subclasses :exc:`UserWarning` rather
   than :exc:`DeprecationWarning`, so Python's default filters show it.

   :mod:`pcapkit` leaves it unfiltered on purpose: it is `Scapy`_'s to emit and
   the consumer's to silence, like every other category (see
   :mod:`pcapkit.utilities.warnings`)::

      import warnings

      from cryptography.utils import CryptographyDeprecationWarning

      warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)

.. autoclass:: pcapkit.foundation.engines.scapy.Scapy
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _extmp

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame

DPKT Support
============

.. module:: pcapkit.foundation.engines.dpkt

The `DPKT`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. note::

   ``dpkt.pcapng.Reader`` reads only the **first** Interface Description Block
   of a file, and applies its link type and timestamp resolution to every
   packet. This engine therefore reads PCAP-NG with
   :class:`~pcapkit.foundation.engines.dpkt.PCAPNGReader` instead, which
   resolves each packet's link type, ``if_tsresol`` and ``if_tsoffset`` from
   the interface it names, in its own section (:issue:`1379`).

   ``dpkt.pcapng.Reader`` also skips Simple Packet Blocks, which `DPKT`_ has no
   type for; :class:`~pcapkit.foundation.engines.dpkt.PCAPNGReader` reads them
   through :mod:`pcapkit`'s own :class:`~pcapkit.protocols.misc.pcapng.protocol.PCAPNG`
   and, since the block carries no timestamp, dates them 0 (:issue:`1520`).

.. autoclass:: pcapkit.foundation.engines.dpkt.DPKT
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _extmp

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame

.. autoclass:: pcapkit.foundation.engines.dpkt.PCAPNGReader
   :members: datalink
   :show-inheritance:

PyShark Support
===============

.. module:: pcapkit.foundation.engines.pyshark

The `PyShark`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. important::

   `PyShark`_ imports cleanly with its Python ceiling or :program:`tshark`
   unmet, and fails only when used, so
   :meth:`~pcapkit.foundation.engines.pyshark.PyShark.unsupported_reason` checks
   both up front.

   **Python 3.13 or older.** |pyshark|_ 0.6 builds its event loop with
   ``asyncio.get_event_loop_policy().get_event_loop()``. With no running loop,
   3.10 and 3.11 return a loop silently, 3.12 returns one with a
   :exc:`DeprecationWarning`, and **3.14 raises**
   ``RuntimeError: There is no current event loop in thread 'MainThread'``; it
   extracts a capture on 3.13.

   **Wireshark's** :program:`tshark` **binary.** |pyshark|_ shells out to it and
   parses nothing itself. It need not be on :envvar:`PATH`: |pyshark|_ consults
   ``tshark_path`` in its :file:`config.ini` first, then :envvar:`PATH` on POSIX,
   both Program Files directories on Windows, and
   :file:`/Applications/Wireshark.app` on macOS. The check uses |pyshark|_'s own
   resolver, so a configured install off :envvar:`PATH` is not refused.

   **Read access under AppArmor.** From Ubuntu 25.04, :program:`tshark` runs
   confined by an enforcing AppArmor profile, :file:`/etc/apparmor.d/tshark`,
   which reads captures only under :file:`/tmp`, so a capture anywhere else
   fails with *You don't have permission to read the file* -- which |pyshark|_
   raises as ``TSharkCrashException``. The check above cannot see this. To allow
   a directory, add a rule for it to the profile's local include and reload the
   profile:

   .. code-block:: shell

      echo 'file r /path/to/captures/**,' | sudo tee -a /etc/apparmor.d/local/tshark
      sudo apparmor_parser -r /etc/apparmor.d/tshark

.. autoclass:: pcapkit.foundation.engines.pyshark.PyShark
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _extmp

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__
   .. autoattribute:: PYTHON_CEILING

   .. rubric:: Availability

   .. automethod:: unsupported_reason

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame
   .. automethod:: close

PyPCAP Support
==============

.. module:: pcapkit.foundation.engines.pypcap

The `PyPCAP`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. important::

   `PyPCAP`_ publishes no wheels, so installing it compiles a C extension, which
   needs both the :manpage:`libpcap(3)` headers and its shared library. It is
   therefore **not** in the ``all`` extra; install it on its own once libpcap is
   present:

   .. code-block:: shell

      pip install pypcapkit[PyPCAP]

   **On Python 3.12 and newer it cannot be installed at all**, which is why the
   extra carries a ``python_version < '3.12'`` marker. `PyPCAP`_ 1.3.0 ships a
   ``pcap.c`` pre-generated by Cython 0.29.32 and never runs Cython at build
   time, and that generated C does not compile against the 3.12+ C API. With
   libpcap present:

   ===============  ===============================================================
   Python           ``pip install pypcap``
   ===============  ===============================================================
   3.10             ✅ builds, imports
   3.11             ✅ builds, imports
   3.12             ❌ ``ob_digit``, ``curexc_traceback``
   3.14             ❌ those, plus ``ma_version_tag`` and the
                    ``_PyLong_AsByteArray`` arity
   ===============  ===============================================================

   Upstream is unmaintained (see `pynetwork/pypcap#116
   <https://github.com/pynetwork/pypcap/issues/116>`_), so the cap is not
   expected to lift. Use
   :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` on 3.12 and newer.

.. _pcap-module:

.. important::

   `pcap-ct`_ installs the same top-level ``pcap`` module as `PyPCAP`_. This
   engine therefore checks which of the two it got and raises
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` when it is `pcap-ct`_,
   naming ``engine='pcap_ct'`` in the message. Running `pcap-ct`_ under the
   :class:`~pcapkit.foundation.engines.pypcap.PyPCAP` name would misreport the
   engine in use, whose install requirements and version coverage differ.

   A |pcap|_ module that is installed but cannot load -- its import raises
   :exc:`OSError`, say, because no :manpage:`libpcap(3)` can be found -- is reported
   the same way :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` reports it, so the
   extraction falls back to the :term:`default engine` with a warning instead of
   aborting (:issue:`2132`).

.. important::

   `PyPCAP`_ is a :manpage:`libpcap(3)` binding aimed primarily at live capture.
   Offline it performs **no protocol dissection**: each frame is the
   ``(timestamp, bytes)`` pair that :c:func:`pcap_next_ex` produced. The engine
   therefore ships no reassembly or flow tracing adapter, and disables either --
   with an :class:`~pcapkit.utilities.warnings.AttributeWarning` -- when
   requested, unless an adapter is registered on it with
   :meth:`~pcapkit.foundation.engines.engine.EngineBase.register_reassembly` or
   :meth:`~pcapkit.foundation.engines.engine.EngineBase.register_traceflow`.

   The engine also reads PCAP savefiles only, and only from a file on disk.
   PCAP-NG is rejected with a
   :exc:`~pcapkit.utilities.exceptions.FormatError`, because
   :manpage:`libpcap(3)` opens such a file without complaint and then yields no
   frames at all; and a non-file input is rejected with an
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall`, because
   :c:func:`pcap_open_offline` opens a savefile by *name*.

.. autoclass:: pcapkit.foundation.engines.pypcap.PyPCAP
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _extmp
   .. autoattribute:: _dlink
   .. autoattribute:: _closed
   .. autoattribute:: _backend

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __engine_distribution__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__

   .. rubric:: Availability

   .. automethod:: unsupported_reason

   .. rubric:: Properties

   .. autoproperty:: dlink
   .. autoproperty:: backend

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame
   .. automethod:: close

pcap-ct Support
===============

.. module:: pcapkit.foundation.engines.pcap_ct

The `pcap-ct`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. _libpcap: https://pypi.org/project/libpcap/

.. important::

   `pcap-ct`_ is an independent :mod:`ctypes` reimplementation of the `PyPCAP`_
   interface, by a different author, on top of the `libpcap`_ distribution. It is
   a **separate engine** rather than a second backend for
   :class:`~pcapkit.foundation.engines.pypcap.PyPCAP`: select it with
   ``engine='pcap_ct'``.

   It exists for coverage. Upstream `PyPCAP`_ stops at Python 3.11 (see
   `PyPCAP Support`_ above), while `pcap-ct`_ and `libpcap`_ both publish
   ``py3-none-any`` wheels, so **installing** this engine needs no compiler and
   no ``pcap.h``:

   .. code-block:: shell

      pip install pypcapkit[PCAP_CT]

   The two extras' markers split the supported interpreters between them:

   =========================================================================  ==================
   Engine                                                                     Python
   =========================================================================  ==================
   :class:`~pcapkit.foundation.engines.pypcap.PyPCAP` (``pypcap``)             below 3.12
   :class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` (``pcap-ct``)          3.10 and newer
   =========================================================================  ==================

.. warning::

   **A system** :manpage:`libpcap(3)` **is still required at run time.**
   `libpcap`_ ships a vendored
   :file:`libpcap.so` under ``_platform/{linux,macos,windows}/`` but does **not**
   use it by default: its :file:`libpcap.cfg` reads ``LIBPCAP = None`` as
   published, which sends the loader to :func:`ctypes.util.find_library`, so what
   gets mapped is the host's ``libpcap.so.1``.

   The library mapped therefore follows the interpreter's loader search path, so
   the same wheel can load different ``libpcap`` versions under different
   interpreters. Setting ``LIBPCAP = tcpdump`` in
   :file:`libpcap.cfg` selects the vendored copy instead.

   With no system :manpage:`libpcap(3)` at all, ``import pcap`` raises
   :exc:`OSError` rather than :exc:`ImportError`, which would escape
   :meth:`Extractor.import_test
   <pcapkit.foundation.extraction.Extractor.import_test>` and abort the
   extraction. :meth:`PCAP_CT.unsupported_reason
   <pcapkit.foundation.engines.pcap_ct.PCAP_CT.unsupported_reason>` detects it and
   reports it as an ordinary "engine unavailable", so the extraction falls back to
   the :term:`default engine` with a warning naming the missing library.

.. warning::

   **Both distributions are pre-releases only** (``pcap-ct`` 1.3.0b3, ``libpcap``
   1.11.0b29), which is also why ``pip install`` resolves them without
   ``--pre``. ``pcap-ct`` documents itself as tracking the `PyPCAP`_ **1.2.3**
   interface rather than 1.3.0.

   Every attribute this engine touches -- the ``pcap.pcap(name=..., promisc=...)``
   constructor, ``pcap.pcap.datalink``, iteration yielding
   ``(timestamp, bytes)``, and ``pcap.pcap.close`` -- is present on both and
   behaves identically, byte for byte and timestamp for timestamp, on
   ``pcap-ct`` 1.3.0b3 against ``pypcap`` 1.3.0 -- a statement about those
   versions, not a guarantee from upstream. ``PCAP_CT`` is therefore not
   included in the ``all`` extra: a beta should be asked for by name.

.. important::

   Being the same interface, `pcap-ct`_ has the same limits. It performs **no
   protocol dissection**: each frame is the ``(timestamp, bytes)`` pair that
   :c:func:`pcap_next_ex` produced. It therefore ships no reassembly or flow
   tracing adapter either, and disables or feeds each as
   :class:`~pcapkit.foundation.engines.pypcap.PyPCAP` does; the adapters in
   :mod:`pcapkit.toolkit.pcap_ct` raise
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` rather than fail
   obscurely. It also reads from a file on disk only, because
   :c:func:`pcap_open_offline` opens a savefile by *name*; a non-file input is
   rejected with an :exc:`~pcapkit.utilities.exceptions.UnsupportedCall`.

   The timestamp is seconds since the epoch as a :class:`float`. `pcap-ct`_ opens
   savefiles asking for nanosecond precision via
   :c:func:`pcap_open_offline_with_tstamp_precision`, so a microsecond-resolution
   savefile is scaled up by :manpage:`libpcap(3)` rather than truncated.

.. note::

   Both engines reject PCAP-NG with a
   :exc:`~pcapkit.utilities.exceptions.FormatError`, because accepting it would
   be *unpredictable* rather than merely limited. :manpage:`libpcap(3)` can read
   a PCAP-NG savefile, but how well depends on the version the host provides --
   which, per the warning above, the `libpcap`_ wheel does not pin. Reading
   :file:`examples/captures/dhcp.pcapng`:

   ================  ===========================================================
   System libpcap    Result
   ================  ===========================================================
   1.11.0            ✅ the same frames and the same sub-second timestamps as
                     :class:`~pcapkit.foundation.engines.pcapng.PCAPNG`
   1.5.3             ❌ the same frames, but nonsense sub-second timestamps
                     (``1102274184.0000002`` and the like), silently and with no
                     error
   ================  ===========================================================

   Even on a good version, :c:func:`pcap_datalink` reports a single link type for
   the whole file, so a capture whose interfaces differ would have one interface's
   link type applied to every frame.
   :class:`~pcapkit.foundation.engines.pcapng.PCAPNG` reads the per-interface
   blocks properly and does not depend on the host's library at all, so PCAP-NG is
   routed there rather than read approximately -- or wrongly -- here.

.. autoclass:: pcapkit.foundation.engines.pcap_ct.PCAP_CT
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _handle
   .. autoattribute:: _extmp
   .. autoattribute:: _dlink
   .. autoattribute:: _closed
   .. autoattribute:: _backend

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __engine_distribution__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__

   .. rubric:: Availability

   .. automethod:: unsupported_reason

   .. rubric:: Properties

   .. autoproperty:: dlink
   .. autoproperty:: backend

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame
   .. automethod:: close

PyPCAPFile Support
==================

.. module:: pcapkit.foundation.engines.pypcapfile

The `PyPCAPFile`_ engine for :class:`~pcapkit.foundation.extraction.Extractor`.

.. important::

   `PyPCAPFile`_ is a pure Python savefile reader that decodes Ethernet, IPv4,
   TCP and UDP and nothing else. IPv6 and SCTP reassembly and SCTP flow tracing
   are therefore unavailable, as are DTLS and UDP FRAG reassembly, which read
   :mod:`pcapkit`'s own DTLS and UDP layers, and all are disabled -- with an
   :class:`~pcapkit.utilities.warnings.AttributeWarning` -- when requested; IPv4,
   TCP and TLS reassembly and TCP, UDP and IP flow tracing remain available.
   PCAP-NG is rejected with a :exc:`~pcapkit.utilities.exceptions.FormatError`.
   `PyPCAPFile`_ 0.12.0 drops every record of a big-endian savefile, every
   record from a zero-length one on, and a truncated final record, so the engine
   reads the records itself, into `PyPCAPFile`_'s own packet objects -- see
   :meth:`~pcapkit.foundation.engines.pypcapfile.PyPCAPFile._read_records`.

.. autoclass:: pcapkit.foundation.engines.pypcapfile.PyPCAPFile
   :no-members:
   :show-inheritance:

   .. autoattribute:: _expkg
   .. autoattribute:: _extmp
   .. autoattribute:: _dlink
   .. autoattribute:: _declf

   .. autoattribute:: LAYERS
   .. autoattribute:: PYTHON_CEILING

   .. rubric:: Defaults

   .. autoattribute:: __engine_name__
   .. autoattribute:: __engine_module__
   .. autoattribute:: __reassembly__
   .. autoattribute:: __traceflow__

   .. rubric:: Properties

   .. autoproperty:: dlink

   .. rubric:: Availability

   .. automethod:: unsupported_reason

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Methods

   .. automethod:: run
   .. automethod:: read_frame

Internal Definitions
--------------------

.. automethod:: pcapkit.foundation.engines.pypcapfile.PyPCAPFile._get_decoder
.. automethod:: pcapkit.foundation.engines.pypcapfile.PyPCAPFile._read_records
.. automethod:: pcapkit.foundation.engines.pypcapfile.PyPCAPFile._decode

Backend Detection
=================

.. module:: pcapkit.foundation.engines._pcap_backend

`PyPCAP`_, a Cython extension module, and `pcap-ct`_, a :mod:`ctypes` package,
both install a top-level |pcap|_ module, so ``import pcap`` resolves to whichever
the import system finds first. This module tells
:class:`~pcapkit.foundation.engines.pypcap.PyPCAP` and
:class:`~pcapkit.foundation.engines.pcap_ct.PCAP_CT` which one they got, shared
so the two engines cannot disagree. It only detects, and imports nothing from
:mod:`pcapkit` but :mod:`pcapkit.corekit.infoclass`, which imports nothing from
:mod:`pcapkit.foundation`, so it cannot introduce an import cycle.

.. autodata:: pcapkit.foundation.engines._pcap_backend.PYPCAP

.. autodata:: pcapkit.foundation.engines._pcap_backend.PCAP_CT

.. autodata:: pcapkit.foundation.engines._pcap_backend.DISTRIBUTIONS

.. autodata:: pcapkit.foundation.engines._pcap_backend.ENGINE_NAMES

.. autoclass:: pcapkit.foundation.engines._pcap_backend.Probe
   :no-members:
   :show-inheritance:

   .. note::

      This is an :class:`~pcapkit.corekit.infoclass.Info` subclass, so it is a
      :class:`~collections.abc.Mapping` rather than a :class:`tuple`: its fields
      are reached by name, not by position, and it cannot be unpacked as a
      sequence.

   .. autoattribute:: name
   .. autoattribute:: version
   .. autoattribute:: origin
   .. autoattribute:: failure
   .. autoattribute:: missing
   .. autoattribute:: installed

   .. automethod:: describe

.. autoclass:: pcapkit.foundation.engines._pcap_backend.Memo
   :no-members:

   .. autoattribute:: found

.. autofunction:: pcapkit.foundation.engines._pcap_backend.probe

.. autofunction:: pcapkit.foundation.engines._pcap_backend.identify

.. autofunction:: pcapkit.foundation.engines._pcap_backend.installed_distributions

.. autofunction:: pcapkit.foundation.engines._pcap_backend.wrong_backend_reason

.. autofunction:: pcapkit.foundation.engines._pcap_backend.engine_reason

.. autofunction:: pcapkit.foundation.engines._pcap_backend.collision_reason

Internal Definitions
--------------------

.. autofunction:: pcapkit.foundation.engines._pcap_backend._purge
