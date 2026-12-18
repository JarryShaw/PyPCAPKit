File Extractor
==============

.. module:: pcapkit.foundation.extraction

:mod:`pcapkit.foundation.extraction` contains
:class:`~pcapkit.foundation.extraction.Extractor`, which reads a capture file
and dissects its frames, dumping, reassembling and tracing them as asked, with
the settings :mod:`~pcapkit.foundation.options` holds.

.. seealso::

   |pypcap|_, |pcap-ct|_ and |pypcapfile|_ are supported by
   :class:`pcapkit.foundation.engines.pypcap.PyPCAP` (``engine='pypcap'``),
   :class:`pcapkit.foundation.engines.pcap_ct.PCAP_CT` (``engine='pcap_ct'``)
   and :class:`pcapkit.foundation.engines.pypcapfile.PyPCAPFile`
   (``engine='pypcapfile'``), each with gaps against the :term:`default engine`
   that :ref:`engine-gaps` tabulates; :ref:`engine-prerequisites` gives what
   each needs installed.

An extraction runs in this order:

.. mermaid::

   ---
   config:
     flowchart:
       wrappingWidth: 300
     themeCSS: ".cluster-label div { max-width: none !important; }"
   ---
   flowchart TD
       accTitle: The Extraction Lifecycle
       accDescr {
           Flowchart: Extractor(...) settles the engine, then make_name() sets the
           input, output and format, raising FormatError for a format with no dumper.
           Inside the constructor's try, it peeks the input's magic number, run() starts
           the chosen engine, or the built-in one the magic number names, engine.run()
           reads the file header and _open_output() opens the output writer, then under
           auto record_frames() calls read_frame() until EOF, and otherwise the caller
           drives it with next(extractor) or extractor(). engine.read_frame() gives a
           frame, which takes the steps in the graph below, or, on EOFError or
           StopIteration, an ExtractionWarning that EOF is reached, reading on under
           stream.no_eof while the input is still producing, and else _cleanup()
           finishes every flow tracer, closes the input if this class opened it and
           closes the engine. A raise inside the try, or from read_frame() under auto,
           calls _cleanup(failed=True) and is re-raised, the input and engine released
           and tracing not finished.
       }

       INIT["Extractor(...)"]
       SEL["settle the engine<br/>see the selection graph"]
       NAME["make_name(): input,<br/>output and format<br/>FormatError for a format<br/>with no dumper"]
       MAGIC["peek the input's<br/>magic number"]
       RUN["run(): the chosen engine,<br/>or the built-in one<br/>the magic number names"]
       HDR["engine.run():<br/>read the file header"]
       OPEN["_open_output():<br/>open the output writer"]
       A{"auto?"}
       LOOP["record_frames():<br/>read_frame() until EOF"]
       MAN["the caller drives it<br/>next(extractor)<br/>or extractor()"]
       RF["engine.read_frame()"]
       PER["the frame's steps,<br/>in the graph below"]
       EOF{"stream.no_eof,<br/>and the input<br/>still producing?"}
       CLEAN["_cleanup(): every<br/>flow tracer finished,<br/>the input closed if<br/>this class opened it,<br/>the engine closed"]
       FAIL["_cleanup(failed=True),<br/>then re-raised<br/>input and engine released,<br/>tracing not finished"]

       subgraph TRY ["inside the constructor's try"]
           direction TB
           MAGIC
           RUN
           HDR
           OPEN
           A
           LOOP
       end

       INIT --> SEL --> NAME --> MAGIC --> RUN --> HDR --> OPEN --> A
       A -->|yes| LOOP --> RF
       A -->|no| MAN --> RF
       RF -->|"a frame"| PER
       RF -->|"EOFError or StopIteration<br/>ExtractionWarning:<br/>EOF reached"| EOF
       EOF -->|yes| RF
       EOF -->|no| CLEAN
       TRY -.->|"raises"| FAIL
       TRY ~~~ FAIL
       RF -.->|"raises,<br/>under auto"| FAIL
       EOF ~~~ FAIL

       click SEL "engines/index.html#engine-selection"
       click NAME "extraction.html#pcapkit.foundation.extraction.Extractor.make_name"
       click RUN "extraction.html#pcapkit.foundation.extraction.Extractor.run"
       click OPEN "extraction.html#pcapkit.foundation.extraction.Extractor._open_output"
       click LOOP "extraction.html#pcapkit.foundation.extraction.Extractor.record_frames"
       click RF "engines/builtin.html#pcapkit.foundation.engines.pcap.PCAP.read_frame"
       click CLEAN "extraction.html#pcapkit.foundation.extraction.Extractor._cleanup"
       click FAIL "extraction.html#pcapkit.foundation.extraction.Extractor._cleanup"

A built-in engine's
:meth:`~pcapkit.foundation.engines.engine.EngineBase.read_frame` takes each frame
through these steps; a third-party engine implements its own:

.. mermaid::

   ---
   config:
     themeCSS: ".cluster-label div { max-width: none !important; }"
   ---
   flowchart TD
       accTitle: Per-Frame Steps
       accDescr {
           Flowchart: in the built-in engines, each frame engine.read_frame() gives is
           parsed under layer= and protocol=, counted, then passed to the verbose
           callback. Under dump it is written, a file per frame under dump.files, else
           to the one output, under reassembly the engine's toolkit adapters feed each
           enabled reassembler, under traceflow each enabled flow tracer, and under
           store it is kept in .frame, then read on under auto, or else returned to the
           caller.
       }

       RF["engine.read_frame()"]
       NEXT["the frame: read on<br/>under auto, else<br/>returned to the caller"]

       subgraph frame ["Per frame, in the built-in engines"]
           direction TB
           F1["parse the next frame,<br/>under layer=<br/>and protocol="]
           F2["count it, then<br/>the verbose callback"]
           F3{"dump?"}
           F3W["write it: a file per frame<br/>under dump.files,<br/>else the one output"]
           F4{"reassembly?"}
           F4R["the engine's toolkit<br/>adapters feed each<br/>enabled reassembler"]
           F5{"traceflow?"}
           F5T["the engine's toolkit<br/>adapters feed each<br/>enabled flow tracer"]
           F6{"store?"}
           F6S["kept in .frame"]
           F1 --> F2 --> F3
           F3 -->|yes| F3W --> F4
           F3 -->|no| F4
           F4 -->|yes| F4R --> F5
           F4 -->|no| F5
           F5 -->|yes| F5T --> F6
           F5 -->|no| F6
           F6 -->|yes| F6S
       end

       RF -->|"a frame"| F1
       F6S --> NEXT
       F6 -->|no| NEXT

       click RF "engines/builtin.html#pcapkit.foundation.engines.pcap.PCAP.read_frame"

.. autoclass:: pcapkit.foundation.extraction.Extractor
   :no-members:
   :show-inheritance:

   .. autoattribute:: _ifnm
   .. autoattribute:: _ofnm
   .. autoattribute:: _fext
   .. autoattribute:: _flag_a
   .. autoattribute:: _flag_d
   .. autoattribute:: _flag_e
   .. autoattribute:: _flag_f
   .. autoattribute:: _flag_q
   .. autoattribute:: _flag_o
   .. autoattribute:: _flag_r
   .. autoattribute:: _flag_t
   .. autoattribute:: _flag_v
   .. autoattribute:: _flag_n
   .. autoattribute:: _flag_s
   .. autoattribute:: _vfunc
   .. autoattribute:: _vfunc_default
   .. autoattribute:: _frnum
   .. autoattribute:: _frame
   .. autoattribute:: _reasm
   .. autoattribute:: _trace
   .. autoattribute:: _exptl
   .. autoattribute:: _exlyr
   .. autoattribute:: _exctx
   .. autoattribute:: _exnam
   .. autoattribute:: _exeng
   .. autoattribute:: _ifile
   .. autoattribute:: _finalizer
   .. autoattribute:: _ofile
   .. autoattribute:: _eof_mark
   .. autoattribute:: _magic
   .. autoattribute:: _offmt

   .. rubric:: Defaults

   .. autoattribute:: __output__
      :no-value:
   .. autoattribute:: __engine__
      :no-value:
   .. autoattribute:: __reassembly__
      :no-value:
   .. autoattribute:: __traceflow__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: length
   .. autoproperty:: format
   .. autoproperty:: input
   .. autoproperty:: output
   .. autoproperty:: frame
   .. autoproperty:: reassembly
   .. autoproperty:: traceflow
   .. autoproperty:: engine
   .. autoproperty:: magic_number

   .. rubric:: Methods

   .. automethod:: register_dumper
   .. automethod:: register_engine
   .. automethod:: register_reassembly
   .. automethod:: make_reassembly

   .. automethod:: register_traceflow
   .. automethod:: make_traceflow

   .. automethod:: run

   .. automethod:: import_test
   .. automethod:: make_name

   .. automethod:: record_header
   .. automethod:: record_frames

   .. rubric:: Data Models

   .. automethod:: __init__
   .. automethod:: __iter__
   .. automethod:: __next__
   .. automethod:: __call__

   .. automethod:: __enter__
   .. automethod:: __exit__
   .. automethod:: __del__

   .. rubric:: Utilities

   .. automethod:: _register_internal_engine
   .. automethod:: _open_output
   .. automethod:: _owns_input
   .. automethod:: _note_eof_progress
   .. automethod:: _cleanup
   .. automethod:: _release

Type Variables
--------------

.. data:: _P
   :type: typing.Any

   Frame type the extractor yields, as read by its engine.
