GitHub Actions Workflows
========================

.. important::

   The workflows under :file:`.github/workflows/` trigger each other, and no
   single ``on:`` block shows what another workflow's completion starts. This
   page is the repository-wide graph; the release pipeline, job by job, is on
   :doc:`releasing`.

At a Glance
-----------

.. list-table::
   :header-rows: 1

   * - Workflow
     - File
     - ``push``
     - ``pull_request``
     - ``schedule``
     - ``workflow_run`` (from)
     - other
   * - CodeQL
     - :file:`codeql-analysis.yml`
     - ``main``, ``develop``
     - ``main``, ``develop``
     - Sat 02:00
     - --
     - --
   * - Unit Tests
     - :file:`unit-tests.yml`
     - ``main``, ``develop``
     - ``main``, ``develop``
     - --
     - --
     - ``workflow_call`` (reusable)
   * - Experimental Tests
     - :file:`experimental.yml`
     - ``main``, ``develop``
     - ``main``, ``develop``
     - --
     - --
     - --
   * - Python Compatibility
     - :file:`python-compatibility.yml`
     - ``main``, ``develop``
     - ``main``, ``develop``
     - Sat 04:00
     - --
     - --
   * - Lint
     - :file:`lint.yml`
     - --
     - ``main``, ``develop``
     - Sat 06:00
     - --
     - ``workflow_dispatch``
   * - Vendor Update
     - :file:`cron-vendor.yml`
     - --
     - --
     - Sat 10:00
     - **Unit Tests**
     - ``workflow_dispatch``
   * - Conda Update
     - :file:`cron-conda.yml`
     - --
     - --
     - Sat 18:00
     - **Unit Tests**
     - ``workflow_dispatch``
   * - GitHub Pages
     - :file:`deploy-pages.yml`
     - --
     - ``main``, ``develop``
     - Sat 02:00
     - **Unit Tests**
     - ``workflow_dispatch``
   * - Cron Head
     - :file:`cron-head.yml`
     - --
     - --
     - --
     - --
     - ``workflow_call`` (reusable)
   * - Create Release
     - :file:`create-release.yml`
     - tags ``v*``
     - --
     - --
     - **Vendor Update**
     - --
   * - Conda Dry Run
     - :file:`conda-dry-run.yml`
     - --
     - ``main``, ``develop``
     - --
     - --
     - ``workflow_dispatch``
   * - Project Status
     - :file:`project-status.yml`
     - --
     - --
     - daily 00:37
     - --
     - ``issues``, ``pull_request_target``, ``workflow_dispatch``
   * - Project Status on Release
     - :file:`project-status-on-release.yml`
     - --
     - --
     - --
     - --
     - ``release``
   * - Milestone
     - :file:`milestone.yml`
     - --
     - --
     - --
     - --
     - ``issues``, ``pull_request_target``, ``workflow_dispatch``
   * - Coverage Comment
     - :file:`coverage-comment.yml`
     - --
     - --
     - --
     - **Unit Tests**
     - --
   * - CI Reports
     - :file:`ci-reports.yml`
     - --
     - --
     - --
     - **Experimental Tests**, **Python Compatibility**
     - --
   * - Experimental Re-run
     - :file:`experimental-rerun.yml`
     - --
     - --
     - --
     - **Experimental Tests**
     - --
   * - CI Timing
     - :file:`ci-timing.yml`
     - --
     - --
     - Mon 07:23
     - --
     - ``workflow_dispatch``
   * - Python Versions
     - :file:`cron-python-versions.yml`
     - --
     - --
     - Mon 05:41
     - --
     - ``workflow_dispatch``
   * - Issue and PR Kinds
     - :file:`cron-issue-pr-kinds.yml`
     - --
     - --
     - Mon 06:17
     - --
     - ``workflow_dispatch``
   * - Sync Develop
     - :file:`sync-develop.yml`
     - ``main``
     - --
     - --
     - --
     - ``workflow_dispatch``
   * - Stable Branch
     - :file:`stable-branch.yml`
     - ``main``
     - --
     - --
     - --
     - ``workflow_dispatch``
   * - Engine Benchmark
     - :file:`benchmark.yml`
     - --
     - --
     - Wed 03:17
     - --
     - ``workflow_dispatch``

.. note::

   Only Coverage Comment, CI Reports and Experimental Re-run fire *exclusively* on
   ``workflow_run``, having nothing to do without a completed run to report or re-run.
   Every other workflow
   with one pairs it with a direct trigger -- a Saturday ``schedule`` for Vendor
   Update, Conda Update and GitHub Pages, a ``v*`` tag push for Create Release --
   for when no upstream run exists to chain from.

``develop`` **carries the next minor or major release, and** ``main`` **stays the
released line** (:issue:`2942`, :ref:`release-lines`). The test workflows run on both
branches, and the publishing ones on ``main`` alone: Vendor Update, Conda Update and
GitHub Pages each skip a Unit Tests run whose ``.head_branch`` is not ``main``, so the
Create Release run that follows releases nothing, as for a pull request's run. GitHub
Pages builds the docs for a pull request to either branch and publishes none, as
``publish-pages`` skips every ``pull_request`` run; ``develop``'s build is on Read the
Docs alone (`Documentation Hosting (#3077)`_). Every schedule runs on ``main``, the
default branch.

The Graph
---------

Solid arrows are direct triggers (``push``, ``pull_request``, ``schedule``,
``workflow_dispatch``, ``issues``, ``pull_request_target``, ``release``), drawn in the
first graph with a node for each schedule time. The second graph is the edges from one
workflow to another. Thick arrows are ``workflow_run`` edges, a *separate* run
started only once the upstream run has completed. Dotted arrows are ``uses:``
edges, a reusable-workflow call that runs *inside* the caller's run, sharing its
run id. A solid arrow there is a ``workflow_dispatch`` one workflow raises through the
API, a separate run as well.

.. image:: /_static/diagrams/workflow-triggers.svg
   :alt: Each workflow under .github/workflows below the triggers that start it: push
      and pull_request branches, a v* tag, schedule times, workflow_dispatch, issues,
      pull_request_target and a published release
   :class: only-light

.. image:: /_static/diagrams/workflow-triggers-dark.svg
   :alt: Each workflow under .github/workflows below the triggers that start it: push
      and pull_request branches, a v* tag, schedule times, workflow_dispatch, issues,
      pull_request_target and a published release
   :class: only-dark

.. image:: /_static/diagrams/workflow-chains.svg
   :alt: The edges between workflows: workflow_run edges from Unit Tests, Vendor Update,
      Python Compatibility and Experimental Tests, uses: calls from Vendor Update, Conda
      Update and GitHub Pages into Cron Head and from Cron Head and Create Release into
      Unit Tests, and Project Status on Release dispatching Project Status
   :class: only-light

.. image:: /_static/diagrams/workflow-chains-dark.svg
   :alt: The edges between workflows: workflow_run edges from Unit Tests, Vendor Update,
      Python Compatibility and Experimental Tests, uses: calls from Vendor Update, Conda
      Update and GitHub Pages into Cron Head and from Cron Head and Create Release into
      Unit Tests, and Project Status on Release dispatching Project Status
   :class: only-dark

The double relationship between **Unit Tests** and the dependants that also
call it is deliberate, not redundant. Vendor Update, Conda Update and GitHub Pages
each call **Cron Head** as their ``head`` job (dotted, above), and its test gate
calls ``unit-tests.yml`` with ``gate-only: true`` **only when the caller's
trigger is** ``schedule`` or ``workflow_dispatch`` -- the gate's ``if:`` skips
``workflow_run`` and ``pull_request`` -- so only on the Saturday path and a
manual run, where no completed Unit Tests run exists yet to read a verdict from. On the ``workflow_run`` path (thick
arrows), each reads the verdict Unit Tests already reached instead of re-running
the gate a second time, and acts on it only once the head's ``verdict`` job,
described under the edge list below, says it is a verdict on the commit it
builds (:issue:`1967`). Create
Release has no ``schedule``, and its gate job's ``if:`` reads ``version_check``'s evidence
rather than the event, so its gate can run whichever way the run was raised, once
``version_check`` itself has passed: on a ``v*`` tag push, and on a
``workflow_run`` from Vendor Update when some target is not yet published
(:doc:`releasing` gives the conditions).

``workflow_run`` Edges
----------------------

Each edge cites the ``on:`` block it comes from, so grepping those blocks
re-derives the list:

* ``.github/workflows/cron-vendor.yml``, its ``workflow_run`` trigger --
  **Vendor Update** fires on completion of **Unit Tests**.
* ``.github/workflows/cron-conda.yml``, its ``workflow_run`` trigger --
  **Conda Update** fires on completion of **Unit Tests**.
* ``.github/workflows/deploy-pages.yml``, its ``workflow_run`` trigger --
  **GitHub Pages** fires on completion of **Unit Tests**.
* ``.github/workflows/create-release.yml``, its ``workflow_run`` trigger --
  **Create Release** fires on completion of **Vendor Update**.
* ``.github/workflows/coverage-comment.yml``, its ``workflow_run`` trigger --
  **Coverage Comment** fires on completion of **Unit Tests**.
* ``.github/workflows/ci-reports.yml``, its ``workflow_run`` trigger --
  **CI Reports** fires on completion of **Experimental Tests** and of **Python
  Compatibility**.
* ``.github/workflows/experimental-rerun.yml``, its ``workflow_run`` trigger --
  **Experimental Re-run** fires on completion of **Experimental Tests** on ``main``
  and ``develop``.

``workflow_run`` fires for *every* completion of the named workflow --
success, failure, or skipped -- and regardless of what triggered it,
including a pull request's own run of Unit Tests. Every
downstream workflow therefore re-checks ``github.event.workflow_run.event``
and ``.head_branch`` (or, for Create Release and Coverage Comment,
``.conclusion``; for CI Reports, the event alone) itself before doing anything
with an outward effect. Only Experimental Re-run filters in its ``on:`` block too,
by ``branches:``, which a fork's branch of the same name passes, so its job checks
the event and the branch again.

Those checks say nothing about *which* commit was verified. A ``workflow_run``
checks out ``github.sha``, ``main``'s tip when the event is raised, not
``github.event.workflow_run.head_sha``, the commit the completed run tested, and
in a merge wave the two differ: Conda Update 38325136710 bumped 2e941bbb7 under
the verdict for 9083163f5 (:issue:`1643`).
So Vendor Update, Conda Update and GitHub Pages each run Cron Head's ``verdict``
job first, in their ``head`` job, and act only when its ``verified`` output says
the tip is the verified commit, or that commit plus bot commits
to ``conda/build`` and ``conda/requirements.txt`` alone; otherwise they skip, and
the tip's own Unit Tests run raises them again. Vendor Update's run still
concludes ``success`` then, since ``verdict`` ran, so Create Release reads its
``vendor-update`` job to tell it from a real one
(:issue:`1748`). The rule and its evidence are in
``util/verdict_covers_checkout.py``. Conda Update also writes after the
checkout, so it applies the same rule a second time: its push rebases onto
``main``'s tip only when the commits that brings in pass it, and otherwise
pushes nothing, and Conda Tag tags the commit that push landed rather than the
tip (:issue:`1632`).

Vendor Update's own commit raises it again, through the Unit Tests run of its push.
The commit bumps the version only when the crawl changed code; a comment- or
docstring-only commit is "Updated vendor documentation without a version bump", so
the Create Release run that follows has nothing new to publish (:issue:`1674`). A
crawl raised by such a commit does not commit comment changes on top of it, so
documentation commits cannot chain. The rule is in
``util/vendor_code_changed.py``. A bump commit carries every module the crawl
wrote, a new one included, so the crawl it raises does not find one untracked
and bump again (:issue:`1685`).

Reusable-Workflow Calls (``uses:``)
-----------------------------------

A ``uses:`` call runs as one of the caller's own jobs, inside its run, rather than
starting a separate run once the caller finishes. The calls target
``unit-tests.yml``, always with ``gate-only: true``, and ``cron-head.yml``:

* ``.github/workflows/create-release.yml``, job ``unit-tests`` -- calls
  ``./.github/workflows/unit-tests.yml`` with ``gate-only: true``.
* ``.github/workflows/cron-head.yml``, job ``unit-tests`` -- calls
  ``./.github/workflows/unit-tests.yml`` with ``gate-only: true``.
* ``.github/workflows/cron-conda.yml``, ``cron-vendor.yml`` and
  ``deploy-pages.yml``, job ``head`` in each -- calls
  ``./.github/workflows/cron-head.yml``, with no inputs. The call's ``verified``
  output is its ``verdict`` job's, and the acting job reads it beside
  ``needs.head.result``.

Cron Head (:issue:`1967`) is
the one copy of the test gate and the ``verdict`` job that Conda Update, Vendor
Update and GitHub Pages share. It holds ``contents: read`` and no
more, which is what each caller grants its ``head`` job and what
``unit-tests.yml`` is called with. Every expression in it reads the caller's ``github`` context, so its jobs decide on
the event that started the caller and check out the caller's ``github.sha``. A
job of the call skips on every path -- the gate everywhere but the schedule and
a manual run, ``verdict`` everywhere but a ``workflow_run`` -- so each acting job keeps
``!cancelled()``, for the reason the skip-cascade section below gives, and
treats a ``head`` result of ``success`` or ``skipped`` as passing and any
other, the undocumented ``abandoned`` of a gate no runner acquired among them,
as blocking (:issue:`4248`).

Their schedules are eight hours apart on Saturdays: GitHub Pages at 02:00,
Vendor Update at 10:00 and Conda Update at 18:00 UTC
(:issue:`1967`). The owner's
ruling kept a schedule on each and allowed them aligned or spread, and nothing
orders them:

* None reads another's output. A Vendor Update push reaches Conda Update and
  GitHub Pages anyway, as a Unit Tests run whose completion raises both on the
  ``workflow_run`` path. Create Release reads only the Vendor Update run that
  triggered it, through its ``vendor_update`` job, so the time of the others
  does not matter to it.
* Aligned, they cost more. With Vendor Update and Conda Update both at 10:00, each
  scheduled pair gated the same commit (:issue:`1967`): Conda Update 39023770904 and
  Vendor Update 39023891165 both gated 44ed96fc3, for twelve and ten minutes. Their
  writing jobs share the ``repository-maintenance``
  group, so ``conda-update`` waited for ``vendor-update`` to finish, and a third
  job joining that group cancels the one pending there.

Spread, each ``head`` gates alone, and Conda Update runs once Vendor Update's
Create Release has had the day to publish, so its ``Check the GitHub release
exists`` step finds the release rather than skipping the GitHub upload
(:issue:`1634`).

To debug Vendor Update, Conda Update or GitHub Pages without waiting for
Saturday, start a manual run on a branch, as in ``gh workflow run cron-conda.yml
--ref <branch>``. A manual run is build-only by default: Cron Head's test gate
and every build and test step the schedule runs still run -- ``conda-build``
builds the dispatched commit with ``conda-update``'s changes applied, and
``conda-test`` and ``conda-test-ktlo`` install that package -- while
``conda-dist`` and every step that
pushes, tags, uploads to an index or a release, deploys or posts a report skip,
no job that runs names an environment, and the Create Release run it raises
releases nothing. :file:`tests/project/test_build_only_dispatch.py`
pins this.

Conda Update's manual run also takes a ``publish`` input, off by default, for
putting a version's missing noarch file on Anaconda (:issue:`2060`, :issue:`3133`). A
scheduled run uploads only a build it bumped, and it bumps only when
``Verify Changed files`` sees a change, which :file:`util/conda_vendor.py` does
not make when no dependency moved. ``gh workflow run cron-conda.yml --ref main
-f publish=true`` therefore runs as the schedule does, through the same test
gate, environments and ``repository-maintenance`` group, but with the build
bumped regardless: ``Decide whether to bump`` says so although nothing changed,
so ``Bump Version``, ``Commit Changes`` and ``Push Changes`` run, ``conda-tag``
tags the pushed commit, ``conda-build`` builds, ``conda-test`` and
``conda-test-ktlo`` install, ``conda-dist`` uploads, the GitHub Release
steps run, and ``discussion`` posts the report as ``scheduled``.

Every publishing bump, scheduled or manual, builds the tree of the ``v*`` tag for
``main``'s version, not ``main``'s (:issue:`2841`). Before the bump,
``Find the release tag`` resolves that tag and
``Check the release tag's dependencies`` compares its :file:`pyproject.toml` with
``main``'s, whose vendored requirements the build uses. Where either finds nothing
to build, a manual run fails, and a scheduled or ``workflow_run`` bump stays green
so the ``main`` run is not red:

.. list-table::
   :header-rows: 1
   :widths: 30 32 38

   * - Found
     - A manual run with ``publish``
     - Any other publishing bump
   * - no ``v*`` tag for the version, as for a dev version
     - fails with an ``::error``, pushing nothing
     - pushed, but neither tagged nor uploaded, with a ``::notice``
   * - a tag naming other dependencies than ``main``
     - fails with an ``::error`` naming both sets, pushing nothing
     - pushed, but neither tagged nor uploaded, with a ``::warning`` naming both
       sets; the report posts as ``warning``

The report says which withheld the tag and upload. Otherwise the bump's commit
message names the tag, and ``conda-build``'s ``Check out the release tag's tree``
switches from the bump to the tagged commit, keeping only the bump's
:file:`conda/` and :file:`util/` (:doc:`releasing` says why).
:file:`tests/project/test_conda_publish_from_tag_2841.py` pins this. The
``mode`` job is the one place the input is read, and every step or job that
publishes or names an environment requires its ``publishes`` output to be
``'true'``:

.. mermaid::

   flowchart TD
       accTitle: When Conda Update Publishes
       accDescr {
           Flowchart: a run that is not manual, a schedule or a workflow_run, publishes:
           'true'. A manual run without publish is build-only, publishes: 'false'. A
           manual run with publish publishes when dispatched on main, and otherwise
           raises an ::error, so the run fails and conda-update never starts.
       }

       EV{"mode: a manual run?"}
       PUB{"publish set?"}
       REF{"dispatched on main?"}
       T["publishes: 'true'"]
       F["publishes: 'false'<br/>build-only"]
       ERR["::error, the run fails<br/>and conda-update never starts"]

       EV -->|"no: schedule or workflow_run"| T
       EV -->|yes| PUB
       PUB -->|no| F
       PUB -->|yes| REF
       REF -->|yes| T
       REF -->|no| ERR

The workflow-level concurrency group stays keyed on the run, so a manual run
never displaces a pending scheduled one. No later run repeats a forced bump,
so where ``Push Changes`` does not push it because ``main`` moved past the
checkout or during the push, the run stays
green having published nothing, and says so in a warning and in its report
(:issue:`2060`); the remedy is to dispatch Conda Update again with ``publish``
on ``main``, which builds the same tag's tree. Where another run already pushed
the same build, that run tags and uploads it, and a second dispatch is needed
only if it did not.
:file:`tests/project/test_conda_publish_dispatch_2060.py` pins this.

``gate-only: true`` selects not only ``unit-tests.yml``'s ``gate`` (the full
suite, on ``latest``) but also ``changelog`` (checks ``CHANGELOG.md`` against its
source entry) and ``python-versions``, which reads ``gate``'s version (see
`Python Versions`_ below). It skips the rest -- the matrix jobs, ``test``,
``test-ktlo``, ``test-latest-tier``, ``integration``, ``integration-ktlo``,
``engine-tests`` (a job per engine, each looping over its Python versions),
``pypcap-parity``, ``pypcap-parity-ktlo``, ``unittest-ordering`` and
``project-tests``, each of which has already run for this commit from Unit Tests'
own ``push`` trigger (and, all but ``unittest-ordering``, which runs on pushes
only, from its ``pull_request`` trigger), so a caller would only retest the
commit; ``gate``'s full suite runs the project pins too (see `Project Pins`_ below).
It skips ``installed-package``, which is not a matrix job, for the same reason.
It also skips ``changes``, ``coverage``, which combines what ``test`` and
``test-latest-tier`` measured, and ``required-checks`` (see `Required Status
Checks`_ below), which are gated out by their own ``if:`` rather than by having
already run. ``changelog`` carries no ``if:`` and runs on every path, deliberately,
per the comment above the job: ``create-release.yml`` feeds ``CHANGELOG.md`` to the
GitHub Release body, so the release path is where a drifted file must not go
unchecked. On run `36210743295
<https://github.com/JarryShaw/PyPCAPKit/actions/runs/36210743295>`__, a scheduled
GitHub Pages run, ``Changelog drift`` and ``Gate (full suite, Python 3.14)``
succeeded and every matrix job reported ``skipped``.

The Skip Cascade (:issue:`888`)
-------------------------------------------------------------------------------

The relationships above compose into a failure mode of their own. Create Release's
``version_check``, ahead of the ``uses:`` call above, carries:

.. code-block:: yaml

   if: >-
     ${{ !cancelled() &&
     (github.event_name != 'workflow_run' || (github.event.workflow_run.conclusion == 'success' &&
     github.event.workflow_run.event != 'workflow_dispatch')) &&
     !(github.event_name == 'push' && github.actor_id == vars.RELEASE_APP_BOT_ID) &&
     needs.vendor_update.outputs.updated != 'false' }}

Its third clause skips the tag-push run that
the release App's own tag starts (:doc:`releasing`, "The Release App"). On the
``workflow_run`` path, this evaluates **false**, and the job is skipped
outright, whenever the upstream Vendor Update run's own conclusion was
anything other than ``success`` -- including
``skipped``, which is exactly what Vendor Update's *own* jobs report when
*their* ``workflow_run``-path guards decline (see ``cron-vendor.yml``'s
``vendor-update`` job). It is also false (:issue:`1748`)
for a Vendor Update that concluded ``success`` with ``vendor-update`` skipped --
its ``verdict`` job found the Unit Tests verdict was for another commit -- which
the ``vendor_update`` job reads from that run's jobs first (observed on run
38650191283). It is false for a manual, build-only Vendor Update as well, which
pushed nothing, and so is ``vendor_update``'s own ``if:``.
``!cancelled()`` keeps a skipped ``vendor_update``, on a push, from
skipping it. ``unit-tests`` then depends on that job with
``needs: [ version_check ]`` and an ``if:`` that
calls no status-check function, so a skipped dependency skips it too -- and
every job past it is gated the same way: ``github`` needs ``[ unit-tests,
version_check ]``, ``tag``, ``pypi`` and ``pypi-ktlo`` need ``[ github, unit-tests,
version_check ]``, ``conda-build`` needs ``[ tag, github, unit-tests,
version_check ]``, ``conda-test`` and ``conda-test-ktlo`` need ``[ conda-build,
version_check ]``, and ``conda`` needs what ``conda-build`` does, plus
``conda-build`` and ``conda-test`` (:issue:`3133`), but not ``conda-test-ktlo``
(:issue:`3689`).

.. mermaid::

   flowchart TD
       accTitle: The Skip Cascade
       accDescr {
           Flowchart: when Vendor Update completes with a conclusion other than success,
           or with vendor-update skipped, version_check's if is false, and each job that
           needs a skipped one skips in turn: unit-tests after version_check, github
           after unit-tests, tag, pypi, pypi-ktlo and conda-build after github,
           conda-build after tag as well, conda-test and conda-test-ktlo after
           conda-build, and conda after conda-test.
       }

       WR["Vendor Update completed<br/>conclusion != success,<br/>or vendor-update skipped"]
       VC["version_check<br/>SKIPPED"]
       UTX["unit-tests (uses: unit-tests.yml)<br/>SKIPPED"]
       GH["github (GitHub Release)<br/>SKIPPED"]
       TAGJ["tag (Conda Tag)<br/>SKIPPED"]
       PY["pypi (PyPI distribution)<br/>SKIPPED"]
       PYK["pypi-ktlo<br/>SKIPPED"]
       CB["conda-build<br/>SKIPPED"]
       CT["conda-test<br/>SKIPPED"]
       CTK["conda-test-ktlo<br/>SKIPPED"]
       CD["conda<br/>SKIPPED"]

       WR -->|if: false| VC
       VC -->|needs| UTX
       UTX -->|needs| GH
       GH -->|needs| TAGJ
       GH -->|needs| PY
       GH -->|needs| PYK
       GH -->|needs| CB
       TAGJ -->|needs| CB
       CB -->|needs| CT
       CB -->|needs| CTK
       CT -->|needs| CD

       classDef skipped fill:#fdecea,stroke:#c0392b,stroke-dasharray:4 2
       class UTX,VC,GH,TAGJ,PY,PYK,CB,CT,CTK,CD skipped

This is a transitive reduction, as in :doc:`releasing`: ``version_check`` and
``unit-tests`` are also direct ``needs:`` of ``tag``, ``pypi``, ``pypi-ktlo``,
``conda-build`` and ``conda``, but ``github`` depends on both and so already
implies those edges, as ``conda-test`` does ``conda``'s on ``conda-build``, ``tag`` and
``github``.

No job of the chain fails, so there is no red X to notice: ``workflow_run`` Create
Release runs `36511610205
<https://github.com/JarryShaw/PyPCAPKit/actions/runs/36511610205>`__ and
`36510774776
<https://github.com/JarryShaw/PyPCAPKit/actions/runs/36510774776>`__ on ``main``
skipped every job. ``release_status`` runs regardless, on ``!cancelled()``, and says
why nothing was released: a notice where the trigger had nothing to do, a warning where
Vendor Update concluded neither ``success`` nor ``skipped``
(:file:`util/release_status.py`).

This differs from the ``PCAPKIT_TAG_EXISTS`` skip under "Precautions" on
:doc:`releasing`, where a later run skips on the tag an earlier one created: this one
can skip the first attempt, before any tag exists, because the upstream Vendor Update
run did not conclude ``success``.

Such a run is also kept out of the release's concurrency group
(its ``concurrency`` block,
:issue:`1705`). It is keyed on
its own ``github.run_id`` rather than on the ref, so it cannot cancel a run
waiting there with release work: keyed on the ref, run 38499295798 cancelled the
pending 38499150441, whose Vendor Update had succeeded. A run whose Vendor Update
concluded ``success`` with ``vendor-update`` skipped (:issue:`1748`) is still keyed on the ref:
the group reads only the event, which does not say which jobs ran. It can still
displace a run pending there, and releases nothing in its place, so that
release waits for the next Vendor Update on ``main``.

``pull_request_target``
-----------------------

**Project Status** and **Milestone** are the workflows on ``pull_request_target``,
which runs the default branch's copy of a workflow with a write token on an event a
fork can cause, so neither runs anything the pull request supplies. Whatever the pull
request's base, GitHub runs ``main``'s copy, at its tip (`Events that trigger workflows
<https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_target>`__),
so a change to either workflow, or to a script it runs, reaches that event once it is
on ``main``.

**Project Status** is the one that runs with a secret: it writes the project board's
*Status* field, and each open issue's own status (:issue:`3558`), with
``PROJECT_TOKEN``, which a fork's ``pull_request`` run would not receive. It therefore
never checks out the repository and has no ``uses:`` step. It fetches
:file:`util/project_status.py`, and :file:`util/_actions.py`, which it imports
(:issue:`2047`), through the API at
``github.sha`` -- the default branch's tip under that event -- and takes only the item
number from the payload. Besides the pull request events, it runs on an issue's label
change, open, reopen and close, on its milestone being set or removed, and on its
status changing (``status_changed``), and it reconciles on a dispatch, which a
published release raises (`Project Status on Release (#3580)`_).
``tests/project/test_project_status.py`` asserts this over the file. Without the
secret it skips with a ``::notice::``. The mappings it applies are documented in
:doc:`conventions/process`.

**Milestone** writes with ``GITHUB_TOKEN``, scoped to ``issues: write`` and
``pull-requests: write`` on its one job, beside ``contents: read`` for its
checkout. Its checkout is of ``github.sha`` without
persisted credentials, and holds :file:`pcapkit/__init__.py`, :file:`util/milestone.py`
and :file:`util/_actions.py` alone; the version is read from the first as text, so
no code from :mod:`pcapkit` is imported. It takes only the item number from the
payload. ``tests/project/test_milestone_2218.py`` asserts this over the file. Dispatched
by hand, it only reports what it would change unless its ``dry_run`` input is unticked
(see the backfill paragraph under "Milestone" below).

Milestone (:issue:`2218`)
-------------------------------------------------------------------------------

Each issue and pull request gets its release milestone as it opens, reopens and
closes, by the rule under "Milestones and the Project Board" in
:doc:`conventions/process`, which ``action_for`` and ``changes_for`` in
:file:`util/milestone.py` apply:

* an open item, a merged pull request, or an issue closed as completed gets the open
  milestone titled ``PyPCAPKit v<major>.<minor>`` from the checked-out
  ``__version__`` -- ``1.5.0b14`` gives ``PyPCAPKit v1.5`` -- or, once that one is
  closed, the open ``PyPCAPKit v<major>.<minor>`` with the lowest release above it,
  compared as numbers so ``v1.10`` follows ``v1.9`` (``target_milestone``,
  :issue:`2548`);
* while ``PATCH_PLANNED`` is on, a pull request into ``main`` instead gets the
  milestone with that title, open or closed -- ``1.10.1`` gives ``PyPCAPKit v1.10``
  (``line_milestone``) -- and each issue it closes that the rule above gives a
  milestone moves there with it, as the pull request opens, reopens and merges
  (:issue:`3639`). ``develop``'s own pull request into ``main``, or one from a copy of
  it named ``merge/develop-*``, a minor release's merge, keeps the rule above
  (``ships_in_released_line``, :issue:`3737`). While it is off, as it is unless a patch
  release of the line is planned, every pull request into ``main`` keeps the rule
  above, and so do the issues it closes (:issue:`4265`);
* a pull request closed unmerged, or an issue closed as not planned or as a
  duplicate, loses any milestone it has;
* an issue closed with no reason recorded is left as it is.

**A milestone already on an item wins over the one the rule gives.** An item that
holds a different milestone, such as a later release set by hand, keeps it on open,
reopen and close; the milestone is given only to an item that has none. While
``PATCH_PLANNED`` is on, a pull request into ``main`` and the issues it closes are one
exception: they take the released line's milestone over any other, since merging there
ships them in that line. A pull request from a fork moves its issues only once it
merges, since anyone can open one. Removal is the other exception: an unmerged or
not-planned close takes away whichever milestone the item holds, since work closed
without shipping belongs to no release.

**An issue sits on the released line only while a pull request into** ``main``
**closes it**, with ``PATCH_PLANNED`` on. One from this repository closed unmerged
then hands each open issue it closes that holds the line's milestone back to the one
an open item takes, unless another open pull request from this repository into
``main`` closes it too (``handed_back``).
An issue holding any other milestone keeps it, since that one was set by hand, and a
fork's pull request hands none back, as it moved none.

With ``PATCH_PLANNED`` on, a minor's release pull request opens before ``main``'s
``__version__`` names its line, so it and the issues it closes sit on the line before
until it merges. Retargeting a pull request moves no milestone, because ``edited`` is
not one of the workflow's triggers, and its close does not correct one moved off
``main``: the issues it moved keep the line's milestone, and so does the pull request
if it merges, so theirs are set by hand.

The run re-reads the item through the API rather than trusting the event payload, and
a pull request's branches and the issues it closes, and the pull requests closing an
issue it hands back, through GraphQL (``read_pull``, ``closed_by``).
Where no milestone has the title, or it is closed and none above it is open, the
item is left without one and the run emits a ``::warning::``: the script never
creates a milestone, since opening the next one is a release step done by hand. A
removal needs no milestone, so it goes ahead regardless.

A ``workflow_dispatch`` backfills: it applies the same rule to every item, open or
closed, with no milestone, created after the previous release's milestone closed --
the newest of the ``PyPCAPKit v<major>.<minor>`` milestones below the one it gives --
or, while that one is open, numbered above its highest-numbered item
(``backfill_bound``). The close time, not that milestone's newest item, bounds it
because a patch release's pull requests into ``main`` take that milestone after it
closes. Items at or below the bound belong to releases already made, and those among
them without a milestone were left so by hand. A pull request into ``main`` that the
backfill lists brings the issues it closes, as its own run does while ``PATCH_PLANNED``
is on. One closed unmerged hands none back, since its own run did, and a milestone an
issue was given after that was set by hand. With no earlier milestone to bound it, the
backfill warns and changes nothing. Its ``dry_run`` input is ticked by default, so a
dispatch reports what it would change until it is unticked. Its updates go out a second
apart, under GitHub's secondary rate limit on content-creating requests, and a request
refused with a rate limit is retried a bounded number of times, after the
``Retry-After`` GitHub sends or an exponential backoff from a minute. The
``Set the milestone`` step picks the mode.

Runs on one item share a concurrency group with ``queue: max``, as Project Status's
do, so a quick open, close and reopen never overlap and none is cancelled. Queue
order is not guaranteed, but each run re-reads the item, so the last to execute
writes its state as it then stands.

Project Status on Release (:issue:`3580`)
-----------------------------------------

**A published release dispatches Project Status's reconcile**, so the line it starts
reads *Todo* at once rather than after the nightly run (:ref:`the issue status
<process-issue-status>`): neither a release nor its tag fires an ``issues`` event.
Project Status cannot take the ``release`` trigger itself, since its Actions policy
allows only the events it lists, and ``release`` is not one (:ref:`process`). So
:file:`project-status-on-release.yml` takes it, and it asks the API to run
``project-status.yml`` on ``main``. ``GITHUB_TOKEN`` there holds ``actions: write``
alone; nothing is checked out, no action runs, and nothing is read from the payload.
The run it starts is a ``workflow_dispatch`` one, so it reconciles in the reconcile
group, with ``PROJECT_TOKEN`` in Project Status's own job.

Both hops are documented to start a run. Create Release publishes with the release
App's token (:doc:`releasing`), and `Triggering a workflow from a workflow
<https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow>`__
names a GitHub App installation token as a way to start one, where events of
``GITHUB_TOKEN``'s start none; the same page says its ``workflow_dispatch`` events
"always create workflow runs". The `release
<https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#release>`__
event's ``published`` type fires for a release published from a draft, as Create
Release's final ones are. Where Create Release falls back on ``GITHUB_TOKEN``, the
release starts nothing, and the nightly run moves the issues.
``tests/project/test_project_status_on_release_3580.py`` pins the trigger, the token
and the dispatch.

Coverage (:issue:`1063`)
-------------------------------------------------------------------------

Coverage is measured inside existing legs rather than by a workflow of its
own: the ``Python 3.15`` leg of ``test`` (matrix key ``coverage: true``) runs
its unchanged pytest selection, the ``ALL`` tier, under ``coverage run
--rcfile=.github/coverage.toml``, and each cell of ``test-latest-tier`` runs its
half of the ``LATEST`` tier the same way (:issue:`2751`, see `Test Tiers`_
below). That rcfile repeats
:file:`pyproject.toml`'s ``[tool.coverage.*]`` settings
(``tests/project/test_coverage_rcfile.py`` asserts it) and adds ``parallel``
and ``patch = ["subprocess"]``, without which only the xdist controller is
measured, not its workers, plus ``core = "ctrace"``: with the suite purging
and re-importing pcapkit, one module's peak RSS was 4.17 GiB under the default
``sys.monitoring`` core against 0.41 GiB under ``ctrace``, and that growth
killed the runner. ``sigterm = true`` and a ``pytest_sessionfinish`` hook in
:file:`tests/conftest.py` that saves each xdist worker's data early keep a
worker that dies during shutdown from losing its file
(:issue:`1423`). Each such leg's
``Check coverage data`` step then runs :file:`util/coverage_report.py`'s ``check``,
which fails the leg unless the controller and every xdist worker saved a data file
(:issue:`1387`), and only then uploads the leg's part as a
``coverage-data-<part>-<attempt>`` artifact; the per-process debug log goes up as
``coverage-processes-log-*`` either way. The ``coverage`` job combines each part's
latest attempt: its ``Report coverage`` step's
``combine`` fails, posting no total, unless every part arrived, and otherwise
writes the total and a per-package table to the job summary, partial where a
part's tests failed. It uploads the HTML report as the ``coverage-html`` artifact
(30 days), with the bare numbers as the ``coverage-summary-<attempt>`` artifact.

The PR comment comes from **Coverage Comment** (:file:`coverage-comment.yml`),
not from ``unit-tests.yml``. That file is also a reusable workflow, a called
workflow can only narrow the token its caller passes, and every caller grants
``contents: read``, so a ``pull-requests: write`` job there would break them.
Coverage Comment runs no tests. On ``workflow_run`` it uses the default
branch's file and its own token, so fork pull requests get a comment too. It
treats the artifact as untrusted and never checks out pull-request code: it takes
the PR number from the API, as the open PR whose head is the run's head sha, and
renders its own Markdown from validated numbers. It edits one comment, found by a
hidden marker, on each push, whose first line says when the tests failed.
``coverage`` gates through ``Required checks passed``, as the coverage legs
do; Coverage Comment is not a required check. A push run has no pull request, so its
report goes to Discussions instead (see `CI Reports`_).

CI Timing Review (:issue:`1538`)
---------------------------------------------------------------------------------

**CI Timing** (:file:`ci-timing.yml`) runs :file:`util/ci_timing.py` every Monday,
or on dispatch with a ``days`` window and an optional ``concurrency_hours`` runner-pool
measurement. Through the API it lists every completed run in the window of Unit Tests,
Python Compatibility, Lint, CodeQL, GitHub Pages and Experimental Tests (:issue:`1732`, so
its long legs stay measured), a day per query because a filtered listing stops
at 1,000 runs (Pages has completed 1,154 in a week). It then reads the
jobs of every Unit Tests run that succeeded or failed, and of an evenly spaced sample
of the rest -- 30 of its cancelled runs per event, which cost the superseded ones,
and 60 runs of each other workflow -- and the summary says how many runs it read of
each workflow and which span they cover. Sampling Unit Tests' runs as well, before
:issue:`3466`, one week's review made 677 calls (:issue:`1930`: 49 listing pages,
one per workflow per day and one more per further 100 runs; 601 job reads; 15 for
the JUnit artifacts; 12 workflow-file reads) of ``GITHUB_TOKEN``'s 1,000 an hour, on
a read-only token (``actions: read``, ``contents: read``). It took 16.6 minutes,
908 seconds of it on the job reads, which the API answers at up to 2.4 s each and
which are made one at a time. So they are read last, and stop at
``--budget-minutes`` (30): the report is then written on the runs read, with a note
saying so. For the week to 2026-12-03 this selection comes to 635 job reads
(:issue:`3466`): 211 pull-request and 64 push runs in full, 60 cancelled ones and the
other workflows' 300. Each other workflow's newest and oldest runs lead, then the runs
read in full, so that a read cut short thins every sample and leaves ``H3``'s
population whole if it can; the rest follow in an order every prefix of which spans
each sample. A read that fails with a 5xx or a
broken connection is retried after 5 s, 20 s, 1 min and 2 min, each retry counting
against ``--max-calls`` and none waiting past the budget (:issue:`3329`). A run whose
jobs still cannot be read is left out of its sample, and named in a note and a
warning annotation, and a summary with no threshold fired says it covers only what
was read. The report still fails with 2 on a run listing still unread, on a 4xx
reading a run's jobs (not retried, a rate limit's 403 among them), and on a sample
left too thin: a workflow none of whose sampled runs was read, or more than a
quarter (``LEFT_OUT_SHARE``) of all the runs sampled left out. The step's
cap (35 minutes) and the job's (40) sit above that budget, and the summary and upload
steps run on ``always()``, so a report written before a cap stopped the job is still
published.
Progress goes to the log as the script runs. A job is measured by its own outcome: one
cancelled at 95% of its cap or later timed out and counts, even in a run that reads
``cancelled`` for that reason; one cancelled earlier was superseded and does not. A
step cap written as an expression differs by leg and reads as none.
The report goes to the job summary and to the ``ci-timing-report-<attempt>`` artifact
(90 days), and the newest earlier report, its run's highest attempt's, is the next
run's baseline. ``H3`` alone
compares only like windows (:issue:`2915`): its baseline is the newest earlier
report of the same ``days``, whose figures each report carries forward, so a
one-day dispatch is not the next weekly report's. With none, ``H3`` is not
evaluated, a p90 over its floor is ``W9``, and a note says so. The
``discussion`` job then posts it to the ``ci-timing: weekly CI timing report``
thread (see `CI Reports`_). It is not a
``workflow_run`` on Unit Tests, which would add a job per run to a runner pool
measured saturated at 20 concurrent jobs.

Per-test timings come from the ``test``, ``test-latest-tier`` and ``integration``
legs, and from :file:`experimental.yml`'s, which run pytest with ``--durations=30
--durations-min=1.0`` and ``--junitxml`` and upload the file as
``junit-unit-<version>``, ``junit-integration-<version>`` or
``junit-experimental-<version>`` (14 days); a half of the ``LATEST`` tier uploads
``junit-unit-<version>-latest-half-<half>``, which the review reads as part of its
``latest`` leg's (:issue:`2751`). Each upload step is ``continue-on-error``,
so an artifact-service outage cannot fail a leg. pytest writes one ``<testcase>`` per test however
many subtests it runs -- about 0.6 MB per unit leg (estimate) -- but the suite's
``tests=`` count includes subtests, so the review reads each testcase's ``time``. The
ordering, ``gate``, ``engine-tests`` and ``pypcap-parity`` legs write no file, and nor
does a leg killed at its cap, since pytest writes it at session end; a
:ref:`KTLO <ktlo-tier>` leg's ``timeout`` ends that session first (:issue:`3479`).

A HARD threshold fails the run with status 1, and GitHub emails a scheduled
workflow's failure to whoever last edited its cron line; a WARN is an annotation. A
run that cannot read the API ends with 2 and one that crashes with 3, each with an
annotation saying no threshold was evaluated. Each threshold is anchored to a figure
measured on the issue:

.. list-table::
   :header-rows: 1
   :widths: 8 64 28

   * - ID
     - Fires when
     - Measured
   * - ``H1``
     - a job's p90 reaches 50% of its ``timeout-minutes``
     - ``Python 3.14``: 12.1 of 45 min
   * - ``H2``
     - a step with a cap of its own reaches 50% of it at p90 (the ordering cells' 20)
     - ``protocols (rest)``: 319 s
   * - ``H3``
     - ``W9``'s p90 is at or over 30 min and 25% or more above the baseline's, and so is
       its p90 without the window's worst day (needs a baseline of the same ``days``,
       both read from every run)
     - --
   * - ``H4``
     - a job's or capped step's linear fit reaches its cap within 14 days
     - --
   * - ``W1``
     - a job's median rises 20% on the baseline, with 20 samples each side
     - --
   * - ``W2``
     - pull-request time to mergeable passes 18 min at the median
     - 14.4 min
   * - ``W3``
     - the coverage leg's tests step passes 1.8 times its paired legs' (median)
     - 1.57
   * - ``W4``
     - ms per test on 3.13 rises 15% on the baseline
     - 110.8 ms
   * - ``W5``
     - run queue p90 passes 5 min on pull requests or 15 min on pushes
     - 3.1 and 9.6 min
   * - ``W6``
     - more than 35% of pull-request runs are cancelled, i.e. superseded
     - 29%
   * - ``W7``
     - a module passes 30 s summed or a test 10 s on 3.13, a module enters the top
       10, or a class's every test costs about what its first does
     - --
   * - ``W8``
     - a different job finishes last before ``Required checks passed``
     - ``Python 3.14``
   * - ``W9``
     - pull-request time to ``Required checks passed`` reaches 30 min at p90
     - 19.6 min; 36.7 in the two days to 2026-10-10

The cap line sits at 50% because at the fastest growth measured, +1.27 min/day on
``Python 3.14``, crossing it leaves 12-18 days before the cap: one review and one
fixing pull request. Time to ``Required checks passed`` is HARD only as a regression
because its p90 measures runner-queue load as much as test time, 19.6 min when the
line was set against 36.7 min over two days with the pool saturated, so an absolute
HARD line would email about the queue every week. The 25% rise is a
starting value, to be tuned against the weekly reports. ``W9`` is therefore expected to
fire while the pool stays saturated, and the JUnit timings are what show whether
``W7``'s 10-second test line needs raising. What to do when one fires is on
:doc:`conventions/process`.

``H3``'s rise must also hold without the window's worst day (:issue:`3370`), since a
burst of queued jobs fills one day: on the issue's window the p90 was 142.4 min
against 87.7, but 94.4 without its worst day, so that week is ``W9``. That figure
is the lowest p90 left once any one of the window's days, counted back from its end
as the listing is, is removed, and it is compared with the baseline's own, or with
its p90 where it carries none. A one-day window has no other day, so its rise is
never ``H3``. It is not taken net of queue time, which would hide a saturation that
lasts.

``H3`` compares two reports only when each read every pull-request run that
succeeded or failed (:issue:`3466`), since a sample's p90 moves with the runs it drew:
the 7-day report to 2026-12-03 read a p90 of 110.9 min from 90 of that window's runs,
where all 206 whose ``Required checks passed`` succeeded give 154.5. A cancelled run is
no part of that population, even one whose job timed out, as only a sample of those is
read. Against a baseline that read a sample, or on a window whose reads stopped short
or left one of those runs out, ``H3`` is not evaluated, a p90 over its floor is ``W9``,
and a note says so. Such a window carries the earlier baseline forward rather than its
own, so the next report is compared with the last whole read, and its summary says
the read was not whole.

``H1``, ``H2`` and ``H4`` on a non-blocking job are warnings, not HARD, so they do
not fail the run (:issue:`1732`): on every job of :file:`experimental.yml`, which no
required context names, and on every :ref:`KTLO <ktlo-tier>` leg, a job whose name ends in ``(KTLO)``
(:issue:`1633`). A job whose name ends in ``(experimental)`` counts by its workflow, not
its name.
The finding keeps its ``H`` id and says it is non-blocking. A
KTLO leg's tests end before its job's ``timeout-minutes``, failing as a warning
(:issue:`3479`), and a leg past that cap is still cancelled, and its check run
reads red, though nothing gating waits on it (:issue:`1738`), so that finding is worth
acting on before the cap.

A job's trend, and so its ``H4``, is fitted only on the runs that reached its test
step (``TEST_STEPS`` in the script, :issue:`2915`): a leg that failed installing its
dependencies after seconds times no tests, and a few such runs opening the window
read as a steep rise. They stay in the tables and in ``H1``'s p90, and a note names
their jobs. A job with no test step, such as ``Lint``, is fitted on every run.

No cap finding fires on a job the workflow no longer runs, such as a leg renamed or
split inside the window (:issue:`2904`); its rows stay in the tables, marked *(no longer
run)*, and a note names it. A leg's old name still matches its job's template, so the
runs decide: for each event but ``pull_request``, the newest run read that ran
the job and succeeded, failed or timed out must omit the name, and be newer than every
run listing it, since that run can predate a merge. A light pull request
(:issue:`2243`) runs a subset of the legs, so none is consulted. A job no such run ran
keeps every name, and each event and each branch is judged on its own runs, since
``main`` and ``develop`` run their own workflow files, so no job run on some events
alone is exempted.

Work Kept Off the Pull-Request Queue (:issue:`1538`)
-----------------------------------------------------------------------------------------------------

Cuts in :file:`unit-tests.yml` keep work that cannot gate a merge from competing
with pull-request jobs for the 20-runner pool. None touches a required check or adds a
permission to the reusable workflow.

* ``unittest-ordering`` runs on pushes only, to ``main`` or ``develop``, per
  :issue:`1052` item H, and has
  ``needs: [test]``, so its cells join the queue once ``test`` finishes rather
  than when the push run is created, ahead of that run's own ``Python`` legs and of
  pull-request jobs created later in a merge wave. Its ``if:`` opens with
  ``!cancelled()``, so the cells still run when ``test`` fails, and a red cell still
  fails the push run that GitHub Pages, Conda Update and Vendor Update (and so Create
  Release) wait on. The cost is wall time: the push run, and those workflows, finish
  about one slowest cell later, plus any queue wait.
* ``engine-tests`` has no ``DPKT`` cell. Its only path would be
  :file:`tests/toolkit/test_dpkt_unit.py`, which ``test`` runs with ``DPKT`` installed
  on every leg. What that gives up is the file in a venv holding only ``test`` and
  ``DPKT``.

The 3.15 engine cells are not among the cuts: 3.15 is in the supported tier
(:issue:`1633`), so its cells block on every run.

Light Pull Requests (:issue:`2243`)
-----------------------------------------------------------------------------------------------------

A docs-only or test-only pull request runs only the jobs its files can affect, by the
owner's ruling on :issue:`2243`: a docs-only one the docs build and ``Lint``, a
test-only one the tests on ``latest``, ``Lint`` and, by the owner's ruling on
:issue:`4495`, every ``Compat`` leg. A push to ``main`` or ``develop``,
the schedule and every other event run everything, and ``Required checks passed``
stays required on both paths.

The ``changes`` job ("Classify changed files") of ``unit-tests.yml``,
``experimental.yml`` and ``python-compatibility.yml`` runs
:file:`util/classify_changes.py` in its ``Classify the diff`` step, which reads the
diff on the workflow's own ``pull_request`` run alone. It writes these outputs:

* ``code: false`` -- **docs-only**: every changed file is under ``docs/`` or ends in
  ``.md``, outside ``.github/``, ``pcapkit/``, ``tests/``, ``util/`` and
  ``examples/``.
* ``test-only: true`` -- **test-only**: every changed file is docs or under ``tests/``,
  and at least one is under ``tests/``. That takes in the support files every test
  runs under, such as :file:`tests/conftest.py` and :file:`tests/_tiers.py`, since the
  ``latest`` legs still run the whole suite. A workflow, a ``util/`` script or an
  ``examples/`` file is never a test.

Anything else, and a diff the script cannot list, is code: ``code: true`` and
``test-only: false``. A rename lists both of its paths, so moving a code file under
``docs/`` or ``tests/`` is code too. Any run but the workflow's own ``pull_request``
one runs everything:

.. mermaid::

   flowchart TD
       accTitle: Code, Test-Only and Docs-Only Runs
       accDescr {
           Flowchart: any run but the workflow's own pull_request run is code: true and
           test-only: false. That run lists the diff of HEAD^1..HEAD, and a listing that
           fails or comes back empty is code too. A listed diff with any code file is
           code, one with none and a file under tests/ is test-only, code: true and
           test-only: true, and one with neither is docs-only, code: false and
           test-only: false.
       }

       OWN{"the workflow's own<br/>pull_request run?"}
       LIST{"the diff of<br/>HEAD^1..HEAD listed?"}
       ANY{"any file code?"}
       TEST{"any file under tests/?"}
       CODE["code: true<br/>test-only: false"]
       DOCS["docs-only<br/>code: false<br/>test-only: false"]
       TONLY["test-only<br/>code: true<br/>test-only: true"]

       OWN -->|no| CODE
       OWN -->|yes| LIST
       LIST -->|fails or empty| CODE
       LIST -->|yes| ANY
       ANY -->|yes| CODE
       ANY -->|no| TEST
       TEST -->|yes| TONLY
       TEST -->|no| DOCS

.. list-table::
   :header-rows: 1

   * - Workflow and job
     - Docs-only
     - Test-only
   * - ``unit-tests.yml``: ``test``, ``integration``
     - ❌ skipped
     - ✅ the ``latest`` leg alone, the coverage leg included
   * - ``unit-tests.yml``: ``test-latest-tier``, ``coverage``
     - ❌ skipped
     - ✅
   * - ``unit-tests.yml``: ``test-ktlo``, ``integration-ktlo``, ``engine-tests``,
       ``pypcap-parity``, ``pypcap-parity-ktlo``, ``installed-package``
     - ❌ skipped
     - ❌ skipped
   * - ``unit-tests.yml``: ``project-tests``
     - ✅ [#project-docs-only]_
     - ✅ the project pins, a half per cell
   * - ``experimental.yml``: ``experimental``, ``windows``, ``macos``
     - ❌ skipped
     - ❌ skipped
   * - ``python-compatibility.yml``: ``compatibility``
     - ✅ [#compat-legs]_
     - ✅ every leg, in full (:issue:`4495`)
   * - ``codeql-analysis.yml``
     - ❌ not run
     - ❌ not run
   * - ``deploy-pages.yml`` (the docs build)
     - ✅
     - ❌ not run, unless a docs file changed too
   * - ``lint.yml``
     - ✅
     - ✅

.. [#project-docs-only] :file:`tests/project` under plain unittest, a part per cell,
   each followed by the root-level modules every ``unittest-ordering`` cell runs and
   part 1 by all of them, and the docs readers.
.. [#compat-legs] The supported legs, checking nothing.

Each job skips by its own ``if:``, so its check reads ``skipped``, never ``cancelled``,
which GitHub counts against the commit. ``test`` and ``integration`` pick their matrix
with ``fromJSON``, from :file:`util/python_versions.py`'s ``test-latest`` and
``integration-latest`` outputs on a test-only diff. ``Required checks passed``
accepts ``skipped`` from ``test``, ``test-latest-tier``, ``coverage``,
``integration``, ``engine-tests``, ``pypcap-parity`` and ``installed-package`` only
where ``changes`` succeeded and said docs-only, and from ``engine-tests``,
``pypcap-parity`` and ``installed-package`` only where it said test-only; a skipped
``test``, ``test-latest-tier``, ``coverage`` or ``integration`` fails a test-only
diff, and ``project-tests`` must succeed on every diff (see `Required Status
Checks`_).

The ``Compat Python`` legs are required contexts, so they cannot be skipped the same
way. A conditionally skipped job reports ``Success`` (docs.github.com,
`Troubleshooting required status checks
<https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/collaborating-on-repositories-with-code-quality-features/troubleshooting-required-status-checks>`__,
"Handling skipped but required checks"), but a matrix job skipped by a job-level
``if:`` expands no legs: it reports one check under its unexpanded name, such as
``Python ${{ matrix.python-version }}``, as the docs-only Unit Tests run
40238795866 shows. No required context matches that name, so each ``Compat`` context
would stay pending. Instead ``compatibility`` runs on a docs-only diff with the matrix
of ``python_versions.py``'s ``compatibility-supported`` output, its supported legs
alone, under their required names. Each leg runs only its ``Skip on a docs-only diff``
notice and the job summary's steps, since the diff leaves ``pcapkit/``, ``util/`` and
``tests/`` as on the base branch. A test-only diff runs every leg in full, by the
owner's ruling on :issue:`4495`, as ``Compile the modules outside pcapkit`` compiles
:file:`tests/` too (see `Workflow Scripts (#1967)`_). The ``changes`` job there writes
``light``, which is ``true`` on a docs-only diff alone, and ``compatibility``'s ``if:``
opens with ``!cancelled()``, so a failed ``changes`` runs every leg in full.

``codeql-analysis.yml`` and ``deploy-pages.yml`` gate by a ``paths-ignore`` filter on
``pull_request`` instead, as no ruleset requires a check of theirs. A workflow a path
filter skips never starts, so "checks associated with that workflow will remain in a
'Pending' state" (`Workflow syntax
<https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpathspaths-ignore>`__,
"Example: Including paths"), and the troubleshooting page's advice is to "avoid
requiring workflows that can be skipped". So no workflow emitting a required context
has one. CodeQL's filter is
docs.github.com's own recipe (`Avoiding unnecessary scans of pull requests
<https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/customizing-your-advanced-setup-for-code-scanning#avoiding-unnecessary-scans-of-pull-requests>`__),
and its config leaves :file:`tests` out of the database anyway (see `CodeQL
Configuration (#2130)`_). The docs build reads nothing under :file:`tests`.
:file:`tests/project/test_light_pull_requests_2243.py` evaluates every gate above on
each kind of diff, and :file:`tests/project/test_unit_tests_queue.py` runs the
classifier and the ``required-checks`` step.

Required Status Checks
----------------------

Rulesets ``23497679`` on ``main`` and ``28079111`` on ``develop`` both require the
contexts below, each with ``strict_required_status_checks_policy: true`` (a branch
must be up to date with the one it targets before it can merge, not merely green).
Each was found by grepping every workflow file for its name:

.. list-table::
   :header-rows: 1

   * - Required context
     - Emitted by
     - Where
   * - ``Lint``
     - job ``lint``, required by :issue:`1967`
     - ``lint.yml``
   * - ``Required checks passed``
     - job ``required-checks``
     - ``unit-tests.yml``
   * - ``Compat Python 3.11``
     - job ``compatibility``, matrix leg ``3.11``
     - ``python-compatibility.yml``, key ``"3.11"`` of ``.github/python-versions.toml``
   * - ``Compat Python 3.12``
     - job ``compatibility``, matrix leg ``3.12``
     - ``python-compatibility.yml``, key ``"3.12"`` of ``.github/python-versions.toml``
   * - ``Compat Python 3.13``
     - job ``compatibility``, matrix leg ``3.13``
     - ``python-compatibility.yml``, key ``"3.13"`` of ``.github/python-versions.toml``
   * - ``Compat Python 3.14``
     - job ``compatibility``, matrix leg ``3.14``
     - ``python-compatibility.yml``, key ``"3.14"`` of ``.github/python-versions.toml``
   * - ``Compat Python 3.15``
     - job ``compatibility``, matrix leg ``3.15``
     - ``python-compatibility.yml``, key ``"3.15"`` of ``.github/python-versions.toml``

Both also refuse a force-push or a deletion of their branch, and a deploy key, the
admin role and ``pypcapkit-agent[bot]`` (:issue:`4311`) bypass both.

Moving a version between the tiers below means editing both rulesets in the same
change, as :issue:`1633` did for 3.15 and 3.10.

``Required checks passed`` is defined by exactly one, the ``name:`` of the
``required-checks`` job in ``unit-tests.yml``. ``Compat Python`` is defined by
one, the ``name:`` of the ``compatibility`` job in ``python-compatibility.yml``, whose
``matrix`` comes from :file:`.github/python-versions.toml`: the required legs
are its supported tier (keys ``"3.11"`` to ``"3.15"``), and its KTLO legs,
the KTLO tier's keys, have names ending in ``(KTLO)``, so no required
context matches one. The comment above ``required-checks`` mentions the string
without defining it.

``Required checks passed`` is an aggregate, not a single check run. Each ruleset
requires it and the ``Compat Python 3.11``-``3.15`` legs, with ``Lint``, and
nothing else. It ``needs:`` the gating jobs of ``unit-tests.yml`` --
``test``, ``test-latest-tier``, ``coverage``, ``integration``, ``engine-tests``,
``pypcap-parity`` and ``installed-package`` (see `Installed Package (#3921)`_),
plus ``project-tests``, which runs the project pins each leg leaves out, and
``changes`` for the docs-only path -- and checks each result
explicitly, in its "Check every required job succeeded" step. Rulesets match check
names literally, with no wildcard, so requiring the matrix cells one by one would
mean editing both rulesets whenever a matrix changes; the aggregate keeps the
required list fixed.
It accepts the gating jobs as ``skipped`` only on a docs-only pull request, where
``project-tests`` runs every test that reads ``docs/`` or Markdown as well, and
``engine-tests``, ``pypcap-parity`` and ``installed-package`` only on a test-only
one (see `Light Pull Requests (#2243)`_); ``project-tests`` must pass on every diff. The ``Compat`` legs stay required separately because they come from
``python-compatibility.yml``, and a job cannot ``needs:`` a job in another
workflow file. This job runs on Unit Tests' own ``push``/``pull_request``
triggers; the ``gate-only: true`` reusable calls documented above skip it via
its ``if: ${{ always() && inputs.gate-only != true }}``, so it is neither
produced nor expected on those paths.

The ``needs:`` graph of ``unit-tests.yml``, as a transitive reduction (``changes`` is
also a direct need of ``coverage`` and ``required-checks``); a dashed job reaches no
required context:

.. image:: /_static/diagrams/unit-tests-needs.svg
   :alt: The needs: graph of unit-tests.yml: changes and python-versions feed the test
      jobs and installed-package, test and test-latest-tier feed coverage, project-tests,
      coverage, the integration jobs and installed-package feed required-checks, and
      unittest-ordering and the KTLO jobs are dashed
   :class: only-light

.. image:: /_static/diagrams/unit-tests-needs-dark.svg
   :alt: The needs: graph of unit-tests.yml: changes and python-versions feed the test
      jobs and installed-package, test and test-latest-tier feed coverage, project-tests,
      coverage, the integration jobs and installed-package feed required-checks, and
      unittest-ordering and the KTLO jobs are dashed
   :class: only-dark

.. _ktlo-tier:

Python versions are tiered -- supported and KTLO
(:issue:`1633`), and experimental
(:issue:`1660`, below) -- in
:file:`.github/python-versions.toml` (see `Python Versions`_).
The **supported** tier, 3.11-3.15, blocks: a failed leg fails ``Required checks passed`` or its own
required ``Compat`` context. The **KTLO** (*keep the lights on*) tier -- end-of-life
versions, still built and tested, but only where the checked-out tree's
``requires-python`` admits them, and skipped by name below it (:issue:`3699`), as on ``develop`` --
never blocks, is never a required context, and never shows a commit or a
pull request red (:issue:`1672`). In ``unit-tests.yml`` the KTLO legs are jobs of their own
(:issue:`1738`): ``test-ktlo``,
``integration-ktlo`` and ``pypcap-parity-ktlo``, which neither ``required-checks``
nor ``unittest-ordering`` ``needs:``, so not even a failure no step can contain, such
as a lost runner or the job cap, reaches a gate. Each runs its gating twin's steps,
by YAML alias (`Reusing workflow configurations
<https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#yaml-anchors-and-aliases>`__),
and keeps its legs' check names, ``Python 3.10 (KTLO)`` and so on.
So are the conda KTLO legs of ``create-release.yml``, ``cron-conda.yml`` and
``conda-dry-run.yml``
(see ``conda-test`` below), and ``create-release.yml``'s ``pypi`` ones,
``pypi-ktlo``'s, which only ``release_status`` reads (:issue:`3691`). It shares
``pypi``'s steps, gates and ``pypi`` environment, which PyPI's trusted publishing
matches, and warns where it did not pass beside a ``pypi`` that ran. In
``python-compatibility.yml`` a KTLO leg shares its job with supported legs.
Every job holding KTLO legs works the same way:

* Every step that can fail on a KTLO leg has an ``id`` and
  ``continue-on-error: ${{ matrix.ktlo == true }}`` (see the comment above
  ``test-ktlo``), unless it is masked on every leg, as the timings uploads are.
  Its ``outcome`` is then ``failure`` but its ``conclusion`` ``success``, so the job, its check run
  and ``required-checks`` read ``success``. A step that needs an earlier one's work
  waits on that step's ``outcome``: a leg that cannot install stops there, and a
  ``pypi`` leg stops at its first failure but for its PyPI listing check, which
  waits on the PyPI upload alone.
* The last step but the job summary's (see `CI Reports`_), ``KTLO summary``,
  runs on KTLO legs only and reports each failed ``outcome`` as a warning and a
  job-summary line, through
  :file:`util/leg_summary.py` (see `Workflow Scripts (#1967)`_). A step's own annotations take
  ``ANNOTATION_LEVEL``: ``warning`` on a KTLO leg, ``error`` on a supported one.
  ``engine-tests``' KTLO cells, a step of their own with ``continue-on-error: true``,
  report the same way.
* A leg below the checked-out tree's ``requires-python`` is skipped by name
  (:issue:`3699`), since the workflows on ``main`` sync into ``develop``, whose floor
  may pass a KTLO version ``main`` still holds. :file:`util/python_floor.py` reads
  the floor from :file:`pyproject.toml` with pip's specifier logic and, below it,
  writes a notice naming the leg's version and the floor and sets ``below``, so the
  install skips, the rest of the leg with it, and the job succeeds, as on a failed
  KTLO install. Its step, ``Check the tree's Python floor``, runs ahead of the
  install in each job that installs or builds the package on a matrix Python:

  * ``unit-tests.yml``'s ``test``, ``integration`` and ``pypcap-parity`` (and so their
    KTLO twins and ``test-latest-tier``), ``python-compatibility.yml``'s
    ``compatibility`` and ``experimental.yml``'s ``experimental``, on the leg's
    interpreter;
  * ``create-release.yml``'s ``pypi`` and ``pypi-ktlo``, ahead of ``pip install
    build``, as a wheel built below the floor proves nothing and its isolated build
    can fail on a ``build-system.requires`` pin past that Python;
  * the ``conda-test`` jobs of ``create-release.yml``, ``cron-conda.yml`` and
    ``conda-dry-run.yml`` (and so their KTLO twins), whose install creates the leg's
    interpreter, on the base environment's, with ``--python-version`` naming the
    leg's;
  * each ``engine-tests`` cell, which stops there with a row of the cells' table; and
  * ``benchmark.yml``'s ``benchmark``, where :file:`examples/benchmark/native.sh`
    runs it on each version's interpreter before building anything and drops a
    version below the floor from its list (:issue:`4259`). A dispatch naming only
    such versions makes it exit 4, which the step reads as ``skipped``, and the run
    posts nothing.

  Where the script cannot read the floor or the leg's version, it warns, sets
  ``below=false`` and the install runs as before. ``Compile the modules outside pcapkit`` waits on
  setup-python rather than the install, so it still runs where the floor skips
  that. :file:`tests/project/test_python_floor_3699.py` pins the
  verdict, the fail-open cases and the steps.
* Never job-level ``continue-on-error`` alone: it passes the *run*, but the leg's
  check run still concludes ``failure``, which shows the commit red.
  ``unit-tests.yml``'s KTLO jobs
  carry it on top of the step-level guards, as a backstop for the failures no step
  contains, as ``experimental.yml``'s job does; it "prevents a workflow run from
  failing when a job fails" (`Workflow syntax
  <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idcontinue-on-error>`__),
  so the Unit Tests run its ``workflow_run`` consumers read stays green.
* A KTLO leg's tests end before its job's cap, since a job past its
  ``timeout-minutes`` is cancelled and reads red (:issue:`3479`). GNU's ``timeout``
  (:issue:`2020`) sends the tests' process group SIGINT, where a step's own cap
  signals its shell alone, so pytest still writes its JUnit file and the step fails
  as any other: at 35 minutes in ``Run unit tests``, 20 in ``integration``'s and
  ``pypcap-parity``'s ``Run full test suite``, and 5 a cell in ``engine-tests``' KTLO
  cells, then SIGKILL 2 minutes on, 1 for a cell. The step's cap, of 40, 25 or 10
  minutes, is the backstop, and leaves at least 5 of its job's minutes for the job's
  other steps, which took at most 2.7 (job 143996526719), or 8.2 of ``engine-tests``' 20
  (job 143664583319). The tests took at most 25.4 minutes (job 146807974717), but a
  runner about 4 times slow can pass 35, as job 143996526719's 3.10 tests took 36.7:
  such a leg ends as a warning with a partial run, not red. A supported leg's cap is
  its job's.
* A KTLO leg's setup-python and install end before its job's cap too, as do
  ``python-compatibility.yml``'s checks (:issue:`3480`). In ``test-ktlo`` their caps
  are 1 and 3 minutes, which with the tests' 40 leave the job's other steps 1 of its
  45: they took at most 0.57 and 1.93 (jobs 144428852674 and 143996526719), and the
  rest 0.37 (job 146783065690).
  ``python-compatibility.yml``'s ``compatibility`` job is capped at 10 minutes, where
  GitHub's default is 360, and a KTLO leg's setup-python, ``Check the tree's Python
  floor`` (:issue:`3699`), install, ``Verify package`` and ``Compile the modules
  outside pcapkit`` at 2, 1, 2, 1 and 1, which leave the rest 3.
  All but the floor check took at most 0.20, 0.18, 0.05 and 0.05 minutes (jobs 143962616236,
  143964192637, 146785337665 and, with :file:`tests/` compiled too, 164787024251 of run
  53212700232), and the rest 0.73 of the slowest leg's 1.05 (job 146785337665). A
  supported leg's caps are its job's.
* A job holding CPython's KTLO legs alone, ``unit-tests.yml``'s
  ``pypcap-parity-ktlo`` and each ``conda-test-ktlo``, skips by its job-level
  ``if:`` while the list its matrix reads is empty, as ``join(fromJSON(...))``
  of it, rather than expand a matrix with no leg, and runs again once a version
  joins (:issue:`4492`). ``release_status`` and Conda Update's ``discussion``
  read ``conda-test-ktlo``'s ``skipped`` as no leg only while that list is empty,
  and otherwise as a leg that never got a runner. Python Versions asks for none
  of them to be retired when its tiers empty the list.
  :file:`tests/project/test_ktlo_jobs_skip_when_empty_4492.py` checks each job on
  an empty tier and on one holding a version, and fails on a job such a tier
  empties that is not guarded.

Errors remain on a failed KTLO step, though none changes a conclusion: the
runner's ``Process completed with exit code N.`` for a ``run:`` step, its ``has timed
out`` for one past its cap, and an action's own.
And :issue:`1634`'s tag check still blocks the ``pypi-ktlo`` legs: it fails
every leg alike, and masked, the leg would go on to publish.

``conda-test``, in ``create-release.yml``, ``cron-conda.yml`` and ``conda-dry-run.yml``
(:issue:`3133`), installs the noarch package ``conda-build`` built on linux-64,
linux-aarch64, osx-64, osx-arm64 and win-64, under each supported CPython, and
``conda-test-ktlo`` under each :ref:`KTLO <ktlo-tier>` one, running
``conda-test``'s steps by YAML alias. Their Pythons come from conda-forge, not
setup-python, so no runner pin applies and Python Versions' weekly job counts none
of their labels. The KTLO legs carry the guards above, so only a supported leg's
failure holds back the upload that follows it, and neither ``conda``
(:issue:`3689`) nor ``conda-dist`` (:issue:`3691`) needs ``conda-test-ktlo``: a
leg that never gets a runner bypasses every step's guard,
and leaves its job's result neither ``failure`` nor ``cancelled``, so one in
``conda-test`` would skip the upload.
``release_status`` reads both jobs' results and warns where either did not pass,
and Conda Update's ``discussion`` reports ``conda-test-ktlo``'s as ``Test (KTLO)``,
``warning`` where it did not pass after a build, so it carries no job-level
``continue-on-error``. The arm64 Ubuntu is ``ubuntu-24.04-arm``, which
:file:`lint.yml`'s pinned actionlint knows, where it does not know ``ubuntu-26.04-arm``. The
``macos-26-intel`` leg installs Miniforge, since the runner's default Miniconda
is frozen at conda 25.7.0, too old for conda-forge's conda-content-trust
(:issue:`2044`); :file:`tests/project/test_conda_intel_miniforge_2044.py` pins it.

PyPy is tiered the same way. ``test`` and ``integration`` run its supported
versions after CPython's, and ``test-ktlo`` and ``integration-ktlo`` its KTLO ones,
each leg running the ``ALL`` test tier (:issue:`1958`,
see `Test Tiers`_). A
supported PyPy leg blocks through ``Required checks passed``, which needs its job,
so it adds no context to either ruleset. No ``Compat``, ``engine-tests`` or
``pypcap-parity`` leg runs PyPy. PyPI has no Linux wheel of |cryptography|_ for
PyPy 8.0.1's ``pypy311_pp80`` ABI or PyPy 8.1.1's ``pypy312_pp81``, so the install
step builds it with the image's Rust and ``libssl-dev``, and it imports on both
(:issue:`1958`, :issue:`3461`).
``lxml``'s PyPy wheels are for PyPy 7.3's ``pp73`` ABI only, so on PyPy 8.1.1 pip
takes its sdist, and the ``test`` extra carries it on CPython only.
``PYPY_EXCLUSIONS`` in :file:`tests/_dependency_gates.py` records that gap, with the
``ALL``-tier modules gated on it, whose gated tests skip on the PyPy legs;
:file:`tests/project/test_dependency_gates_745_a_coverage.py` fails on a module it
lacks.

On PyPy an xdist worker's RSS grows with every test it runs, rather than in a few
heavy modules, so a PyPy leg's ``Run unit tests`` hands its pytest command to
:file:`util/pytest_shards.py`, as GraalPy's leg does (see below), which runs it once per
directory its ``SHARDS`` names and once more over the rest, ignoring each
(:issue:`2005`). The directories are ``tests/protocols/internet``,
``tests/protocols/application``, ``tests/utilities``, ``tests/protocols/misc``,
``tests/protocols``, ``tests/foundation`` and ``tests/corekit``, in that order, so
``tests/protocols`` runs after its own subpackages and takes only what they left.
Each run starts its workers afresh. Measured on PyPy 8.0.1 at ``-n 4``, one run
over the whole ``ALL`` tier took each worker to 5.4-5.9 GB and the workers together
past 20 GB, beyond the runner's 16 GB; split, the largest run peaked at 2.6 GB a
worker and 8.5 GB in all, and the tier took 383 s rather than 493 s. With
:issue:`2470`'s checksum tests, ``tests/protocols`` run whole outgrew the runner as
well, and on CI the tests at its tail stalled past ``tests._support.time_limit``'s
30-second deadline, which counts wall-clock time, so it is split (:issue:`2600`).
Measured on PyPy 7.3.19 at ``-n 4``, its one run peaked at 17.7 GiB and took 267 s,
its slowest test 16.4 s; split, the largest of its runs peaked at 5.7 GiB, they took
224 s together, and the slowest test 11.9 s. A smaller
``-n`` would only hand each worker more tests, and a ``PYPY_GC_MAX`` heap cap turns
the kills into ``MemoryError``\ s. Each run but the last writes a JUnit file of its
own beside ``junit.xml``, which ``Upload test timings`` takes too, and the step
fails if any run did.

Run that way, the tier came to 21.5 of a ``pypy3.11`` leg's 22.9 minutes on
``5c20d06ab`` (job 137464940393), and the PyPy legs' p90 passed half their
45-minute cap (:issue:`2899`). So each PyPy leg of ``test`` and ``test-ktlo`` is a
job per ``part``, ``Python pypy3.12 (part 1)`` and so on, the KTLO one's ``(part 1)
(KTLO)``, and the leg's runs are split between them. A ``|`` among the ``SHARDS``
ends a part, and :file:`util/pytest_shards.py`'s ``--part`` runs one part's runs
alone, the last part's with the rest. With the runs under ``tests/protocols`` as one
part, its p90 reached 24.3 minutes in CI Timing run 47772131700 (:issue:`3464`), so the
parts are cut on the runs' CI times to about equal shares: part 1
``tests/protocols/internet``, ``tests/protocols/application`` and ``tests/utilities``;
part 2 ``tests/protocols/misc``, the rest of ``tests/protocols`` and
``tests/foundation``, a shard for the balance alone; and part 3 ``tests/corekit`` and
the rest. ``tests/utilities`` is a shard of its own (:issue:`3649`). Each
run is the one the unsplit leg made, ignoring every earlier shard, so the parts together
run exactly its tests. :file:`util/python_versions.py`'s ``in_parts()`` writes a leg
per entry of its ``PYPY_PARTS``, each an ``include`` entry of its own with its
version off the ``python-version`` axis: on an axis leg the second part would replace
the first, as "added matrix values can be overwritten" (`Workflow syntax
<https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstrategymatrixinclude>`__,
``jobs.<job_id>.strategy.matrix.include``). Each part uploads
``junit-unit-<version>-part-<part>``, every part but the last with no ``junit.xml``.
No ruleset context names a PyPy leg, so the part names change no required check.

Nothing below 3.8 is in any matrix (:issue:`2051`): pip refuses such an interpreter
at install on either branch, so a leg there could only prove the refusal. A tree with a
higher floor shares these matrices, and
skips each leg below its floor by name rather than leaving pip to refuse it
(:issue:`3699`, see :ref:`the tiers <ktlo-tier>`). Nor are
3.8 and 3.9 in ``engine-tests``, which installs every interpreter on
``ubuntu-latest``, where setup-python has no Ubuntu 26.04 build of any of them. Nor
are they in ``pypcap-parity``, which also runs on ``ubuntu-latest``; none of them
was measured on that job.

The **experimental** tier is free-threaded CPython and GraalPy, spelt as
setup-python reads them (``3.14t``, ``graalpy-25.4``). Each runs a leg of
``experimental``, the matrix job of :file:`.github/workflows/experimental.yml`
("Experimental Tests"), named ``Python <version> (experimental)``, GraalPy's as a job
per part, ``Python <version> (part 1) (experimental)`` and so on (:issue:`3320`,
below), and nothing else: no ``integration``, ``Compat`` or wheel leg, so never a
required context. They run in a workflow of their own, rather than as legs of ``test``, by
the owner's ruling on :issue:`1732` that nothing waits on them. **That
workflow reports separately and holds up nothing**: a job cannot ``needs:`` one in
another workflow, nothing calls it, and no ``workflow_run`` names it but CI
Reports', which posts its finished runs (see `CI Reports`_), and Experimental
Re-run's, which re-runs a push run's jobs that got no runner (*A leg that gets no
runner*, below), so the Unit
Tests run completes without it, and with it ``Required checks passed``,
``unittest-ordering`` and the workflows that wait on Unit Tests completing
(``coverage-comment.yml``, ``deploy-pages.yml``, ``cron-vendor.yml`` and
``cron-conda.yml``). It runs on Unit Tests' ``push`` and ``pull_request`` events,
skips a docs-only or test-only pull request by the same ``changes`` script, and lets a newer
commit supersede a pull request's run or, unlike Unit Tests, a push run on ``main`` or
``develop`` (:issue:`1903`): since nothing
waits on the legs, a branch's newest commit is the one worth testing, whereas Unit
Tests keeps a run per push for ``unittest-ordering``, which runs only on pushes.

A superseded run is skipped or stopped, never cancelled (`#1938
<https://github.com/JarryShaw/PyPCAPKit/issues/1938>`__): GitHub counts a
``cancelled`` check against its commit, so a cancelled run marks the commit red.
The workflow has no ``concurrency`` group either, since a group cancels its pending
run once a newer one queues. Its first job, ``current`` ("Check the commit is still
current"), sets up ``latest`` and installs ``requests``, which the script fetches with,
then runs :file:`util/superseded.py`'s ``check``. A push's commit is current
while it is the head of its branch, ``main`` or ``develop``; a pull request's while
the pull request is open and its head is still the event's ``pull_request.head.sha``;
any other event's always.
Every other job needs ``current`` and skips where its output is ``false``, so a run
superseded before it starts ends with ``skipped`` checks and a ``Superseded`` notice.
Each of those ``if:`` conditions opens with ``!cancelled()``, which drops the implicit
``success()``, so a failed ``current`` step, which leaves the output empty, or a failed
``current`` job runs the rest; the legs still need ``changes`` and ``python-versions``
to succeed. ``Run unit tests`` runs its whole command -- the scope's ``sudo`` where
there is one, then ``prlimit``, ``timeout`` and pytest -- under the script's ``watch``,
outside the scope, which asks again every 60 seconds. The watcher runs on a CPython of
its own, ``latest`` from a second setup-python step, ``watcher-python``, with
``update-environment: false``, so the leg's ``PATH``, ``LD_LIBRARY_PATH`` and pip
cache are as its own setup-python left them, and ``requests`` goes into that
interpreter, never the leg's GraalPy or free-threaded build. The two steps are capped
at 1 minute each, and where either fails the tests run unwatched. Once the commit is superseded,
or the pull request merged or closed, it sends SIGTERM, then SIGKILL 30 seconds on:
to ``pcapkit-tests.scope`` by name (``sudo -n systemctl kill``) where the tests run
in it, since they run as the runner's user under a root-owned ``sudo`` and in
``timeout``'s own process group, and to the command's session otherwise. Ubuntu's
``/etc/sudoers`` sets ``use_pty``, which sudoers(5) says has no effect where ``sudo``
has no terminal, as in a step; the scope is reached by name either way. Once the
command exits, the watcher writes a ``Superseded`` notice and a job-summary line and
exits 0, so the leg ends green and frees its runner. It also writes ``stopped=true``
to the step's outputs: pytest, stopped, writes no ``junit.xml``, so ``Upload test
timings`` then sets ``if-no-files-found: ignore`` rather than warn of the missing
file the notice already explains (`#2073
<https://github.com/JarryShaw/PyPCAPKit/issues/2073>`__). Every wait is bounded: where the
command outlives SIGKILL by 15 seconds, it writes a ``Superseded run not stopped``
warning and exits 70, not 0, since the tests may run on, holding the step's output,
until ``timeout`` or the step's cap ends them, and the failed step is then a warning
like any other on these legs. Otherwise the step ends with the tests' own status. An
API the script cannot read counts as current, so it never stops the tests, and it
asks with ``If-None-Match``, as a ``304`` answer costs no rate limit.

The legs never block, by the KTLO mechanics above: every step that can fail has
``continue-on-error: true``, their annotations are warnings, and ``Experimental
summary``, the job's last step but the job summary's, reports each failed step. A failure no step
contains, such as a lost runner, fails the job, and the job's own
``continue-on-error: true`` keeps it from failing the run: it "prevents a workflow
run from failing when a job fails" (`Workflow syntax
<https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idcontinue-on-error>`__),
though the leg's check run still reads ``failure``. A job past its
``timeout-minutes`` is cancelled, and that page does not say whether the job-level
guard covers a cancellation. So setup-python, the install, the watcher's setup-python
and ``requests`` (:issue:`1938`,
below) and the tests have caps of their own, of 5, 10, 1, 1 and 150 minutes, under
the job's 170, which leaves 3 for the rest: a step at its cap
fails rather than cancels, and the guard holds (actions/runner's
``StepsRunner.RunStepAsync``). The runner's ``has timed out`` error
stays, changing no conclusion, as ``Process completed with exit code N.`` does.
Everything but the install and the tests took under 20 seconds on every uncovered
leg of runs 38569321543-38569522442. ``test``'s cap is 45 minutes for the job, and a
supported leg's setup-python, install and tests steps have the job's, a KTLO leg's
less (:issue:`3479`, :issue:`3480`, above).
Promoting one whose leg stays green is a hand edit, which
:file:`util/python_versions.py` refuses until the build has a wheel and a
``Compat`` leg.

The tests' 150 minutes are sized for a part of GraalPy's leg, the slowest of the legs
that share them: its leg reached 26% of the unit tier in 25 minutes (job 115915976024), where
3.14t's ran the whole tier in 5.8 (run 38581834697). The experimental legs run the
``ALL`` test tier alone, as every leg but ``latest`` does (see `Test Tiers`_ below):
``List the LATEST tier`` asks ``latest_tier_paths()`` on the runner's own ``python3``,
before setup-python, so GraalPy does not parse the tree, and ``Run unit tests``
passes each module it printed as an ``--ignore``. The
round-trip sweeps of :issue:`1732`
took 8% of the unit tier's time in a serial 3.14 run (86 of 1,031 s), and 10-11% on
the 3.14, 3.15 and 3.14t legs of run 38581834697, so the rest should take GraalPy
88-113 minutes (estimate). That was low. In job 125752017215, on ``ab7be2fb0``, the
shards below took 6386 s, and the ``timeout``, of 110 minutes at that commit, ended the
run over the rest, which had taken 404 s in job 125639681253, on a runner 1.46-1.86
times as fast (see below). With that run at 589-750 s on the slower runner, and
70-100 s of start-up for each of the two runs the later split adds, the leg comes to
7110-7340 s there (estimate), so :issue:`2739` set the ``timeout`` at about 1.5 times
that. The tier outgrew it (:issue:`3303`). Over a week of GraalPy legs that ran to
their end, jobs 138188486962 to 142489341260, the slowest ``Run unit tests`` took
10501 s, in job 141604136308, on ``07f7bc8ff``, and the slowest of each day grew
about 320 s a day (a linear fit), so the leg is split into parts at a ``|`` among
its ``SHARDS`` (:issue:`3320`), each a job of its own, as a PyPy leg of ``test`` is:
the ``|`` follows ``tests/protocols/application/test_[o-s]*``, each ``part`` runs its
own runs through :file:`util/pytest_shards.py`'s ``--part``, and the last part's end
with the rest, as the run order below draws. Each run is the one the leg made whole,
so the parts together run exactly its tests. In the legs that ran to their end from
job 140618765905 to 142489341260, on :issue:`3146`'s shards, part 1's runs took
5335 s at most, in job 141973529065, on ``235142b0f``, and part 2's 5245 s, in job
141637651418, on ``b0beb238b``; with
:issue:`3297`'s split, job 142475150711, on :pr:`3301`'s ``4cba6592d``, ran them in
5194 and 5205 s. With the start-up of that split's extra runs, 47-93 s each, part 1
comes to about 5480-5610 s, and with :issue:`3366`'s two, 56-115 s each, part 2 to
about 5360-5480 s (estimate). So the ``timeout`` is 140 minutes, about 1.5 times part
1's, which leaves each part at about 64-67% of it, and the step's cap 10 minutes more.
The job's 170 minutes stay under the 6 hours a hosted runner's job may run, past which
it "is terminated and fails" (`Actions limits
<https://docs.github.com/en/actions/reference/limits>`__). Each part uploads
``junit-experimental-<version>-part-<part>`` and
``resource-monitor-<version>-part-<part>``.

GraalPy's leg can lose its runner 18-30 minutes into its tests, with ``The runner
has received a shutdown signal`` (:issue:`1740`),
so each experimental leg samples its runner while the tests run. ``Start the resource
monitor`` writes ``free -m``, ``df -h`` of ``/`` and the workspace's volume,
``/proc/loadavg`` and the five processes with the most RSS every 30 seconds, each
line led by ``[monitor]``, to ``$RUNNER_TEMP/resource-monitor.log``; ``Run unit
tests`` copies the file into its own log with ``tail -F``; ``Stop the resource
monitor`` ends the sampler, ``if: always()``. The file is uploaded as
``resource-monitor-<version>`` (14 days, ``if: always()``, ``continue-on-error``)
only where the runner survives the tests. `always()
<https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#always>`__
runs a step "even when canceled", and docs.github.com says nothing of a runner's
shutdown, after which the runner evaluates no later step's condition (actions/runner's
``StepsRunner.RunAsync``, at ``796cc18ff``). Job 116057255255
skipped every step after its tests, ``Post Run actions/checkout@v7`` too, whose
`post-if
<https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#runspost-if>`__
"defaults to ``always()``". On a lost runner, then, the ``[monitor]`` lines in the
tests' log are the record. The monitor's steps -- start, stop and upload -- are each
``continue-on-error`` with no cap of their own, so they change neither the caps above
nor the check names.

A lost runner fails the job, and so its check, whatever ``continue-on-error`` says,
so ``Run unit tests`` holds the tests to what leaves the runner alive, and a breach
fails the step, which ``Containment summary`` and ``Experimental summary`` report as
warnings:

* GraalPy alone gets ``GRAAL_PYTHON_VM_ARGS=--vm.Xmx2g --vm.XX:+ExitOnOutOfMemoryError``,
  a 2 GiB heap for every GraalPy process, xdist workers included, and ``-n 3``, a CPU
  of the runner's 4 left to the JIT and the runner; 3.14t runs ``-n logical``. A
  worker's live heap grows with the tests it runs (`#1753
  <https://github.com/JarryShaw/PyPCAPKit/issues/1753>`__): in job 116172356218 all
  three reached 2.2-2.6 GB RSS in 16 minutes, and a ``MemoryError`` in pytest's own
  failure report ended the session, exit 3, with 7.9 GB free. So a worker whose heap
  is spent exits, xdist fails the test it ran as crashed and starts another, and
  ``--max-worker-restart=30`` allows 30 restarts in all, where three 16-minute heaps need
  about 21 in 110 minutes; xdist's default is 4 a worker, 12 at ``-n 3``.
* GraalPy's tier runs in shards (:issue:`1963`),
  so no worker outlives its
  heap. In job 118912680486, the first full run of the curated ``ALL`` tier, nine
  workers went down at 2.5-3.0 GB RSS, 9-17 minutes into their lives, each failing a
  test that passes alone. So on GraalPy's leg ``Run unit tests`` hands its pytest
  command to :file:`util/pytest_shards.py`, which runs it once per shard ``SHARDS``
  names -- a directory, or a glob of one directory's entries such as
  ``tests/corekit/test_i*`` -- and once more over the rest, and every run starts its
  own workers. Each run also ignores what every earlier shard took, so a glob may
  precede its own directory, which then takes the remainder. The shards were first
  sized by each one's largest live heap after a full GC, measured locally on GraalPy
  25.4.4 at ``-n 3``: run whole, the tier lost 8 workers, its heap reached the 2 GiB
  cap, and it took 3559 s; in those shards none went down, no heap passed 1303 MB, and
  it took 1879 s. The tier outgrew them (:issue:`2713`). On ``57a6c366d``, job
  125639681253 lost 8 workers, all in its runs of 10-14 minutes -- ``tests/foundation``,
  ``tests/protocols/internet``, ``tests/protocols/[a-m]*`` and ``tests/protocols`` --
  and all 9.8-12 minutes into the run. The ``[monitor]`` samples in its ``Run unit
  tests`` log put each of those runs' largest worker at 2.2 GiB RSS at 5 minutes old,
  and at 2.65-2.78 GiB at its largest. Its runs of 2-7 minutes lost none, and its
  tests took 4510 s of the ``timeout``'s 6600. So those shards are split by time,
  sized from that job's ``junit-experimental-graalpy-25.4`` artifact: a shard's
  estimate is its tests' JUnit seconds over the 3 workers, plus 50 s for the 46-57 s
  that each of the job's shards that lost no worker took beyond that, start to start.
  That put every shard split this way under 5 minutes, and the tier at about 4750 s,
  on that job's runner (estimate). The run over the rest is left whole: in that job it
  took about 6.7 minutes and lost no worker. In job 125752017215, on ``ab7be2fb0``, no
  worker went down, but on a runner whose unchanged shards each took 1.46-1.86 times
  as long, ``tests/protocols/internet`` and ``tests/protocols/application`` ran 11.5
  and 13.9 minutes, their largest worker reaching 2.25 and 2.48 GiB RSS, and the
  other shards of that split 2.3-8.1 (:issue:`2739`). So those two are split again by
  that job's JUnit seconds, at ``test_igmp*`` and ``test_tls*``, which leaves every
  other shard fewer JUnit seconds there than ``tests/const`` took, whose largest
  worker peaked at 2.05 GiB. ``tests/protocols`` outgrew its heap too
  (:issue:`3146`). Jobs 140219500063 and 140372705752, on ``3719f8496`` and
  ``38c6519da``, and 140399757924, on :pr:`3141`'s ``90d1dfcfb``, lost 1, 2 and 2
  workers, all in that run and 988-1454 s into it, with no OOM kill and no
  ``MemoryError``. Each was 16-24 minutes old and last sampled at 2.43-2.71 GiB RSS.
  The run took 1107-1478 s, and its JUnit seconds came to 3.9-4.4 times
  ``tests/const``'s, against 2.2-2.4 in jobs 139948577089 and 140112918875, which
  lost none: ``3719f8496`` is 1.8.0's merge, which brought :issue:`2840`'s and
  :issue:`3081`'s tests. ``tests/protocols/application`` ran 928 s in job
  140301451397, on ``a1164edd2``, its largest worker reaching 2.48 GiB, within that
  range, so it is split too. Both are split by job 140372705752's JUnit seconds, so
  that no new run takes more than ``tests/const``'s 981.6 there. By the estimate
  above, with 46-110 s in place of the 50, as the three jobs' shards that lost no
  worker took, the rest aside, no new run takes more than 6.8 minutes in any of them,
  against the 9.8 at which :issue:`2713`'s first worker went down. The leg took
  8772 s of a 10800 s ``timeout`` in job 140372705752, and comes to 8950-9220 s
  there (estimate). ``tests/protocols``' own files are cut by name range,
  ``test_[a-o]*``, ``test_protocol_[a-m]*``, the other ``test_p*``, ``test_q*`` and
  ``test_t*``, rather than around the slowest files: a glob around those leaves the
  directory's run every module added after it, which is how that run doubled, while
  ranges over the names spread new modules over several runs. In run order, each
  taking what the runs above it leave, in the job of its part (:issue:`3320`):

  .. mermaid::

     flowchart TD
         accTitle: GraalPy's Shards in Run Order
         accDescr {
             Flowchart: part 1's job runs the shards of tests/const, tests/corekit,
             tests/foundation and tests/protocols/internet, then
             tests/protocols/application/test_[o-s]*, where the part break in SHARDS
             falls. Part 2's job runs tests/protocols/application/test_tls* and the rest
             of its directory, then the shards of tests/protocols/link, misc and
             transport, then tests/protocols/test_[a-o]*, in the runs drawn below,
             tests/protocols/test_protocol_[a-m]*, tests/protocols/test_p*,
             tests/protocols/test_q* and tests/protocols/test_t*, then tests/protocols'
             schema/ and the names no range takes, and last tests/toolkit, then the
             rest.
         }

         subgraph P1 ["part 1's job"]
             E["the shards of tests/const, tests/corekit,<br/>tests/foundation and tests/protocols/internet"]
             E --> OS["tests/protocols/application/test_[o-s]*"]
         end
         OS -->|"the part break in SHARDS"| TLS
         subgraph P2 ["part 2's job"]
             TLS["tests/protocols/application/test_tls* and the rest of its directory,<br/>then the shards of tests/protocols/link, misc and transport"]
             TLS --> A["tests/protocols/test_[a-o]*, in the runs drawn below"]
             A --> PM["tests/protocols/test_protocol_[a-m]*"]
             PM --> PO["tests/protocols/test_p*"]
             PO --> Q["tests/protocols/test_q*"]
             Q --> T["tests/protocols/test_t*"]
             T --> D["tests/protocols: schema/ and the names no range takes"]
             D --> TK["tests/toolkit, then the rest"]
         end

  ``tests/protocols/internet`` outgrew its heap as well (:issue:`3297`). Jobs
  142272777640 and 142275891770, on ``91f006378`` and :pr:`3282`'s ``993518fe3``,
  each lost a worker in that run, 1056 and 873 s into it, with no OOM kill and no
  ``MemoryError``; the run's largest worker was 14-17 minutes old and last sampled at
  2.47-2.48 GiB RSS. Its JUnit seconds came to 2.7-2.9 times ``tests/const``'s there,
  against 2.5 in job 142306087154, on :pr:`3285`'s ``f0b90c39c``, which lost none. So
  its own files are cut by name range too, after ``test_ipv4*``, ``test_ipv6*`` and
  ``test_igmp*``, at ``test_[a-h]*``, ``test_icmp*`` and ``test_mh_[a-m]*``, by job
  142272777640's JUnit seconds: 748.1, 781.0 and 461.5, and 912.9 for the directory's
  remainder, against ``tests/const``'s 1081.7, and under ``tests/const``'s in the other
  two jobs too. By the estimate above, with 47-93 s in place of the 50, as the three
  jobs' shards of no more JUnit seconds than ``tests/const`` took, no new run takes
  more than 6.6 minutes in any of them. The leg took 10139 s of a 10800 s
  ``timeout`` in job 142272777640, and, with the split's three extra runs at 47-93 s each,
  comes to about 10280-10420 s there (estimate, rounded to 10 s). In run order:

  .. mermaid::

     ---
     config:
       flowchart:
         wrappingWidth: 400
     ---
     flowchart TD
         accTitle: The tests/protocols/internet Runs in Order
         accDescr {
             Flowchart: tests/protocols/internet runs test_ipv4*, then test_ipv6*,
             test_igmp*, test_[a-h]*, test_icmp* and test_mh_[a-m]*, and last the names
             no glob takes.
         }

         V4["tests/protocols/internet/test_ipv4*"]
         V4 --> V6["tests/protocols/internet/test_ipv6*"]
         V6 --> IG["tests/protocols/internet/test_igmp*"]
         IG --> AH["tests/protocols/internet/test_[a-h]*"]
         AH --> IC["tests/protocols/internet/test_icmp*"]
         IC --> MH["tests/protocols/internet/test_mh_[a-m]*"]
         MH --> R["tests/protocols/internet: the names no glob takes"]

  ``tests/protocols/test_[a-o]*`` outgrew its heap in turn (:issue:`3366`). Jobs
  143240521273 and 143369489347, on :pr:`3344`'s ``bae15de7d`` and :pr:`3360`'s
  ``81ba64022``, each lost a worker in that run, 880 and 786 s into it, with no OOM
  kill and no ``MemoryError``; the worker was 12-14 minutes old and last sampled at
  2.59 and 2.41 GiB RSS. Its JUnit seconds came to 2.6 and 2.5 times ``tests/const``'s
  there, against 2.1 in job 143234135786, on ``3b7ff1eb0``, which lost none. So it is
  cut by name range at ``test_[a-n]*``, ``test_option_length_[a-m]*`` and the other
  ``test_o*``, by those two jobs' JUnit seconds: 660.6, 756.1 and 859.9 in the first,
  673.2, 639.5 and 835.2 in the second, against ``tests/const``'s 879.9 and 857.0. All
  but 10 s of the last is ``test_option_length_remaining_lists_3259_unit.py``, the
  module the lost workers ran, which no glob can cut. By the estimate above, with
  56-115 s in place of the 50, as the two jobs' shards of no more JUnit seconds than
  ``tests/const`` took, no new run takes more than 6.7 minutes in either. Part 2 took
  4793 and 4780 s of the 140-minute ``timeout`` there, and, with the split's two extra
  runs at 56-115 s each, comes to about 4890-5020 s (estimate, rounded to 10 s). In
  run order:

  .. mermaid::

     ---
     config:
       flowchart:
         wrappingWidth: 400
     ---
     flowchart TD
         accTitle: The tests/protocols/test_[a-o]* Runs in Order
         accDescr {
             Flowchart: tests/protocols/test_[a-n]* runs first, then
             tests/protocols/test_option_length_[a-m]*, then the tests/protocols/test_o*
             names test_option_length_[a-m]* leaves.
         }

         AN["tests/protocols/test_[a-n]*"]
         AN --> OL["tests/protocols/test_option_length_[a-m]*"]
         OL --> O["tests/protocols/test_o*: the names test_option_length_[a-m]* leaves"]

  A part's runs share its step's ``timeout``, scope and
  watcher, so the caps hold over the whole part; on ``timeout``'s SIGINT the run in
  progress writes its JUnit file and no later one starts. Each shard's run writes a
  JUnit file of its own beside ``junit.xml``, such as ``junit-tests-protocols.xml``,
  and ``Upload test timings`` takes them all. 3.14t's leg runs pytest once.
* ``timeout --signal=INT --kill-after=3m 140m`` ends pytest under the step's 150-minute
  cap, so it still writes the junit XML, and exits 124; ``prlimit --fsize=2147483648``
  caps any file at 2 GiB. The ``timeout`` is GNU's, ``gnutimeout`` where it exists
  (:issue:`2020`): on Ubuntu 26.04 ``timeout`` is uutils', whose ``--kill-after`` sends SIGKILL
  with the SIGINT, and to its child alone.
* Where the scope starts ``true`` under a throwaway unit, ``pcapkit-probe-<pid>.scope``,
  with every flag the tests get (``sudo -n --preserve-env``, ``MemoryMax=12G``,
  ``MemorySwapMax=0``, ``CPUWeight=20``, ``--uid``, ``--gid``), the tests run in the
  transient scope ``pcapkit-tests.scope`` as the runner's own user; otherwise they run
  the same pytest command line uncapped, under a ``No memory cap`` warning. sudo
  resets ``PATH`` and drops ``LD_*``, where setup-python puts its ``lib/``, so ``env``
  sets them, and the heap, again. The sampler started a step earlier, outside the scope, so an OOM kill there
  leaves it running; each sample adds the kernel's ``oom_kill`` count and the scope's
  ``memory.current`` and ``memory.events``.

The step writes ``$RUNNER_TEMP/tests-status``: the exit status, the scope and the
probe's error, the seconds the tests took, the OOM kills while they ran
(``/proc/vmstat``), the lines in their output that report a raised ``MemoryError`` (#1962),
not those that mention one, such as a docstring a traceback prints, and xdist's ``node
down`` lines. From it and the monitor's last sample, ``Containment summary`` warns
``No memory cap``, ``tests lost a process to the OOM killer``, ``tests timed out at 140
minutes``, ``tests raised MemoryError`` or ``tests lost an xdist worker``, each a
warning of its own. Its closing line gives the exit status, but where the watcher
stopped the run and wrote ``stopped=true`` it reads ``tests were stopped as
superseded``, not ``tests exited 0``, and adds no warning, since the ``Superseded``
notice already says why (`#2077
<https://github.com/JarryShaw/PyPCAPKit/issues/2077>`__). A timeout is exit 124, or 137 with no OOM kill
after 140 minutes: ``--kill-after``'s SIGKILL to a teardown SIGINT did not end, where an
OOM kill of pytest exits 137 too. ``Experimental summary``, the job's last step but the job summary's and the
KTLO summary's script, still warns of every failed step, ``tests`` included. The 2 GiB,
``-n 3`` and 12G are estimates for a 16 GB, 4-CPU runner until a run shows them. At 3
workers rather than 4, GraalPy's tests were to take about 117-151 minutes (an inference
from the 88-113 above, not measured), and job 125752017215's came to about 119-122 in
the shards above (estimate). A part that still ends on the 140-minute timeout does so
as a warning that blocks nothing.

**The Windows leg.** :file:`experimental.yml`'s ``windows`` job runs the ``ALL`` tier
on ``windows-latest`` under ``latest``, the newest supported CPython, as
``Python <latest> on Windows (experimental)`` (:issue:`2060`),
so a release has had a test run on the platform, where the wheel and the noarch
conda package install. It needs ``current``, ``changes`` and
``python-versions`` and runs on ``experimental``'s condition, and it is non-blocking by
the same mechanics: every step continues on error, setup-python, the install and ``Run
unit tests`` are capped at 5, 10 and 60 minutes within its 80, the job carries
``continue-on-error: true``, and ``Experimental summary`` reports each failed step as a
warning, on setup-python's ``python`` or the image's, since Windows has no
``/usr/bin/python3``. Every ``run:`` is Git Bash's (``shell: bash``). ``Keep LF line
endings`` sets ``core.autocrlf false`` and ``core.eol lf`` before the checkout, so the
tests read the tree the other legs read, not the CRLF one the image's Git writes under
``* text=auto``. ``Run unit tests`` asks ``latest_tier_paths()`` on the leg's CPython,
as ``test`` does, and passes ``test``'s flags. It writes each module printed as an
``--ignore`` line of ``$RUNNER_TEMP/latest-tier.args`` and hands pytest ``@`` and that
path, since an argument per module runs past Windows' command-line limit
(:issue:`2678`). pytest's parser reads the file an ``@`` argument names, an argument
per line, and each xdist worker parses the same command line. Git Bash hands the path to
``python`` in the runner's ``D:\a\_temp`` form unchanged, as it does ``--junitxml``'s.
None of the Linux containment above runs there: Windows has no cgroup scope, ``prlimit`` or ``RLIMIT_FSIZE``, so no
:file:`util/cap_file_size.py`; no ``/proc`` for the resource monitor; and no process
group for :file:`util/superseded.py`'s watcher, so the step's cap bounds the tests, and
a run superseded once the leg has started runs it to its end. Git Bash's ``timeout``
cannot end them first, as a KTLO leg's does (:issue:`3479`): it is GNU's, but its
SIGINT does not reach the native Python, and only the SIGKILL after it ends the
process (job 147014706584, :issue:`3480`).
Python Versions' weekly job moves ``latest`` only to a branch setup-python builds for
every label a job installs it on, but counts no job with ``continue-on-error: true``,
so this leg never holds ``latest`` back for the blocking jobs.
:file:`tests/project/test_windows_test_leg_2060.py` pins the job.

**The macOS leg.** :file:`experimental.yml`'s ``macos`` job runs the ``ALL`` tier
on ``macos-latest`` under ``latest``, as ``Python <latest> on macOS (experimental)``
(:issue:`3995`), beside the Windows leg and set up as it is: the same ``needs``,
condition, caps, pinned actions and steps, less ``Keep LF line endings``, since the
macOS image checks text out with LF. ``Run unit tests`` hands pytest the Windows
leg's flags and ``@`` argument file under :file:`util/cap_file_size.py`, as
``test`` runs it, since macOS has ``RLIMIT_FSIZE``. Nothing else of the Linux
containment runs: macOS has no cgroup scope, ``prlimit`` or ``/proc``, and the leg
runs no superseded watcher, as the Windows leg runs none. ``Experimental summary``
runs on the image's ``/usr/bin/python3``, as ``experimental``'s does. No extra the
leg installs links :program:`libpcap`, so it installs none, Homebrew's keg-only one
included. A test whose mechanism macOS lacks skips there by ``sys.platform``, as
one Windows lacks skips by ``os.name``: the ``RLIMIT_AS`` cap
:file:`tests/protocols/misc/test_pcapng_unit.py` measures a parse under is one,
since macOS's ``RLIMIT_AS`` is its ``RLIMIT_RSS``. Python Versions' weekly job
counts neither leg, as neither gates anything.
:file:`tests/project/test_macos_test_leg_3995.py` pins the job.

**A leg that gets no runner** (:issue:`4203`). GitHub cancels a job it cannot give
a runner, with no step run and the check-run annotation "The job was not acquired by
Runner of type hosted even after multiple attempts", and the job's
``continue-on-error`` cannot help a job that never starts: run 51154029077 failed on
three attempts with no test failing, as the macOS leg got no runner on each. By the
owner's ruling on :issue:`4203`, **Experimental Re-run** (:file:`experimental-rerun.yml`)
re-runs the failed jobs of a push run to ``main`` or ``develop`` that did not pass,
while its attempt is below ``MAX_ATTEMPTS``, three, and only where every job that did
not pass ran no step and carries an annotation holding ``NO_RUNNER``, "not acquired by
Runner". It passes over a run re-run since, or one whose commit a newer push superseded,
as ``current`` skips a superseded run's legs (:issue:`1903`). Its job holds
``actions: write`` and ``checks: read``, checks nothing out, and reads the run and its
annotations through :program:`gh`; a failed call passes the run over with a warning.
Whether a re-run that ``GITHUB_TOKEN`` requests raises ``workflow_run`` again once it
completes is unmeasured; where it does not, a run gets one re-run.
:file:`tests/project/test_experimental_rerun_4203.py` pins the workflow and runs its
step. GitHub Pages' ``deploy-pages`` and Vendor Update's ``vendor-update`` run on
``ubuntu-latest``, as none of their steps needs
macOS, so no job that gates a run installs ``latest`` on macOS, and a missing macOS
build holds it back nowhere.

Test Tiers
----------

Every test module runs in one *test tier* (:issue:`1958`):
``ALL``, which runs on every
leg, and ``LATEST``, which runs on ``latest`` alone. They are orthogonal to the unit
and fixture-dependent tiers, which decide what a module may read and so which job
collects it; a test tier decides on which of that job's legs it runs.

``module_tier()`` in :file:`tests/_tiers.py` decides, in one place, for every
``tests/**/test_*.py``. ``ALL`` is a curated, opt-in list (:issue:`1958`, :issue:`1963`): short enough
to save time on every leg, the same on every leg so QA stays consistent, and enough
on its own to validate a change on each interpreter, while ``latest`` runs the whole
suite as the gate.

* **The marker.** A module joins ``ALL`` with a module-level ``__tier__ = 'ALL'``,
  read by AST, under a ``#: Test tier (#1958): <reason>`` comment. It is a module
  constant rather than a pytest marker, so ``unittest-ordering``'s plain
  ``unittest`` runs read the same module. A value that is not ``'ALL'`` or
  ``'LATEST'``, or a marker assigned twice or anywhere but at the module's top
  level, fails the tier guard.
* **The default.** A module that states no tier is ``LATEST``, so a new module runs
  on ``latest`` until it says why every leg needs it. ``__tier__ = 'LATEST'`` is
  optional, and records why a module someone might expect on every leg is not; a
  module that compares ``sys.version_info``, ``sys.implementation``,
  ``sys.maxsize`` or the like, reads ``sys.flags`` or ``sys._is_gil_enabled``,
  calls ``sysconfig.get_config_var()`` or probes :mod:`sys` with
  ``hasattr``/``getattr`` has to state its tier either way, so a version gate never
  lands on ``latest`` alone by omission. The check is syntactic and best-effort: an
  alias, a flag imported from ``pcapkit.utilities.compat`` or a gate in a helper is
  not seen, and such a module states its tier by hand.

A module opts in when it exercises behaviour that can differ between interpreters
or versions:

* compat shims and version or implementation gates;
* C-accelerated versus pure paths, and code sensitive to garbage collection, weak
  references or finalisation;
* ``int``, ``bytes`` and ``struct`` edge cases, and ``sys.maxsize`` or recursion
  limits;
* pickling and copying, metaclass and ABC machinery, and enum mechanics;
* stream and buffer semantics, threading and locking, and the warning and
  exception hooks;
* a third-party engine whose installable releases vary by interpreter, such as
  ``pypcap`` and ``pypcapfile``, which install below 3.12 only, and Scapy, which the
  ``integration`` and ``pypcap-parity`` legs install on every interpreter and a
  ``test`` leg off ``latest`` skips;
* the hand-picked round trips, whatever their names, and the :issue:`1202` edge-case
  tables, whose cases are each written out by hand, as the owner ruled on :issue:`1958`;
  and
* the smoke slice: a representative module per protocol family and per package,
  so each leg still drives the main parse and build paths.

Everything else is ``LATEST``: the per-protocol field-by-field tests, whose
behaviour is interpreter-independent pure Python, each real sweep -- a round trip
over every class or registry entry a table enumerates, every offset of a packet or
every capture, as the owner ruled on :issue:`1732` and :issue:`1958` -- and the docs, project and
structure tests. The vendor extra is installed on ``latest`` alone and the crawlers
are pure Python, so the vendor modules are ``LATEST``, each saying so, but for the
file-restore and environment-variable tests, which stay on every leg. The tier guard itself is ``ALL``, since :file:`tests/conftest.py`
runs it at collection on every leg. The steps that use its answer select by workflow
text, the same on every interpreter, so a project pin runs them on ``latest``
alone (:issue:`1958`, :issue:`3148`).

Which legs run which tier:

.. list-table::
   :header-rows: 1

   * - Leg
     - Tiers
   * - ``test-latest-tier``, on ``latest``, a half per cell
     - ``LATEST``, less the project pins
   * - ``project-tests``, on ``latest``, a half per cell
     - the project pins
   * - ``test``, ``latest``'s coverage leg and PyPy's among them, ``test-ktlo``,
       ``experimental``, ``windows``, ``macos``
     - ``ALL``
   * - ``integration`` on ``latest``
     - ``ALL`` and ``LATEST``
   * - ``integration`` off ``latest``, ``integration-ktlo``, ``pypcap-parity``,
       ``pypcap-parity-ktlo``
     - ``ALL``
   * - ``gate``, ``unittest-ordering``
     - ``ALL`` and ``LATEST``

Each leg asks :file:`tests/_tiers.py` at run time, so no workflow lists a tier: a
``test`` leg passes each module ``latest_tier_paths()`` prints as an ``--ignore``, a
``test-latest-tier`` cell runs the modules ``latest_tier_half()`` prints for its
half, and an ``integration`` or ``pypcap-parity`` leg off ``latest`` runs
``fixture_tier_paths('ALL')``, which drops each ``LATEST`` path and node ID and
replaces a directory holding a ``LATEST`` module by its ``ALL`` ones, since pytest
applies no ignore to a path it was handed. :file:`tests/test_tier_guard.py` checks
that every module resolves to exactly one tier,
:file:`tests/project/test_tier_steps_1958.py` runs the steps to check what each does
with the answer, and :file:`tests/project/test_sweeps_on_latest_only_1732.py` does
the same for every leg the tier file gives.

The ``LATEST`` tier is a job of its own, halved at ``LATEST_TIER_BOUNDARY`` in
:file:`tests/_tiers.py` (:issue:`2751`), as ``project`` was cut for
``unittest-ordering`` (:issue:`2254`): a half is every module sorting before the
boundary or the rest, so a new module runs in exactly one, and the boundary is chosen
so the halves take about the same CI time. Run with the ``ALL`` tier on one leg under
coverage, it held ``test``'s ``latest`` leg past half its cap. The workflow's comment
above ``test-latest-tier`` records the measurement; move the boundary to rebalance.

The project pins stay in a job of their own rather than joining a coverage leg:
``project-tests`` runs in parallel with the coverage legs rather than lengthening
one under coverage, and it is also the job that runs the docs readers on a docs-only
diff.

Latest CPython runs the whole suite, as the sanity check and the gate (the owner's
ruling on :issue:`1958`), so it also installs what the whole suite gates on. In ``test`` and
``integration`` the step ``Install the whole suite's dependencies on latest`` runs on
the ``latest`` leg alone, after the install every leg runs, and adds the engines pip
can install there (``Scapy``, ``PyShark``), html5lib through ``vendor``, Sphinx and
the pinned sphinx-autodoc-typehints through ``docs``, and emoji through ``cli``.
Each cell of ``test-latest-tier``, which runs ``test``'s steps, is a ``latest`` leg
too, and runs that step as well.
``project-tests`` and ``gate``, which run on ``latest`` only, install the same set in
their ``Install package and test dependencies`` and ``Install package, test and
generator dependencies`` steps. The other legs keep their install lines and run the
``ALL`` tier with them, so a test gated on one of these extras skips there and runs on
``latest``. The other engines stay out: ``PCAP_CT`` needs a system libpcap, which
``engine-tests`` installs for its own cell, and the ``PyPCAP`` and ``PyPCAPFile``
markers resolve to nothing on ``latest``. :file:`tests/_dependency_gates.py` reads the
``latest`` step as that leg's extras, and
:file:`tests/project/test_whole_suite_on_latest_1958.py` pins the set and the gates it
closes.

A gate the scan cannot read still gates, on nothing it can name, so
:file:`tests/project/test_dependency_gates_745_a_coverage.py` refuses it rather than
read it as requiring nothing:

* a probe of a module it cannot name, needed or asked to be absent, alone or beside
  probes it can;
* a probe called by a name or chain not bound only by imports of it, or once to one or
  to a ``getattr`` of one by a constant name, or one the module may rebind or redirect
  on import, through a part of that chain, a ``__class__``, ``__code__`` or
  ``__import__``, :mod:`importlib`, ``_imp`` or :mod:`zipimport` (:issue:`4290`),
  a builtin the import machinery loads, as ``isinstance``, set on what the scan traces
  to :mod:`builtins`, as ``print.__self__``, ``inspect.builtins`` or ``enum.bltns``
  (:issue:`4292`), ``sys.modules`` or what an import searches, reached by ``getattr``,
  ``vars()``, ``__dict__``, ``__import__``, ``import_module``, by any name, as
  ``resolve_name`` and ``locate`` are too (:issue:`4292`), ``functools.partial``,
  ``__setattr__`` or a method such as ``update`` too, or by a store into its own
  namespace, unless each is by a constant key into ``globals()``,
  ``vars()`` or ``locals()`` naming no part of that chain, as
  JarryShaw/DictDumper@ff85eb6 reads it (:issue:`4241`); a
  namespace of :mod:`sys` or :mod:`importlib`, a value out of it or out of
  ``sys.modules`` or what an import searches, a copy of the namespace, and either module
  are trusted only where each use is a read the scan lists: a key or count of the
  namespace, as ``in``, ``keys()``, ``len()``, ``list()``, ``sorted()``, ``tuple()``,
  ``set()`` or a loop; a value compared by ``is`` or ``is not`` or with constants only,
  truth-tested, a bare expression, in an f-string or given to a reader such as
  ``isinstance``, ``print`` or, first, ``format``, or followed through an item, an
  attribute, a reading method, ``pop`` of ``sys.modules`` too, ``getattr`` or a loop; a
  module as an attribute, compared by ``is`` or ``is not``
  or with constants only, a bare expression, a test, given to a reader such as ``vars``
  or ``getattr``, or patched as above; and a name bound once to any, outside a class
  body, never augmented nor spelt as an attribute or a string, and to a value or a copy
  by an unpacked assignment or ``:=`` too, as JarryShaw/DictDumper@9ce9f50 reads them
  (:issue:`4251`). A reader refuses where the module binds its name in any scope, and
  every reader where a ``setattr`` names what the scan cannot spell on anything but a
  chain off an import other than :mod:`builtins`, or the namespace of :mod:`builtins` is
  bound, or used other than read as below, or :mod:`gc` is imported, a call is
  given a string that may name it, as ``import_module('gc')``, read as for :mod:`site`
  below (:issue:`4312`), or an item of a
  namespace is keyed by ``'gc'``, as ``vars(timeit)['gc']`` (:issue:`4299`),
  unless only imported and used to call a member giving out no object, as
  ``gc.collect()``, or to write one, which rebinds no namespace; a bare load or an
  attribute off one, as ``gc.collect.__self__``, reaches it
  (:issue:`4290`). Every probe refuses where a name an import binds to :mod:`sys`,
  :mod:`os`, :mod:`importlib` or a module under it, ``_imp`` and :mod:`zipimport`
  among them, or to a member of any but :mod:`os`, as ``from sys import meta_path``, is
  bound again in any scope, as a ``lambda``'s or a ``def``'s parameter (:issue:`4267`,
  :issue:`4290`). It refuses where a star import may bind the probe's head, and a star
  import leaves no reader trusted. It refuses where the module uses a namespace whose
  owner the scan cannot trace to an import, as ``print.__self__.__dict__``, other than
  to load an item of it or call ``get`` or ``__getitem__`` on it by a key the scan
  spells, call ``keys`` or ``__contains__`` on it, take a ``copy`` read so and not
  bound (:issue:`4292`), test ``in`` it or take its ``len``, or to bind it, as
  DictDumper's reader does, to a name outside a class body, in a module that reaches no
  namespace of its own nor a frame's, as through ``globals()``, ``f_locals``,
  ``__globals__``, ``sys.modules``, ``import __main__``, ``pkgutil.resolve_name`` or
  ``pydoc.locate`` (:issue:`4290`), and never spells the name as a string or an
  attribute, whose every use is one of these. Such an owner counts as
  :mod:`builtins` where its chain starts at a name the module never binds, or binds by a
  loop, an unpacked assignment, a parameter or more than once, but not off a method's
  ``self``, its first positional parameter with no default outside a ``staticmethod``,
  so a method called unbound by any route, with a non-instance as ``self``, as
  ``C.m(print)``, is not traced. A method's body runs where its class is read other than
  as a base or an annotation, and a ``def``'s where a decorator is applied that is not a
  builtin's name, an import chain the module never writes, or a call of one given no
  ``lambda`` nor ``def`` or ``class`` of the module; a builtin's name an import binds
  counts as an import (:issue:`4252`), and a write through a name bound to a module's
  namespace, as ``d = vars(m)``, writes that module (:issue:`4267`). An item of
  ``sys.modules`` by the module's own
  name is the module itself. An item, ``get`` or ``__getitem__`` of a namespace or a
  copy of one by a key the scan cannot spell, and a name a loop or a comprehension over
  its ``values()`` or ``items()`` binds, may be :mod:`sys`, as ``getattr`` by such a key
  may, and an item ``__builtins__`` of anything is :mod:`builtins` (:issue:`4292`). Any
  other use refuses, as an argument, a return value, a
  container's item or a ``with`` item. Code ``exec`` or ``eval`` called by name with a
  namespace of its own is given, or ``compile`` is, is read beside the module's
  statements, :mod:`sys` reached by ``__import__`` too, where it is a string the scan
  spells or bytes decoding to one, through names bound once to such strings, ``str()``,
  ``str.join`` or a call of a ``def`` or ``lambda`` taking nothing that only returns
  one; each builtin it calls reads as rebound unless its namespace is a display or
  ``dict()`` of constant keys naming none, nor ``__builtins__`` as globals
  (:issue:`4290`) or as the locals of a runner's name the module binds, as a ``def`` or
  an import, which may run the code with them as globals (:issue:`4292`), or a name
  bound once to one only runners are given, and a
  ``lambda`` naming a runner, ``compile``, ``locals``, ``vars`` or ``globals``, or
  loading a parameter other than as what it returns, rebinds its parameters.
  ``compile`` off what may be :mod:`builtins`, or an owner the scan cannot trace, counts
  as a runner, and refuses held uncalled; the string ``'__builtins__'`` anywhere rebinds
  every reader (:issue:`4292`).
  ``isinstance`` refuses where the module may give a class a hook, by naming
  ``__instancecheck__``, ``__subclasscheck__`` or ``__subclasshook__`` anywhere, storing
  what the scan cannot spell, ``type()`` of a namespace of computed keys or
  ``new_class`` given a body, and ``count``, ``index``, ``get`` or ``__contains__``
  where given anything but constants,
  displays of them or a name bound once to a string, as JarryShaw/DictDumper@e975208
  reads them (:issue:`4287`). Not read are a ``def`` run without its name, a ``setattr``
  passed on, what an imported decorator runs, the namespace of a module reached
  through a call's result, a ``from sys import`` changed, code a runner is given that
  the scan cannot resolve so, as a parameter or a name bound twice, and another module's
  writes. The scan reads a test module as written, as JarryShaw/DictDumper#550 bounds
  its own, so a reach routed through other code is not read either: another module's
  attribute other than those named here, as ``timeit.gc``, a frame's ``f_builtins``, and
  a string another module runs, as ``timeit.timeit`` does. ``patch.multiple`` given a
  string target, or a name bound once to one as for ``patch.dict``, reads as setting a
  member of :mod:`sys` or of the import machinery only where it is a part of the probe's
  chain, ``__import__``, what ``**`` gives or, on a string naming :mod:`sys`,
  ``'os.sys'`` too, ``modules``, and a builtin the import machinery loads only where the
  string names :mod:`builtins`, so ``patch.multiple('sys', meta_path=[])`` reads as a
  decorator (:issue:`4299`, :issue:`4302`). A ``patch.multiple`` of :mod:`sys`, of the
  import machinery or of a target the scan cannot spell, as a string, a name it cannot
  trace, a ``:=`` or a starred argument, run on import other than as a decorator, as by
  ``start()``, ``__enter__()`` or ``with``, refuses whatever it sets, and given
  ``modules``, one of such a target refuses as a decorator too (:issue:`4302`,
  :issue:`4312`, :issue:`4315`); so does a ``patch.dict`` of a target the scan cannot
  spell that is no mapping, whether or not the module spells ``modules``
  (:issue:`4312`). Every probe refuses where the module, as it is imported, imports
  :mod:`site`, whose ``addsitedir`` adds to ``sys.path``, or gives a call a string naming
  it, as ``__import__('site')``, shapes JarryShaw/DictDumper@ff85eb6 reads anywhere in a
  module, and beyond it any argument or a name bound once to such a string
  (:issue:`4305`), or to such a name in turn, as ``S2 = S``, and a string built in place
  whose start the scan spells as the start of such a name, as ``f's{k}'``, or
  ``f'{S}'`` through such a name or a ``:=`` (:issue:`4315`); one whose start it
  cannot spell reads, as a name it cannot spell does. A name the module stores,
  augments or deletes on anything but a name only ``import`` statements bind to a
  top-level module, as ``json`` and not ``xml.dom``, or patches on itself, refuses
  where it would be read so, as ``S`` beside ``M.S = 'site'`` or
  ``L[0].S = 'site'`` (:issue:`4317`). An import under any
  ``if``, as ``if TYPE_CHECKING:``, refuses too, as the scan reads every arm as run
  (:issue:`4312`);
* a call of a ``def``, ``class`` or ``lambda`` of the module that it does not follow as
  a helper, under a negation too;
* a flag or name bound more than once, or one, or the module a flag is read through,
  that a scope around the gate binds;
* in a module that may rebind its own names, as through ``globals()``, ``setattr``,
  ``exec`` or a :mod:`unittest.mock` patch of the module, or of an object it cannot
  tell from the module, every flag and name a gate reads (a patch naming its
  attribute, only that name, and one whose attribute it cannot read, every name),
  that object being one whose chain holds an attribute a store may set to the
  module, or one an import or string patch finds among the ``sys.modules`` entries
  the module sets, read by key (:issue:`4233`). A string ``patch``,
  ``patch.multiple`` or ``patch.dict`` target is read the way
  :func:`pkgutil.resolve_name` finds it, a ``:`` parting two parts as a ``.`` does,
  as that chain off an import of its first part, so one through such an attribute or
  a part naming the module patches its name; a ``%``-built one is read as Python
  builds it from what the scan spells (:issue:`4237`). Beyond DictDumper, a
  namespace only
  read by an item, ``in``, a reading method or call sets nothing, as does a constant
  or a ``lambda`` of one stored under any name. A ``getattr`` by a name not read, or
  one holding ``patch``, off :mod:`unittest`, ``mock``, :mod:`sys`, :mod:`importlib`,
  :mod:`builtins` or a module of this repository patches any name, unless that module
  binds no patcher by its own statements, or its package, a class of it too, never
  names ``mock`` or ``patch`` nor builds a string naming one (:issue:`4236`); a name a
  ``for`` over a tuple of strings binds, and no ``global`` or ``nonlocal`` declares,
  reads as each of them. A module's own statements are free of a patcher only where
  a star import of a repository module is free so in turn, and never of another
  module, and where a value or a ``def`` it calls reads no name of another module not
  free so in turn. A ``getattr`` called any other way, by a name bound to it,
  ``builtins.getattr``, ``functools.partial`` or ``reduce``, ``operator.attrgetter`` or
  ``methodcaller``, a ``lambda`` called in place, or a module-level ``lambda`` or
  ``def`` whose whole body returns ``getattr`` or a call of it, reads as one by that
  name, as do ``__getattribute__``, bound or not, and an item of ``vars()``,
  ``__dict__`` or ``__builtins__``. One, ``operator.attrgetter`` or ``methodcaller``
  reached any way but as such a call, as a default, an argument, an element or a
  ``class`` attribute, by a name bound otherwise too or passed on, given through ``*``,
  or ``__builtins__`` by a key not spelt, patches any name (:issue:`4237`).
  ``inspect.getattr_static`` and ``reduce`` given ``initial=`` read as ``getattr``; a
  ``getattr`` of a getter, a ``:=`` binding one, an item keyed by one's name, as
  ``globals()['getattr']``, and a patcher held but by a name bound to it, a
  from-import's too, as in a tuple, a ``class`` attribute, a ``def``'s return value or
  an argument, patch any name; ``builtins.setattr``, a name bound to ``setattr``, one
  through a display item, ``functools.partial``, ``map``, a ``lambda`` or a ``def``
  returning it, and a class's or ``super``'s ``__setattr__`` bound to the module, by
  any name, rebind its names; a ``__setattr__`` reached but as a call, unless off a
  literal or a ``super`` bound elsewhere, and ``super`` held, as in a tuple or
  ``s = super(type(M), M)``, rebind any (:issue:`4239`). Read nowhere are a
  ``setattr`` passed on, a default, an item, a ``staticmethod``, or chosen by a
  ternary or ``or``; a
  zero-argument ``super().__setattr__`` in a class the module is made an instance of;
  a class's ``__setattr__`` storing the module on another object ahead of a string
  target; a ``getattr`` or ``setattr`` a repository module binds for the test module
  to import, and a patcher a repository module binds, unless the test module hands it
  itself; a module another repository module runs by ``pkgutil.resolve_name`` or
  ``runpy.run_module``, which is not followed as an import is; a ``sys.modules`` entry
  another module sets, reached other than as a string target or an imported module,
  or set by a module imported relatively, by a name not spelt, as an f-string, a
  concatenation or a variable is, by ``spec.loader.exec_module``, ``runpy.run_path``,
  ``run_module`` imported by another name or an ``exec`` not of a constant; an entry
  whose key never spells the test module's name, as one computed from a listing, from
  ``sys.modules.items()`` or by a prefix or suffix filter, and the name spelt in three
  or more concatenated pieces or held as a constant in another helper, or given as
  ``__spec__.name`` or ``globals()['__name__']``; a writer reached through
  ``import_module(...).reg(...)``; a
  ``setattr`` whose target is ``sys.modules['tests.other']``, or one held in a
  container, a loop or comprehension variable, a ternary, a return value, a method's
  parameter, a default or a class attribute; a patcher reached through
  ``import_module(...).q``, a loop variable or a ``def`` or ``staticmethod`` wrapping
  it; a repository class whose ``__setattr__`` writes the test module; and a ``%``
  target, which is not read per conversion. A repository module the test module
  imports, by ``import``, or by ``importlib.import_module``, ``__import__`` (its
  ``fromlist`` too) or ``runpy.run_module`` given a string, may set an entry of
  ``sys.modules`` to the test module only where it, or a module it imports, sets one
  at import and spells the test module's name, through a star import of a star import
  or an ``exec`` of a constant too, or where the test module hands a function of it
  the module or its name; any other entry it sets is another module's. Where one
  may, a string target reads as naming the test module; an imported repository module
  and a name bound to one read as it for ``patch.object``, ``patch.multiple`` and
  ``patch.dict`` of its ``__dict__``; and those, a ``def`` parameter and an
  ``import_module`` call holding one read as it for ``setattr``, ``delattr`` and
  ``__setattr__`` (:issue:`4239`).

  The module handed to a parameter, as one a repository module's patcher is passed as
  or a default of, to a method of a class or to an attribute of a parameter is not
  read. The module anywhere in a call's arguments, or in what a name there is bound
  to, given to what reaches a repository module's binding by any name, container or
  ``getattr``, patches any name (:issue:`4239`). A patcher
  :func:`pkgutil.resolve_name` or :func:`pydoc.locate` gets by a name the scan spells
  reads as that chain of attributes, either reached by an alias, a ``getattr``, a
  namespace item, ``import_module``, ``__import__`` or ``sys.modules``. These patch any
  name:

  * either given a name it cannot spell, where the result is called;
  * either reached but as a call;
  * :func:`inspect.getmembers` or ``getmembers_static`` of a module a ``getattr`` by an
    unread name may get a patcher off.

  Where the module replaces :func:`importlib.import_module`, by a store, ``setattr`` or
  a patch, a string target and a ``patch.object`` or ``patch.multiple`` of an
  ``import_module`` call may name the module. Read nowhere
  are a ``resolve_name`` or ``locate`` of a name not spelt whose result is returned or
  passed on, a ``setattr`` of an ``import_module`` call a replaced one answers, and a
  module a package's extended ``__path__`` finds in place of the file the scan reads
  (:issue:`4242`). :mod:`sys`
  reached as another
  module's attribute, as ``os.sys``, or given by name to ``importlib.import_module``,
  is :mod:`sys`. A
  ``patch.dict`` target bound once to a string reads as it, and one the scan cannot
  spell that is no dict, call of one or attribute chain may be ``sys.modules``, as may
  a chain is a mapping only off an import, ``self`` or a ``class`` of no bases binding
  it only to a plain mapping (:issue:`4239`); a
  ``setattr``, ``__setattr__``, patch, or item store, ``operator.setitem`` or
  ``dict.__setitem__``, by a name bound once to it too, ``update``, ``|=`` or
  ``__ior__`` of :mod:`sys`'s namespace replacing ``sys.modules`` whole sets any
  entry. A helper whose result owns a ``patch.object`` reads only its own locals as
  such, is not clean where it reads a name changed in place or through an alias, reads
  an import's attribute where it is bound, and makes only calls of a fixed set; an
  alias may be a name of a display unpacked or bound, an item of one, a walrus, or
  what a ``def`` returns, but a ``for`` or comprehension target is none, since names
  are read across scopes, nor is a ``getattr`` reached through any other callable
  (:issue:`4238`). A module along the import that writes ``sys.modules``, or one it
  imports in turn, hides it; beyond DictDumper, an import by a name the scan cannot
  spell runs any module of its package, and a ``del`` or a loop sets no entry there.
  To tell a submodule from a name its package binds, a star import counts only the
  strings of an ``__all__`` display touched nowhere else. Not read are a ``getattr``
  off a local, a parameter, ``self`` or a call, a ``sys.modules`` key the scan cannot
  spell, a patcher another module stores on an attribute of a repository module or
  class, as ``pkg.sub = m`` and ``pkg.helper.C.p = m`` do, and any other owner. A
  package that runs ``exec`` or ``eval``, or calls ``getattr(builtins, ...)`` or an
  importer, with a string the scan cannot spell is still read as binding none;
* an inline gate whose source text another gate of the module reads differently;
* a flag read through its module that the gating module also defines, whose
  ``(module, flag)`` key would hold both;
* a ``skipUnless`` whose condition is hidden behind ``*`` or ``**``; and
* a ``skipUnless`` a collected module reaches other than as a decorator of a class, a
  method or a module-level function called as an attribute, through ``getattr`` of its
  name or by a name bound only to it, as ``su = unittest.skipUnless`` binds ``su``:
  through ``functools.partial``, an element, a call in place of ``@``, on a nested
  function, off what holds such a name, or by a name bound to it and to something
  else, the refusal naming its line (:issue:`4237`), or as the getattr rewrite reads
  a getter, by another name, through ``functools.partial`` or
  ``operator.attrgetter``, or an item of ``vars()`` or ``__dict__`` (:issue:`4239`).
  Read nowhere are one in a module pytest does not collect, as on a base class, and a
  ``getattr`` of it by a name the scan cannot spell.

A flag whose condition is not a distribution, as a ``shutil.which`` or ``os.name`` one,
is named in ``NON_DISTRIBUTION_FLAGS`` instead (:issue:`4224`).

Project Pins
------------

The *project pins* run on ``latest`` alone, in ``project-tests`` rather than on each
leg (`#1954 <https://github.com/JarryShaw/PyPCAPKit/issues/1954>`__): the modules
under :file:`tests/project` whose run does not vary by interpreter, as they read the
repository's text or drive a ``util/`` script. ``is_project_pin()`` in
:file:`tests/_tiers.py` decides, by the AST of each module and of the repository
code it runs: a module is a pin unless it, a module it takes names from, or a file
it runs by path imports ``pcapkit``, or compares ``sys.version_info``,
``sys.implementation`` or the like. A call that imports or runs counts under
another name too: through a name that ``from subprocess import run as r`` or
``r = subprocess.run`` binds, unless the module binds it to anything else, and
through ``getattr(subprocess, 'run')`` or ``(r := subprocess.run)``. A computed
``importlib.import_module``, ``__import__`` or ``runpy.run_module`` argument, or a
``.py`` name computed for a loader or a child process, counts as importing it, and
so does a file that does not parse; a computed ``patch`` or ``find_spec`` target
does not. Every pin is
in the ``LATEST`` test tier (see `Test Tiers`_ above), and a ``tests/project``
module marked ``__tier__ = 'ALL'`` is no pin. The modules that import
``pcapkit`` are no pins either; those the tiers send to ``latest`` run in a half
of ``test-latest-tier``, under coverage.

``project-tests`` runs the pins under pytest, with ``test``'s flags, on ``latest``,
on every push and every pull request but a docs-only one, which runs
:file:`tests/project` under plain unittest instead (see `Light Pull Requests
(#2243)`_), and ``required-checks`` needs it.
Every ``test``, ``test-ktlo`` and ``experimental`` leg passes each pin as an
``--ignore``, through ``latest_tier_paths()``, which holds each pin, and
``latest_tier_half()`` leaves them out of ``test-latest-tier``, whose coverage
measures only ``pcapkit``, and each cell of ``project-tests`` runs its half of what
``project_pin_paths()`` prints, which ``project_pin_half()`` gives it. Each asks at
run time, as ``integration`` asks for its selection, so no workflow lists the pins,
and :file:`tests/project/test_tier_steps_1958.py`, itself a pin (:issue:`3148`), runs
the steps to check what each does with the answer. Under ``gate-only``, ``gate``'s
full suite runs the pins with everything else.
``unittest-ordering``'s ``project`` cells keep them, as they ask how a module runs in
one interpreter, in file order and without xdist, which is a question about the module
rather than the Python version.

``project-tests`` runs as several cells (:issue:`2798`), as its docs-only path, run
whole, comes near the job's cap, and its matrix reads the diff. On a code diff a cell
runs a half of the pins, cut at ``PROJECT_BOUNDARY`` in :file:`tests/_tiers.py`. On a
docs-only one a cell runs a part of the leg, a ``--part`` of
:file:`util/run_unittest_leg.py`, part 1 the other docs readers as well
(:issue:`2916`): the parts ``unittest-ordering``'s ``project`` cells run, cut at the
names the script's ``SHARD_BOUNDARIES`` holds (:issue:`2913`), so the two jobs cannot
cut the leg in different places, and a code diff starts its halves alone.
:file:`tests/project/test_unittest_ordering_shards.py` fails when a module or a pin
runs in no cell of a job or in two, or when the two jobs' parts differ.

A pin's skip where ``tomllib`` is missing, before 3.11, runs on no leg: the scripts
those pins drive read the tier file on the runner's own ``python3``, and
:file:`tests/project/test_python_versions_1660.py` checks those skips in a child
interpreter that cannot import ``tomllib``.

Installed Package (:issue:`3921`)
---------------------------------

Unit Tests' ``installed-package`` job checks the package as pip installs it, ported
from JarryShaw/DictDumper@acc41d2. Unit Tests' other jobs import the checkout, so only
this one sees what the wheel, the sdist, or pip's install from either leaves out. It
builds the sdist and a wheel from it, as Create Release's ``pypi`` job does, installs
each into a venv of its own, and runs :file:`util/installed_package.py` on both. Each
venv's interpreter imports from a temporary directory under ``-I``, and the job fails
unless ``pcapkit`` imports from the install, every module of the tree's
:file:`pcapkit/` but ``pcapkit._extern``, which only the conda recipe's build creates,
imports from the same path there, and ``py.typed`` is in it. A module that fails, as
one importing an extra the venv lacks does, passes only where the same interpreter,
importing the tree, fails it with the same error, and its file is in the install. It
runs once, on ``latest``, skipped on a docs-only or test-only diff, neither of which
reaches the installed package.

File Size Caps (:issue:`1969`)
-------------------------------------------------------------------------------

A test that writes without bound fills the runner's disk rather than failing, as
:issue:`1372`'s ``out.json`` did at several gigabytes a run. So every pytest and
unittest command in
:file:`.github/workflows/unit-tests.yml` runs as ``python util/cap_file_size.py
<command>``: ``test``'s ``Run unit tests``; ``integration``'s,
``pypcap-parity``'s and ``gate``'s ``Run full test suite``; the KTLO twins of
``test``, ``integration`` and ``pypcap-parity``, and ``test-latest-tier``, which
share their steps; the
engine cells that ``engine-tests``' ``Write the per-cell script`` writes;
``unittest-ordering``'s cells; and each run step of ``project-tests``.

``util/cap_file_size.py`` sets ``RLIMIT_FSIZE``, soft and hard, to 2 GiB, or keeps
a lower hard limit, and execs the command, so the step's exit status and
``continue-on-error`` behave as without it and every process the command starts
inherits the cap. A write past it raises ``OSError: [Errno 27] File too large`` in
Python, since CPython ignores ``SIGXFSZ``, so the test errors; any other program is
killed by the signal, whose default action the script restores before it execs.
``experimental.yml``'s ``experimental`` legs get the same 2 GiB through
``prlimit --fsize`` (see above), and its ``macos`` leg through the script; its
``windows`` leg has no cap, as Windows has no ``RLIMIT_FSIZE``.

:file:`tests/project/test_file_size_caps_1969.py` fails when a command in
``unit-tests.yml`` runs pytest, unittest or :file:`util/run_unittest_leg.py`
without the script, and runs the script against a small limit.

Workflow Scripts (:issue:`1967`)
---------------------------------------------------------------------------------

Shell that several steps repeat, or that has real logic -- branches, or a bug a
test should pin -- lives in a :file:`util/` script the steps run, rather than in a
composite action: a composite action's inner steps cannot take
``timeout-minutes``, so each calling step keeps its own, with its ``shell:``,
``if:``, ``env:`` and ``continue-on-error``. A few plain commands stay inline even
where repeated, as the apt seed steps do, since they read more easily than a call
to a script. Each script's docstring says what it does; each has tests under
:file:`tests/project/` that run it.

.. list-table::
   :header-rows: 1

   * - Script
     - Run by
     - By hand
   * - :file:`util/leg_summary.py`
     - ``KTLO summary`` in ``unit-tests.yml``'s ``test``, ``integration`` and
       ``pypcap-parity`` (and so their KTLO twins), ``python-compatibility.yml``'s
       ``compatibility``, ``create-release.yml``'s ``pypi`` and ``conda-test``, and
       the ``conda-test`` of ``cron-conda.yml`` and ``conda-dry-run.yml`` (and so
       their KTLO twins), as ``leg_summary.py ktlo``;
       ``Experimental summary`` in ``experimental.yml``'s ``experimental``,
       ``windows`` and ``macos``, as ``leg_summary.py experimental``.
     - ❌
   * - :file:`util/classify_changes.py`
     - ``Classify the diff`` in the ``changes`` job of ``unit-tests.yml``, of
       ``experimental.yml`` and of ``python-compatibility.yml``.
     - ❌
   * - :file:`util/coverage_report.py`
     - ``Check coverage data`` in ``unit-tests.yml``'s ``test`` and
       ``test-latest-tier``, on each coverage leg, as ``coverage_report.py check``,
       and ``Report coverage`` in its ``coverage``, as ``coverage_report.py combine``.
     - ❌
   * - :file:`util/pytest_shards.py`
     - ``Run unit tests`` in ``experimental.yml``'s ``experimental``, on GraalPy's leg
       (`#1963 <https://github.com/JarryShaw/PyPCAPKit/issues/1963>`__), and in
       ``unit-tests.yml``'s ``test`` and ``test-ktlo``, on PyPy's legs (`#2005
       <https://github.com/JarryShaw/PyPCAPKit/issues/2005>`__).
     - ❌
   * - :file:`util/regenerate_samples.py`
     - ``Regenerate sample captures`` in ``unit-tests.yml``'s ``integration`` and
       ``pypcap-parity`` (and so their KTLO twins), at the job's ``ANNOTATION_LEVEL``,
       and ``gate``, at ``error``.
     - ❌ ``make samples`` runs the generator itself
   * - :file:`util/pip_install.py`
     - The install step of ``unit-tests.yml``'s ``test``, ``integration`` and
       ``pypcap-parity`` (and so their KTLO twins), ``experimental.yml``'s
       ``experimental``, ``windows`` and ``macos`` and ``python-compatibility.yml``'s
       ``compatibility``, at the
       job's ``ANNOTATION_LEVEL``, and of ``unittest-ordering``, ``project-tests`` and
       ``gate``, at ``error``.
     - ❌ install with ``pip install -e '.[test,DPKT,crypto,asn1]'``
   * - :file:`util/python_floor.py`
     - ``Check the tree's Python floor``, ahead of the install in each job the
       :ref:`KTLO tier <ktlo-tier>` lists (:issue:`3699`).
     - ❌
   * - :file:`util/discussion_report.py`
     - ``Post the report to Discussions`` in the ``discussion`` job of
       ``ci-timing.yml``, ``cron-vendor.yml``, ``cron-conda.yml``,
       ``cron-python-versions.yml``, ``lint.yml``, ``deploy-pages.yml``,
       ``codeql-analysis.yml``, ``coverage-comment.yml``, ``ci-reports.yml`` and
       ``benchmark.yml`` (see `CI Reports`_).
     - ❌
   * - :file:`util/check_suite_report.py`
     - ``Write the run report`` in the ``discussion`` job of
       ``coverage-comment.yml``, for Unit Tests, and of ``ci-reports.yml``, for
       Experimental Tests and Python Compatibility (see `CI Reports`_).
     - ❌
   * - :file:`util/apt_packages.py`
     - The apt steps of ``unit-tests.yml``'s ``engine-tests`` and ``pypcap-parity``
       (and so its KTLO twin): the plan, install and collect steps, as
       ``apt_packages.py plan``, ``install`` and ``collect``, and of
       ``benchmark.yml``'s ``benchmark``, as ``install`` alone. The
       ``actions/cache`` steps, the seed steps (``Seed apt's archive with this
       engine's cached .deb files`` and ``Seed apt's archive with the cached .deb
       files``) and the AppArmor step (:issue:`2019`)
       stay inline.
     - ❌
   * - :file:`util/_actions.py`
     - No step: it is imported by the scripts that share its annotations, step
       outputs, job summary lines and logged runs (:issue:`2047`), and its
       environment read as bytes where Windows has no ``os.environb``
       (:issue:`2120`).
     - ❌ imported only
   * - :file:`util/codeql_report.py`
     - ``Write the report`` in ``codeql-analysis.yml``'s ``discussion`` (see `CI
       Reports`_).
     - ❌
   * - :file:`util/release_tags.py`
     - ``Check the release tags name this run's commit`` in ``create-release.yml``'s
       ``github``, ``pypi`` (and so ``pypi-ktlo``), ``conda-build`` and ``conda``,
       as ``release_tags.py check``,
       and ``Check which commit the version's tag names`` in its ``version_check``, as
       ``release_tags.py owner`` (:issue:`1634`,
       :issue:`1748`).
     - ❌
   * - :file:`util/release_upload.py`
     - ``Upload package to GitHub Release`` in ``create-release.yml``'s ``pypi`` (and
       so ``pypi-ktlo``) and ``conda`` (:issue:`1640`).
     - ❌
   * - :file:`util/index_listed.py`
     - ``Check PyPI lists this leg's files`` in ``create-release.yml``'s ``pypi``
       (and so ``pypi-ktlo``), at the job's ``ANNOTATION_LEVEL`` (:issue:`3893`).
     - ❌
   * - :file:`util/release_status.py`
     - ``Report why this run did or did not release anything`` in
       ``create-release.yml``'s ``release_status``, on the image's ``python3``
       after a checkout of :file:`util/` alone (:issue:`888`).
     - ❌
   * - :file:`util/release_tiers.py`
     - ``Read the released Python versions`` in ``create-release.yml``'s
       ``version_check``, on setup-python's ``python3`` (:issue:`1660`).
     - ❌
   * - :file:`util/release_published.py`
     - ``Check PyPI publish completeness`` and ``Check Anaconda publish
       completeness`` in ``create-release.yml``'s ``version_check``, as
       ``release_published.py pypi`` and ``anaconda``, on setup-python's
       ``python3`` (:issue:`888`).
     - ❌
   * - :file:`util/release_conda.py`
     - ``Check whether this leg is already on Anaconda`` in ``create-release.yml``'s
       ``conda``, as ``release_conda.py leg``; ``Find the conda package`` in that
       job and in ``cron-conda.yml``'s ``conda-dist``, as ``release_conda.py
       downloaded``; ``Build conda packages`` in the ``conda-build`` of
       ``create-release.yml``, ``cron-conda.yml`` and ``conda-dry-run.yml``, as
       ``release_conda.py build`` (:issue:`1822`, :issue:`3133`, :issue:`3917`).
     - ❌
   * - :file:`util/release_reset_build.py`
     - ``Reset Build Number`` in ``create-release.yml``'s ``tag``, on the image's
       ``python3`` (:issue:`1634`).
       ``Create Tag`` before it stays inline.
     - ❌
   * - :file:`util/compile_modules.py`
     - ``Verify package``, for :mod:`pcapkit`, and ``Compile the modules outside
       pcapkit``, for :file:`util/` and then the other modules, in
       ``python-compatibility.yml``'s ``compatibility``, on the leg's interpreter, at
       the job's ``ANNOTATION_LEVEL`` (:issue:`4501`). The import check stays inline.
       It imports nothing of :file:`util/`, :file:`util/_actions.py` included, and
       repeats that helper's escaping, as it has to annotate a :file:`util/` script
       that does not compile, the helper among them.
     - ❌

The summaries run on the image's ``/usr/bin/python3`` rather than the leg's
interpreter, which may have failed to set up or be too broken to run anything, so
they need only the standard library, as ``classify_changes.py`` does on the
runner's ``python3``. The Windows leg, which has no ``/usr/bin/python3``, runs its
summary on ``python``, setup-python's or the image's, and ``conda-test``'s legs,
which have no setup-python, on the first of ``python`` and ``python3`` the runner
has (:issue:`3133`). :file:`util/pytest_shards.py` runs on ``/usr/bin/python3``
too, standard library only, so on GraalPy's leg the leg's interpreter runs pytest
alone; on PyPy's legs the leg's interpreter runs the script as well, under the
file-size cap every test command of ``unit-tests.yml`` takes.
:file:`util/regenerate_samples.py` is standard library only but runs on the leg's
interpreter, since the generator it runs imports ``pcapkit``, and so does
:file:`util/pip_install.py`, since it installs into that interpreter; it runs on
every version the matrices hold, the experimental tier included. So does
:file:`util/python_floor.py`, since it asks whether that interpreter meets the floor;
it runs before anything is installed, so it takes :mod:`tomllib` and ``packaging``
where the interpreter has them and the copies pip vendors otherwise. :file:`util/apt_packages.py` runs on
``/usr/bin/python3``, as the apt shell needed no interpreter of the leg's, and runs
under ``sudo`` the commands that shell ran. Its ``plan`` and ``install`` both read
the job's ``APT_PACKAGES``, so the cache key always describes the set installed.
A ``plan`` whose updates both fail warns, sets ``degraded`` and writes no key, so
the cache steps skip and ``install``, with its fallback mirror, updates again: a
slow mirror costs the cache rather than the job, and a dead one still fails
``install`` (:issue:`2923`).
Its bounds are still ``timeout`` run as root inside ``sudo``, given no option, so
uutils' ``timeout`` behaves as GNU's (:issue:`2020`),
and the bound reaches
apt's own children, which a timeout in the script, running as the runner's user,
could not signal. Each ``changes`` job checks out on every event, since the script is in the
tree. The release scripts run as ``python3``, from a checkout of the whole tree, and are
standard library only: :file:`util/release_tags.py` on the image's
own, since ``github`` and ``conda`` have no setup-python and ``pypi`` and
``conda-build`` run the check before theirs, and :file:`util/release_upload.py`
on ``pypi``'s leg's, after it, and on the image's in ``conda``.
:file:`util/release_reset_build.py` runs on the image's own too, as ``tag`` has no
setup-python. :file:`util/release_conda.py` runs ``leg`` and ``downloaded`` on the
image's ``python3``, in ``conda`` and ``conda-dist``, which have no setup-python,
and ``build`` on conda's base ``python`` under the login shell, from
:file:`conda/pypcapkit`. A project
pin runs each, and a script whose behaviour no other test pins is also checked
against the step's inline shell form, on the same cases and for the same status,
output and calls (:pr:`3174`).
:file:`util/` has two floors, set by the interpreter each script runs on
(:issue:`4280`). A script that a matrix leg's own interpreter runs, or a runner
image's own ``python3`` before any setup-python, or conda's base ``python``, keeps
to 3.8's syntax, the oldest version :file:`.github/python-versions.toml` holds, and
imports only the standard library and other such scripts: the images' Pythons differ
by label, and a ``-latest`` label can name the older image while it migrates.
:file:`util/_actions.py` is one, as they import it. :file:`util/python_floor.py` and
:file:`util/update_python_versions.py` also import the third-party modules
``FLOOR_THIRD_PARTY`` in :file:`tests/project/test_requires_python_floor_2051.py`
lists, each with its reason. This floor rises only once the
oldest versions have left the file and every image's own Python has passed them.
:file:`util/python_versions.py` runs on an image's ``python3`` too, but reads the
file with :mod:`tomllib`, so :file:`tests/project/test_python_versions_1660.py` holds
its standard library to 3.11 instead. Every other script runs only on setup-python's
``latest``, on Read the Docs, from :file:`docs/source/conf.py`, or by hand, and may
use 3.14's standard library and typing: this floor follows the Python
:file:`.readthedocs.yaml` pins, as ``UTIL_LATEST`` does. Each keeps to 3.8's syntax
all the same, since ``_read_module`` in :file:`tests/_tiers.py` and the dependency
reader in :file:`tests/_dependency_gates.py` take a file they cannot parse on a
leg's Python for one that varies or reaches anything, without a word
(:issue:`4306`).
``UTIL_FLOOR_SCRIPTS`` in
:file:`tests/project/test_requires_python_floor_2051.py` lists the 3.8 scripts,
each with its reason; that module derives them from the workflows and fails on a
step that runs a :file:`util/` script on a Python it cannot place
(:issue:`4295`), and parses every script at 3.8's syntax with
``ast.parse(..., feature_version=...)``. That is best-effort on a newer
interpreter, so the authoritative check is ``Compile the modules outside pcapkit`` in
``python-compatibility.yml``'s ``compatibility`` job: on every leg, once
setup-python succeeded, whether or not the install ran (:issue:`3699`), it compiles
every :file:`util/` script git tracks, at the job's ``ANNOTATION_LEVEL``, beside
``Verify package``'s compile of :mod:`pcapkit` (:issue:`2206`). Each compile, and its
one annotation counting the failures and naming the first, is
:file:`util/compile_modules.py`'s (:issue:`4501`), which
:file:`tests/project/test_compile_modules_4501.py` pins; an error in that script
itself fails each step running it with Python's traceback alone. It runs
``python -m compileall -q -f`` with
``PYTHONWARNINGS=error::SyntaxWarning`` in that command's environment alone, so a
``SyntaxWarning`` fails the compile while ``import pcapkit`` and pip run without it
(:issue:`4293`): an invalid escape does from CPython 3.12, and a ``return`` in
``finally`` from 3.14. ``-f`` compiles a module whose :file:`.pyc` is fresh, which
would otherwise warn of nothing. Each leg compiles the scripts with its own parser,
under the warnings it raises, as any leg's Python may run a floor script or parse
another for the readers above (:issue:`4294`), so the 3.8 leg holds every
:file:`util/` script to 3.8's grammar (:issue:`4309`).
The step then compiles every other module git tracks, outside :file:`pcapkit/` and
:file:`util/`, the same way, with an annotation naming them (:issue:`4495`): the
floor's leg runs the ``ALL`` tier alone (see `Test Tiers`_), so a ``LATEST``-tier
module holding newer grammar, such as 3.12's backslash inside an f-string's
expression, reached ``latest``'s parser alone, and neither
``ast.parse(..., feature_version=...)`` nor vermin flags that one. The list is git's,
and an empty one fails, as ``compileall -i`` would compile :data:`sys.path` instead; a
failed ``git`` fails the step with its status and no annotation.
A :file:`util/` failure stops the step first. A test-only pull request runs it too,
by the owner's ruling on :issue:`4495` (see `Light Pull Requests (#2243)`_). Every
leg compiles them, those below the tree's floor included, so a module the oldest
leg's parser rejects warns there.

The scripts a person runs as well, or alone, sit beside the CI-only ones in
:file:`util/` rather than in a directory of their own, as ruled in review of
:pr:`2050`; no issue holds the ruling.
Every :file:`util/`
script not listed here is CI-only.

.. list-table::
   :header-rows: 1

   * - Script
     - Run by
     - By hand
   * - :file:`util/bump_version.py`
     - ``Bump Version`` in ``cron-vendor.yml``'s ``vendor-update``, as
       ``bump_version.py --github-output``, whose ``version`` output ``Commit
       changes`` puts in its subject, and ``Commit documentation changes`` there,
       as ``bump_version.py --print-version`` (:issue:`2800`).
     - ``python util/bump_version.py``, committed to ``main``, to advance a
       ``devN``, pre-release or ``postN`` counter; a minor or patch release is a hand
       edit instead (see :doc:`releasing`).
   * - :file:`util/changelog_md.py`
     - ``Check CHANGELOG.md is in step with its source entry`` in
       ``unit-tests.yml``'s ``changelog``, as ``changelog_md.py --check``.
     - ``python util/changelog_md.py`` after editing the newest changelog entry,
       to regenerate :file:`CHANGELOG.md`.
   * - :file:`util/run_unittest_leg.py`
     - ``unit-tests.yml``'s ``unittest-ordering``, once per cell, and
       ``project-tests`` on a docs-only diff, once per part of :file:`tests/project`.
     - ``python util/run_unittest_leg.py <directory>`` over the :file:`tests/`
       directory a change touches, when it moves imports or module state (see
       :doc:`conventions/test-coverage`).
   * - :file:`util/conda_vendor.py`
     - ``Setup Conda Distribution`` in
       ``cron-conda.yml``'s ``conda-update``, and there
       ``Check the release tag's dependencies`` as
       ``conda_vendor.py --same-dependencies`` (:issue:`2841`);
       ``Smoke-test the vendored packages``
       in the ``conda-build`` of ``create-release.yml``, ``cron-conda.yml`` and
       ``conda-dry-run.yml``, as ``conda_vendor.py --smoke``.
     - ``python util/conda_vendor.py --check``, which no workflow runs: whether
       :file:`conda/requirements.txt` is stale.
   * - :file:`util/ci_timing.py`
     - ``Report CI timing`` in ``ci-timing.yml``'s ``report``.
     - ``GH_TOKEN=$(gh auth token) python util/ci_timing.py --repo
       JarryShaw/PyPCAPKit``, for a report off the weekly schedule.
   * - :file:`util/pyshark_encap_map.py`
     - No workflow: it refuses a Wireshark that does not sweep as a release it
       records does, as a runner's packaged one does not.
     - ``python util/pyshark_encap_map.py`` regenerates the tables in
       :file:`pcapkit/toolkit/pyshark.py`; ``--check`` exits non-zero if they have
       drifted.
   * - :file:`util/issue_pr_kinds.py`
     - ``Regenerate the kinds`` in ``cron-issue-pr-kinds.yml``'s ``detect``, as
       ``issue_pr_kinds.py --github-output``, and ``Push the kinds and open or
       update their pull request`` in its ``pr``, as ``--publish``.
     - ``python util/issue_pr_kinds.py``, with :program:`gh` signed in, regenerates
       :file:`tests/project/issue_pr_roles_fixtures/kinds.json`, the issue and pull
       request kinds :file:`tests/project/test_docs_issue_pr_roles_1103_unit.py`
       checks each role against.
   * - :file:`util/benchmark_tables.py`
     - ``Push the tables and open or update their pull request`` in
       ``benchmark.yml``'s ``pr``, as ``--publish`` (`Engine Benchmark Tables
       (#4412)`_).
     - ``python util/benchmark_tables.py <results> --run-id <id>`` writes a run's
       tables into :file:`docs/source/engines.rst`; ``--check`` prints the diff
       instead and exits non-zero on one.
   * - :file:`util/member_sections.py`
     - No workflow: :file:`tests/project/test_docs_member_sections_2907_unit.py`
       fails on a page out of step (:issue:`2907`).
     - ``python util/member_sections.py --write`` rewrites each class's member list
       on the docs pages; ``--check`` prints what it would change.
   * - :file:`util/shipped_names.py`
     - No workflow: CI checks out no tags, so the fixture it writes is checked in
       (:issue:`2534`).
     - ``python3 util/shipped_names.py <tag>`` writes
       :file:`tests/project/shipped_names_fixtures/<tag>.json`.

.. _CI Reports:

CI Reports (:issue:`2030`)
---------------------------------------------------------------------------

A report with no pull request to comment on goes to GitHub Discussions. One
category, ``CI reports``, holds every report, and each job has one thread in it,
titled ``<workflow file stem>: <job or report name>``. A run adds a comment to its
job's thread rather than opening a new one; the comment links the run, names its
commit and its status, and ends in a hidden ``<!-- report-status: ... -->``
marker. A status outside the known ones, such as the undocumented ``abandoned``
GitHub gives a job no runner acquired, posts as ``failure`` (:issue:`4248`).
How often depends on the script's ``--mode``:

* ``scheduled``: every run posts, on ``schedule`` and on ``workflow_dispatch``,
  since a manual run is a deliberate report.
* ``push``, for a run on a push or a ``workflow_run`` relay of one: a run that
  warned or failed posts every time, and a green run posts only where the
  thread's newest marker is not ``success``, so one "back to green" comment
  follows a bad run and later green runs stay silent. A thread with no marker
  counts as green.

``ci-timing.yml`` posts as ``scheduled`` to ``ci-timing: weekly CI timing
report``, and ``benchmark.yml`` to ``benchmark: weekly engine benchmark report``:
the ratio table :file:`examples/benchmark/native.sh` writes, with its
absolute-time footnote and the runner it ran on, reporting ``warning`` where a
Python version was not measured in full (:issue:`2125`). The table is Markdown,
with its reStructuredText folded beneath it for the docs (:issue:`3054`).
``cron-vendor.yml`` posts to ``cron-vendor: vendor constant update report``, as
``push`` on its ``workflow_run`` and ``scheduled`` on its ``schedule``, and
reports ``warning`` where ``vendor-update`` passed over a failed target or test
gate. A ``head`` that did not complete, its result anything but ``success`` or
``skipped`` (:issue:`4248`), skips ``vendor-update``, so its
``discussion`` job runs on ``always()`` and then posts a line of its own with
``head``'s result; a skip on purpose, on a pull request's ``workflow_run`` or a
verdict for another commit, skips it too.

``cron-conda.yml`` posts to ``cron-conda: conda distribution update report`` by
the same rules: ``push`` on its ``workflow_run``, ``scheduled`` on its ``schedule``
or a ``publish`` dispatch, and a
line of its own for a ``head`` that did not complete. Its report lists the
files the run changed, and the build Push Changes pushed, or that it pushed
none. Its ``discussion`` job waits for ``conda-tag``, ``conda-build``,
``conda-test`` and ``conda-dist`` and adds their results, so a tag, build,
supported install leg or upload that failed, or ended with any result but
``success``, ``skipped`` or ``cancelled`` (:issue:`4248`), posts as
``failure``. A forced bump left unpushed, or a release tag naming other
dependencies, reports ``warning``.
``cron-python-versions.yml`` runs only on ``schedule`` and
``workflow_dispatch``, so it posts as ``scheduled`` to ``cron-python-versions:
Python version update report``. ``detect``'s report, read from the plan
``Recompute the tiers`` writes, lists each tier that moved and why, the files it
regenerated, the ruleset edits to make by hand, the script's notes, the audit's
outcome, and why no pull request opens, if none does. It reports ``warning`` for a
hand-edit note, for a failed audit of a changed tree, or for an unset
``vars.RELEASE_APP_CLIENT_ID``. Its ``discussion`` job needs ``detect`` alone,
since the pull request ``pr`` opens is its own record.

``lint.yml`` has no push trigger, so it posts as ``scheduled`` to ``lint: weekly
lint report``, on ``schedule`` and ``workflow_dispatch``, never on a pull request,
whose run has checks of its own. Its report lists each tool step's outcome, then
the blocks those steps wrote to the job summary, which each also appends to a file
the report reads. It reports ``warning`` where an advisory step failed, as each
does while its findings stand, and ``failure`` where actionlint failed the job.
``deploy-pages.yml`` posts to ``deploy-pages: documentation build report`` by
``cron-vendor.yml``'s rules: ``push`` on its ``workflow_run``, ``scheduled`` on its
``schedule``, and never on a pull request or a verdict for another commit. Its
report is the results of ``head``, ``deploy-pages`` and ``publish-pages``, so it
uploads no artifact, and its ``discussion`` job checks out the script and
:file:`util/_actions.py`, which it imports, alone. The
``--status`` is the publish's result after a green build, the build's where the
build did not pass, and the gate's where the gate skipped the build.

The category is the workflow-level ``REPORT_CATEGORY``. The API cannot
create one, so it is made by hand, in Settings, Discussions.

The reporting job uploads its report as an artifact, and a ``discussion`` job of
its own downloads it and runs :file:`util/discussion_report.py`, which finds the
category and the thread by name and opens the thread on first use. That job alone
holds ``discussions: write``, beside ``contents: read`` for its checkout, so every
other job keeps its permissions. It uses ``GITHUB_TOKEN`` and first-party actions
only. Reporting never fails a run: a missing category, a missing report or a
failed API call is one warning, and the job is ``continue-on-error``, since a
failed Vendor Update run is one Create Release reads as not updated. A CI timing
run failed by a HARD threshold is posted all the same, on ``always()``, and so is
a Python Versions run failed by its audit. The report steps of ``vendor-update``,
``conda-update`` and ``detect`` are ``continue-on-error`` on ``!cancelled()``,
and come last in each job.

The test workflows report through a ``workflow_run`` relay, so none of their own
jobs gains a write scope: ``unit-tests.yml`` is a reusable workflow whose callers
grant ``contents: read``. Unit Tests' push runs go through
``coverage-comment.yml``, whose ``discussion`` job takes a run whose event is
``push`` while ``comment`` keeps a pull request's. Experimental Tests' and Python
Compatibility's go through ``ci-reports.yml``, whose ``discussion`` job takes a
``push`` or ``schedule`` run and never a pull request's. Both ``discussion`` jobs
run the same steps, and alone hold ``discussions: write``, with ``contents: read``
for a checkout of the default branch's scripts, never the run's head,
``checks: read`` for the run's check suite and ``actions: read`` for its
artifacts. A push run posts as ``push`` to ``<workflow file stem>: <branch> push
runs``, so ``main``'s Unit Tests thread is ``unit-tests: main push runs`` and
``develop``'s ``unit-tests: develop push runs``; a
scheduled one posts as ``scheduled`` to ``<workflow file stem>: <branch> scheduled
runs``. Each relayed run's concurrency group is its own, since a group cancels a
pending run when a newer one joins it.

``Write the run report`` runs :file:`util/check_suite_report.py`, which reads the
run's check suite in a single GraphQL call and renders every name and annotation
it quotes as a code span. The report links the run, names its commit and
conclusion, the jobs that did not pass, and the warning and failure annotations
that count. The conclusion becomes the ``--status``: ``success``, ``cancelled``
(and ``stale``), ``skipped`` (and ``neutral``), and ``failure`` for anything else,
``timed_out`` and ``startup_failure`` among them. A green run reports ``warning``
where a job failed without failing it, or where an annotation counts:

* On a push run, by the owner's ruling, an annotation counts only on a
  non-blocking leg, whose steps are forced to succeed: a job named ``(KTLO)`` or
  ``(experimental)``, as a KTLO leg whose tests fail warns (:issue:`1672`),
  or an annotation
  titled ``(KTLO, non-blocking)``, as ``engine-tests``' KTLO cells write. A passing
  blocking job's annotations neither count nor appear, unless the run failed.
* On any other run, which posts every time, every annotation on a passing job
  counts.
* pip's ``Retrying ... after connection`` lines never count, on any leg, and
  neither do the annotations a workflow's ``expected`` list in the script holds as
  written on every run by design. Each entry is a job, a level and a title
  prefix, an empty prefix matching only an empty title, so a reworded message
  still matches. Every list is empty, and
  :file:`tests/project/test_unit_tests_push_reports_2030.py` pins them.

A run whose legs all skipped tested nothing, as when ``current`` found its commit
superseded or ``changes`` found no code changed, so where it did not fail it
posts nothing, rather than a "back to green" after a bad report. The legs are the
jobs those gates skip, which the script names by a pattern per workflow and the
test file holds to the jobs' ``if:``.

The report ends in each job's summary, one ``<details>`` block a job, in the check
suite's order. GitHub serves no job summary through its API, so every step that
writes one copies it to the job's ``job-summary.md``: the scripts through
:file:`util/_actions.py`, where the step sets ``JOB_SUMMARY_COPY``, and the shell
with ``tee``. No step that runs the tests sets it, since a test writing the
summary through the helper would write into the copy. GitHub renders each step's
summary on its own, where the copy joins them, so a step that writes a table's
rows writes its header too, as ``engine-tests``' ``Run the supported cells`` and
``Run the KTLO cells (non-blocking)`` each do; and a ``|`` in a name a cell holds
is escaped, as :file:`util/ci_timing.py` does (:issue:`3054`). The job then
ends in ``Name the job summary``, which writes the job's name beside it, and
``Upload the job summary``, which uploads both as the
``job-summary-<job>-<index>-<attempt>`` artifact (7 days) for the report to download;
both run on ``always()`` and are
``continue-on-error``. The summaries share the room a comment leaves, smallest first,
and one cut to fit links the run. ``Run unit tests`` in ``experimental.yml`` sets
no ``JOB_SUMMARY_COPY`` either: the line :file:`util/superseded.py` writes there
for a stopped run reaches the copy through the watcher's ``--summary-copy``
option, which the tests it runs never see (:issue:`2078`).
The post step runs only
where the report step's ``post`` output is ``true``, and sets ``GITHUB_WORKFLOW``
to the relayed run's workflow, which :file:`util/discussion_report.py` labels the
run with.

``codeql-analysis.yml`` posts to ``codeql-analysis: CodeQL report``, as
``scheduled`` on its ``schedule`` and ``push`` on a push to ``main``, and never on
a pull request, whose findings belong to the pull request, or on a push to
``develop``, since the alerts it lists are the default branch's. Its ``discussion``
job runs after ``analyze`` and alone holds ``security-events: read``, beside
``discussions: write`` and ``contents: read``. ``Write the report`` runs
:file:`util/codeql_report.py`, which lists the default branch's open CodeQL alerts
by severity, read through GitHub's `List code scanning alerts for a repository
<https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository>`__
endpoint, and hands on the step output ``status`` that ``Post the report to
Discussions`` passes as ``--status``. A ``success`` of ``analyze`` reports
``warning`` while any alert is open and ``success`` at none, so every push run
with an open alert posts and the first run back at none posts once; any other
result of ``analyze`` stands. Where the alerts cannot be read, the step writes a
warning, the report marks them unavailable, and ``analyze``'s result stands
unchanged.

.. _CodeQL Configuration:

CodeQL Configuration (:issue:`2130`)
-------------------------------------------------------------------------------------

``Initialize CodeQL`` in ``codeql-analysis.yml`` reads
:file:`.github/codeql/codeql-config.yml` through its ``config-file`` input. The
config's ``paths-ignore`` leaves out :file:`tests` and changes nothing else, so the
default queries still run over :mod:`pcapkit` and every other path. Python is not
built, so an ignored file is left out of the analysis (`Specifying directories to
scan
<https://docs.github.com/en/code-security/reference/code-scanning/workflow-configuration-options#specifying-directories-to-scan>`__)
and cannot be the source of a data flow.

``py/clear-text-logging-sensitive-data`` and
``py/clear-text-storage-sensitive-data`` call a value secret from its name alone,
by CodeQL's `sensitive-data heuristics
<https://github.com/github/codeql/blob/main/shared/concepts/codeql/concepts/internal/SensitiveDataHeuristics.qll>`__.
The tests that build a pcapng Decryption Secrets Block call its bytes
``secrets``. Through :func:`~pcapkit.interface.core.extract` those bytes reach
``logger`` calls in :mod:`pcapkit.foundation.extraction` and the buffer file's
write in :mod:`pcapkit.corekit.io`, and with :file:`tests` analysed, a dismissal of
each such alert is lost whenever a pull request moves the line it names. The alert on the ``logger`` call in
:mod:`pcapkit.utilities.warnings` begins in :mod:`pcapkit` itself, at the block's
``secrets_length`` field, the spec's name for it, so it is still raised and still
dismissed by hand. :file:`tests/project/test_codeql_config_2130.py` pins the
config and the input.

.. _Action Pins:

Action Pins (:issue:`1968`)
----------------------------------------------------------------------------

A tag or a branch is a reference its owner can move, so every ``uses:`` of an
action outside this repository names a full commit, with the release that commit
is as a trailing comment::

   - uses: actions/checkout@<40-hex commit> # v7.0.1

A step's ``uses`` is therefore the commit alone, as the YAML reads it; the comment
is what Dependabot rewrites with the commit on a bump. A local ``./`` workflow call
stays as it is. :file:`.github/dependabot.yml` watches the ``github-actions``
ecosystem from the repository root beside ``pip``, on the same weekly schedule, so a
new release reaches the workflows as a Dependabot pull request rather than by a tag
moving under a run.

:file:`tests/project/test_actions_pinned_1968.py` fails on a ``uses:`` under
:file:`.github` that names a tag, a branch or a commit without its version comment,
and when :file:`.github/dependabot.yml` drops the ``github-actions`` ecosystem.
``pinned()`` and ``versions()`` in :file:`tests/_workflows.py` read a pin, for a test
that names a particular action.

.. _Workflow Hardening:

Workflow Hardening (:issue:`3861`)
----------------------------------

Every workflow follows these rules, which
:file:`tests/project/test_workflow_hardening_3861.py` checks:

* **No persisted token.** Each ``actions/checkout`` sets ``persist-credentials:
  false``, keeping the job's token out of :file:`.git/config`, where any later step
  could reuse it. A deploy-key push goes over ssh and needs none. The ``pr`` jobs of
  `Python Versions`_, Issue and PR Kinds and Engine Benchmark push with the release
  App's token after ``gh auth setup-git``, which makes :program:`gh` git's credential
  helper, reading the token from ``GH_TOKEN`` rather than from disk.
* **A cap on every job.** Each job that runs steps sets ``timeout-minutes``, measured
  from its past runs, where GitHub's default is six hours. A job that publishes, or
  that a publish waits on, has a generous cap, since one that fires mid-publish
  leaves a partial release. A job-level ``uses:`` cannot take one, so it calls a
  workflow held to the same rule.
* **Scopes per job.** A workflow grants ``permissions: {}`` at the top and each job
  the scopes it uses. Only Unit Tests and Cron Head, which are called, and Python
  Compatibility grant ``contents: read`` at the top, and none of their jobs asks
  for a write scope, since a called job may ask no more than its caller grants.
* **No expression in a script.** A ``run:`` reads a value through ``env:``, never
  through ``${{ }}`` in its text, where a branch name or a matrix value would
  become code.

Artifacts by Attempt (:issue:`3970`)
------------------------------------

A re-run's upload lands beside the earlier attempt's under the same name, and neither
``actions/download-artifact`` nor ``gh run download`` picks by attempt
(JarryShaw/DictDumper#443), so each artifact a job reads from its own run, or from the
run a ``workflow_run`` reports, is uploaded as ``<name>-${{ github.run_attempt }}`` and
read from the highest attempt up to that run's, and CI Timing's baseline from the
highest of the run it reads. :file:`tests/project/test_artifact_attempts.py` fails on
an upload or a read that strays from it.

The ``discussion`` jobs of Lint, Python Versions, Engine Benchmark, CI Timing, Conda
Update and Vendor Update read their report from the attempt their producing job (``lint``,
``detect``, ``benchmark``, ``report``, ``conda-update`` or ``vendor-update``) exports as
``report-attempt``, not from the highest: the output is empty unless that job's upload
step uploaded one, so a re-run that wrote no report posts none (:issue:`3985`,
:issue:`3987`). :file:`tests/project/test_report_attempt.py` runs each
``Pick the latest attempt's report`` step through the histories of re-runs.

.. _Sparse Checkouts:

Sparse Checkouts (:issue:`3977`)
--------------------------------

A sparse ``actions/checkout`` fetches with ``--filter=blob:none``, so its sparse set's
blobs come from the promisor remote during ``git checkout``, which the action runs
once: only its ``git fetch`` is retried (`git-command-manager.ts
<https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/src/git-command-manager.ts>`__).
A network stall there would fail the job, so every sparse checkout is a pair, by the
owner's ruling on :issue:`3977`:

* **The first attempt** has the ``id`` ``checkout``, ``continue-on-error: true`` and a
  ``timeout-minutes`` of its own, small enough that its job's cap still holds the
  second attempt and the steps after it.
* **The second**, ``Retry the checkout``, has the ``id`` ``checkout-retry`` and the
  same ``uses`` and ``with``, and runs only when the first attempt's ``outcome`` is
  ``failure``. It keeps whatever ``continue-on-error`` the checkout carried before,
  such as a KTLO leg's, and in a job behind ``Check for the release App's key`` it
  waits on that step as the others do (:issue:`2648`).

The second run of the action recovers from what the first left: its
``prepareExistingDirectory`` (`git-directory-helper.ts
<https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/src/git-directory-helper.ts>`__)
resets the ``.git`` it finds, or, on the unborn ``HEAD`` a failed checkout leaves,
deletes it for ``getSource`` to initialise afresh. Each job keeps its sparse set, and a
local composite action cannot hold the pair, as it needs the checkout first.
:file:`util/leg_summary.py` leaves out a step whose ``<id>-retry`` ran, so a recovered
checkout raises no ``KTLO summary`` warning.

:file:`tests/project/test_sparse_checkout_retry_3977.py` fails on a sparse checkout
without the pair, and when twice the first attempt's cap, with every other step's
cap, overruns its job's.

Workflow Lint (:issue:`1967`)
------------------------------------------------------------------------------

Lint's ``lint`` job runs actionlint over every workflow in its ``actionlint`` step.
The step downloads the release that ``ACTIONLINT_VERSION`` names and checks it
against ``ACTIONLINT_SHA256``, from that release's checksums file, before unpacking
it. Dependabot does not read this pin, so a bump changes both. The workflows use YAML anchors, which actionlint reads from
1.7.10 on, and the pin is 1.7.12 or newer.

actionlint runs the image's shellcheck over each ``run:`` block. Unlike Lint's
other steps, this one blocks, by the owner's ruling on :issue:`1967`: a finding fails
the job. It runs last and
on ``!cancelled()``, so a finding skips none of the advisory steps and a failed
Python setup does not skip it. ``Lint`` is a required check of both rulesets
(`Required Status Checks`_, :issue:`1967`), so a red Lint
holds a merge. The image's shellcheck is not pinned, so a runner
image that adds a check can turn Lint red on unchanged code; the fix is to the
script it flags. The step's run summary counts the findings by actionlint rule and
by shellcheck code.

The step's ``-ignore`` patterns, each matching a message, not a file, hide false
positives on names GitHub documents and actionlint 1.7.12, the pinned release, does
not know: ``concurrency.queue``, which ``project-status.yml`` and ``milestone.yml``
set (reported in `rhysd/actionlint#657 <https://github.com/rhysd/actionlint/issues/657>`__,
with a fix proposed in `rhysd/actionlint#654 <https://github.com/rhysd/actionlint/pull/654>`__),
and the ``issues`` event's ``status_changed`` type, which ``project-status.yml``
listens for. Each pattern goes once a pinned release knows it.

:file:`tests/project/test_actionlint_in_lint_1967.py` fails when the step is gone,
pins an older release or no checksum, unpacks before it verifies, passes an
``-ignore`` pattern other than those, or stops blocking: when it carries
``continue-on-error``, exits with a status other than actionlint's, or sits above
an advisory step or a failed setup would skip it. It fails too when no workflow
sets ``concurrency.queue``, or none listens for ``status_changed``.

Dependency Updates (:issue:`1968`)
-----------------------------------------------------------------------------------

Dependabot opens every dependency bump, weekly, from :file:`.github/dependabot.yml`
(the owner's ruling on :issue:`1968`):

* ``pip`` over ``/``, ``/docs`` and ``/examples/benchmark``. The docs build pins
  Sphinx and sphinx-autodoc-typehints exactly in :file:`docs/requirements.txt`, and
  Dependabot proposes bumps to both, which the owner accepted, so each bump is
  reviewed against the docs build rather than held back. The benchmark's
  :file:`requirements-*.txt` files are watched because nothing else moves them.
  The ``/`` job reads requirements files one directory down, and so
  :file:`.github/constraints.txt`, the ``scapy`` pin that every job installing
  Scapy takes through ``PIP_CONSTRAINT``. Its bump re-checks the ``scapy`` Mimic
  Mode rows, as :ref:`rfc-conformance` has it (:issue:`3404`).
* ``github-actions`` over ``/``, per `Action Pins`_ above.

Each entry's ``target-branch`` is ``develop``, so a version update lands with the next
minor or major release rather than on the released line (:issue:`2942`). A security
update still targets ``main``, and none of an entry's options applies to it once
``target-branch`` is set (`Dependabot options reference
<https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference>`__,
``target-branch``).

Neither :file:`conda/requirements.txt` nor the benchmark's image digests are
watched: Conda Update's ``Setup Conda Distribution`` step rewrites the former,
and Dependabot reads only a ``FROM`` line
that names its image, while the benchmark's :file:`Dockerfile` takes its base image
through ``ARG PYTHON_IMAGE`` from :file:`examples/benchmark/python-images.txt`.

PyUp opens no bump: :file:`.pyup.yml` sets
``update: False`` and lists no ``requirements:``. A file listed there takes its own
``update``, which defaults to ``all``, so the list would override the global
setting. Deleting :file:`.pyup.yml` would not stop the bot either, as without it
PyUp runs on its defaults. The PyUp App's installation, and the
``pyup.io/safety-ci`` commit status it posts, are repository settings.

Python Versions
---------------

:file:`.github/python-versions.toml` (:issue:`1660`) declares every Python version
CI runs: one
line per version, with its tier -- ``supported``, ``ktlo``, ``experimental``, or
``pre-release``, which no version carries -- and, where ``ubuntu-latest`` cannot
provide it, the ``runner`` it needs. ``latest`` names the newest supported CPython, which every
job on one interpreter runs. :file:`util/python_versions.py` reads the file with
the runner's own ``python3`` -- its ``tomllib`` needs 3.11, and every image that
runs it has 3.12 or newer -- and writes each matrix as JSON: a ``python-versions``
job in ``unit-tests.yml``, ``python-compatibility.yml`` and ``experimental.yml``,
``version_check`` in ``create-release.yml`` and ``conda-dry-run.yml`` and
``conda-update`` in ``cron-conda.yml`` hand theirs on through ``fromJSON``, and each
single-interpreter job reads ``latest``.

**A tier change is a one-line edit to that file, plus the matching edit to both
rulesets'** ``Compat`` **contexts.** The file's ``exemptions`` list each pin kept
off ``latest``, with its reason in the comment above it, such as the parity
job's ``APT_CACHE_SAVE``. ``tests/project/test_python_versions_1660.py`` fails on a
pin the file does not list, on an exemption with no comment, and on a
classifier, doc or comment that no longer matches the file -- a tier range,
the coverage leg's version. Its tests, and the other tests that
read the file, skip on the KTLO interpreters, which have no ``tomllib``. Some
edits it names rather than makes: a new ``pypi`` KTLO leg needs its own
``ktlo_*`` output for ``release_status``, and a pre-release leg needs
non-blocking mechanics no workflow has, so the script refuses one.

**Python Versions** (:file:`cron-python-versions.yml`) proposes those edits.
Every Monday, or on dispatch, its ``detect`` job runs
:file:`util/update_python_versions.py` with no secret: it reads python.org's
release cycle, PyPy's releases, setup-python's ``versions-manifest.json`` and
the runner-images README, recomputes the tiers by the rules in that script's
docstring, rewrites the file and the prose these tests pin to it, and runs the
audit modules on the result. Only when that changes something does ``pr``
run, in ``release-app``, an environment with no reviewer. It mints a release App
token (:doc:`releasing`, "The Release App") with contents and pull
requests write, force-pushes ``bot/python-versions`` through ``gh auth setup-git``,
as its checkout keeps no token (`Workflow Hardening`_), and opens or updates its
one pull request, whose body lists each move and why, the ``Compat`` contexts to
change by hand in rulesets 23497679 (``main``) and 28079111 (``develop``), and
every renamed check run. It never pushes ``main``, edits a ruleset or writes a
workflow file, which that token cannot
push, so workflow comments name the tiers rather than restate them. While the
branch's pull request is open, it does not re-push tiers a commit on the branch
already proposes by its trailer, amended, rebased, or with hand edits or merges of
``main`` on top or not, nor overwrite
commits it did not make, a fix amended into its commit among them, since its own
carry its trailer and the release App's committer (:issue:`4417`): where the rewrite
changes something and the branch holds
some and proposes other tiers, ``detect`` fails, so ``pr`` does not run. That
includes GitHub's "Update with rebase" with no hand edit, which re-commits the
proposal under another committer, so the branch is held once the tiers move. Where no
pull request from the branch is
open, as its last was merged or closed, ``pr`` restarts it from ``main``, a closed
proposal's tiers included. Where moving the branch would change a workflow file
``main`` changed since, which that token cannot push, ``pr`` deletes the branch and
pushes it afresh, which closes its open pull request and opens a new one.
Python Versions reports a pre-release instead of writing it.
Nor does it retire a job (:issue:`1747`):
when the tiers leave
a matrix job with no leg, as 3.11 reaching end of life leaves
``pypcap-parity``, it writes them as computed, warns, and puts the job first in
the body as a manual step: retire or remove it, and the ``needs:`` that list it,
such as the one in ``required-checks``, before merging. A KTLO job that skips
while its list is empty (:issue:`4492`) is not one. A proposal is still
identified by its tiers alone, so retiring the job on ``main`` does not propose
them again. The
experimental entries are hand-maintained: no source it reads rates them, so
every run keeps their lines as written, and a hand edit to one changes no
proposal.

Issue and PR Kinds (:issue:`2561`)
-----------------------------------

**Issue and PR Kinds** (:file:`cron-issue-pr-kinds.yml`) keeps
:file:`tests/project/issue_pr_roles_fixtures/kinds.json` current, the snapshot of
issue and pull request numbers :file:`tests/project/test_docs_issue_pr_roles_1103_unit.py`
checks each ``:issue:``, ``:pr:`` and ``:discussion:`` role against
(:doc:`conventions/documentation`). Every Monday, or on dispatch, its ``detect`` job
runs ``python3 util/issue_pr_kinds.py --github-output`` with a read-only token and no
secret. It proposes nothing when the file is unchanged, or when the open pull
request from ``bot/issue-pr-kinds`` already holds it, so an unmerged proposal is
not re-pushed every week. Otherwise ``pr`` enters ``release-app``, mints a
release App token with contents and pull requests write, as `Python Versions`_'s
``pr`` does, and runs the script with ``--publish`` after ``gh auth setup-git``: it
commits the file on top of the commit ``detect`` read, force-pushes
``bot/issue-pr-kinds``, and opens that branch's one pull request if none is open. It never pushes ``main``, and a hand
edit to the branch is replaced by the next proposal, so edit ``main`` instead.
Where moving the branch would change a workflow file ``main`` changed since, which
that token cannot push, it deletes the branch and pushes it afresh, which closes
its open pull request, if any, and opens a new one.

Engine Benchmark Tables (:issue:`4412`)
---------------------------------------

**Engine Benchmark** (:file:`benchmark.yml`) keeps the Test Environment, Test Results
and Test Results (Relative) sections of :doc:`/engines` current. Its ``pr`` job runs
after a ``benchmark`` that measured every version in full, on ``main``, from the
schedule or a dispatch whose inputs are all at their defaults, since the page compares
absolute times within one runner and a partial run would put gaps in place of figures.
It enters ``release-app``, mints a release App token with contents and pull requests
write, downloads the run's ``benchmark-out-<attempt>`` artifact, and runs
:file:`util/benchmark_tables.py` with ``--publish`` after ``gh auth setup-git``. The
script puts ``report.py``'s snippets on the page in place of those sections,
keeping the Test Environment lead and adding a row naming the run; it refuses a
snippet with a literal row marker, which only a ``report.py`` older than its footnotes
wrote. It commits the page on top of the commit ``benchmark`` measured, with an
``Engine-Benchmark-Run`` trailer naming the run, force-pushes
``bot/engine-benchmark``, and opens that branch's one pull request or rewrites the
open one's body to name the run. It proposes nothing when the page or the open pull
request already holds the tables, warns and proposes nothing when ``main``'s page
names a newer run, and never pushes ``main``. While the pull request is open, a commit
pushed to the branch by hand, amended into its commit or not, other than a merge of
``main`` such as GitHub's "Update branch", or a newer run's proposal holds the branch
as it is, with a warning. A workflow file ``main`` changed since makes it recreate the
branch.

The body lists each prose claim about the engines' order, from the script's
``CLAIMS``, that the run's observed ranges no longer bear out, and the claim is left
for a hand edit.

Sync Develop (:issue:`2942`)
-------------------------------------------------------------------------------

**Sync Develop** (:file:`sync-develop.yml`) keeps ``develop`` level with ``main``, so a
change merged to the released line reaches the next minor or major release, as the
owner asked in review of :pr:`3056` (:issue:`2942`). On each push to ``main``, and
on dispatch, its ``check`` job compares the two with a read-only token. Where
``develop`` lacks commits of ``main`` on a run from ``main``, the only branch its
``merge`` and ``pr`` run on, ``merge`` merges ``main`` into a checkout of
``develop`` with a merge commit, ``chore: merge main into develop``, and pushes
``develop``: **no pull request opens**, as the owner ruled in session, recorded on
:issue:`3102`. It pushes through the maintenance deploy key, a bypass actor of
``develop``'s ruleset, as Create Release's ``tag`` job does; the release App is not
one. A push refused because ``develop`` moved is merged afresh and retried once; a
second refusal, or one while ``develop`` stayed put, fails the job, and the next push
to ``main`` merges again. Its step summary says which path ran.

**Only a merge that conflicts opens a pull request.** ``merge`` aborts it and hands
it to ``pr``, which force-updates ``sync/main`` to ``main``'s head unless ``sync/main``
already holds it, then opens the pull request from ``sync/main`` into ``develop``, or
updates the open one, never a second, for a person to resolve. ``pr`` runs in
``release-app`` and does both with the release App's token, as the Python Versions and
Issue and PR Kinds ``pr`` jobs do, so the pull request's checks run. Its token holds
contents and pull requests write, and workflows write, without which the mirror could
not move past a change ``main`` made to a workflow. While
``vars.RELEASE_APP_CLIENT_ID`` is unset, ``pr`` skips, and ``merge`` warns that the
conflict waits for a person.

**A resolution pushed to** ``sync/main`` **survives until** ``main`` **moves**
(:issue:`3470`). Where the compare API puts ``sync/main`` ``ahead`` of ``main``'s head
or ``identical`` to it, ``pr`` leaves the mirror alone and still refreshes the pull
request's title and body. Where ``main`` has moved past ``sync/main``, or the two have
diverged, ``pr`` resets the mirror to ``main``'s head, and the conflict is resolved
afresh.

The head is a mirror rather than ``main``, as the owner ruled on :pr:`3075`, which no
issue holds: "Update branch" merges a pull request's base into its head, so on this
pull request it writes ``develop`` into ``sync/main``, and never into ``main``. A pull
request a run finds open from ``main`` itself is closed with a comment naming its
replacement, since a head cannot be changed. ``pr`` merges nothing and writes no ref
but ``sync/main``, its body asks for a merge commit rather than a squash
(:issue:`3390`), and a
``develop`` that does not exist yet is a notice.
:file:`util/sync_develop.py` holds the rule, and
:file:`tests/project/test_sync_develop_2942.py` pins it.

Stable Branch (:issue:`3077`)
-----------------------------

**Stable Branch** (:file:`stable-branch.yml`) keeps the ``stable`` branch at ``main``'s
head, so that Read the Docs's ``stable`` shows ``main``, as the owner asked in session,
recorded on :issue:`3077`: Read the Docs builds ``stable`` from a branch of that name
where one exists, rather than from the newest release tag (`Documentation Hosting
(#3077)`_). On each push to ``main``, and on dispatch from it, its ``mirror`` job runs
:file:`util/stable_branch.py` in ``release-app``, with a release App token holding
contents and workflows write, as Sync Develop's ``pr`` moves ``sync/main``. The script
reads ``main``'s head afresh, so a re-run of an older push cannot move ``stable`` back,
then creates ``stable`` there or force-updates it, whatever it holds. It writes no other
ref, and a run in progress is never cancelled.
:file:`tests/project/test_stable_branch_3077.py` pins it.

**The owner adds a ruleset on** ``refs/heads/stable`` restricting creations, updates
and deletions, with the release App as its only bypass actor, so nothing else moves
the mirror. A change meant for ``stable`` goes to ``main``.

Conda Dry Run (:issue:`3917`)
-----------------------------

**Conda Dry Run** (:file:`conda-dry-run.yml`) runs Create Release's conda build and
install test before the release, publishing nothing (JarryShaw/DictDumper@be00795).
Its jobs are Create Release's ``version_check``, ``conda-build``, ``conda-test`` and
``conda-test-ktlo``, less what reads the release: the ``needs:`` on jobs a dry run
lacks, the ``if:``\ s reading those or the event that started the release, and the
steps reading the release tags or the indexes, with their outputs. So ``conda-build``
builds the dispatched commit, or a pull request's merge commit, at build ``0`` from
its committed :file:`conda/requirements.txt`, a dev version too, and the
``conda-test`` jobs install that package on every platform and CPython.
:file:`tests/project/test_conda_dry_run.py` holds each job to Create Release's, so a
change to one goes in both and an ``if:`` beyond the ``conda-test`` jobs' own in
neither, and fails anything, in a step or outside one, that tags, pushes, uploads to
an index or a release, posts or refers to a secret or the job's token (by name, by
index or whole), a job naming an environment or passing on secrets, and a scope
beyond ``contents: read``. The checkouts and setup-python read the token through
their default inputs, under ``contents: read``. Conda
Update's build-only dispatch is no dry run: it builds the commit with
:file:`conda/requirements.txt` re-vendored to the newest releases, at a bumped build
where that changed, after Cron Head's full test gate.

It runs on a dispatch, which :doc:`releasing` asks for before the approval, and on a
pull request into ``main`` or ``develop`` changing a file its jobs read:
:file:`conda/`, the :file:`LICENSE` the recipe names, :file:`pyproject.toml`, which
the recipe's ``pip install .`` builds, :file:`pcapkit/__init__.py`, whose
``__version__`` the package is built at, either workflow, and the :file:`util/`
scripts the jobs run with the modules they import and the files they name. Left out
are the rest of the package, which Unit Tests builds and imports on the same pull
requests, :file:`README.md`, which the build reads only as the package's
description, and the scripts only the left-out steps run. No ruleset requires its
checks, as a pull request the filter skips would wait on them (`Light Pull Requests
(#2243)`_).

Deployment ``environment:``
----------------------------

These jobs of ``create-release.yml`` declare a deployment ``environment:``, and
``github`` alone pauses for an approval:

* ``github`` -- ``environment: github-release``
* ``tag`` -- ``environment: conda-tag``
* ``pypi`` and ``pypi-ktlo`` -- ``environment: pypi``
* ``conda`` -- ``environment: anaconda``

The ``pr`` jobs of ``cron-python-versions.yml``, ``cron-issue-pr-kinds.yml``,
``benchmark.yml`` and ``sync-develop.yml``, and ``stable-branch.yml``'s ``mirror``,
declare ``environment: release-app``, for the release App's key (see `Python
Versions`_, `Issue and PR Kinds (#2561)`_, `Engine Benchmark Tables (#4412)`_, `Sync
Develop (#2942)`_ and `Stable Branch (#3077)`_).
That environment has no reviewer, as the owner ruled on :issue:`2648` that only
Create Release waits for an approval, and it deploys from ``main`` alone, where
those jobs run.
:doc:`releasing`'s "The Release App" says why the key is stored there as well
as in ``github-release``. Where ``release-app`` has no key, each of those jobs warns
from its ``Check for the release App's key`` step and skips its other steps. Where
``vars.RELEASE_APP_CLIENT_ID`` is unset, each is skipped, and since a skipped job
logs nothing, a job that runs warns instead: the job each ``pr`` needs, from its
``Say why no pull request opens`` step, and Stable Branch's ``explain``
(:issue:`3804`).
:file:`tests/project/test_release_app_environment_2648.py` fails when a job other
than Create Release's ``github`` names ``github-release``, when ``github`` does
not name it, when any other job reading the key, under its name in any case and
in Create Release or elsewhere, names anything but ``release-app``, or when a
workflow passes ``toJSON(secrets)``. It also fails when a reader's ``Mint the
release App's token`` step stops running the one ``v3`` commit of
``actions/create-github-app-token`` every reader pins, or changes the App's
inputs, its step ``id`` or that reader's scopes, and when another step of a
reader reads a secret, or, in ``github``, the key.

``ANACONDA_TOKEN`` is a secret of the ``anaconda`` environment, and the
``PYPCAPKIT`` token and ``PYPCAPKIT_ACTIONS_DEPLOY_KEY`` are secrets of
``conda-tag``. GitHub gives an environment's secrets only to a job that names
it, so the scheduled jobs reading them name it too
(:issue:`1968`):

* Conda Update's ``conda-update`` and ``conda-tag`` -- ``environment: conda-tag``
* Conda Update's ``conda-dist`` -- ``environment: anaconda``
* Vendor Update's ``vendor-update`` -- ``environment: conda-tag``

A manual run names neither, except Conda Update's with ``publish``, whose jobs
name them as the schedule's do (:issue:`2060`). Sync Develop's ``merge`` names
``conda-tag`` on every run, for the deploy key it pushes ``develop`` with
(`Sync Develop (#2942)`_).

A required reviewer on ``conda-tag`` or ``anaconda`` would therefore hold every
scheduled bump, and every merge Sync Develop pushes, for an approval, besides the
release-graph reason :doc:`releasing` gives for keeping them without one. Each run
of these jobs also records a deployment to its environment.
:file:`tests/project/test_secret_environments_1968.py` checks that every job
reading one of these secrets names the environment holding it.

No other workflow in scope here declares one -- including
``deploy-pages.yml``, whose ``publish-pages`` job pushes straight to the
``gh-pages`` branch via ``JamesIves/github-pages-deploy-action`` rather than
through an ``environment:``-gated deployment. Its ``deploy-pages`` job builds
the site, a pull request's included, with ``contents: read``, and uploads it
for ``publish-pages``, which alone holds ``contents: write`` and never runs on
a pull request. Its ``Check gh-pages holds no newer build`` step skips the
deploy when ``gh-pages`` already holds the build of a commit this run's commit
is behind, so a build that finishes late cannot replace newer documentation
(:issue:`1968`). Of these environments, only
``github-release`` carries a required reviewer; :doc:`releasing`
covers why one approval on that single environment is enough to gate the
whole release graph, and is the page to read for the reasoning rather than
repeating it here.

.. _documentation-hosting:

Documentation Hosting (:issue:`3077`)
-------------------------------------

**GitHub Pages** serves ``main``'s build alone, at https://jarryshaw.github.io/PyPCAPKit/
from the ``gh-pages`` branch, and Read the Docs every version, as ruled on
:issue:`3077`. ``publish-pages`` publishes it after a ``workflow_run`` whose verdict
covers ``main``'s tip, and on the Saturday schedule.

A Pages path under a version's segment goes to Read the Docs. ``Write the version
redirects`` runs :file:`util/pages_versions.py` on each build, which adds these files at
its root, so ``clean`` keeps them, and fails rather than overwrite a page:

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - File
     - Holds
   * - ``versions.json``
     - each version's path segment, mapped to its Read the Docs URL: ``latest``,
       ``stable``, then every ``v*`` release tag ``origin`` lists, pre- and
       post-releases included, in version order. A ``conda-*`` tag is none, and
       neither is a tag in ``UNBUILT``, which Read the Docs holds no build of
       (:issue:`3135`): a tag whose build fails joins that set, and leaves it once a
       rebuild succeeds.
   * - ``404.html``
     - the page GitHub Pages serves for a missing path. Under a segment
       ``versions.json`` lists, it sends the reader to the same page on Read the
       Docs, the query and fragment kept; anywhere else, it says the page is not
       found.

**Read the Docs** builds the ``pypcapkit`` project outside GitHub Actions, at
https://pypcapkit.jarryshaw.me/: ``stable``, at ``/en/stable/``, from the ``stable``
branch, `Stable Branch (#3077)`_'s mirror of ``main``; ``latest``, at ``/en/latest/``,
from ``develop``; and each release tag at ``/en/<tag>/``. A version builds from the
:file:`.readthedocs.yaml` in its own tree, so a tag that carries none is served from an
``rtd/<tag>`` branch, the tag plus that file, under the tag's slug. Its automation rule
builds each final and ``.postN`` tag as it is pushed. It installs as the Pages build
does, and :file:`docs/source/conf.py` takes its canonical URL from
``READTHEDOCS_CANONICAL_URL``. A page's edit button edits the branch its build came
from, as DictDumper's does (:issue:`2950`): ``main`` on ``stable``, GitHub Pages and a
release tag the automation rule builds; ``develop`` on ``latest``, any other tag and a pull
request; and on any other branch, an ``rtd/<tag>`` one included, the branch
``READTHEDOCS_GIT_IDENTIFIER`` names. No ``dev`` version duplicates ``latest``, as the owner
ruled in session, recorded on :issue:`3077`, so a Pages path under ``/dev/`` is not
found.

**The version switch** sits under the sidebar brand of GitHub Pages, of Read the Docs'
``stable`` and ``latest``, and of each tag that carries it (:issue:`3134`).
:file:`docs/source/conf.py` sets its ``html_context`` from ``READTHEDOCS_VERSION`` and
``READTHEDOCS_VERSION_TYPE``, taking any build off Read the Docs for ``stable``, and
:file:`docs/source/_templates/sidebar/versions.html` renders it. Its ``stable`` crosses
hosts, as the owner ruled in session:

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Entry
     - Opens
   * - ``stable``
     - the same page on the other host, as both serve ``main``'s build: on GitHub
       Pages from any Read the Docs build, and on Read the Docs' ``stable`` from
       GitHub Pages
   * - ``latest (develop)``
     - the same page in ``latest`` on Read the Docs, bar on ``latest`` itself
   * - ``vX.Y.Z``
     - the same page in the build's release: a tag's own, or on ``stable`` the one
       ``main`` last released, where the automation rule builds it
   * - ``all releases``
     - the changelog

``link_release_docs`` links each changelog entry to its release's build as the page is
read -- after the entry's link on the index, and under its own page's title -- so no
``.rst`` source names a URL. A release whose tag is in ``UNBUILT`` gets none:
:file:`docs/source/conf.py` reads that set from :file:`util/pages_versions.py`, so the
links and the redirects leave out the same releases, and a rebuild that succeeds is one
edit there (:issue:`3144`). On the tags that predate the switch, Read the Docs' flyout,
which it injects only into the pages it serves, switches versions.

.. mermaid::

   flowchart TD
       accTitle: The Version Switch's Links
       accDescr {
           Flowchart: a build carrying the switch, on GitHub Pages or Read the Docs'
           stable, latest or a tag, links each other version to the same page in that
           version, stable on the other host and the rest on Read the Docs, and links
           all releases to the changelog. Each changelog entry's link leads to its
           release's build, /en/vX.Y.Z/ on Read the Docs, where a tag older than the
           switch switches versions with Read the Docs' flyout.
       }

       B["A build carrying the switch:<br/>GitHub Pages, or Read the Docs'<br/>stable, latest or a tag"]
       B -->|"each other version"| V["The same page in that version:<br/>stable on the other host,<br/>the rest on Read the Docs"]
       B -->|"all releases"| C["The changelog"]
       C -->|"each entry's link"| T["The release's build,<br/>/en/vX.Y.Z/ on Read the Docs"]
       T -->|"a tag older than the switch"| F["Read the Docs' flyout"]

:file:`tests/project/test_pages_versions_3077.py`,
:file:`tests/project/test_readthedocs_config_3077.py` and
:file:`tests/project/test_changelog_release_docs_3134.py` pin them.
