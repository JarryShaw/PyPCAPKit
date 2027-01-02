# -*- coding: utf-8 -*-
"""Why a Create Release run did or did not release anything (#888), in one place.

:file:`.github/workflows/create-release.yml`'s ``release_status`` job runs it as
``python3 util/release_status.py``, the step "Report why this run did or did not
release anything". ``version_check`` can skip before any evidence exists, and
``unit-tests`` can fail or skip (#1052), so it reconstructs the outcome from the
``needs.*.result`` values and the trigger its ``env:`` passes in, and reports it
as one annotation. Only the stranded partial release, a target skipped despite
its own evidence saying it is not done, exits 1; every other outcome exits 0.

In order, the first that applies:

1. ``version_check`` skipped: why, quiet where the trigger had nothing to do --
   the release App's own tag push (#1634), a Vendor Update that concluded
   ``skipped``, one that skipped ``vendor-update`` (#1748), or a manual one,
   which builds only -- and a warning otherwise.
2. ``version_check`` did not succeed: a warning.
3. The release test gate did not complete (:func:`incomplete`): a warning.
4. The version is tagged at another commit and every publisher skipped (#1748):
   a notice if that release is complete, else a warning naming what it lacks,
   and, for Anaconda files, Conda Update's ``publish`` dispatch (#2140).
5. The version carries a PEP 440 dev-release suffix and every publisher
   skipped for it: a quiet notice, since the ``PCAPKIT_DEV_RELEASE`` gate did
   that on purpose (owner ruling, 2026-10-30) -- never the #888 shape.
6. Each publisher reconciled against its own evidence -- succeeded, or skipped
   with its evidence saying done: a notice if all reconciled, a warning if one
   did not complete or ``conda``'s build or supported install legs held it back
   (#3133), and otherwise the ``::error``.

Before any of them, a notice reports ``pypi-ktlo``'s legs where any recorded
an outcome (#1633), since step-level ``continue-on-error`` keeps a failed step
from its result, and a warning each KTLO job's result where it should have run
and did not pass, since no upload needs it: ``pypi-ktlo``'s where ``pypi``
succeeded (#3691, #4517), and ``conda-test-ktlo``'s where ``conda-build``
succeeded (#3689), unless it skipped because the KTLO tier gave it no leg
(#4492).

It prints its annotations unescaped, as a shell step's ``echo`` writes them. A
variable the step's ``env:`` names that is unset, which Actions never leaves
it, ends the script with ``<name>: unbound variable`` and status 1, where a
shell's ``set -u`` would, rather than with a traceback.

The job checks out only :file:`util/` and has no setup-python, so this runs on
the image's ``python3``: standard library only, and Python 3.8's syntax.

"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import TYPE_CHECKING

try:  # #2047: run as `python util/<script>.py`, with util/ first on sys.path
    import _actions
except ImportError:  # imported as util.<script>, or loaded by path, from the repository root
    from util import _actions

if TYPE_CHECKING:
    from typing import Optional

__all__ = ['Unbound', 'var', 'report', 'main']

#: The publishers, by the variable carrying each one's ``needs.<job>.result``,
#: and the evidence output that says its artefact already exists.
TARGETS = (
    ('PCAPKIT_GITHUB_JOB', 'PCAPKIT_TAG_EXISTS'),
    ('PCAPKIT_TAG_JOB', 'PCAPKIT_CONDA_TAG_EXISTS'),
    ('PCAPKIT_PYPI_JOB', 'PCAPKIT_PYPI_COMPLETE'),
    ('PCAPKIT_CONDA_JOB', 'PCAPKIT_CONDA_COMPLETE'),
)


class Unbound(Exception):
    """A variable read as ``$NAME`` that is unset, which ``set -u`` refuses."""


def var(name: 'str') -> 'str':
    """``$name``; :exc:`Unbound` where it is unset."""
    try:
        return os.environ[name]
    except KeyError:
        raise Unbound(name) from None


def say(level: 'str', title: 'str', message: 'str') -> 'None':
    """Print the ``::level`` annotation as a shell's ``echo`` does, unescaped."""
    _actions.say(_actions.annotation(level, message, title=title, escape=False))


def incomplete(result: 'str') -> 'bool':
    """#4248: whether a job's ``result`` says it did not complete: any but ``success`` or ``skipped``.

    Besides ``failure`` and ``cancelled``, that covers ``abandoned``, which GitHub
    gives a job no runner acquired and does not document, and any result it adds.

    """
    return result not in ('success', 'skipped')


def reconciled(job: 'str', evidence: 'str') -> 'bool':
    """Whether ``$job`` succeeded, or skipped with ``$evidence`` reading ``true``."""
    return var(job) == 'success' or (var(job) == 'skipped' and var(evidence) == 'true')


def skipped_version_check() -> 'None':
    """Case 1: why ``version_check`` skipped."""
    event = var('PCAPKIT_EVENT_NAME')
    if event == 'push' and var('PCAPKIT_RELEASE_APP_BOT_ID') \
            and var('PCAPKIT_ACTOR_ID') == var('PCAPKIT_RELEASE_APP_BOT_ID'):
        say('notice', 'Nothing to release', "the release App's bot pushed this tag from the Create Release run "
                                            'that released its commit, so this run correctly released nothing '
                                            '(#1634).')
    elif var('PCAPKIT_EVENT_NAME') == 'workflow_run' \
            and os.environ.get('PCAPKIT_WORKFLOW_RUN_EVENT', '') == 'workflow_dispatch':
        say('notice', 'Nothing to release', 'the triggering Vendor Update run was a manual, build-only run, '
                                            'which pushes nothing, so this run correctly released nothing.')
    elif var('PCAPKIT_EVENT_NAME') == 'workflow_run' and var('PCAPKIT_WORKFLOW_RUN_CONCLUSION') == 'skipped':
        say('notice', 'Nothing to release', 'the triggering Vendor Update run found nothing to update, so this '
                                            'run correctly released nothing.')
    elif var('PCAPKIT_EVENT_NAME') == 'workflow_run' and var('PCAPKIT_WORKFLOW_RUN_CONCLUSION') == 'success' \
            and os.environ.get('PCAPKIT_VENDOR_UPDATED', '') == 'false':
        say('notice', 'Nothing to release', 'the triggering Vendor Update run skipped vendor-update, since its '
                                            'Unit Tests verdict did not cover the commit it checked out, so it '
                                            'updated nothing and this run correctly released nothing (#1748).')
    elif var('PCAPKIT_EVENT_NAME') == 'workflow_run':
        say('warning', 'Release skipped', 'the triggering Vendor Update run concluded '
                                          f"'{var('PCAPKIT_WORKFLOW_RUN_CONCLUSION')}', not 'success', so "
                                          'version_check, the release test gate and every release job were '
                                          'skipped. Not #888 -- no tag was created that could be left stranded '
                                          '-- but Vendor Update likely needs attention.')
    else:
        say('warning', 'Release skipped for an unexpected reason',
            f"version_check reported 'skipped' with event_name='{var('PCAPKIT_EVENT_NAME')}', which is not the "
            "workflow_run non-success case this job otherwise expects. Check the version_check job's own if: "
            'condition.')


def install_legs_failed() -> 'bool':
    """#3689: whether ``conda-build`` succeeded and ``conda-test``, its supported legs, did not.

    Read as anything but ``success``, wider than :func:`incomplete`: legs that
    never get a runner can leave ``conda-test`` ``skipped`` (#3689).

    """
    return var('PCAPKIT_CONDA_BUILD_JOB') == 'success' and var('PCAPKIT_CONDA_TEST_JOB') != 'success'


def conda_held_back() -> 'bool':
    """#3133: whether ``conda-build`` did not complete, or the supported install legs did not pass."""
    return incomplete(var('PCAPKIT_CONDA_BUILD_JOB')) or install_legs_failed()


def every_publisher_skipped() -> 'bool':
    """Whether every publisher skipped, and not because ``conda``'s build or install legs held it back."""
    return all(var(job) == 'skipped' for job, _ in TARGETS) and not conda_held_back()


def released_elsewhere() -> 'bool':
    """#1748: whether the version is another commit's, with every publisher skipped for it."""
    return os.environ.get('PCAPKIT_RELEASED_ELSEWHERE', '') == 'true' and every_publisher_skipped()


def report_elsewhere() -> 'None':
    """Case 4: the other commit's release, complete or not; both green."""
    missing = []
    if var('PCAPKIT_CONDA_TAG_EXISTS') != 'true':
        missing.append(f"the conda-{var('PCAPKIT_VERSION')}+0 tag")
    if var('PCAPKIT_PYPI_COMPLETE') != 'true':
        missing.append('some of its PyPI files')
    if var('PCAPKIT_CONDA_COMPLETE') != 'true':
        missing.append('some of its Anaconda files')
    if not missing:
        say('notice', 'Nothing to release',
            f"v{var('PCAPKIT_VERSION')} names {var('PCAPKIT_RELEASED_AT')}, not this run's commit "
            f"{var('PCAPKIT_RUN_SHA')}, and that release is complete, so this run correctly released nothing "
            '(#1748).')
        return
    version = var('PCAPKIT_VERSION')
    # #2140: the re-run repeats the tagged commit's own conda job, so it cannot
    # upload what that could not build -- 1.5.0b14's osx-64, broken at its tag.
    # Conda Update's `publish` dispatch builds the tag's tree with main's recipe (#2060, #2841), which is
    # noarch (#3133), so it cannot complete a release counted per platform.
    anaconda = (f" Its Anaconda files are the exception: while main's version is still {version}, dispatch Conda "
                f"Update with publish on main, which uploads v{version}'s tree as the noarch package under a bumped "
                "build (#2841, #3133). That completes a release made as noarch, not one made per platform before "
                "#3133; the re-run finishes them only if that run's own conda job can still succeed."
                if var('PCAPKIT_CONDA_COMPLETE') != 'true' else '')
    say('warning', f'v{version} is unfinished (#1634)',
        f"v{var('PCAPKIT_VERSION')} names {var('PCAPKIT_RELEASED_AT')}, not this run's commit "
        f"{var('PCAPKIT_RUN_SHA')}, and still lacks {', '.join(missing)}. Only that commit's run may finish it "
        '(#1634), so this run released nothing: re-run the Create Release run created for '
        f"{var('PCAPKIT_RELEASED_AT')}, or release the next version.{anaconda}")


def dev_release_skipped() -> 'bool':
    """Whether this run's version is a dev release, with every publisher skipped for it.

    ``PCAPKIT_DEV_RELEASE`` may legitimately be absent -- a workflow run old
    enough to predate this gate -- so it is read with a default rather than
    through :func:`var`, unlike the evidence outputs in :data:`TARGETS`.

    """
    return os.environ.get('PCAPKIT_DEV_RELEASE', '') == 'true' and every_publisher_skipped()


def report_dev_release() -> 'None':
    """Case 5: every publisher skipped on purpose, because this run's version is a dev version."""
    say('notice', 'Nothing to release',
        f"this run's version, {var('PCAPKIT_VERSION')}, carries a PEP 440 dev-release suffix (.devN), so the "
        'PCAPKIT_DEV_RELEASE gate skipped every publisher deliberately: this run correctly released nothing.')


def no_conda_ktlo_leg() -> 'bool':
    """#4492: whether ``PCAPKIT_CONDA_KTLO``, the list ``conda-test-ktlo``'s matrix reads, is empty.

    Its job-level ``if:`` then skips it, so that skip is no leg's. Anything but a
    JSON list, unset included, reads as not empty, so a skip stays a warning.

    """
    try:
        legs = json.loads(os.environ.get('PCAPKIT_CONDA_KTLO', ''))
    except ValueError:
        return False
    return isinstance(legs, list) and not legs


def jobs() -> 'str':
    """``github=... tag=... pypi=... conda-build=... conda-test=... conda=...``, each job's result."""
    return (f"github={var('PCAPKIT_GITHUB_JOB')} tag={var('PCAPKIT_TAG_JOB')} pypi={var('PCAPKIT_PYPI_JOB')} "
            f"conda-build={var('PCAPKIT_CONDA_BUILD_JOB')} conda-test={var('PCAPKIT_CONDA_TEST_JOB')} "
            f"conda={var('PCAPKIT_CONDA_JOB')}")


def report() -> 'int':
    """Print the run's outcome; the exit status."""
    ktlo_310 = os.environ.get('PCAPKIT_PYPI_KTLO_310', '')
    ktlo_pypy310 = os.environ.get('PCAPKIT_PYPI_KTLO_PYPY310', '')
    ktlo_pypy311 = os.environ.get('PCAPKIT_PYPI_KTLO_PYPY311', '')
    if ktlo_310 or ktlo_pypy310 or ktlo_pypy311:
        say('notice', 'KTLO legs (non-blocking)',
            f"pypi 3.10={ktlo_310 or 'not run'} pypy3.10={ktlo_pypy310 or 'not run'} "
            f"pypy3.11={ktlo_pypy311 or 'not run'}. End-of-life Python, never blocking (#1633): a "
            "success leg installed and imported the wheel pypi published (#4517), a failure one failed but blocks "
            "nothing, and a skipped one was below the tree's requires-python floor and installed nothing (#3699); "
            "no result changes this run's verdict.")

    # #4517: ``pypi-ktlo`` needs ``pypi``, so it skips behind any ``pypi`` that did not succeed.
    if var('PCAPKIT_PYPI_KTLO_JOB') != 'success' \
            and not (var('PCAPKIT_PYPI_KTLO_JOB') == 'skipped' and var('PCAPKIT_PYPI_JOB') != 'success'):
        say('warning', 'PyPI KTLO legs did not pass',
            f"pypi-ktlo concluded '{var('PCAPKIT_PYPI_KTLO_JOB')}' with pypi '{var('PCAPKIT_PYPI_JOB')}', so a leg "
            'failed outside its steps, was cancelled or never got a runner. End-of-life Python, which no upload '
            "waits on (#1633, #3691); no result changes this run's verdict.")

    if var('PCAPKIT_CONDA_BUILD_JOB') == 'success' and var('PCAPKIT_CONDA_KTLO_JOB') != 'success' \
            and not (var('PCAPKIT_CONDA_KTLO_JOB') == 'skipped' and no_conda_ktlo_leg()):
        say('warning', 'Conda KTLO install legs did not pass',
            f"conda-test-ktlo concluded '{var('PCAPKIT_CONDA_KTLO_JOB')}', so a leg failed outside its steps, was "
            'cancelled or never got a runner. End-of-life Python, which conda does not wait on (#1633, #3689); no '
            "result changes this run's verdict.")

    if var('PCAPKIT_VERSION_CHECK') == 'skipped':
        skipped_version_check()
        return 0

    if var('PCAPKIT_VERSION_CHECK') != 'success':
        say('warning', 'Release blocked before it could start',
            f"version_check did not succeed (result: '{var('PCAPKIT_VERSION_CHECK')}'), so neither the release "
            'test gate nor any release job ran. This is a workflow failure, not #888.')
        return 0

    if incomplete(var('PCAPKIT_UNIT_TESTS')):
        say('warning', 'Release blocked by the test gate',
            f"the release test gate concluded '{var('PCAPKIT_UNIT_TESTS')}', so no release job ran for "
            f"{var('PCAPKIT_VERSION')}. This is a test failure, not #888.")
        return 0

    if released_elsewhere():
        report_elsewhere()
        return 0

    if dev_release_skipped():
        report_dev_release()
        return 0

    # Reconcile each job against its OWN evidence, not against each other: a
    # self-heal mixes jobs that skipped because their artefact existed with jobs
    # that ran, and demanding uniformity would read that mix as #888.
    # NOTE: a list, so every publisher's evidence is read and an unset one ends the
    # script, as ``set -u`` would; a generator would stop at the first failure.
    all_reconciled = all([reconciled(job, evidence) for job, evidence in TARGETS])  # pylint: disable=use-a-generator
    results = [var(job) for job, _ in TARGETS]
    all_skipped = all(result == 'skipped' for result in results)
    held = conda_held_back()
    all_reconciled = all_reconciled and not held
    any_broken = held or any(incomplete(result) for result in results)

    if all_reconciled and all_skipped:
        say('notice', 'Nothing to release',
            f"pypcapkit {var('PCAPKIT_VERSION')} is already fully released -- the v* tag, the conda-*+0 tag and "
            'every PyPI and Anaconda file version_check expects are present. This run correctly released '
            'nothing.')
        return 0

    if all_reconciled:
        say('notice', 'Release complete',
            f"pypcapkit {var('PCAPKIT_VERSION')} is now fully released -- {jobs()}. A 'skipped' entry there "
            "means that target's own artefact already existed before this run, not that anything was missed.")
        return 0

    if install_legs_failed():
        say('warning', 'Conda install legs did not pass',
            f"{jobs()} for {var('PCAPKIT_VERSION')}. conda uploads once every supported conda-test leg installed "
            "the package (#3133), so see conda-test's legs for one that failed, was cancelled or never got a "
            'runner (#3689).')
        return 0

    if any_broken:
        say('warning', 'Release did not complete',
            f"{jobs()} for {var('PCAPKIT_VERSION')}. At least one release job failed, was cancelled or never got "
            "a runner -- see its own log or annotations; this run's checks already show it in red.")
        return 0

    # The #888 shape: a target skipped despite its own evidence saying
    # incomplete, with nothing that did not complete to explain it. Loud, and
    # never green.
    say('error', 'Stranded partial release (#888)',
        f"{var('PCAPKIT_VERSION')} is only partially published (tag exists={var('PCAPKIT_TAG_EXISTS')}, conda "
        f"tag exists={var('PCAPKIT_CONDA_TAG_EXISTS')}, pypi complete={var('PCAPKIT_PYPI_COMPLETE')}, conda "
        f"complete={var('PCAPKIT_CONDA_COMPLETE')}) but {jobs()} -- at least one target skipped despite its own "
        'evidence saying it is not done. Re-running this workflow should let the incomplete jobs self-heal; if '
        'this recurs on the next run too, the evidence checks in version_check are the first thing to check.')
    return 1


def main(argv: 'Optional[list[str]]' = None) -> 'int':
    """Report the run's outcome from the step's ``env:``; the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.parse_args(argv)
    try:
        return report()
    except Unbound as error:
        sys.stdout.flush()
        print(f'{error}: unbound variable', file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    sys.exit(main())
