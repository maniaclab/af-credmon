"""One credmon scan: keep every ``<prefix><kind>.use`` in step with its ``.top``."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING

from af_credentials.proxy import ProxyNotAvailableError, ProxyRedeemError

from af_credmon.topfile import (
    TopCredential,
    TopFileError,
    discover,
    read_top_token,
    top_token_expiry,
)
from af_credmon.usefile import remove_use_file, write_use_file

if TYPE_CHECKING:
    from datetime import datetime
    from pathlib import Path

    from af_credmon.redeem import Redeemer

log = logging.getLogger(__name__)

# Renew once less than this fraction of a credential's lifetime (measured
# from when it was redeemed) remains -- the same "renew at 2/3 of lifetime"
# point HTCondor's own local credmon uses -- or once less than the monitor's
# min_remaining remains, whichever comes first.
_RENEW_REMAINING_FRACTION = 1 / 3

# A .top that failed is sent to the broker again after this long, then after
# twice as long per further failure (up to the monitor's max_retry_delay),
# for as long as credd has not rewritten it.
_FIRST_RETRY_DELAY = timedelta(seconds=60)


@dataclass(frozen=True)
class _Issued:
    redeemed_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class _Failed:
    """A ``.top`` that is not sent to the broker again before *retry_at*, unless credd rewrites it."""

    top_mtime_ns: int | None
    # None: only a rewritten .top is tried again.
    retry_at: datetime | None
    delay: timedelta


@dataclass
class ScanReport:
    """Outcome counts of one ``CredentialMonitor.scan_once``."""

    refreshed: int = 0
    current: int = 0
    removed: int = 0
    failed: int = 0


class CredentialMonitor:
    """Redeems top tokens into ``.use`` files and renews them before they expire.

    What was issued (and what failed) is remembered in memory only: after a
    restart every credential is redeemed once more, which costs one broker call per user
    and kind and avoids writing any bookkeeping into credd's directory.
    """

    def __init__(
        self,
        cred_dir: Path,
        *,
        prefix: str,
        redeemer: Redeemer,
        min_remaining: timedelta,
        max_retry_delay: timedelta,
    ) -> None:
        """Watch *cred_dir* for ``.top`` files whose service name starts with *prefix*.

        *min_remaining* is the least lifetime a ``.use`` should hold: one is
        renewed before it has less, and a renewal that comes back with less
        is not written. *max_retry_delay* caps the backoff between redeem
        attempts for an unchanged ``.top``.
        """
        self._cred_dir = cred_dir
        self._prefix = prefix
        self._redeemer = redeemer
        self._min_remaining = min_remaining
        self._max_retry_delay = max_retry_delay
        self._issued: dict[Path, _Issued] = {}
        self._failed: dict[Path, _Failed] = {}

    async def scan_once(self, *, now: datetime) -> ScanReport:
        """Bring every ``.use`` file up to date; per-credential failures are counted, never raised."""
        report = ScanReport()
        tops = discover(self._cred_dir, prefix=self._prefix)
        # Users are handled one after another: a scan is a handful of broker
        # calls per user every minute, and a slow broker only delays the
        # next scan, never a credential HTCondor already holds.
        for top in tops:
            await self._sync(top, now, report)
        self._remove_orphans({top.use_path for top in tops}, report)
        log.info(
            "scan complete: refreshed=%d current=%d removed=%d failed=%d",
            report.refreshed,
            report.current,
            report.removed,
            report.failed,
        )
        return report

    def _is_due(self, top: TopCredential, now: datetime) -> bool:
        issued = self._issued.get(top.use_path)
        if issued is None or not top.use_path.exists():
            return True
        lifetime = issued.expires_at - issued.redeemed_at
        threshold = max(lifetime * _RENEW_REMAINING_FRACTION, self._min_remaining)
        return issued.expires_at - now < threshold

    async def _sync(
        self, top: TopCredential, now: datetime, report: ScanReport
    ) -> None:
        if not self._is_due(top, now):
            report.current += 1
            return
        top_mtime_ns = _mtime_ns(top.top_path)
        failed = self._failed.get(top.use_path)
        if failed is not None and failed.top_mtime_ns != top_mtime_ns:
            # credd rewrote the .top: what failed before may succeed now.
            failed = None
        if failed is not None and (failed.retry_at is None or now < failed.retry_at):
            report.failed += 1
            self._remove_if_expired(top, now, report)
            return
        try:
            token = read_top_token(top.top_path)
            top_expires_at = top_token_expiry(token)
            if top_expires_at is not None and top_expires_at <= now:
                # The broker can only refuse it, and only the storer writes a
                # new one: wait for credd to rewrite the .top.
                log.warning(
                    "%s top token expired for %s (%s), removing .use until credd stores a new one",
                    top.kind,
                    top.user,
                    top_expires_at,
                )
                remove_use_file(top.use_path)
                self._issued.pop(top.use_path, None)
                self._failed[top.use_path] = _Failed(
                    top_mtime_ns, retry_at=None, delay=_FIRST_RETRY_DELAY
                )
                report.removed += 1
                report.failed += 1
                return
            cred = await self._redeemer.redeem(top.kind, token)
            if cred.expires_at - now < self._min_remaining:
                # The broker had nothing fresher than this (it hands back the
                # credential it holds until it can mint a new one): keep the
                # .use jobs already have while it is valid, and ask again
                # after the backoff, or once this credential has expired and
                # a fresh one can be minted, whichever is sooner.
                delay = self._back_off(
                    top, top_mtime_ns, failed, now, not_after=cred.expires_at
                )
                log.warning(
                    "renewed %s for %s expires %s, sooner than the %s minimum; "
                    "keeping the existing .use (retrying in %s)",
                    top.kind,
                    top.user,
                    cred.expires_at,
                    self._min_remaining,
                    delay,
                )
                report.failed += 1
                self._remove_if_expired(top, now, report)
                return
            write_use_file(top.use_path, cred.content)
        except ProxyNotAvailableError as exc:
            # The broker has nothing to serve: the identity is unlinked. A
            # stale .use would only hand jobs a dead credential.
            delay = self._back_off(top, top_mtime_ns, failed, now)
            log.warning(
                "%s for %s not available, removing .use (retrying in %s): %s",
                top.kind,
                top.user,
                delay,
                exc,
            )
            remove_use_file(top.use_path)
            self._issued.pop(top.use_path, None)
            report.removed += 1
        except (ProxyRedeemError, TopFileError, OSError) as exc:
            # Broker outage, a top token the broker refuses, unreadable file:
            # keep any existing .use while it may still be valid, and retry
            # after the backoff.
            delay = self._back_off(top, top_mtime_ns, failed, now)
            log.error(  # noqa: TRY400
                "refreshing %s for %s failed (retrying in %s): %s",
                top.kind,
                top.user,
                delay,
                exc,
            )
            report.failed += 1
            self._remove_if_expired(top, now, report)
        else:
            self._failed.pop(top.use_path, None)
            self._issued[top.use_path] = _Issued(
                redeemed_at=now, expires_at=cred.expires_at
            )
            log.info(
                "refreshed %s for %s (expires %s)", top.kind, top.user, cred.expires_at
            )
            report.refreshed += 1

    def _back_off(
        self,
        top: TopCredential,
        top_mtime_ns: int | None,
        previous: _Failed | None,
        now: datetime,
        *,
        not_after: datetime | None = None,
    ) -> timedelta:
        """Hold *top* back from the broker for the next retry delay, but not past *not_after*, and return the wait."""
        delay = min(
            _FIRST_RETRY_DELAY if previous is None else previous.delay * 2,
            self._max_retry_delay,
        )
        retry_at = now + delay
        if not_after is not None:
            retry_at = min(retry_at, not_after)
        self._failed[top.use_path] = _Failed(
            top_mtime_ns, retry_at=retry_at, delay=delay
        )
        return retry_at - now

    def _remove_if_expired(
        self, top: TopCredential, now: datetime, report: ScanReport
    ) -> None:
        issued = self._issued.get(top.use_path)
        if issued is not None and issued.expires_at <= now:
            # Its credential has expired, so it can only hand jobs a dead
            # one. (After a restart nothing is known about an existing
            # .use's expiry, so it is kept until a refresh succeeds or
            # the broker answers 404.)
            log.warning("removing expired %s for %s", top.kind, top.user)
            remove_use_file(top.use_path)
            self._issued.pop(top.use_path, None)
            report.removed += 1

    def _remove_orphans(self, live: set[Path], report: ScanReport) -> None:
        """Delete our ``.use`` files whose ``.top`` credd has removed; other credmons' files are left alone."""
        if not self._cred_dir.is_dir():
            return
        for user_dir in (p for p in self._cred_dir.iterdir() if p.is_dir()):
            for use_path in user_dir.glob(f"{self._prefix}*.use"):
                if use_path not in live:
                    log.info("removing %s: its top token is gone", use_path)
                    remove_use_file(use_path)
                    self._issued.pop(use_path, None)
                    self._failed.pop(use_path, None)
                    report.removed += 1


def _mtime_ns(path: Path) -> int | None:
    """*path*'s mtime, or ``None`` if it cannot be stat'ed (reading it then fails and is reported)."""
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None
