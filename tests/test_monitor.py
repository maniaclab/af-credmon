"""Tests for one credmon scan over the credential directory."""

from __future__ import annotations

import base64
import json
import logging
import os
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from af_credentials.proxy import ProxyNotAvailableError, ProxyRedeemError

from af_credmon.monitor import CredentialMonitor
from af_credmon.redeem import RedeemedCredential

if TYPE_CHECKING:
    from pathlib import Path

T0 = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)


class _FakeRedeemer:
    """Scriptable stand-in for ``Redeemer``: per-(kind, token) results."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.lifetime = timedelta(hours=3)
        # When set, every redeem returns a credential expiring then, as a
        # broker that hands back the credential it already holds does.
        self.expires_at: datetime | None = None
        self.errors: dict[str, Exception] = {}
        self.now = T0

    async def redeem(self, kind: str, top_token: str) -> RedeemedCredential:
        self.calls.append((kind, top_token))
        if top_token in self.errors:
            raise self.errors[top_token]
        content = f"{kind}:{top_token}:{len(self.calls)}".encode()
        expires_at = self.expires_at or self.now + self.lifetime
        return RedeemedCredential(content, expires_at)


def _top(cred_dir: Path, user: str, kind: str, token: str) -> Path:
    user_dir = cred_dir / user
    user_dir.mkdir(exist_ok=True)
    path = user_dir / f"af_{kind}.top"
    path.write_text(json.dumps({"access_token": token}))
    return path


def _jwt(exp: datetime) -> str:
    """An unsigned JWT carrying only *exp*: enough for the local expiry check."""

    def segment(obj: object) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{segment({'alg': 'ES256'})}.{segment({'exp': exp.timestamp()})}.sig"


def _touch(path: Path, at: datetime) -> None:
    """Set *path*'s mtime explicitly, as credd's rewrite would, without relying on clock granularity."""
    os.utime(path, (at.timestamp(), at.timestamp()))


@pytest.fixture
def redeemer() -> _FakeRedeemer:
    return _FakeRedeemer()


def _monitor(
    cred_dir: Path,
    redeemer: _FakeRedeemer,
    max_retry_delay: timedelta = timedelta(hours=1),
) -> CredentialMonitor:
    return CredentialMonitor(
        cred_dir,
        prefix="af_",
        redeemer=redeemer,  # type: ignore[arg-type]
        min_remaining=timedelta(minutes=10),
        max_retry_delay=max_retry_delay,
    )


async def _scan_at(
    monitor: CredentialMonitor, redeemer: _FakeRedeemer, offsets: list[timedelta]
) -> list[int]:
    """Scan at T0 + each offset; return the broker call count after each scan."""
    counts = []
    for offset in offsets:
        redeemer.now = T0 + offset
        await monitor.scan_once(now=redeemer.now)
        counts.append(len(redeemer.calls))
    return counts


async def test_first_scan_writes_use_files_for_every_top(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    _top(tmp_path, "bob", "x509", "tok-b")

    report = await _monitor(tmp_path, redeemer).scan_once(now=T0)

    assert report.refreshed == 2
    assert (tmp_path / "alice" / "af_krb5.use").read_bytes().startswith(b"krb5:tok-a")
    assert (tmp_path / "bob" / "af_x509.use").read_bytes().startswith(b"x509:tok-b")


async def test_fresh_credentials_are_not_redeemed_again(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    report = await monitor.scan_once(now=T0 + timedelta(hours=1))

    assert report.current == 1
    assert len(redeemer.calls) == 1


async def test_credential_is_renewed_in_its_last_third(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    first = (tmp_path / "alice" / "af_krb5.use").read_bytes()

    later = T0 + timedelta(hours=2, minutes=1)  # 59 min of a 3h lifetime left
    redeemer.now = later
    report = await monitor.scan_once(now=later)

    assert report.refreshed == 1
    assert (tmp_path / "alice" / "af_krb5.use").read_bytes() != first


async def test_credential_is_renewed_before_less_than_min_remaining_is_left(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """A lifetime so short that its last third is under min_remaining (10
    min here) is renewed once min_remaining is reached, not at the third."""
    redeemer.lifetime = timedelta(minutes=20)
    _top(tmp_path, "alice", "servicex", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    # 9.5 min left: under min_remaining, above a third of the lifetime (6.7 min).
    redeemer.now = T0 + timedelta(minutes=10, seconds=30)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.refreshed == 1


async def test_renewal_shorter_than_min_remaining_keeps_the_existing_use_file(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """A broker that hands back the credential it already holds, with 5 min
    left, must not cost jobs the .use that holds that same, still valid,
    credential (af-mcp-platform#631)."""
    _top(tmp_path, "alice", "servicex", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    before = (tmp_path / "alice" / "af_servicex.use").read_bytes()

    redeemer.expires_at = T0 + timedelta(hours=3)
    redeemer.now = T0 + timedelta(hours=2, minutes=55)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.failed == 1
    assert report.removed == 0
    assert (tmp_path / "alice" / "af_servicex.use").read_bytes() == before


async def test_renewal_shorter_than_min_remaining_backs_off(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "servicex", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    redeemer.expires_at = T0 + timedelta(hours=3)

    counts = await _scan_at(
        monitor,
        redeemer,
        [timedelta(hours=2, minutes=55, seconds=s) for s in (0, 30, 60)],
    )

    assert counts == [2, 2, 3]


async def test_short_renewal_is_retried_no_later_than_its_expiry(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """The broker mints a fresh credential once the one it holds expires, so
    the backoff never delays the next attempt past that expiry."""
    _top(tmp_path, "alice", "servicex", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    redeemer.expires_at = T0 + timedelta(hours=3)
    # Short renewals at 2:55, 2:56 and 2:58; the backoff alone would wait
    # until 3:02 after the third.
    await _scan_at(
        monitor,
        redeemer,
        [timedelta(hours=2, minutes=m) for m in (55, 56, 58)],
    )

    redeemer.expires_at = None
    redeemer.now = T0 + timedelta(hours=3)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.refreshed == 1
    assert (tmp_path / "alice" / "af_servicex.use").exists()


async def test_kept_use_file_is_removed_once_its_credential_expires(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "servicex", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    redeemer.expires_at = T0 + timedelta(hours=3)
    redeemer.now = T0 + timedelta(hours=2, minutes=55)
    await monitor.scan_once(now=redeemer.now)

    redeemer.now = T0 + timedelta(hours=3, minutes=1)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.removed == 1
    assert not (tmp_path / "alice" / "af_servicex.use").exists()


async def test_missing_use_file_is_rewritten(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    (tmp_path / "alice" / "af_krb5.use").unlink()

    report = await monitor.scan_once(now=T0 + timedelta(minutes=1))

    assert report.refreshed == 1
    assert (tmp_path / "alice" / "af_krb5.use").exists()


async def test_not_linked_removes_stale_use_file(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    redeemer.errors["tok-a"] = ProxyNotAvailableError("no Kerberos ticket")
    redeemer.now = T0 + timedelta(hours=2, minutes=30)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.removed == 1
    assert not (tmp_path / "alice" / "af_krb5.use").exists()


async def test_other_failures_keep_the_existing_use_file(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """A broker outage or an expired top token must not strip a still-valid
    credential from running jobs; the next scan retries."""
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    before = (tmp_path / "alice" / "af_krb5.use").read_bytes()

    redeemer.errors["tok-a"] = ProxyRedeemError(502, "broker unavailable")
    redeemer.now = T0 + timedelta(hours=2, minutes=30)
    report = await monitor.scan_once(now=redeemer.now)

    assert report.failed == 1
    assert (tmp_path / "alice" / "af_krb5.use").read_bytes() == before


async def test_one_users_failure_does_not_block_others(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    _top(tmp_path, "bob", "krb5", "tok-b")
    redeemer.errors["tok-a"] = ProxyRedeemError(401, "expired top token")

    report = await _monitor(tmp_path, redeemer).scan_once(now=T0)

    assert report.failed == 1
    assert report.refreshed == 1
    assert (tmp_path / "bob" / "af_krb5.use").exists()


async def test_malformed_top_file_is_counted_as_failed(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    (tmp_path / "alice").mkdir()
    (tmp_path / "alice" / "af_krb5.top").write_text("not json")

    report = await _monitor(tmp_path, redeemer).scan_once(now=T0)

    assert report.failed == 1
    assert redeemer.calls == []


async def test_orphaned_use_file_is_removed(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """credd deleted the top token (user unlinked, or the absent-owner sweep);
    our .use for it must not outlive it. Other credmons' files stay."""
    (tmp_path / "alice").mkdir()
    (tmp_path / "alice" / "af_krb5.use").write_text("stale")
    (tmp_path / "alice" / "scitokens.use").write_text("not ours")

    report = await _monitor(tmp_path, redeemer).scan_once(now=T0)

    assert report.removed == 1
    assert not (tmp_path / "alice" / "af_krb5.use").exists()
    assert (tmp_path / "alice" / "scitokens.use").exists()


async def test_expired_credential_is_removed_when_refresh_fails(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """Once the top token itself expires (e.g. the user unlinked and the storer
    stopped refreshing it), the broker answers 401 rather than 404. A .use whose
    credential has already expired is useless to jobs and must not linger."""
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    redeemer.errors["tok-a"] = ProxyRedeemError(
        401, "Invalid or expired broker identity token"
    )
    report = await monitor.scan_once(now=T0 + timedelta(hours=3, minutes=1))

    assert report.removed == 1
    assert report.failed == 1
    assert not (tmp_path / "alice" / "af_krb5.use").exists()


async def test_expired_credential_is_removed_when_top_file_is_unreadable(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    top = _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    top.write_text("not json")
    report = await monitor.scan_once(now=T0 + timedelta(hours=4))

    assert report.removed == 1
    assert not (tmp_path / "alice" / "af_krb5.use").exists()


async def test_expired_top_token_is_not_sent_to_the_broker(
    tmp_path: Path, redeemer: _FakeRedeemer, caplog: pytest.LogCaptureFixture
) -> None:
    """The broker can only answer 401 for it: skip the call, drop the .use
    so jobs are not handed a dead credential, and say so once."""
    top = _top(tmp_path, "alice", "krb5", _jwt(T0 + timedelta(hours=1)))
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)
    redeemer.calls.clear()

    with caplog.at_level(logging.WARNING, logger="af_credmon.monitor"):
        report = await monitor.scan_once(now=T0 + timedelta(hours=2, minutes=30))
        again = await monitor.scan_once(now=T0 + timedelta(hours=2, minutes=31))

    assert redeemer.calls == []
    assert not top.with_suffix(".use").exists()
    assert report.removed == 1
    assert report.failed == 1
    assert again.failed == 1
    assert again.removed == 0
    expired = [r for r in caplog.records if "top token expired" in r.getMessage()]
    assert len(expired) == 1
    assert expired[0].levelno == logging.WARNING
    assert "eyJ" not in caplog.text


async def test_rewritten_top_token_is_redeemed_after_an_expired_one(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """credd rewrites the .top on every store, changing its mtime."""
    top = _top(tmp_path, "alice", "krb5", _jwt(T0 - timedelta(minutes=1)))
    _touch(top, T0 - timedelta(days=1))
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    fresh = _jwt(T0 + timedelta(days=1))
    top.write_text(json.dumps({"access_token": fresh}))
    _touch(top, T0)
    report = await monitor.scan_once(now=T0 + timedelta(minutes=1))

    assert report.refreshed == 1
    assert redeemer.calls == [("krb5", fresh)]
    assert top.with_suffix(".use").exists()


async def test_top_token_whose_expiry_cannot_be_read_is_sent_to_the_broker(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "a.not-base64-json.c")

    report = await _monitor(tmp_path, redeemer).scan_once(now=T0)

    assert report.refreshed == 1
    assert redeemer.calls == [("krb5", "a.not-base64-json.c")]


S = timedelta(seconds=1)


@pytest.mark.parametrize(
    "error",
    [
        ProxyRedeemError(401, "Invalid or expired broker identity token"),
        ProxyRedeemError(502, "broker unavailable"),
        ProxyNotAvailableError("no Kerberos ticket"),
    ],
    ids=["401", "502", "404"],
)
async def test_failed_redeem_backs_off_exponentially_for_an_unchanged_top(
    tmp_path: Path, redeemer: _FakeRedeemer, error: Exception
) -> None:
    """Retries after 60 s, then 120 s, then 240 s: not every scan."""
    _top(tmp_path, "alice", "krb5", "tok-a")
    redeemer.errors["tok-a"] = error
    monitor = _monitor(tmp_path, redeemer)

    counts = await _scan_at(
        monitor, redeemer, [0 * S, 30 * S, 60 * S, 120 * S, 180 * S, 400 * S, 420 * S]
    )

    assert counts == [1, 1, 2, 2, 3, 3, 4]


async def test_retry_delay_is_capped(tmp_path: Path, redeemer: _FakeRedeemer) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    redeemer.errors["tok-a"] = ProxyRedeemError(401, "expired top token")
    monitor = _monitor(tmp_path, redeemer, max_retry_delay=timedelta(minutes=5))

    # Attempts at 0, 60, 180, 420 (delay 240 s), then 300 s apart at the cap.
    counts = await _scan_at(
        monitor, redeemer, [0 * S, 60 * S, 180 * S, 420 * S, 719 * S, 720 * S, 1020 * S]
    )

    assert counts == [1, 2, 3, 4, 4, 5, 6]


async def test_rewritten_top_ends_the_backoff_at_once(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    top = _top(tmp_path, "alice", "krb5", "tok-a")
    _touch(top, T0 - timedelta(hours=1))
    redeemer.errors["tok-a"] = ProxyRedeemError(401, "expired top token")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)

    top.write_text(json.dumps({"access_token": "tok-b"}))
    _touch(top, T0)
    report = await monitor.scan_once(now=T0 + 10 * S)

    assert report.refreshed == 1
    assert redeemer.calls[-1] == ("krb5", "tok-b")


async def test_success_resets_the_backoff(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    redeemer.errors["tok-a"] = ProxyRedeemError(502, "broker unavailable")
    monitor = _monitor(tmp_path, redeemer)
    await _scan_at(monitor, redeemer, [0 * S, 60 * S])  # next delay would be 240 s
    del redeemer.errors["tok-a"]
    await _scan_at(monitor, redeemer, [180 * S])  # refreshed, 3 h lifetime

    redeemer.errors["tok-a"] = ProxyRedeemError(502, "broker unavailable")
    renew = 180 * S + timedelta(hours=2, minutes=1)
    counts = await _scan_at(monitor, redeemer, [renew, renew + 60 * S])

    assert counts == [4, 5]


async def test_failures_while_backing_off_are_not_logged_every_scan(
    tmp_path: Path, redeemer: _FakeRedeemer, caplog: pytest.LogCaptureFixture
) -> None:
    _top(tmp_path, "alice", "krb5", "tok-a")
    redeemer.errors["tok-a"] = ProxyRedeemError(401, "expired top token")
    monitor = _monitor(tmp_path, redeemer)

    with caplog.at_level(logging.INFO, logger="af_credmon.monitor"):
        await _scan_at(monitor, redeemer, [0 * S, 10 * S, 20 * S, 30 * S, 40 * S])

    failures = [
        r
        for r in caplog.records
        if "failed" in r.getMessage() and "scan complete" not in r.getMessage()
    ]
    assert len(failures) == 1
    assert "retrying in 0:01:00" in failures[0].getMessage()


async def test_expired_credential_is_removed_while_backing_off(
    tmp_path: Path, redeemer: _FakeRedeemer
) -> None:
    """A .use whose credential expires between two attempts must not wait for the next one."""
    _top(tmp_path, "alice", "krb5", "tok-a")
    monitor = _monitor(tmp_path, redeemer)
    await monitor.scan_once(now=T0)  # expires T0 + 3 h

    redeemer.errors["tok-a"] = ProxyRedeemError(502, "broker unavailable")
    start = timedelta(hours=2, minutes=30)
    # Attempts at +0, +60, +180, +420, +900 s; the next is due at +1860 s.
    await _scan_at(monitor, redeemer, [start + n * S for n in (0, 60, 180, 420, 900)])
    redeemer.now = T0 + start + 1830 * S  # T0 + 3 h 0 min 30 s
    report = await monitor.scan_once(now=redeemer.now)

    assert len(redeemer.calls) == 6
    assert report.removed == 1
    assert not (tmp_path / "alice" / "af_krb5.use").exists()
