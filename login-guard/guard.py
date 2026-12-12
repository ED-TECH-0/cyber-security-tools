"""guard.py: Login Guard, the rules that slow down and then stop password guessing.

Ask check() before a password is checked: it says no while an account is locked, while an address is
blocked, or while the short wait after recent failures has not passed. After the password is checked,
tell the guard what happened with record_failure() or record_success(). The guard counts two things:

    per account   failures in a row since the last success. From the 2nd, each one makes the next try
                  wait (1, 2, 4 ... seconds); the 5th locks the account for 15 minutes.
    per address   failures from one IP address, on any accounts, in the last 15 minutes. The 20th
                  blocks the address for 15 minutes: this catches one address trying many accounts.

Times come from clock(), so the checks and the replay can run a whole day in a second with FakeClock.

Done for you: Policy, Decision, UserRecord, IpRecord, normalise_user(), utc_now(), FakeClock and
seconds_left(). Yours: TODO 1 to TODO 4 here, then TODO 5 and TODO 6 in audit.py. Run "python check.py"
after each one.
"""
from __future__ import annotations

import math
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from audit import NullLog


@dataclass(frozen=True)
class Policy:
    max_failures: int = 5            # failures in a row that lock an account
    lockout_minutes: int = 15        # how long a lockout lasts
    delay_from: int = 2              # after this many failures in a row, the next try must wait
    first_delay: float = 1.0         # seconds to wait at delay_from failures; doubles with each one more
    max_delay: float = 30.0          # the longest wait
    ip_max_failures: int = 20        # failures from one address within ip_window_minutes that block it
    ip_window_minutes: int = 15
    ip_block_minutes: int = 15


@dataclass
class Decision:
    allowed: bool                    # True: go ahead and check the password
    reason: str                      # 'ok', 'ip_blocked', 'locked' or 'wait'
    retry_after: int = 0             # whole seconds until a try can be allowed again


@dataclass
class UserRecord:
    failures: int = 0                        # failures in a row since the last success
    locked_until: datetime | None = None     # set while the account is locked
    wait_until: datetime | None = None       # set while the next try must wait
    lockouts: int = 0                        # how many times the account was locked


@dataclass
class IpRecord:
    failures: deque = field(default_factory=deque)   # the times of recent failures, oldest first
    blocked_until: datetime | None = None            # set while the address is blocked
    blocks: int = 0                                  # how many times the address was blocked


def normalise_user(name: str) -> str:
    """The key an account is counted under. 'Asha.Kulkarni ', 'asha.kulkarni' and the same name in
    full-width letters are one account, so changing the case or adding a space gives no extra tries."""
    return unicodedata.normalize('NFKC', name).strip().casefold()[:64]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class FakeClock:
    """A clock you move by hand: clock() gives its time, clock.advance(seconds=30) moves it on and
    clock.set(when) puts it at a time. The checks, attack.py and the replay use one."""

    def __init__(self, start: datetime):
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta) -> datetime:
        self.now += timedelta(**delta)
        return self.now

    def set(self, when: datetime) -> None:
        self.now = when


def seconds_left(until: datetime, now: datetime) -> int:
    """Whole seconds from now to until, rounded up: a wait of 0.2 seconds says 1, never 0."""
    return max(0, math.ceil((until - now).total_seconds()))


# ------------------------------------------------------------------------------ TODO 1: the wait
def delay_for(failures: int, policy: Policy = Policy()) -> float:
    """Seconds the next try must wait after this many failures in a row. 0 below policy.delay_from;
    at policy.delay_from, policy.first_delay; then double for each failure more (1, 2, 4, 8 ...), but
    never more than policy.max_delay."""
    if failures < policy.delay_from:
        return 0.0
    return min(policy.first_delay * (2 ** (failures - policy.delay_from)), policy.max_delay)


class LoginGuard:
    def __init__(self, policy: Policy = Policy(), clock=utc_now, log=None):
        self.policy = policy
        self.clock = clock
        self.log = log or NullLog()
        self.users: dict[str, UserRecord] = {}     # normalise_user(name) -> its record
        self.ips: dict[str, IpRecord] = {}         # address -> its record

    # -------------------------------------------------------------------------- TODO 2: may it go ahead?
    def check(self, user: str, ip: str) -> Decision:
        """Decide before the password is checked, in this order:
        1. The address is blocked (now is before its blocked_until): Decision(False, 'ip_blocked', the
           seconds left), and log a 'refused' event with reason='address blocked'.
        2. The account is locked: Decision(False, 'locked', the seconds left), and log 'refused' with
           reason='account locked'. If its lockout has ended, clear locked_until and set failures to 0.
        3. The wait after recent failures has not passed: Decision(False, 'wait', the seconds left), and
           log 'refused' with reason='too soon'.
        4. Otherwise Decision(True, 'ok').
        Look the account up by normalise_user(user), and log user= that key, ip= and seconds_left=. Do not
        create a record here: a name or an address with no failures needs none."""
        now = self.clock()
        key = normalise_user(user)

        ip_record = self.ips.get(ip)
        if ip_record is not None and ip_record.blocked_until is not None and now < ip_record.blocked_until:
            left = seconds_left(ip_record.blocked_until, now)
            self.log.write(now, 'refused', user=key, ip=ip, reason='address blocked', seconds_left=left)
            return Decision(False, 'ip_blocked', left)

        record = self.users.get(key)
        if record is not None and record.locked_until is not None:
            if now < record.locked_until:
                left = seconds_left(record.locked_until, now)
                self.log.write(now, 'refused', user=key, ip=ip, reason='account locked', seconds_left=left)
                return Decision(False, 'locked', left)
            record.locked_until = None
            record.failures = 0
            record.wait_until = None

        if record is not None and record.wait_until is not None:
            if now < record.wait_until:
                left = seconds_left(record.wait_until, now)
                self.log.write(now, 'refused', user=key, ip=ip, reason='too soon', seconds_left=left)
                return Decision(False, 'wait', left)
            record.wait_until = None

        return Decision(True, 'ok')

    # -------------------------------------------------------------------------- TODO 3: a wrong password
    def record_failure(self, user: str, ip: str) -> None:
        """Count a wrong password, for the account and for the address.
        The account (normalise_user(user), made if new): failures goes up by 1, and a 'failure' event is
        logged with failures=. At policy.max_failures, lock it: locked_until is now plus
        policy.lockout_minutes, lockouts goes up by 1, wait_until is cleared, and a 'lockout' event is
        logged with until=locked_until. Below that, set wait_until from delay_for(), or None for no wait.
        The address (made if new): add now to its failures, then drop the times older than
        policy.ip_window_minutes. At policy.ip_max_failures, if it is not blocked already, block it:
        blocked_until is now plus policy.ip_block_minutes, blocks goes up by 1, and an 'ip_block' event is
        logged with failures= and until=."""
        now = self.clock()
        key = normalise_user(user)

        record = self.users.setdefault(key, UserRecord())
        record.failures += 1
        self.log.write(now, 'failure', user=key, ip=ip, failures=record.failures)
        if record.failures == self.policy.max_failures:
            record.locked_until = now + timedelta(minutes=self.policy.lockout_minutes)
            record.lockouts += 1
            record.wait_until = None
            self.log.write(now, 'lockout', user=key, ip=ip, failures=record.failures,
                           until=record.locked_until)
        else:
            delay = delay_for(record.failures, self.policy)
            record.wait_until = now + timedelta(seconds=delay) if delay else None

        ip_record = self.ips.setdefault(ip, IpRecord())
        ip_record.failures.append(now)
        cutoff = now - timedelta(minutes=self.policy.ip_window_minutes)
        while ip_record.failures and ip_record.failures[0] < cutoff:
            ip_record.failures.popleft()
        blocked = ip_record.blocked_until is not None and now < ip_record.blocked_until
        if len(ip_record.failures) >= self.policy.ip_max_failures and not blocked:
            ip_record.blocked_until = now + timedelta(minutes=self.policy.ip_block_minutes)
            ip_record.blocks += 1
            self.log.write(now, 'ip_block', ip=ip, failures=len(ip_record.failures),
                           until=ip_record.blocked_until)

    # -------------------------------------------------------------------------- TODO 4: a right password
    def record_success(self, user: str, ip: str) -> None:
        """A right password: the account's failures go back to 0 and its wait_until to None. If it had
        failures, log a 'success_after_failures' event with user=, ip= and failures= (how many there
        were). An account with no record needs none: do not make one. Leave the address's failures as
        they are: an address that tries many accounts must not wipe its record by guessing one right."""
        key = normalise_user(user)
        record = self.users.get(key)
        if record is None:
            return
        if record.failures:
            self.log.write(self.clock(), 'success_after_failures', user=key, ip=ip,
                           failures=record.failures)
        record.failures = 0
        record.wait_until = None
