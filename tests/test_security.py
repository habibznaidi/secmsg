import pytest

from secmsg.security import LoginThrottle, PasswordService, TokenBucket, make_hasher


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture(scope="module")
def pw():
    return PasswordService(make_hasher(fast=True))


def test_hash_is_argon2id_and_not_plaintext(pw):
    h = pw.hash("correct horse battery")
    assert h.startswith("$argon2id$")
    assert "correct horse" not in h


def test_hash_is_salted(pw):
    assert pw.hash("same password 123") != pw.hash("same password 123")


def test_verify_ok_and_wrong(pw):
    h = pw.hash("correct horse battery")
    assert pw.verify(h, "correct horse battery") is True
    assert pw.verify(h, "wrong horse battery") is False


def test_verify_unknown_user_is_false_but_does_work(pw):
    assert pw.verify(None, "anything at all") is False


def test_verify_corrupted_hash_is_false(pw):
    assert pw.verify("not-a-hash", "x") is False


def test_needs_rehash_with_weaker_params():
    weak = PasswordService(make_hasher(fast=True))
    strong = PasswordService(make_hasher(fast=False))
    assert strong.needs_rehash(weak.hash("some password here"))


def test_throttle_locks_after_max_failures_and_expires():
    clock = FakeClock()
    t = LoginThrottle(max_failures=3, lock_seconds=60, clock=clock)
    for _ in range(2):
        t.record_failure("u")
    assert t.retry_after("u") == 0
    t.record_failure("u")
    assert 59 <= t.retry_after("u") <= 60
    clock.now += 61
    assert t.retry_after("u") == 0


def test_throttle_success_resets():
    t = LoginThrottle(max_failures=2, clock=FakeClock())
    t.record_failure("u")
    t.record_success("u")
    t.record_failure("u")
    assert t.retry_after("u") == 0


def test_throttle_failures_outside_window_do_not_accumulate():
    clock = FakeClock()
    t = LoginThrottle(max_failures=2, window=10, clock=clock)
    t.record_failure("u")
    clock.now += 11
    t.record_failure("u")
    assert t.retry_after("u") == 0


def test_throttle_memory_is_bounded():
    clock = FakeClock()
    t = LoginThrottle(max_entries=50, clock=clock)
    for i in range(500):
        clock.now += 0.01
        t.record_failure(f"k{i}")
    assert len(t._state) <= 50


def test_throttle_unknown_key_not_locked():
    assert LoginThrottle().retry_after("nobody") == 0


def test_token_bucket_burst_then_refill():
    clock = FakeClock()
    b = TokenBucket(rate=2, burst=3, clock=clock)
    assert [b.allow() for _ in range(4)] == [True, True, True, False]
    clock.now += 1.0  # +2 jetons
    assert [b.allow() for _ in range(3)] == [True, True, False]
