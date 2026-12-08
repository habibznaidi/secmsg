import os
import stat

import pytest

from secmsg.storage import Storage, UserExistsError


@pytest.fixture
def db(tmp_path):
    s = Storage(tmp_path / "sub" / "t.db")
    yield s
    s.close()


def test_db_file_is_private(tmp_path):
    path = tmp_path / "p.db"
    Storage(path).close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_user_roundtrip_and_duplicate(db):
    db.create_user("alice", "HASH", 1.0)
    assert db.get_password_hash("alice") == "HASH"
    assert db.get_password_hash("nobody") is None
    with pytest.raises(UserExistsError):
        db.create_user("alice", "OTHER", 2.0)


def test_update_password_hash(db):
    db.create_user("alice", "OLD", 1.0)
    db.update_password_hash("alice", "NEW")
    assert db.get_password_hash("alice") == "NEW"


def test_rooms_listing_and_idempotent_creation(db):
    db.ensure_room("b", "alice", 1.0)
    db.ensure_room("a", "alice", 1.0)
    db.ensure_room("a", "bob", 2.0)
    assert db.list_rooms() == ["a", "b"]


def test_history_order_and_limit(db):
    db.ensure_room("r", "alice", 0)
    for i in range(5):
        db.add_message("r", "alice", f"m{i}", float(i))
    assert [m["text"] for m in db.history("r", 3)] == ["m2", "m3", "m4"]
    assert db.history("other", 3) == []


@pytest.mark.parametrize(
    "payload", ["'; DROP TABLE users;--", '" OR "1"="1', "x'); DELETE FROM messages;--"]
)
def test_sql_injection_payloads_are_stored_literally(db, payload):
    db.create_user("alice", "H", 1.0)
    db.ensure_room("r", "alice", 1.0)
    db.add_message("r", "alice", payload, 1.0)
    assert db.history("r", 10)[-1]["text"] == payload
    assert db.get_password_hash("alice") == "H"  # table users intacte
    assert db.get_password_hash(payload) is None
