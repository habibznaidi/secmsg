import pytest

from secmsg.errors import ValidationError
from secmsg.validation import (
    validate_limit,
    validate_password,
    validate_room,
    validate_text,
    validate_username,
)


@pytest.mark.parametrize("name", ["alice", "Bob_42", "a_b", "x" * 32])
def test_username_valid_is_lowercased(name):
    assert validate_username(name) == name.lower()


@pytest.mark.parametrize(
    "name",
    [
        "ab",
        "x" * 33,
        "bad name",
        "alice\n",
        "al;ce",
        "' OR 1=1 --",
        "<script>",
        "é_é_é",
        "",
        None,
        42,
    ],
)
def test_username_invalid(name):
    with pytest.raises(ValidationError) as exc:
        validate_username(name)
    assert exc.value.code == "invalid_username"


@pytest.mark.parametrize("room", ["general", "dev-ops", "room_1", "a"])
def test_room_valid(room):
    assert validate_room(room) == room


@pytest.mark.parametrize("room", ["", "Général", "UPPER", "a b", "x" * 33, "../etc", "a\n", None])
def test_room_invalid(room):
    with pytest.raises(ValidationError):
        validate_room(room)


def test_text_valid():
    assert validate_text("Bonjour 👋 ça va ?") == "Bonjour 👋 ça va ?"


@pytest.mark.parametrize(
    "text",
    ["", "   ", "a\nb", "a\x00b", "a\x1b[31mred", "abc\u202edef", "x" * 2001, None, 5],
)
def test_text_invalid(text):
    with pytest.raises(ValidationError):
        validate_text(text)


def test_text_max_length_accepted():
    assert len(validate_text("x" * 2000)) == 2000


def test_password_valid():
    assert validate_password("correct horse battery", "alice")


@pytest.mark.parametrize(
    "pwd",
    [
        "short",
        "x" * 129,
        "password1234",
        "PASSWORD1234",
        "aaaaaaaaaaaaaa",
        "alice-is-me-123",
        123,
        None,
    ],
)
def test_password_invalid(pwd):
    with pytest.raises(ValidationError):
        validate_password(pwd, "alice")


def test_limit():
    assert validate_limit(None) == 20
    assert validate_limit(5) == 5
    for bad in (0, 51, -1, "3", 2.5, True):
        with pytest.raises(ValidationError):
            validate_limit(bad)
