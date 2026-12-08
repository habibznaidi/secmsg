import json
import os
import ssl
import stat

import pytest
from cryptography import x509

from secmsg import protocol, tlsutil
from secmsg.cli import main
from secmsg.config import Config
from secmsg.errors import ProtocolError


def test_encode_is_single_line_ascii():
    raw = protocol.encode({"type": "msg", "text": "été\nligne"})
    assert raw.endswith(b"\n") and raw.count(b"\n") == 1
    raw.decode("ascii")


def test_decode_roundtrip():
    assert protocol.decode(b'{"type":"rooms"}\n') == {"type": "rooms"}


@pytest.mark.parametrize(
    "line,code",
    [
        (b"not json", "bad_json"),
        (b"\xff\xfe", "bad_json"),
        (b"[1,2,3]", "bad_json"),
        (b'"str"', "bad_json"),
        (b"{}", "unknown_type"),
        (b'{"type":"admin"}', "unknown_type"),
        (b'{"type":["join"]}', "unknown_type"),
        (b"[" * 2000 + b"]" * 2000, "bad_json"),  # bombe de profondeur
        (b'{"type":"msg","text":"' + b"a" * 5000 + b'"}', "too_large"),
    ],
)
def test_decode_rejects(line, code):
    with pytest.raises(ProtocolError) as exc:
        protocol.decode(line)
    assert exc.value.code == code


def test_generated_cert_and_key(tmp_path):
    cert, key = tmp_path / "c.crt", tmp_path / "c.key"
    tlsutil.generate_self_signed(cert, key, hostnames=("localhost", "chat.lab"))
    assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    parsed = x509.load_pem_x509_certificate(cert.read_bytes())
    san = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "chat.lab" in san.get_values_for_type(x509.DNSName)
    assert "127.0.0.1" in [str(i) for i in san.get_values_for_type(x509.IPAddress)]


def test_contexts_enforce_tls13_and_verification(tmp_path):
    cert, key = tmp_path / "c.crt", tmp_path / "c.key"
    tlsutil.generate_self_signed(cert, key)
    assert tlsutil.server_context(cert, key).minimum_version == ssl.TLSVersion.TLSv1_3
    cctx = tlsutil.client_context(cert)
    assert cctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert cctx.check_hostname is True and cctx.verify_mode == ssl.CERT_REQUIRED


def test_cli_gen_cert(tmp_path, capsys):
    cert, key = tmp_path / "x.crt", tmp_path / "x.key"
    assert main(["gen-cert", "--cert", str(cert), "--key", str(key), "--hostname", "lab"]) == 0
    assert cert.exists() and key.exists()
    assert "Certificat" in capsys.readouterr().out


def test_config_defaults_are_local_only_and_env_override(monkeypatch):
    assert Config().host == "127.0.0.1"
    monkeypatch.setenv("SECMSG_PORT", "9999")
    monkeypatch.setenv("SECMSG_LOG_LEVEL", "debug")
    cfg = Config.from_env()
    assert cfg.port == 9999 and cfg.log_level == "DEBUG"


def test_json_helper_sanity():
    assert json.loads(protocol.encode({"a": 1})) == {"a": 1}
