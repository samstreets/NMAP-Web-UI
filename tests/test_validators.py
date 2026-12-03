"""Target and port validation."""
from __future__ import annotations

import pytest

from scanner_common.validators import ValidationError, format_port_ranges, parse_port_list, validate_target


@pytest.mark.parametrize("value, expected", [
    ("8.8.8.8", "8.8.8.8"),
    (" 1.1.1.1 ", "1.1.1.1"),
    ("2606:4700:4700::1111", "2606:4700:4700::1111"),
    ("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"),
])
def test_valid_targets(value, expected):
    assert validate_target(value) == expected


@pytest.mark.parametrize("value", [
    "", "   ", "8.8.8.0/24", "8.8.8.8/32", "8.8.8.1-10", "8.8.8.8,8.8.4.4", "8.8.8.8 8.8.4.4",
    "example.com", "localhost", "8.8.8", "08.8.8.8x", "http://8.8.8.8", "[2606:4700::1111]",
    "fe80::1%eth0", "2606:4700::/32", "1.2.3.4\n5.6.7.8", "8.8.8.8;rm -rf /", "-oX /tmp/x",
])
def test_rejects_non_single_address(value):
    with pytest.raises(ValidationError):
        validate_target(value)


@pytest.mark.parametrize("value", [
    "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0",
    "::1", "fe80::1", "fd00::1", "::ffff:192.168.1.1", "::ffff:127.0.0.1", "224.0.0.1", "ff02::1",
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "255.255.255.255", "2002:c0a8:0101::1", "2001:db8::1",
])
def test_rejects_non_public_by_default(value):
    with pytest.raises(ValidationError):
        validate_target(value)


def test_allow_private_permits_rfc1918_but_not_multicast():
    assert validate_target("10.0.0.1", allow_private=True) == "10.0.0.1"
    assert validate_target("127.0.0.1", allow_private=True) == "127.0.0.1"
    assert validate_target("fe80::1", allow_private=True) == "fe80::1"
    with pytest.raises(ValidationError):
        validate_target("224.0.0.1", allow_private=True)
    with pytest.raises(ValidationError):
        validate_target("0.0.0.0", allow_private=True)


def test_port_lists():
    assert format_port_ranges(parse_port_list("443, 22,80,8000-8100,8050")) == "22,80,443,8000-8100"
    assert format_port_ranges(parse_port_list("1-3,4,5")) == "1-5"
    for bad in ("", "0", "65536", "80-22", "abc", "22;rm", "1-2-3", "-1", "80,"*201):
        with pytest.raises(ValidationError):
            parse_port_list(bad)


def test_bad_encryption_key_fails_fast_without_leaking(monkeypatch):
    import pytest as _pytest
    from scanner_common import config, crypto

    secret = "not-a-real-key-but-secret-material"
    for bad in (secret, f'"{crypto.Fernet.generate_key().decode()}"', f"{crypto.Fernet.generate_key().decode()},{secret}"):
        monkeypatch.setenv("APP_ENCRYPTION_KEY", bad)
        config.get_settings.cache_clear()
        crypto.reset_cache()
        with _pytest.raises(crypto.CryptoError) as ei:
            crypto.check_key()
        assert secret not in str(ei.value) and "openssl rand" in str(ei.value)
    monkeypatch.undo()
    config.get_settings.cache_clear()
    crypto.reset_cache()
    crypto.check_key()
