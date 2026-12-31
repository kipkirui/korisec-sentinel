"""Cloud commerce feature flags."""

from pkg.core.commerce import cloud_commerce_enabled


def test_commerce_defaults_off(monkeypatch):
    monkeypatch.delenv("KORISEC_CLOUD_COMMERCE", raising=False)
    monkeypatch.delenv("KORISEC_CLOUD_MODE", raising=False)
    assert cloud_commerce_enabled() is False


def test_commerce_explicit_true(monkeypatch):
    monkeypatch.setenv("KORISEC_CLOUD_COMMERCE", "true")
    assert cloud_commerce_enabled() is True


def test_commerce_from_cloud_mode(monkeypatch):
    monkeypatch.delenv("KORISEC_CLOUD_COMMERCE", raising=False)
    monkeypatch.setenv("KORISEC_CLOUD_MODE", "1")
    assert cloud_commerce_enabled() is True