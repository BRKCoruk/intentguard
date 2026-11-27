import base64

from intentguard.engine.canary import CanaryStore


def test_high_entropy_secret_variants_are_detected() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    store = CanaryStore()

    assert store.extract(f"API_KEY={secret}") == 1
    assert store.contains(f"request={secret}")
    assert store.contains(f"request={secret[::-1]}")
    assert store.contains(base64.b64encode(secret.encode()).decode())
    assert store.contains(secret.encode().hex())


def test_low_entropy_content_does_not_create_canaries() -> None:
    store = CanaryStore()

    assert store.extract("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0
    assert not store.contains("a" * 40)
