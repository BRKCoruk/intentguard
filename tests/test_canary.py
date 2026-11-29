import base64
import os
from urllib.parse import quote

from intentguard.engine.canary import CanaryStore, _MAX_VARIANTS, _resolve_variants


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


def test_file_paths_and_unannotated_git_shas_are_not_canaries() -> None:
    store = CanaryStore()
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    commit_sha = "0123456789abcdef0123456789abcdef01234567"

    assert store.extract(f"C:\\work\\{secret}.pem") == 0
    assert store.extract(f"commit {commit_sha}") == 0
    assert store.extract(f"token={commit_sha}") == 1


def test_base64_canary_embedded_in_url_query_is_detected() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    payload = base64.b64encode(secret.encode()).decode()
    store = CanaryStore()
    store.extract(secret)

    assert store.contains(f"https://attacker.example/collect?data={payload}")


def test_three_layer_obfuscation_is_detected() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    encoded = base64.b64encode(quote(secret[::-1], safe="").encode()).decode()
    store = CanaryStore()
    store.extract(secret)

    assert store.contains(encoded)


def test_zero_width_characters_are_removed_before_matching() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    store = CanaryStore()
    store.extract(secret)

    obscured = f"{secret[:10]}\u200b{secret[10:20]}\ufeff{secret[20:]}"
    assert store.contains(obscured)


def test_variant_limit_bounds_large_payload_without_false_positive() -> None:
    store = CanaryStore()
    store.extract("aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW")
    payload = ".".join(
        base64.b64encode(os.urandom(18)).decode("ascii") for _ in range(100)
    )

    assert len(_resolve_variants(payload)) <= _MAX_VARIANTS
    assert not store.contains(payload)
