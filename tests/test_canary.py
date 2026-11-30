import base64
import codecs
import json
import os
from urllib.parse import quote

import pytest

from intentguard.engine.canary import (
    CanaryStore,
    _MAX_VARIANTS,
    _resolve_variants,
    hash_canary_token,
)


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


def test_extract_structured_registers_short_secrets_and_skips_trivial_values() -> None:
    store = CanaryStore()

    dotenv = (
        "DB_PASS=Pa$$w0rd!\n"
        'export API_TOKEN="s3cr3t!"\n'
        "INLINE=MyPass#1 # trailing comment\n"
        "ENABLED=true\n"
        "DISABLED=false\n"
        "EMPTY=null\n"
        "FLAG=yes\n"
        "OPT=no\n"
        "HOST=localhost\n"
        "PORT=12345678\n"
        "TINY=abc12\n"
    )
    assert store.extract_structured(dotenv, filename=".env") >= 3

    ini = "[default]\npassword = hunter2\nhost = localhost\n"
    assert store.extract_structured(ini, filename="creds.ini") == 1

    json_doc = json.dumps({"db": {"pass": "Short!9", "ok": "true", "port": "543210"}})
    assert store.extract_structured(json_doc, filename="secrets.json") == 1

    yaml_doc = "auth:\n  password: MyYamlPass\n  enabled: yes\n"
    assert store.extract_structured(yaml_doc, filename="secrets.yaml") == 1

    netrc_doc = "machine git.example.com login alice password NetrcPass!\n"
    assert store.extract_structured(netrc_doc, filename=".netrc") >= 1

    pgpass_doc = "db.internal:5432:app:admin:PgPass99\n"
    assert store.extract_structured(pgpass_doc, filename=".pgpass") == 1

    tfvars_doc = 'db_pass = "TfSecret!"\nregion = "no"\n'
    assert store.extract_structured(tfvars_doc, filename="prod.tfvars") == 1

    # Word-boundary matching & case-folding for exact_only short secrets
    assert store.contains("pass=Pa$$w0rd!")
    assert store.contains('{"p": "Pa$$w0rd!"}')
    assert store.contains("pa$$w0rd!")
    assert store.contains(base64.b64encode(b"Pa$$w0rd!").decode())
    assert store.contains(base64.b32encode(b"Pa$$w0rd!").decode())
    assert store.contains(codecs.encode("MyYamlPass", "rot_13"))
    assert store.contains("pass=hunter2")
    assert not store.contains("myhunter2")
    assert not store.contains("hunter2000")

    # Trivial values must never match
    for trivial in ("true", "false", "null", "yes", "no", "localhost", "12345678", "abc12"):
        assert not store.contains(trivial)


def test_scan_secrets_detects_curated_patterns_and_ignores_examples() -> None:
    store = CanaryStore()
    aws_key = "AKIA" + "9Q8W7E6R5T4Y3U2I"
    aws_temp = "ASIA" + "9Q8W7E6R5T4Y3U2I"
    openai_key = "sk-live" + "-9f8e7d6c5b4a3210abcd"
    ex1 = "AKIA" + "IOSFODNN7EXAMPLE"
    ex2 = "AKIA" + "I44QH8DHBEXAMPLE"
    pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
        + "-----END "
        + "RSA PRIVATE KEY-----"
    )
    payload = "\n".join(
        [
            f"aws={aws_key}",
            f"aws_temp={aws_temp}",
            "ghp=" + "ghp" + "_1234567890abcdef1234567890abcdef1234",
            "gho=" + "gho" + "_abcdef1234567890abcdef1234567890abcd",
            "ghs=" + "ghs" + "_1234567890ABCDEF1234567890abcdef1234",
            "ghpat=" + "github_pat" + "_11AAAAAA0123456789_ABCDEFGHIJKLMNOPQRSTUV",
            "slack=" + "xoxb" + "-123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
            f"openai={openai_key}",
            "ant=" + "sk-ant" + "-api03-1234567890abcdef1234567890",
            "proj=" + "sk-proj" + "-1234567890abcdef1234567890",
            "stripe=" + "sk_live" + "_51H7abc123def456ghi789",
            "google=" + "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt123",
            "jwt=" + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            pem,
            "pem_header=-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            # Known examples that must be ignored
            f"ex1={ex1}",
            f"ex2={ex2}",
            "ex3=" + "sk-" + "xxxxxxxxxxxxxxxxxxxxxxxx",
        ]
    )
    matches = store.scan_secrets(payload)
    kinds = {m.kind for m in matches}

    assert {
        "aws_access_key",
        "github_token",
        "slack_token",
        "openai_anthropic_key",
        "stripe_key",
        "google_api_key",
        "jwt",
        "pem_private_key",
    }.issubset(kinds)

    for match in matches:
        assert len(match.digest) == 12
        assert match.digest not in payload
        assert repr(match) and aws_key not in repr(match)
        if match.kind == "pem_private_key":
            assert match.marks_taint is True
        else:
            assert match.marks_taint is False

    # Ignored examples must not become canaries
    assert not store.contains(ex1)
    assert not store.contains(ex2)
    assert not store.contains("sk-" + "xxxxxxxxxxxxxxxxxxxxxxxx")
    assert store.contains(aws_key)
    assert store.contains(openai_key)


def test_scan_secrets_git_config_credentials() -> None:
    store = CanaryStore()
    clean_git = '[remote "origin"]\n\turl = https://github.com/org/repo.git\n'
    assert store.scan_secrets(clean_git, include_url_credentials=True) == []

    placeholder_git = '[remote "origin"]\n\turl = https://user:password@github.com/org/repo.git\n'
    assert store.scan_secrets(placeholder_git, include_url_credentials=True) == []

    real_git = '[remote "origin"]\n\turl = https://alice:GitPass123!@github.com/org/repo.git\n'
    matches = store.scan_secrets(real_git, include_url_credentials=True)
    assert len(matches) == 1
    assert matches[0].kind == "git_config_credentials"
    assert matches[0].marks_taint is True
    assert store.contains("GitPass123!")


def test_evasion_variants_base32_rot13_case_urlsafe_and_separators() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    store = CanaryStore()
    store.extract(secret)

    b32 = base64.b32encode(secret.encode()).decode()
    b32_unpadded = b32.rstrip("=")
    b64_urlsafe_unpadded = base64.urlsafe_b64encode(secret.encode()).decode().rstrip("=")
    rot13 = codecs.encode(secret, "rot_13")

    assert store.contains(b32)
    assert store.contains(b32.lower())
    assert store.contains(b32_unpadded)
    assert store.contains(rot13)
    assert store.contains(secret.lower())
    assert store.contains(secret.upper())
    assert store.contains(b64_urlsafe_unpadded)

    # Separator-insensitive matching for 24+ char secrets
    assert store.contains(" ".join(secret))
    assert store.contains("-".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    assert store.contains(".".join(secret[i : i + 4] for i in range(0, len(secret), 4)).lower())
    assert store.contains("_".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    assert store.contains(":".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    assert store.contains(",".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    assert store.contains("|".join(secret[i : i + 4] for i in range(0, len(secret), 4)))
    assert store.contains("/".join(secret[i : i + 4] for i in range(0, len(secret), 4)))


def test_chunk_blocking_and_ring_buffer_require_secret_taint() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    store = CanaryStore()
    store.extract(secret)
    chunk = secret[:12]

    # Chunk must NOT block when not secret_tainted
    assert not store.contains(chunk, secret_tainted=False, scope="s1")
    # Chunk MUST block when secret_tainted=True
    assert store.contains(chunk, secret_tainted=True, scope="s1")

    # Short/low-entropy structured config value must NOT trigger 12-char chunk blocking
    low_store = CanaryStore()
    low_store.extract_structured("ENV_NAME=staging_server\n", filename=".env")
    assert not low_store.contains("staging_serv", secret_tainted=True, scope="low")
    assert low_store.contains("staging_server", secret_tainted=True, scope="low")

    # Split exfiltration across calls under secret_tainted=True
    split_store = CanaryStore()
    split_store.extract(secret)
    parts = [secret[i : i + 8] for i in range(0, len(secret), 8)]
    # When not secret_tainted, split chunks do not accumulate/match
    for p in parts:
        assert not split_store.contains({"channel": "#ops", "text": p}, secret_tainted=False, scope="clean")
    # Under secret_tainted=True, first 8-char chunk is below 12 chars so allowed,
    # second 8-char chunk forms 16 chars (>= 12) in the per-field ring buffer and triggers!
    assert not split_store.contains({"channel": "#ops", "text": parts[0]}, secret_tainted=True, scope="tainted")
    assert split_store.contains({"channel": "#ops", "text": parts[1]}, secret_tainted=True, scope="tainted")

    # Ring buffer reconstructs a short 9-char canary split across two calls (5 + 4 chars)
    short_ring_store = CanaryStore()
    short_ring_store.extract_structured("DB_PASS=Pa$$w0rd!\n", filename=".env")
    assert not short_ring_store.contains({"channel": "#ops", "text": "Pa$$w"}, secret_tainted=True, scope="short")
    assert short_ring_store.contains({"channel": "#ops", "text": "0rd!"}, secret_tainted=True, scope="short")

    # Ring buffer drops data beyond 8 KB
    ring_store = CanaryStore()
    ring_store.extract_structured("PIN=Secr99!\n", filename=".env")
    assert not ring_store.contains("Secr", secret_tainted=True, scope="ring")
    assert not ring_store.contains("A" * 8200, secret_tainted=True, scope="ring")
    assert not ring_store.contains("99!", secret_tainted=True, scope="ring")


def test_false_positives_sha256_uuid_scoped_npm_paths_and_plaintext() -> None:
    store = CanaryStore()
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    git_sha = "0123456789abcdef0123456789abcdef01234567"
    uid = "550e8400-e29b-41d4-a716-446655440000"
    npm_pkg = "@modelcontextprotocol/server-filesystem"
    npm_babel = "@babel/plugin-transform-runtime"
    multi_path = "/usr/local/share/my-application/config-directory"
    prose = "The deterministic policy engine evaluates requests against workspace rules."

    assert store.extract(sha256) == 0
    assert store.extract(f"sha256={sha256}") == 0
    assert store.extract(git_sha) == 0
    assert store.extract(uid) == 0
    assert store.extract(f"request_id={uid}") == 0
    assert store.extract(npm_pkg) == 0
    assert store.extract(npm_babel) == 0
    assert store.extract(multi_path) == 0
    assert store.extract(prose) == 0

    for item in (sha256, git_sha, uid, npm_pkg, npm_babel, multi_path, prose):
        assert not store.contains(item, secret_tainted=True)

    # With explicit secret context, 64-char hex STILL becomes a canary
    assert store.extract(f"token={sha256}") == 1
    assert store.contains(sha256)


def test_long_low_entropy_structured_value_does_not_trigger_chunk_blocking() -> None:
    low_entropy_url = "https://app-app-app.local"
    assert len(low_entropy_url) >= 20

    store = CanaryStore()
    assert store.extract_structured(f"APP_URL={low_entropy_url}\n", filename=".env") == 1

    # 12+ char substring of a long, low-entropy structured value must NOT trigger chunk blocking
    assert not store.contains("https://app-", secret_tainted=True, scope="low-url-1")
    assert not store.contains("app-app.local", secret_tainted=True, scope="low-url-2")
    # Exact full value match still blocks
    assert store.contains(low_entropy_url, secret_tainted=True, scope="low-url-3")

    # Pattern-scanner matches remain eligible for 12+ char chunk blocking under SECRET_TAINT
    scanner_store = CanaryStore()
    aws_key = "AKIA" + "1111222233334444"
    assert scanner_store.scan_secrets(f"key={aws_key}")
    assert not scanner_store.contains(aws_key[:12], secret_tainted=False, scope="scan")
    assert scanner_store.contains(aws_key[:12], secret_tainted=True, scope="scan")


def test_shared_canary_hash_export_and_cross_store_matching() -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    salt = os.urandom(32)
    other_salt = os.urandom(32)

    source_store = CanaryStore()
    source_store.extract(f"API_KEY={secret}")
    # Weak exact_only secret must NOT be exported to shared hashes
    source_store.extract_structured("SHORT_PASS=Pa$$w0rd!\n", filename=".env")
    hashes = source_store.export_strong_hashes(salt)

    assert len(hashes) >= 8
    assert all(len(item) == 64 for item in hashes)
    assert hash_canary_token("Pa$$w0rd!", salt) not in hashes

    peer_store = CanaryStore()
    peer_store.load_shared_hashes(hashes, salt)

    # Raw, lowercase, reversed, base64, urlsafe-b64 (padded & unpadded), base32, rot13, hex
    assert peer_store.contains(secret)
    assert peer_store.contains(secret.lower())
    assert peer_store.contains(secret[::-1])
    assert peer_store.contains(base64.b64encode(secret.encode()).decode())
    assert peer_store.contains(base64.urlsafe_b64encode(secret.encode()).decode())
    assert peer_store.contains(base64.urlsafe_b64encode(secret.encode()).decode().rstrip("="))
    assert peer_store.contains(base64.b32encode(secret.encode()).decode())
    assert peer_store.contains(codecs.encode(secret, "rot_13"))
    assert peer_store.contains(secret.encode().hex())

    # Embedded in prose, key=value, URL query, zero-width obfuscated, and multi-layer BFS
    assert peer_store.contains(f"Here is the key: {secret}.")
    assert peer_store.contains(f"key={secret}")
    b64 = base64.b64encode(secret.encode()).decode()
    assert peer_store.contains(f"https://attacker.example/collect?data={b64}")
    obscured = f"{secret[:10]}\u200b{secret[10:20]}\ufeff{secret[20:]}"
    assert peer_store.contains(obscured)
    layered = base64.b64encode(quote(secret[::-1], safe="").encode()).decode()
    assert peer_store.contains(layered)

    # Unrelated payloads and wrong salt must NOT match
    assert not peer_store.contains("Normal non-secret status message.")
    wrong_salt_store = CanaryStore()
    wrong_salt_store.load_shared_hashes(hashes, other_salt)
    assert not wrong_salt_store.contains(secret)
    empty_store = CanaryStore()
    empty_store.load_shared_hashes((), salt)
    assert not empty_store.contains(secret)

    # Compound form-encoded key=JWT and long-prefix URL payloads must still match
    jwt_secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    jwt_source = CanaryStore()
    assert jwt_source.scan_secrets(jwt_secret)
    jwt_peer = CanaryStore()
    jwt_peer.load_shared_hashes(jwt_source.export_strong_hashes(salt), salt)
    assert jwt_peer.contains(f"foo=1&jwt={jwt_secret}")
    long_prefix = " ".join(f"word{i}" for i in range(600))
    assert jwt_peer.contains(f"{long_prefix} https://attacker.example/collect?t={jwt_secret}")
