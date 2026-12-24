"""core.settings (P0-04; Operations section 2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from threadline.core.settings import (
    Environment,
    SecretFileError,
    Settings,
    SettingsError,
    load_settings,
    read_secret_file,
    require_secret_files,
)

DSN = "postgresql://threadline_api:s3cr3t-value@postgres:5432/threadline_meta"


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    import os

    for name in list(os.environ):
        if name.startswith("TL_"):
            monkeypatch.delenv(name)
    return monkeypatch


@pytest.fixture
def dsn_file(tmp_path: Path) -> Path:
    path = tmp_path / "meta_dsn_api"
    path.write_text(DSN + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------- defaults and parsing


def test_defaults_match_the_operations_table(clean_env: pytest.MonkeyPatch, dsn_file: Path) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    s = load_settings()
    assert s.env is Environment.LOCAL
    assert s.redis_url == "redis://redis:6379/0"
    assert s.data_dir == Path("/data")
    assert s.kek_file == Path("/run/secrets/threadline_kek")
    assert s.jwt_signing_key_file == Path("/run/secrets/threadline_jwt")
    assert s.cors_origins == ()
    assert s.llm_provider == "hosted"
    assert s.llm_api_key_file is None
    assert s.ollama_url == "http://ollama:11434"
    assert s.run_heartbeat_timeout_s == 300
    assert s.batch_retry_delays_s == (2.0, 8.0, 32.0)
    assert s.upload_max_mb == 500
    assert s.profile_sample_rows == 100_000
    assert s.default_phone_region == "KE"
    assert s.log_level == "INFO"
    assert s.metrics_port == 9100


def test_comma_separated_values_parse(clean_env: pytest.MonkeyPatch, dsn_file: Path) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    clean_env.setenv("TL_BATCH_RETRY_DELAYS_S", "1, 4,16")
    clean_env.setenv("TL_CORS_ORIGINS", "https://a.example,https://b.example")
    s = load_settings()
    assert s.batch_retry_delays_s == (1.0, 4.0, 16.0)
    assert s.cors_origins == ("https://a.example", "https://b.example")


def test_settings_are_frozen(clean_env: pytest.MonkeyPatch, dsn_file: Path) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    s = load_settings()
    with pytest.raises(ValueError, match="frozen"):
        s.log_level = "DEBUG"  # type: ignore[misc]  # assigning to prove it is rejected


# ---------------------------------------------------------------- fail at start-up


def test_missing_required_setting_names_the_variable(clean_env: pytest.MonkeyPatch) -> None:
    with pytest.raises(SettingsError, match="TL_META_DSN_FILE: required"):
        load_settings()


def test_invalid_value_names_the_variable_but_not_the_value(
    clean_env: pytest.MonkeyPatch, dsn_file: Path
) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    clean_env.setenv("TL_LLM_PROVIDER", "gpt-secret-value")
    with pytest.raises(SettingsError, match="TL_LLM_PROVIDER") as info:
        load_settings()
    assert "gpt-secret-value" not in str(info.value)


def test_missing_dsn_secret_file_fails_at_load(
    clean_env: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(tmp_path / "absent"))
    with pytest.raises(SettingsError, match=r"TL_META_DSN_FILE: secret file .* cannot be read"):
        load_settings()


@pytest.mark.parametrize("bad", ["", "  \n"])
def test_empty_secret_file_is_rejected(tmp_path: Path, bad: str) -> None:
    path = tmp_path / "s"
    path.write_text(bad, encoding="utf-8")
    with pytest.raises(SecretFileError, match="is empty"):
        read_secret_file(path)


def test_secret_errors_never_contain_the_secret(
    clean_env: pytest.MonkeyPatch, dsn_file: Path
) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    s = load_settings()
    assert s.meta_dsn() == DSN
    assert "s3cr3t-value" not in repr(s)


# ---------------------------------------------------------------- per-process secrets


def test_api_secrets_must_exist_at_start_up(
    clean_env: pytest.MonkeyPatch, dsn_file: Path, tmp_path: Path
) -> None:
    jwt = tmp_path / "jwt"
    jwt.write_text("k" * 48, encoding="utf-8")
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    clean_env.setenv("TL_JWT_SIGNING_KEY_FILE", str(jwt))
    clean_env.setenv("TL_KEK_FILE", str(tmp_path / "missing_kek"))
    s = load_settings()
    with pytest.raises(SettingsError, match=r"TL_KEK_FILE: secret file .* cannot be read"):
        require_secret_files(s, "kek_file", "jwt_signing_key_file")


def test_present_secrets_pass_without_being_read_into_settings(
    clean_env: pytest.MonkeyPatch, dsn_file: Path, tmp_path: Path
) -> None:
    kek = tmp_path / "kek"
    kek.write_text("master-key-value", encoding="utf-8")
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    clean_env.setenv("TL_KEK_FILE", str(kek))
    s = load_settings()
    require_secret_files(s, "kek_file")
    assert not any("master-key-value" in str(v) for v in s.model_dump().values())


def test_hosted_llm_needs_its_key_file(clean_env: pytest.MonkeyPatch, dsn_file: Path) -> None:
    clean_env.setenv("TL_META_DSN_FILE", str(dsn_file))
    s = load_settings()
    with pytest.raises(SettingsError, match="TL_LLM_API_KEY_FILE: required"):
        require_secret_files(s, "llm_api_key_file")


def test_settings_construct_directly_for_tests(dsn_file: Path) -> None:
    assert Settings(meta_dsn_file=dsn_file).meta_dsn() == DSN
