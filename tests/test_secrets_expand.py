from pathlib import Path

from hcms.secrets import _expand_files


def test_expand_opnsense_api_key_and_secret_files(tmp_path: Path):
    key = tmp_path / "opnsense.key"
    secret = tmp_path / "opnsense.secret"
    key.write_text("key-value\n", encoding="utf-8")
    secret.write_text("secret-value\n", encoding="utf-8")
    expanded = _expand_files(
        {
            "api_key_file": str(key),
            "api_secret_file": str(secret),
        }
    )
    assert expanded["api_key"] == "key-value"
    assert expanded["api_secret"] == "secret-value"
    assert expanded["api_key_file"] == str(key)
