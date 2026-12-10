import os
import stat

import pytest

from aal.secrets import load_api_key

KEY = "sk-ant-test-0000000000000000"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


def write(path, text=KEY, mode=0o600):
    path.write_text(text)
    path.chmod(mode)
    return path


def test_loads_from_a_private_file_and_never_returns_the_key(tmp_path):
    assert load_api_key(write(tmp_path / "k")) == "file"
    assert os.environ["ANTHROPIC_API_KEY"] == KEY


def test_environment_wins_over_the_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-env")
    assert load_api_key(write(tmp_path / "k")) == "env"
    assert os.environ["ANTHROPIC_API_KEY"] == "from-env"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
def test_refuses_a_key_file_others_can_read(tmp_path, mode):
    assert load_api_key(write(tmp_path / "k", mode=mode)) == "refused"
    assert "ANTHROPIC_API_KEY" not in os.environ
    assert stat.S_IMODE((tmp_path / "k").stat().st_mode) == mode  # left alone, not "fixed"


def test_refuses_a_file_that_is_not_a_key(tmp_path):
    assert load_api_key(write(tmp_path / "k", text="hello")) == "refused"


def test_missing_file_is_not_an_error(tmp_path):
    assert load_api_key(tmp_path / "nope") == "none"
