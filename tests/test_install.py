"""scripts/install.sh: idempotent, touches only its own block, undone by --uninstall.

Runs offline in a throw-away HOME, with a fake ``uv`` that "installs" a stub command.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "install.sh"
BEGIN = "# >>> socassist (scripts/install.sh) >>>"

FAKE_UV = """#!/usr/bin/env bash
bin="$HOME/.local/bin"
case "$1 $2" in
  "tool install") mkdir -p "$bin"; cat > "$bin/socassist" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  version) echo "sre-soc-assistant test (home=$SOCA_HOME, cwd=$PWD)" ;;
  --show-completion) echo "# completion for $(ps -o comm= -p $PPID)" ;;
esac
EOF
  chmod +x "$bin/socassist"; echo "$@" >> "$HOME/uv.log" ;;
  "tool dir") echo "$bin" ;;
  "tool uninstall") rm -f "$bin/socassist"; echo "$@" >> "$HOME/uv.log" ;;
esac
"""


def _run(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    tools = home / "tools"
    tools.mkdir(exist_ok=True)
    uv = tools / "uv"
    uv.write_text(FAKE_UV)
    uv.chmod(uv.stat().st_mode | stat.S_IEXEC)
    env = {
        "HOME": str(home),
        "PATH": f"{tools}:/usr/bin:/bin",
        "SHELL": "/bin/bash",
    }
    return subprocess.run(
        ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, check=False
    )


@pytest.fixture
def home(tmp_path: Path) -> Path:
    (tmp_path / ".bashrc").write_text("export EDITOR=vim\n")
    return tmp_path


def test_install_twice_writes_one_block_and_keeps_the_rest(home: Path) -> None:
    for _ in range(2):
        result = _run(home)
        assert result.returncode == 0, result.stderr
    rc = (home / ".bashrc").read_text()
    assert rc.startswith("export EDITOR=vim\n")
    assert rc.count(BEGIN) == 1
    assert f"export SOCA_HOME='{ROOT}'" in rc
    assert f"{home}/.local/bin" in rc
    assert (home / ".local/share/man/man1/socassist.1").exists()
    # generated under the configured shell: Typer reads its parent process to pick the syntax
    assert (
        home / ".local/share/socassist/completion.bash"
    ).read_text() == "# completion for bash\n"
    # checked from another folder, with this deployment's SOCA_HOME
    assert f"home={ROOT}, cwd=/)" in result.stdout
    assert "--editable" in (home / "uv.log").read_text()


def test_uninstall_removes_only_what_it_added(home: Path) -> None:
    assert _run(home).returncode == 0
    result = _run(home, "--uninstall")
    assert result.returncode == 0, result.stderr
    assert (home / ".bashrc").read_text() == "export EDITOR=vim\n"
    assert not (home / ".local/bin/socassist").exists()
    assert not (home / ".local/share/man/man1/socassist.1").exists()
    assert not (home / ".local/share/socassist/completion.bash").exists()


def test_other_homes_shells_and_no_profile(
    home: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    deployment = tmp_path_factory.mktemp("prod")
    assert _run(home, "--home", str(deployment), "--shell", "fish").returncode == 0
    fish = (home / ".config/fish/conf.d/socassist.fish").read_text()
    assert f"set -gx SOCA_HOME '{deployment}'" in fish
    assert "No " in _run(home, "--home", str(deployment), "--shell", "fish").stdout  # no .env yet

    before = (home / ".bashrc").read_text()
    assert _run(home, "--no-profile").returncode == 0
    assert (home / ".bashrc").read_text() == before

    refused = _run(home, "--shell", "tcsh")
    assert refused.returncode == 1
    assert "unsupported shell" in refused.stderr


def test_without_uv_it_says_where_to_get_it(home: Path) -> None:
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "SHELL": "/bin/bash"}
    if any((Path(d) / "uv").exists() for d in env["PATH"].split(os.pathsep)):
        pytest.skip("uv is installed system-wide here")
    result = subprocess.run(
        ["bash", str(SCRIPT)], env=env, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1
    assert "docs.astral.sh/uv" in result.stderr
