"""Check the typing contract as seen by a consumer of the built SDK wheel."""

import os
from pathlib import Path
import subprocess
import sys
import venv


def test_installed_wheel_provides_typing(tmp_path):
    package = Path(__file__).resolve().parents[1]
    dist = tmp_path / "dist"
    subprocess.run(
        [sys.executable, "-I", "-m", "hatchling", "build", "-t", "wheel", "-d", str(dist)],
        cwd=package,
        check=True,
    )
    wheel, = dist.glob("*.whl")

    consumer = tmp_path / "consumer"
    builder = venv.EnvBuilder(with_pip=True, symlinks=os.name != "nt")
    builder.create(consumer)
    python = builder.ensure_directories(consumer).env_exe
    env = dict(os.environ, PIP_CONFIG_FILE=os.devnull)
    env.pop("MYPYPATH", None)
    subprocess.run(
        [python, "-I", "-m", "pip", "--isolated", "install", "--no-index", "--no-deps", "--force-reinstall", str(wheel)],
        cwd=consumer,
        env=env,
        check=True,
    )
    subprocess.run(
        [python, "-I", "-c", (
            "from importlib.util import find_spec; from pathlib import Path; import sys; "
            "installed = Path(find_spec('cred').origin).resolve(); "
            "assert installed.is_relative_to(Path(sys.prefix).resolve()), installed; "
            "assert installed.with_name('py.typed').is_file(), installed"
        )],
        cwd=consumer,
        env=env,
        check=True,
    )

    command = [
        sys.executable, "-I", "-m", "mypy", "--python-executable", python,
        "--strict", "--config-file", "", "--show-error-codes",
    ]
    source = (
        "from cred import Cred\n"
        "def delegate(client: Cred) -> None:\n"
        "    client.delegate(service={}, user_id='example-user')\n"
    )
    valid = consumer / "valid.py"
    valid.write_text(source.format("'google'"), encoding="utf-8")
    good = subprocess.run([*command, str(valid)], cwd=consumer, env=env, capture_output=True, text=True)
    assert good.returncode == 0, good.stdout + good.stderr

    invalid = consumer / "invalid.py"
    invalid.write_text(source.format("123"), encoding="utf-8")
    bad = subprocess.run([*command, str(invalid)], cwd=consumer, env=env, capture_output=True, text=True)
    errors = [line for line in bad.stdout.splitlines() if ": error: " in line]
    assert bad.returncode == 1 and len(errors) == 1, bad.stdout + bad.stderr
    assert errors[0].endswith("[arg-type]") and 'Argument "service"' in errors[0], errors[0]
