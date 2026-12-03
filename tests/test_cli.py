"""The CLI turns arguments into one review command and exits with the code of each review outcome."""

import pytest

from cyberjury.cli import main
from cyberjury.record import Record, RecordError
from cyberjury.review.command import ReviewCommand
from cyberjury.review.recorder import INTERRUPTED, TERMINATED
from cyberjury.review.request import SurfaceInput, TargetInput
from cyberjury.workspace import new_attempt_id


def test_no_command_prints_help_on_stderr_and_exits_with_the_usage_code(capsys):
    """Running without a command prints usage to stderr, nothing to stdout, and exits 2."""
    assert main([]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "usage: cyberjury" in captured.err


def test_an_abbreviated_flag_is_rejected(tmp_path):
    """Argparse prefix matching is disabled, so --fr exits with usage code 2."""
    with pytest.raises(SystemExit) as exc:
        main(["review", "repository", str(tmp_path), "--fr"])
    assert exc.value.code == 2


def _commands(monkeypatch, *argvs: list[str]) -> list[ReviewCommand]:
    seen = []

    def record(command, **_streams):
        seen.append(command)
        return Record(id=new_attempt_id(), status="ok", started_at="2026-01-01T00:00:00Z", duration_seconds=0.0)

    monkeypatch.setattr("cyberjury.cli.run_review_command", record)
    for argv in argvs:
        main(argv)
    return seen


def test_review_arguments_become_one_review_command(monkeypatch, tmp_path):
    """Diff and repository arguments resolve their paths, and only the repository command carries --fresh."""
    commands = _commands(
        monkeypatch,
        ["review", "diff", "a..b", str(tmp_path)],
        ["review", "repository", str(tmp_path), "--fresh"],
    )

    assert commands == [
        ReviewCommand(
            target=TargetInput(kind="diff", repository=str(tmp_path.resolve()), git_range="a..b"),
            fresh=None,
            state_dir=None,
        ),
        ReviewCommand(
            target=TargetInput(kind="repository", repository=str(tmp_path.resolve())),
            fresh=True,
            state_dir=None,
        ),
    ]


def test_surface_arguments_become_one_surface_review_command(monkeypatch, tmp_path):
    """The scope file and every repeated input resolve to absolute paths in argument order."""
    monkeypatch.chdir(tmp_path)

    [command] = _commands(monkeypatch, ["review", "surface", "scope.yaml", "--input", "b.txt", "--input", "a.txt"])

    assert command == ReviewCommand(
        target=SurfaceInput(
            scope=str(tmp_path.resolve() / "scope.yaml"),
            inputs=(str(tmp_path.resolve() / "b.txt"), str(tmp_path.resolve() / "a.txt")),
        ),
        fresh=None,
        state_dir=None,
    )


def test_the_reviewed_path_defaults_to_the_current_directory(monkeypatch, tmp_path):
    """Without a path, diff and repository both review the resolved working directory."""
    monkeypatch.chdir(tmp_path)

    commands = _commands(monkeypatch, ["review", "diff", "a..b"], ["review", "repository"])

    assert [command.target.repository for command in commands] == [str(tmp_path.resolve())] * 2


@pytest.mark.parametrize(
    ("status", "code", "reason", "expected"),
    [
        ("ok", None, None, 0),
        ("incomplete", "model", None, 1),
        ("failed", "internal", None, 3),
        ("failed", "busy", None, 1),
        ("failed", "model", None, 1),
        ("failed", "config", None, 2),
        ("failed", "input", None, 2),
        ("interrupted", None, INTERRUPTED, 130),
        ("interrupted", None, TERMINATED, 143),
    ],
)
def test_each_review_outcome_exits_with_its_code(monkeypatch, tmp_path, status, code, reason, expected):
    """Ok 0, incomplete, busy, or model failure 1, config or input failure 2, internal 3, interrupt 130, SIGTERM 143."""
    attempt = Record(
        id=new_attempt_id(),
        status=status,
        started_at="2026-01-01T00:00:00Z",
        duration_seconds=0.0,
        attributes={"reason": reason} if reason is not None else {},
        error=RecordError(code=code, message="reason") if code is not None else None,
    )
    monkeypatch.setattr("cyberjury.cli.run_review_command", lambda _command, **_streams: attempt)

    assert main(["review", "repository", str(tmp_path)]) == expected
