"""Unit tests for ~/go/bin tool_runner binary resolution."""

from pathlib import Path

from app.scanners import tool_runner


def test_resolve_tool_binary_finds_go_bin_when_not_on_path(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("PENTURION_DISABLE_EXTERNAL_TOOLS", raising=False)
    monkeypatch.setattr(tool_runner.shutil, "which", lambda _name: None)

    fake_go_bin = tmp_path / "go" / "bin"
    fake_go_bin.mkdir(parents=True)
    fake_subfinder = fake_go_bin / "subfinder"
    fake_subfinder.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_subfinder.chmod(0o755)

    monkeypatch.setattr(tool_runner, "_candidate_bin_dirs", lambda: (fake_go_bin,))
    assert tool_runner.resolve_tool_binary("subfinder") == str(fake_subfinder)
    assert tool_runner.resolve_tool_binary("nonexistent-tool") is None


def test_resolve_tool_binary_respects_disable_env(monkeypatch):
    monkeypatch.setenv("PENTURION_DISABLE_EXTERNAL_TOOLS", "1")
    monkeypatch.setattr(tool_runner.shutil, "which", lambda _name: "/usr/bin/subfinder")
    assert tool_runner.resolve_tool_binary("subfinder") is None
