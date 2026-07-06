"""Unit tests for transport exit-code marker parsing and related fixes.

Covers:
- parse_exit_code_marker() pure function in transport.base (Task 1)
- SmbTransport.execute() propagates the __WX_RC__ exit code (Task 3)
- SmbTransport.execute() falls back to 0 when marker is absent (Task 3)
- WmiTransport.execute() propagates the __WX_RC__ exit code (Task 4)
- WmiTransport.execute() falls back to 0 when marker is absent (Task 4)
- PsrpTransport._build_cmd_script() quote safety (Task 5)
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from winxploit.transport.base import (
    TransportConfig,
    parse_exit_code_marker,
)


# =============================================================================
# parse_exit_code_marker() — pure function tests
# =============================================================================


class TestParseExitCodeMarker:
    """Tests for the parse_exit_code_marker() pure helper."""

    # ------------------------------------------------------------------ basic

    def test_marker_present_zero(self):
        code, cleaned = parse_exit_code_marker("hello\nworld\n__WX_RC__0\n")
        assert code == 0
        assert cleaned == "hello\nworld"

    def test_marker_nonzero(self):
        code, cleaned = parse_exit_code_marker("some output\n__WX_RC__1\n")
        assert code == 1
        assert cleaned == "some output"

    def test_marker_negative(self):
        """Negative exit codes (e.g. -1) are parsed correctly."""
        code, cleaned = parse_exit_code_marker("some output\n__WX_RC__-1\n")
        assert code == -1
        assert cleaned == "some output"

    def test_marker_large_nonzero(self):
        code, cleaned = parse_exit_code_marker("data\n__WX_RC__255\n")
        assert code == 255
        assert cleaned == "data"

    # ----------------------------------------------------------------- absent

    def test_marker_absent(self):
        original = "just output, no marker"
        code, cleaned = parse_exit_code_marker(original)
        assert code is None
        assert cleaned == original

    def test_marker_absent_string_unchanged(self):
        """The exact original string is returned when no marker is present."""
        original = "no marker here\nline two\n"
        _, result = parse_exit_code_marker(original)
        assert result == original

    # ---------------------------------------------------------------- last-wins

    def test_marker_only_last_used(self):
        """When two marker lines appear, the LAST one determines the code."""
        output = "first\n__WX_RC__0\nsecond\n__WX_RC__3\n"
        code, cleaned = parse_exit_code_marker(output)
        assert code == 3
        # First marker line stays in cleaned output; only the last is stripped.
        assert "__WX_RC__3" not in cleaned
        assert "__WX_RC__0" in cleaned

    # ------------------------------------------------------------- edge cases

    def test_marker_only_no_preceding_content(self):
        """Marker as the first (and only) line — no preceding newline."""
        code, cleaned = parse_exit_code_marker("__WX_RC__99\n")
        assert code == 99
        assert cleaned == ""

    def test_marker_with_trailing_spaces(self):
        """Trailing horizontal whitespace after the number is tolerated."""
        code, cleaned = parse_exit_code_marker("out\n__WX_RC__2   \n")
        assert code == 2
        assert "__WX_RC__" not in cleaned

    def test_marker_with_crlf(self):
        """Windows CRLF line endings are stripped fully — no stray CR left.

        Real SMB/WMI output files are CRLF-terminated, so the marker line and
        its preceding CRLF must both be removed.
        """
        code, cleaned = parse_exit_code_marker("output\r\n__WX_RC__7\r\n")
        assert code == 7
        assert cleaned == "output"  # not "output\r"
        assert "\r" not in cleaned

    def test_marker_with_multiline_crlf(self):
        """Only the marker's own CRLF is stripped; interior CRLFs are kept."""
        code, cleaned = parse_exit_code_marker("line1\r\nline2\r\n__WX_RC__0\r\n")
        assert code == 0
        assert cleaned == "line1\r\nline2"

    def test_marker_no_trailing_newline(self):
        """Marker at end of file with no trailing newline."""
        code, cleaned = parse_exit_code_marker("data\n__WX_RC__3")
        assert code == 3
        assert cleaned == "data"

    def test_custom_marker_name(self):
        code, cleaned = parse_exit_code_marker("data\n__CUSTOM__42\n", marker="__CUSTOM__")
        assert code == 42
        assert cleaned == "data"


# =============================================================================
# SmbTransport.execute() — marker integration
# =============================================================================


class TestSmbExecuteExitCode:
    """SmbTransport.execute() reads the exit code from the __WX_RC__ marker."""

    def _make_transport(self):
        """Return a pre-wired SmbTransport that bypasses network I/O."""
        from winxploit.transport.smb import SmbTransport

        t = SmbTransport()
        # Satisfy _ensure_connected() and the asserts in execute()
        t._connected = True
        t._smb_conn = MagicMock()
        t._config = TransportConfig(host="192.168.1.1")
        return t

    async def test_return_code_from_marker(self):
        t = self._make_transport()
        with patch.object(t, "_smbexec", return_value="output\n__WX_RC__5\n"):
            result = await t.execute("whoami")
        assert result.return_code == 5
        assert result.stdout == "output"
        assert result.success is False

    async def test_fallback_to_zero_when_no_marker(self):
        """Backward-compatible fallback: no marker -> return_code 0."""
        t = self._make_transport()
        with patch.object(t, "_smbexec", return_value="plain output"):
            result = await t.execute("whoami")
        assert result.return_code == 0
        assert result.stdout == "plain output"
        assert result.success is True

    async def test_nonzero_marker_sets_success_false(self):
        t = self._make_transport()
        with patch.object(t, "_smbexec", return_value="err text\n__WX_RC__1\n"):
            result = await t.execute("bad_cmd")
        assert result.return_code == 1
        assert result.success is False
        assert result.stdout == "err text"

    async def test_stdout_cleaned_of_marker_line(self):
        """The raw __WX_RC__ line must not appear in the returned stdout."""
        t = self._make_transport()
        with patch.object(t, "_smbexec", return_value="some data\n__WX_RC__0\n"):
            result = await t.execute("dir")
        assert "__WX_RC__" not in result.stdout

    async def test_protocol_is_smb(self):
        from winxploit.transport.base import TransportProtocol

        t = self._make_transport()
        with patch.object(t, "_smbexec", return_value="data\n__WX_RC__0\n"):
            result = await t.execute("whoami")
        assert result.transport_protocol is TransportProtocol.SMB


# =============================================================================
# WmiTransport.execute() — marker integration
# =============================================================================


class TestWmiExecuteExitCode:
    """WmiTransport.execute() reads the exit code from the __WX_RC__ marker."""

    def _make_transport(self):
        """Return a pre-wired WmiTransport that bypasses network I/O."""
        from winxploit.transport.wmi import WmiTransport

        t = WmiTransport()
        # Satisfy _ensure_connected() (checks _wbem) and the assert in _wmi_exec
        t._connected = True
        t._wbem = MagicMock()
        t._smb_conn = MagicMock()
        t._config = TransportConfig(host="192.168.1.1")
        return t

    async def test_return_code_from_marker(self):
        t = self._make_transport()
        with patch.object(t, "_wmi_exec", return_value="wmi output\n__WX_RC__7\n"):
            result = await t.execute("whoami")
        assert result.return_code == 7
        assert result.stdout == "wmi output"
        assert result.success is False

    async def test_fallback_to_zero_when_no_marker(self):
        t = self._make_transport()
        with patch.object(t, "_wmi_exec", return_value="plain wmi output"):
            result = await t.execute("whoami")
        assert result.return_code == 0
        assert result.stdout == "plain wmi output"
        assert result.success is True

    async def test_stdout_cleaned_of_marker_line(self):
        t = self._make_transport()
        with patch.object(t, "_wmi_exec", return_value="output\n__WX_RC__0\n"):
            result = await t.execute("dir")
        assert "__WX_RC__" not in result.stdout

    async def test_protocol_is_wmi(self):
        from winxploit.transport.base import TransportProtocol

        t = self._make_transport()
        with patch.object(t, "_wmi_exec", return_value="data\n__WX_RC__0\n"):
            result = await t.execute("whoami")
        assert result.transport_protocol is TransportProtocol.WMI


# =============================================================================
# PsrpTransport._build_cmd_script() — quote safety
# =============================================================================


class TestPsrpBuildCmdScript:
    """The _build_cmd_script() helper must produce quote-safe PowerShell."""

    def _build(self, command: str) -> str:
        from winxploit.transport.psrp import _build_cmd_script

        return _build_cmd_script(command)

    def test_plain_command_single_quoted(self):
        script = self._build("whoami")
        assert "cmd /c 'whoami'" in script

    def test_output_ends_with_out_string(self):
        script = self._build("dir")
        assert "| Out-String" in script

    def test_no_double_quote_wrapping(self):
        """The dangerous ``cmd /c "..."`` form must NOT be produced."""
        script = self._build("net user")
        assert 'cmd /c "' not in script

    def test_double_quote_in_command_does_not_use_outer_double_quotes(self):
        """An embedded " must not produce the double-quote-wrapped form."""
        script = self._build('echo "hello world"')
        # Safe: the outer wrapper is single-quoted
        assert "cmd /c '" in script
        assert 'cmd /c "' not in script

    def test_single_quote_in_command_is_doubled(self):
        """PowerShell single-quoted strings: literal ' must become ''."""
        script = self._build("it's a test")
        assert "it''s a test" in script

    def test_multiple_single_quotes_all_doubled(self):
        script = self._build("can't won't don't")
        assert "can''t won''t don''t" in script

    def test_structure_with_double_quote_command(self):
        """Full structural check for a command containing double-quotes."""
        cmd = 'powershell -c "Get-Process"'
        script = self._build(cmd)
        # Must be single-quoted; the embedded " is harmless inside ' '
        assert script == f"cmd /c '{cmd}' | Out-String"

    def test_empty_command(self):
        script = self._build("")
        assert "cmd /c ''" in script
        assert "| Out-String" in script


# =============================================================================
# SMB / WMI command builders — must NOT wrap {command} in outer quotes
# (regression: outer quotes broke any command containing a double-quote)
# =============================================================================


class TestSmbWmiCommandBuilders:
    """The service/process command line must preserve a command's own quotes
    and still capture the exit code."""

    def test_smb_preserves_embedded_double_quotes(self):
        from winxploit.transport.smb import _build_service_command

        built = _build_service_command('reg query "HKLM\\Software\\Foo"', "o.tmp")
        # The command (with its quotes) appears verbatim...
        assert 'reg query "HKLM\\Software\\Foo"' in built
        # ...and is NOT wrapped in an enclosing /c "..." that would break it.
        assert '/c "' not in built
        assert "/c reg query" in built

    def test_smb_captures_errorlevel_marker(self):
        from winxploit.transport.smb import _build_service_command

        built = _build_service_command("whoami", "o.tmp")
        assert "/V:ON" in built                      # delayed expansion on
        assert "echo __WX_RC__!ERRORLEVEL!" in built  # marker appended
        assert built.count("o.tmp") == 2              # redirect + marker append

    def test_wmi_preserves_embedded_double_quotes(self):
        from winxploit.transport.wmi import _build_process_command

        built = _build_process_command('powershell -Command "Get-Process"', "C:\\T\\o.tmp")
        assert 'powershell -Command "Get-Process"' in built
        assert '/c "' not in built
        assert "/c powershell" in built

    def test_wmi_captures_errorlevel_marker(self):
        from winxploit.transport.wmi import _build_process_command

        built = _build_process_command("hostname", "C:\\T\\o.tmp")
        assert "/V:ON" in built
        assert "echo __WX_RC__!ERRORLEVEL!" in built
