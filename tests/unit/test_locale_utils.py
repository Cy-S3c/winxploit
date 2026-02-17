"""
tests.unit.test_locale_utils - Tests for locale-aware parsing utilities
=======================================================================
"""

from __future__ import annotations

import pytest

from winxploit.utils.locale import (
    PrivilegeInfo,
    RegistryValue,
    ServiceInfo,
    SystemInfoData,
    find_process_by_name,
    get_reg_dword,
    get_reg_value,
    is_system_user,
    parse_reg_query,
    parse_sc_query,
    parse_systeminfo,
    parse_tasklist,
    parse_whoami_priv,
    sanitize_command_arg,
)


# ---------------------------------------------------------------------------
# is_system_user
# ---------------------------------------------------------------------------


class TestIsSystemUser:
    def test_english_system(self) -> None:
        assert is_system_user("nt authority\\system") is True

    def test_english_system_uppercase(self) -> None:
        assert is_system_user("NT AUTHORITY\\SYSTEM") is True

    def test_german_system(self) -> None:
        assert is_system_user("NT-AUTORITÄT\\SYSTEM") is True

    def test_french_system(self) -> None:
        assert is_system_user("AUTORITÉ NT\\SYSTÈME") is True

    def test_spanish_system(self) -> None:
        assert is_system_user("NT AUTHORITY\\SISTEMA") is True

    def test_not_system(self) -> None:
        assert is_system_user("DOMAIN\\user") is False

    def test_empty_string(self) -> None:
        assert is_system_user("") is False

    def test_with_newline(self) -> None:
        assert is_system_user("nt authority\\system\n") is True


# ---------------------------------------------------------------------------
# parse_whoami_priv
# ---------------------------------------------------------------------------


class TestParseWhoamiPriv:
    _ENGLISH_OUTPUT = """
PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeDebugPrivilege              Debug programs                       Enabled
SeImpersonatePrivilege        Impersonate a client after auth      Disabled
SeBackupPrivilege             Back up files and directories        Enabled
"""

    def test_english_privileges(self) -> None:
        privs = parse_whoami_priv(self._ENGLISH_OUTPUT)
        assert len(privs) == 3
        assert privs[0].name == "SeDebugPrivilege"
        assert privs[0].enabled is True
        assert privs[1].name == "SeImpersonatePrivilege"
        assert privs[1].enabled is False
        assert privs[2].name == "SeBackupPrivilege"
        assert privs[2].enabled is True

    def test_german_privileges(self) -> None:
        output = """
SeDebugPrivilege              Programme debuggen                   Aktiviert
SeImpersonatePrivilege        Client imitieren                     Deaktiviert
"""
        privs = parse_whoami_priv(output)
        assert len(privs) == 2
        assert privs[0].enabled is True
        assert privs[1].enabled is False

    def test_empty_output(self) -> None:
        assert parse_whoami_priv("") == []


# ---------------------------------------------------------------------------
# parse_systeminfo
# ---------------------------------------------------------------------------


class TestParseSysteminfo:
    _ENGLISH_SYSTEMINFO = """
Host Name:                 WIN-SERVER01
OS Name:                   Microsoft Windows 10 Pro
OS Version:                10.0.19045 N/A Build 19045
System Type:               x64-based PC
Domain:                    CORP.LOCAL
Hotfix(s):                 3 Hotfix(s) Installed.
                           [01]: KB5034441
                           [02]: KB5035845
                           [03]: KB5036893
"""

    def test_english_systeminfo(self) -> None:
        data = parse_systeminfo(self._ENGLISH_SYSTEMINFO)
        assert data.hostname == "WIN-SERVER01"
        assert "Windows 10" in data.os_name
        assert data.os_build == "10.0.19045"
        assert data.architecture == "x64-based PC"
        assert data.domain == "CORP.LOCAL"
        assert len(data.hotfixes) == 3
        assert "KB5034441" in data.hotfixes

    def test_empty_output(self) -> None:
        data = parse_systeminfo("")
        assert data.hostname == ""
        assert data.hotfixes == []


# ---------------------------------------------------------------------------
# parse_sc_query
# ---------------------------------------------------------------------------


class TestParseScQuery:
    _SC_OUTPUT = """
SERVICE_NAME: wuauserv
DISPLAY_NAME: Windows Update
        TYPE               : 20  WIN32_SHARE_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_PRESHUTDOWN)

SERVICE_NAME: Spooler
DISPLAY_NAME: Print Spooler
        TYPE               : 110  WIN32_OWN_PROCESS  (interactive)
        STATE              : 1  STOPPED
"""

    def test_parse_services(self) -> None:
        services = parse_sc_query(self._SC_OUTPUT)
        assert len(services) == 2
        assert services[0].name == "wuauserv"
        assert services[0].state == "running"
        assert services[1].name == "Spooler"
        assert services[1].state == "stopped"


# ---------------------------------------------------------------------------
# parse_reg_query
# ---------------------------------------------------------------------------


class TestParseRegQuery:
    _REG_OUTPUT = """
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion

    ProgramFilesDir    REG_SZ    C:\\Program Files
    CommonFilesDir     REG_SZ    C:\\Program Files\\Common Files
    DevicePath         REG_EXPAND_SZ    %SystemRoot%\\inf
    SomeValue          REG_DWORD    0x1
"""

    def test_parse_registry_values(self) -> None:
        values = parse_reg_query(self._REG_OUTPUT)
        assert len(values) == 4
        assert values[0].name == "ProgramFilesDir"
        assert values[0].type == "REG_SZ"
        assert values[0].data == "C:\\Program Files"

    def test_get_reg_value(self) -> None:
        val = get_reg_value(self._REG_OUTPUT, "ProgramFilesDir")
        assert val == "C:\\Program Files"

    def test_get_reg_value_missing(self) -> None:
        assert get_reg_value(self._REG_OUTPUT, "NonExistent") is None

    def test_get_reg_dword(self) -> None:
        val = get_reg_dword(self._REG_OUTPUT, "SomeValue")
        assert val == 1

    def test_get_reg_dword_missing(self) -> None:
        assert get_reg_dword(self._REG_OUTPUT, "NonExistent") is None


# ---------------------------------------------------------------------------
# parse_tasklist
# ---------------------------------------------------------------------------


class TestParseTasklist:
    _TASKLIST_CSV = """
"System Idle Process","0","Services","0","8 K"
"System","4","Services","0","144 K"
"svchost.exe","1234","Services","0","32,456 K"
"explorer.exe","5678","Console","1","98,000 K"
"""

    def test_csv_parsing(self) -> None:
        procs = parse_tasklist(self._TASKLIST_CSV)
        assert len(procs) == 4
        assert procs[2]["name"] == "svchost.exe"
        assert procs[2]["pid"] == 1234
        assert procs[3]["name"] == "explorer.exe"
        assert procs[3]["pid"] == 5678

    def test_find_by_name(self) -> None:
        matches = find_process_by_name(self._TASKLIST_CSV, "svchost.exe")
        assert len(matches) == 1
        assert matches[0]["pid"] == 1234

    def test_find_by_name_case_insensitive(self) -> None:
        matches = find_process_by_name(self._TASKLIST_CSV, "EXPLORER.EXE")
        assert len(matches) == 1


# ---------------------------------------------------------------------------
# sanitize_command_arg
# ---------------------------------------------------------------------------


class TestSanitizeCommandArg:
    def test_clean_string(self) -> None:
        assert sanitize_command_arg("hello") == "hello"

    def test_rejects_pipe(self) -> None:
        with pytest.raises(ValueError, match="Potentially dangerous"):
            sanitize_command_arg("hello | whoami")

    def test_rejects_ampersand_chain(self) -> None:
        with pytest.raises(ValueError, match="Potentially dangerous"):
            sanitize_command_arg("hello && del *")

    def test_rejects_null_byte(self) -> None:
        with pytest.raises(ValueError, match="Null bytes"):
            sanitize_command_arg("hello\x00world")

    def test_rejects_semicolon(self) -> None:
        with pytest.raises(ValueError, match="Potentially dangerous"):
            sanitize_command_arg("hello; whoami")

    def test_escapes_quotes(self) -> None:
        assert sanitize_command_arg('hello "world"') == 'hello \\"world\\"'

    def test_allows_normal_paths(self) -> None:
        result = sanitize_command_arg("C:\\Windows\\System32\\cmd.exe")
        assert result == "C:\\Windows\\System32\\cmd.exe"
