"""
winxploit.modules.recon.scheduled_tasks - Scheduled Task Enumeration
====================================================================

Enumerates all scheduled tasks on the target Windows host, identifies
tasks running under high-privilege accounts, and checks task binary
permissions to flag potential privilege escalation vectors.

MITRE ATT&CK: T1053.005 (Scheduled Task/Job: Scheduled Task)

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import csv
import io
import re
from datetime import UTC, datetime
from typing import Any

from winxploit.core.module_base import (
    BaseModule,
    OpsecRating,
    OptionType,
    Reliability,
    RequiredAccess,
)
from winxploit.core.module_result import CheckResult, ModuleResult
from winxploit.utils.locale import sanitize_command_arg

# Accounts considered high-privilege for task scheduling
_HIGH_PRIV_ACCOUNTS: set[str] = {
    "system",
    "nt authority\\system",
    "local service",
    "nt authority\\local service",
    "network service",
    "nt authority\\network service",
    "localsystem",
}

# Directories that are typically user-writable
_USER_WRITABLE_PATHS: list[str] = [
    "\\users\\",
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\public\\",
    "\\programdata\\",
    "\\downloads\\",
]


class ScheduledTaskEnumeration(BaseModule):
    """Enumerate scheduled tasks and identify privilege escalation vectors.

    Queries all scheduled tasks via ``schtasks``, parses task details
    including run-as accounts and action binary paths, then checks binary
    permissions to find writable task executables running as SYSTEM.

    Identified vectors:
    - Tasks running as SYSTEM/high-privilege with writable binaries
    - Tasks with binaries in user-writable directories
    - Tasks with unquoted paths containing spaces
    """

    name = "recon/scheduled_tasks"
    description = "Enumerate scheduled tasks and identify privilege escalation vectors"
    authors = ["Hackchive Labs"]
    references = [
        "https://attack.mitre.org/techniques/T1053/005/",
        "https://learn.microsoft.com/en-us/windows/win32/taskschd/",
    ]
    mitre_attack = ["T1053.005"]
    target_os = ["Windows 10", "Windows 11", "Windows Server 2016",
                 "Windows Server 2019", "Windows Server 2022"]
    required_privileges = []
    required_access = RequiredAccess.LOCAL_SHELL
    opsec_rating = OpsecRating.LOW
    opsec_artifacts = ["Process creation events for schtasks.exe, icacls.exe"]
    reliability = Reliability.STABLE
    cleanup_supported = False

    # ------------------------------------------------------------------
    # Options
    # ------------------------------------------------------------------

    def _register_options(self) -> None:
        """Register configurable options for this module."""
        self.register_option(
            name="CHECK_PERMISSIONS",
            description="Check binary permissions with icacls (generates more events)",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=True,
        )
        self.register_option(
            name="MAX_PERMISSION_CHECKS",
            description="Maximum number of binaries to check permissions for",
            option_type=OptionType.INTEGER,
            required=False,
            default=50,
        )
        self.register_option(
            name="FILTER_MICROSOFT",
            description="Filter out Microsoft-authored tasks from detailed analysis",
            option_type=OptionType.BOOLEAN,
            required=False,
            default=False,
        )

    # ------------------------------------------------------------------
    # check()
    # ------------------------------------------------------------------

    async def check(self, session: Any) -> CheckResult:
        """Verify that scheduled task enumeration is possible."""
        try:
            result = await session.execute("schtasks /query /fo csv /nh 2>nul")
            if result.return_code == 0 and result.stdout.strip():
                return CheckResult.likely_vulnerable(
                    confidence=1.0,
                    details="Scheduled task enumeration is available.",
                )
            return CheckResult.not_vulnerable(
                details="schtasks command is not available or returned no results.",
            )
        except Exception as exc:
            return CheckResult.not_vulnerable(
                details=f"Command execution failed: {exc}",
            )

    # ------------------------------------------------------------------
    # run()
    # ------------------------------------------------------------------

    async def run(self, session: Any) -> ModuleResult:
        """Execute scheduled task enumeration and vulnerability analysis."""
        start_time = datetime.now(UTC)
        output_lines: list[str] = []
        structured: dict[str, Any] = {}

        output_lines.append("=" * 70)
        output_lines.append("  SCHEDULED TASK ENUMERATION")
        output_lines.append("=" * 70)

        try:
            # --- Enumerate all tasks ---
            all_tasks = await self._enum_tasks(session)
            structured["all_tasks"] = all_tasks

            output_lines.append("")
            output_lines.append(f"[*] Total tasks found: {len(all_tasks)}")

            # --- Identify high-privilege tasks ---
            system_tasks = self._find_system_tasks(all_tasks)
            structured["system_tasks"] = system_tasks

            output_lines.append(f"[*] Tasks running as SYSTEM/high-priv: {len(system_tasks)}")
            output_lines.append("")
            output_lines.extend(self._format_system_tasks(system_tasks))

            # --- Check binary permissions ---
            writable_binaries: list[dict[str, Any]] = []
            hijackable_tasks: list[dict[str, Any]] = []

            if self.get_option("CHECK_PERMISSIONS") and system_tasks:
                writable_binaries = await self._check_binary_permissions(
                    session, system_tasks
                )

            structured["writable_task_binaries"] = writable_binaries

            # --- Identify hijackable tasks ---
            hijackable_tasks = self._find_hijackable_tasks(
                system_tasks, writable_binaries
            )
            structured["hijackable_tasks"] = hijackable_tasks

            if writable_binaries:
                output_lines.append("")
                output_lines.extend(self._format_writable_binaries(writable_binaries))

            if hijackable_tasks:
                output_lines.append("")
                output_lines.extend(self._format_hijackable(hijackable_tasks))

            # --- Tasks in user-writable directories ---
            user_dir_tasks = self._find_user_dir_tasks(system_tasks)
            if user_dir_tasks:
                output_lines.append("")
                output_lines.extend(self._format_user_dir_tasks(user_dir_tasks))

            # --- Summary ---
            output_lines.append("")
            output_lines.extend(self._format_summary(
                all_tasks, system_tasks, writable_binaries, hijackable_tasks
            ))

        except Exception as exc:
            return ModuleResult.failure(
                error=f"Scheduled task enumeration failed: {exc}",
                output="\n".join(output_lines),
            )

        output_lines.append("")
        output_lines.append("=" * 70)
        output_lines.append("  ENUMERATION COMPLETE")
        output_lines.append("=" * 70)

        end_time = datetime.now(UTC)
        return ModuleResult.ok(
            output="\n".join(output_lines),
            structured_data=structured,
            mitre_techniques_used=["T1053.005"],
            start_time=start_time,
            end_time=end_time,
        )

    # ==================================================================
    # Enumeration helpers
    # ==================================================================

    async def _enum_tasks(self, session: Any) -> list[dict[str, Any]]:
        """Enumerate all scheduled tasks using ``schtasks /query /fo csv /v``.

        Returns a list of task dictionaries with normalized keys.
        """
        result = await session.execute("schtasks /query /fo csv /v 2>nul")
        if result.return_code != 0 or not result.stdout.strip():
            # Fallback: try list format
            return await self._enum_tasks_list_format(session)

        return self._parse_csv_tasks(result.stdout)

    def _parse_csv_tasks(self, csv_output: str) -> list[dict[str, Any]]:
        """Parse CSV output from schtasks into task dictionaries."""
        tasks: list[dict[str, Any]] = []

        # Clean the output: remove BOM and empty lines
        cleaned = csv_output.strip()
        if cleaned.startswith("\ufeff"):
            cleaned = cleaned[1:]

        try:
            reader = csv.DictReader(io.StringIO(cleaned))
            for row in reader:
                task = self._normalize_task_row(row)
                if task and task.get("task_name"):
                    tasks.append(task)
        except csv.Error:
            # If CSV parsing fails, try manual parsing
            lines = cleaned.splitlines()
            if len(lines) < 2:
                return tasks

            # Parse header
            try:
                header_reader = csv.reader(io.StringIO(lines[0]))
                headers = next(header_reader)
            except (csv.Error, StopIteration):
                return tasks

            for line in lines[1:]:
                if not line.strip():
                    continue
                try:
                    row_reader = csv.reader(io.StringIO(line))
                    values = next(row_reader)
                    if len(values) == len(headers):
                        row_dict = dict(zip(headers, values))
                        task = self._normalize_task_row(row_dict)
                        if task and task.get("task_name"):
                            tasks.append(task)
                except (csv.Error, StopIteration):
                    continue

        return tasks

    async def _enum_tasks_list_format(self, session: Any) -> list[dict[str, Any]]:
        """Fallback: enumerate tasks using list format."""
        result = await session.execute("schtasks /query /fo list /v 2>nul")
        if result.return_code != 0 or not result.stdout.strip():
            return []

        tasks: list[dict[str, Any]] = []
        current_task: dict[str, str] = {}

        for raw_line in result.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                if current_task:
                    task = self._normalize_task_row(current_task)
                    if task and task.get("task_name"):
                        tasks.append(task)
                    current_task = {}
                continue

            # Key: Value format
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip()
                value = value.strip()
                current_task[key] = value

        # Push the last task
        if current_task:
            task = self._normalize_task_row(current_task)
            if task and task.get("task_name"):
                tasks.append(task)

        return tasks

    @staticmethod
    def _normalize_task_row(row: dict[str, str]) -> dict[str, Any]:
        """Normalize a task row from either CSV or list format into a standard dict.

        Handles varying header names across Windows versions and locales.
        """
        task: dict[str, Any] = {}

        # Map known header variations to canonical keys
        key_map: dict[str, list[str]] = {
            "task_name": ["TaskName", "Task Name", "HostName", "taskname"],
            "status": ["Status", "status"],
            "next_run_time": ["Next Run Time", "NextRunTime", "next run time"],
            "last_run_time": ["Last Run Time", "LastRunTime", "last run time"],
            "last_result": ["Last Result", "LastResult", "last result"],
            "run_as_user": ["Run As User", "RunAsUser", "run as user",
                            "Logon Mode", "Author"],
            "task_to_run": ["Task To Run", "TaskToRun", "task to run"],
            "schedule_type": ["Schedule Type", "ScheduleType", "schedule type"],
            "start_time": ["Start Time", "StartTime", "start time"],
            "start_date": ["Start Date", "StartDate", "start date"],
            "comment": ["Comment", "comment"],
            "author": ["Author", "author"],
        }

        for canonical, alternatives in key_map.items():
            for alt in alternatives:
                if alt in row and row[alt]:
                    task[canonical] = row[alt].strip()
                    break

        # Extract binary path from "Task To Run"
        task_to_run = task.get("task_to_run", "")
        if task_to_run:
            task["binary_path"] = _extract_binary_path(task_to_run)
            task["full_command"] = task_to_run
            # Detect unquoted path with spaces
            if " " in task.get("binary_path", "") and not task_to_run.startswith('"'):
                task["unquoted_path"] = True
            else:
                task["unquoted_path"] = False

        return task

    @staticmethod
    def _find_system_tasks(tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Filter tasks running as SYSTEM or other high-privilege accounts."""
        result: list[dict[str, Any]] = []
        for task in tasks:
            run_as = task.get("run_as_user", "").strip().lower()
            if run_as and run_as in _HIGH_PRIV_ACCOUNTS:
                result.append(task)
        return result

    async def _check_binary_permissions(
        self,
        session: Any,
        tasks: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Check permissions of task binaries using ``icacls``.

        Returns a list of writable binary entries with permission details.
        """
        writable: list[dict[str, Any]] = []
        checked: set[str] = set()
        max_checks = self.get_option("MAX_PERMISSION_CHECKS") or 50
        check_count = 0

        for task in tasks:
            binary = task.get("binary_path", "").strip()
            if not binary or binary in checked:
                continue
            # Skip system binaries in System32 / SysWOW64
            binary_lower = binary.lower()
            if "\\system32\\" in binary_lower or "\\syswow64\\" in binary_lower:
                continue

            checked.add(binary)
            check_count += 1
            if check_count > max_checks:
                break

            safe_binary = sanitize_command_arg(binary)
            cmd = f'icacls "{safe_binary}" 2>nul'
            result = await session.execute(cmd)
            if result.return_code != 0 or not result.stdout.strip():
                continue

            perms = self._parse_icacls(result.stdout)
            if self._is_writable(perms):
                writable.append({
                    "task_name": task.get("task_name", "Unknown"),
                    "binary_path": binary,
                    "run_as_user": task.get("run_as_user", "Unknown"),
                    "permissions": perms,
                })

        return writable

    @staticmethod
    def _parse_icacls(output: str) -> list[dict[str, str]]:
        """Parse ``icacls`` output into a list of ACE entries.

        Each entry has ``principal`` and ``permissions`` keys.
        """
        entries: list[dict[str, str]] = []
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            # icacls lines look like: path BUILTIN\Users:(I)(RX)
            # or continuation:        NT AUTHORITY\SYSTEM:(I)(F)
            perm_match = re.search(r"^\s*(.+?)\s*:(\(.+\))$", line)
            if not perm_match:
                # Try matching lines where path is on first line, perms on subsequent
                perm_match = re.search(r"^\s+(\S.+?)\s*:(\(.+\))$", line)
            if perm_match:
                principal = perm_match.group(1).strip()
                permissions = perm_match.group(2).strip()
                # Filter out the file path itself
                if not principal.startswith("\\") and ":" not in principal[:3]:
                    entries.append({
                        "principal": principal,
                        "permissions": permissions,
                    })

        return entries

    @staticmethod
    def _is_writable(perms: list[dict[str, str]]) -> bool:
        """Determine if any non-admin principal has write access."""
        writable_markers = {"(F)", "(M)", "(W)", "(WDAC)", "(WD)", "(AD)", "(WA)"}
        non_admin_principals = {
            "everyone", "builtin\\users", "authenticated users",
            "interactive", "users",
        }

        for entry in perms:
            principal = entry.get("principal", "").lower()
            perm_str = entry.get("permissions", "").upper()

            # Check if a non-admin principal has write access
            for na_princ in non_admin_principals:
                if na_princ in principal:
                    for marker in writable_markers:
                        if marker in perm_str:
                            return True
                    break

        return False

    @staticmethod
    def _find_hijackable_tasks(
        system_tasks: list[dict[str, Any]],
        writable_binaries: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Cross-reference system tasks with writable binaries to find hijackable tasks."""
        writable_paths = {wb["binary_path"].lower() for wb in writable_binaries}
        hijackable: list[dict[str, Any]] = []

        for task in system_tasks:
            binary = task.get("binary_path", "").lower()
            if binary and binary in writable_paths:
                hijackable.append({
                    "task_name": task.get("task_name", "Unknown"),
                    "binary_path": task.get("binary_path", ""),
                    "run_as_user": task.get("run_as_user", ""),
                    "full_command": task.get("full_command", ""),
                    "next_run_time": task.get("next_run_time", "N/A"),
                    "vector": "writable_binary",
                })

            # Also flag unquoted paths
            if task.get("unquoted_path") and " " in task.get("binary_path", ""):
                hijackable.append({
                    "task_name": task.get("task_name", "Unknown"),
                    "binary_path": task.get("binary_path", ""),
                    "run_as_user": task.get("run_as_user", ""),
                    "full_command": task.get("full_command", ""),
                    "next_run_time": task.get("next_run_time", "N/A"),
                    "vector": "unquoted_path",
                })

        return hijackable

    @staticmethod
    def _find_user_dir_tasks(
        system_tasks: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Find system tasks whose binaries reside in user-writable directories."""
        result: list[dict[str, Any]] = []
        for task in system_tasks:
            binary = task.get("binary_path", "").lower()
            if not binary:
                continue
            for user_path in _USER_WRITABLE_PATHS:
                if user_path in binary:
                    result.append({
                        "task_name": task.get("task_name", "Unknown"),
                        "binary_path": task.get("binary_path", ""),
                        "run_as_user": task.get("run_as_user", ""),
                        "writable_directory": user_path.strip("\\"),
                    })
                    break
        return result

    # ==================================================================
    # Formatting helpers
    # ==================================================================

    @staticmethod
    def _format_system_tasks(tasks: list[dict[str, Any]]) -> list[str]:
        lines = ["[*] HIGH-PRIVILEGE TASKS", "-" * 40]
        if not tasks:
            lines.append("    No tasks running as SYSTEM or high-privilege accounts found")
            return lines
        for task in tasks[:30]:  # Cap display
            lines.append(f"    Task:       {task.get('task_name', 'N/A')}")
            lines.append(f"    Run As:     {task.get('run_as_user', 'N/A')}")
            lines.append(f"    Command:    {task.get('full_command', task.get('task_to_run', 'N/A'))}")
            lines.append(f"    Status:     {task.get('status', 'N/A')}")
            lines.append(f"    Next Run:   {task.get('next_run_time', 'N/A')}")
            lines.append("")
        if len(tasks) > 30:
            lines.append(f"    ... and {len(tasks) - 30} more high-privilege tasks")
        return lines

    @staticmethod
    def _format_writable_binaries(writable: list[dict[str, Any]]) -> list[str]:
        lines = ["[!] WRITABLE TASK BINARIES", "-" * 40]
        for wb in writable:
            lines.append(f"    Task:    {wb.get('task_name', 'N/A')}")
            lines.append(f"    Binary:  {wb.get('binary_path', 'N/A')}")
            lines.append(f"    Run As:  {wb.get('run_as_user', 'N/A')}")
            lines.append("    Perms:")
            for perm in wb.get("permissions", []):
                lines.append(f"      {perm.get('principal', '')}: {perm.get('permissions', '')}")
            lines.append("")
        return lines

    @staticmethod
    def _format_hijackable(hijackable: list[dict[str, Any]]) -> list[str]:
        lines = [
            "[!!!] PRIVILEGE ESCALATION VECTORS FOUND",
            "-" * 40,
        ]
        for h in hijackable:
            vector = h.get("vector", "unknown")
            lines.append(f"    Task:     {h.get('task_name', 'N/A')}")
            lines.append(f"    Binary:   {h.get('binary_path', 'N/A')}")
            lines.append(f"    Run As:   {h.get('run_as_user', 'N/A')}")
            lines.append(f"    Next Run: {h.get('next_run_time', 'N/A')}")
            lines.append(f"    Vector:   {vector}")
            if vector == "writable_binary":
                lines.append("    [*] Replace binary to execute as SYSTEM")
            elif vector == "unquoted_path":
                lines.append("    [*] Unquoted service path - place binary in intermediate directory")
            lines.append("")
        return lines

    @staticmethod
    def _format_user_dir_tasks(tasks: list[dict[str, Any]]) -> list[str]:
        lines = ["[!] SYSTEM TASKS IN USER-WRITABLE DIRECTORIES", "-" * 40]
        for task in tasks:
            lines.append(f"    Task:      {task.get('task_name', 'N/A')}")
            lines.append(f"    Binary:    {task.get('binary_path', 'N/A')}")
            lines.append(f"    Run As:    {task.get('run_as_user', 'N/A')}")
            lines.append(f"    Directory: {task.get('writable_directory', 'N/A')}")
            lines.append("")
        return lines

    @staticmethod
    def _format_summary(
        all_tasks: list[dict[str, Any]],
        system_tasks: list[dict[str, Any]],
        writable_binaries: list[dict[str, Any]],
        hijackable: list[dict[str, Any]],
    ) -> list[str]:
        lines = ["[*] SUMMARY", "-" * 40]
        lines.append(f"    Total tasks:              {len(all_tasks)}")
        lines.append(f"    High-privilege tasks:     {len(system_tasks)}")
        lines.append(f"    Writable task binaries:   {len(writable_binaries)}")
        lines.append(f"    Hijackable tasks:         {len(hijackable)}")
        if hijackable:
            lines.append("")
            lines.append("    [!!!] Privilege escalation vectors detected!")
            lines.append("    Run 'escalate/scheduled/*' modules for exploitation.")
        return lines


# ======================================================================
# Module-level utilities
# ======================================================================


def _extract_binary_path(task_to_run: str) -> str:
    """Extract the binary path from a task command line.

    Handles quoted paths, paths with arguments, and COM handlers.

    Examples::

        '"C:\\Program Files\\app.exe" -arg'  -> 'C:\\Program Files\\app.exe'
        'C:\\Windows\\System32\\cmd.exe /c'  -> 'C:\\Windows\\System32\\cmd.exe'
        'COM handler: {GUID}'                -> 'COM handler: {GUID}'
    """
    command = task_to_run.strip()

    if not command:
        return ""

    # COM handler
    if command.lower().startswith("com handler"):
        return command

    # Quoted path
    if command.startswith('"'):
        end_quote = command.find('"', 1)
        if end_quote > 0:
            return command[1:end_quote]
        return command.strip('"')

    # Unquoted path: take everything up to the first space that follows a
    # recognizable file extension
    ext_match = re.match(
        r"^(.+?\.\w{2,4})(?:\s|$)",
        command,
    )
    if ext_match:
        return ext_match.group(1)

    # Fallback: first token
    return command.split()[0] if command.split() else command
