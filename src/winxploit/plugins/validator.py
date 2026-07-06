"""
winxploit.plugins.validator - Plugin Safety Validator
======================================================

Validates community plugins before installation to detect potential
safety issues, missing metadata, suspicious code patterns, and
structural problems.

The :class:`PluginValidator` performs both static analysis of the
plugin source code and structural validation of the manifest and
module class hierarchy.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import ast
import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from winxploit.plugins.api import PluginManifest

logger = logging.getLogger("winxploit.plugins.validator")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Severity(StrEnum):
    """Severity level of a validation finding."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class FindingCategory(StrEnum):
    """Category of a validation finding."""

    MANIFEST = "manifest"
    STRUCTURE = "structure"
    SECURITY = "security"
    INHERITANCE = "inheritance"
    METADATA = "metadata"
    DEPENDENCY = "dependency"
    CODE_QUALITY = "code_quality"


# ---------------------------------------------------------------------------
# Validation findings
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ValidationFinding:
    """A single finding from plugin validation.

    Attributes:
        severity:    How serious the finding is.
        category:    What aspect of the plugin is affected.
        message:     Human-readable description.
        file_path:   File where the issue was found (if applicable).
        line_number: Line number (if applicable).
        suggestion:  Recommended fix.
    """

    severity: Severity
    category: FindingCategory
    message: str
    file_path: str = ""
    line_number: int = 0
    suggestion: str = ""

    def __str__(self) -> str:
        loc = ""
        if self.file_path:
            loc = f" ({self.file_path}"
            if self.line_number:
                loc += f":{self.line_number}"
            loc += ")"
        return f"[{self.severity.value.upper()}] {self.message}{loc}"


@dataclass(slots=True)
class ValidationResult:
    """Complete result of a plugin validation.

    Attributes:
        plugin_name:   Name of the validated plugin.
        plugin_path:   Filesystem path to the plugin.
        findings:      All validation findings.
        is_valid:      ``True`` if no errors or critical findings exist.
        checked_files: Number of Python files analysed.
    """

    plugin_name: str = ""
    plugin_path: str = ""
    findings: list[ValidationFinding] = field(default_factory=list)
    checked_files: int = 0

    @property
    def is_valid(self) -> bool:
        """Plugin is valid if there are no ERROR or CRITICAL findings."""
        return not any(
            f.severity in (Severity.ERROR, Severity.CRITICAL)
            for f in self.findings
        )

    @property
    def errors(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.ERROR]

    @property
    def warnings(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.WARNING]

    @property
    def critical(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]

    @property
    def info(self) -> list[ValidationFinding]:
        return [f for f in self.findings if f.severity == Severity.INFO]

    def summary(self) -> str:
        """Return a one-line summary of validation results."""
        c = len(self.critical)
        e = len(self.errors)
        w = len(self.warnings)
        i = len(self.info)
        status = "PASS" if self.is_valid else "FAIL"
        return (
            f"[{status}] {self.plugin_name}: "
            f"{c} critical, {e} errors, {w} warnings, {i} info "
            f"({self.checked_files} files checked)"
        )


# ---------------------------------------------------------------------------
# Suspicious patterns for static analysis
# ---------------------------------------------------------------------------

# Patterns that indicate potentially dangerous code.
_SUSPICIOUS_IMPORTS: list[tuple[str, str]] = [
    ("subprocess", "Direct subprocess usage -- review for shell injection"),
    ("os.system", "os.system() is dangerous -- use subprocess with shell=False"),
    ("ctypes", "ctypes usage -- review for unsafe memory operations"),
    ("importlib", "Dynamic imports -- review for code injection"),
]

_SUSPICIOUS_CALLS: list[tuple[str, str]] = [
    (r"\beval\s*\(", "eval() call -- potential code injection"),
    (r"\bexec\s*\(", "exec() call -- potential code injection"),
    (r"\bcompile\s*\(", "compile() call -- review for dynamic code execution"),
    (r"subprocess\..*shell\s*=\s*True", "subprocess with shell=True -- shell injection risk"),
    (r"os\.system\s*\(", "os.system() call -- shell injection risk"),
    (r"os\.popen\s*\(", "os.popen() call -- shell injection risk"),
    (r"__import__\s*\(", "Dynamic __import__() -- potential code injection"),
    (r"pickle\.loads?\s*\(", "Pickle deserialization -- potential code execution"),
    (r"marshal\.loads?\s*\(", "Marshal deserialization -- potential code execution"),
    (r"yaml\.load\s*\((?!.*Loader\s*=)", "yaml.load without safe Loader -- code execution risk"),
]

_NETWORK_PATTERNS: list[tuple[str, str]] = [
    (r"urllib\.request", "Network access in install hook"),
    (r"requests\.", "HTTP requests in install hook"),
    (r"socket\.", "Raw socket access in install hook"),
    (r"http\.client", "HTTP client in install hook"),
    (r"aiohttp\.", "Async HTTP in install hook"),
    (r"httpx\.", "HTTPX access in install hook"),
]


# ---------------------------------------------------------------------------
# PluginValidator
# ---------------------------------------------------------------------------


class PluginValidator:
    """Validate community plugins for safety and correctness.

    The validator checks:

    1. **Manifest completeness** -- required fields, valid format.
    2. **Module class inheritance** -- modules must inherit from
       :class:`BaseModule`.
    3. **Suspicious code patterns** -- eval, exec, shell=True, etc.
    4. **Network calls from install hooks** -- install hooks should not
       make network requests.
    5. **Structural integrity** -- required files, proper layout.

    Usage::

        validator = PluginValidator()
        result = validator.validate("/path/to/plugin")
        if result.is_valid:
            print("Plugin is safe to install")
        else:
            for finding in result.findings:
                print(finding)
    """

    def __init__(
        self,
        strict: bool = False,
        allowed_imports: set[str] | None = None,
    ) -> None:
        """
        Args:
            strict:          If ``True``, warnings are elevated to errors.
            allowed_imports: Set of module names that are always allowed
                             (bypass suspicious import checks).
        """
        self._strict = strict
        self._allowed_imports = allowed_imports or set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def validate(self, plugin_path: str) -> ValidationResult:
        """Run all validation checks on a plugin directory.

        Args:
            plugin_path: Filesystem path to the plugin root directory.

        Returns:
            A :class:`ValidationResult` with all findings.
        """
        path = Path(plugin_path).resolve()
        result = ValidationResult(plugin_path=str(path))

        # Check directory exists
        if not path.is_dir():
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.STRUCTURE,
                    message=f"Plugin path is not a directory: {path}",
                )
            )
            return result

        # Load and validate manifest
        manifest = self._validate_manifest(path, result)

        if manifest:
            result.plugin_name = manifest.name

        # Check directory structure
        self._validate_structure(path, result)

        # Check Python files
        py_files = list(path.rglob("*.py"))
        result.checked_files = len(py_files)

        for py_file in py_files:
            self._validate_python_file(py_file, result)

        # Check install hooks for network calls
        if manifest and manifest.install_hooks:
            self._validate_install_hooks(path, manifest, result)

        # Check module inheritance
        self._validate_module_classes(path, py_files, result)

        # Elevate warnings to errors in strict mode
        if self._strict:
            for finding in result.findings:
                if finding.severity == Severity.WARNING:
                    finding.severity = Severity.ERROR

        return result

    def validate_manifest_dict(
        self, data: dict[str, Any]
    ) -> ValidationResult:
        """Validate a manifest dictionary without a plugin directory.

        Args:
            data: The manifest data as a dictionary.

        Returns:
            A :class:`ValidationResult`.
        """
        result = ValidationResult()
        try:
            manifest = PluginManifest.from_dict(data)
            result.plugin_name = manifest.name
            errors = manifest.validate()
            for err in errors:
                result.findings.append(
                    ValidationFinding(
                        severity=Severity.ERROR,
                        category=FindingCategory.MANIFEST,
                        message=err,
                    )
                )
        except (KeyError, TypeError, ValueError) as exc:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.MANIFEST,
                    message=f"Invalid manifest format: {exc}",
                )
            )
        return result

    def validate_source_code(
        self, source: str, filename: str = "<string>"
    ) -> list[ValidationFinding]:
        """Validate a single Python source string.

        Args:
            source:   The Python source code.
            filename: Label for error reporting.

        Returns:
            A list of :class:`ValidationFinding` objects.
        """
        findings: list[ValidationFinding] = []
        self._check_suspicious_patterns(source, filename, findings)

        # AST analysis
        try:
            tree = ast.parse(source, filename=filename)
            self._ast_check(tree, filename, findings)
        except SyntaxError as exc:
            findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.CODE_QUALITY,
                    message=f"Syntax error: {exc.msg}",
                    file_path=filename,
                    line_number=exc.lineno or 0,
                )
            )

        return findings

    # ------------------------------------------------------------------
    # Manifest validation
    # ------------------------------------------------------------------

    def _validate_manifest(
        self, plugin_path: Path, result: ValidationResult
    ) -> PluginManifest | None:
        """Load and validate manifest.json."""
        import json

        manifest_path = plugin_path / "manifest.json"

        if not manifest_path.is_file():
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.MANIFEST,
                    message="Missing manifest.json in plugin root",
                    file_path=str(manifest_path),
                    suggestion="Create a manifest.json with name, version, author, and description",
                )
            )
            return None

        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.MANIFEST,
                    message=f"Invalid JSON in manifest.json: {exc}",
                    file_path=str(manifest_path),
                )
            )
            return None

        try:
            manifest = PluginManifest.from_dict(data)
        except (KeyError, TypeError, ValueError) as exc:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.MANIFEST,
                    message=f"Cannot parse manifest: {exc}",
                    file_path=str(manifest_path),
                )
            )
            return None

        # Run manifest-level validation
        errors = manifest.validate()
        for err in errors:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.MANIFEST,
                    message=err,
                    file_path=str(manifest_path),
                )
            )

        # Check optional but recommended fields
        if not manifest.license:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.WARNING,
                    category=FindingCategory.METADATA,
                    message="No license specified in manifest",
                    file_path=str(manifest_path),
                    suggestion="Add an SPDX license identifier (e.g. 'MIT', 'Apache-2.0')",
                )
            )

        if not manifest.module_paths:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.WARNING,
                    category=FindingCategory.METADATA,
                    message="No module_paths declared in manifest",
                    file_path=str(manifest_path),
                    suggestion="List the module paths this plugin provides",
                )
            )

        if not manifest.categories:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.INFO,
                    category=FindingCategory.METADATA,
                    message="No categories specified -- plugin will not appear in category filters",
                    file_path=str(manifest_path),
                )
            )

        return manifest

    # ------------------------------------------------------------------
    # Structure validation
    # ------------------------------------------------------------------

    def _validate_structure(
        self, plugin_path: Path, result: ValidationResult
    ) -> None:
        """Check the plugin directory structure."""
        # __init__.py must exist for the plugin to be importable
        init_file = plugin_path / "__init__.py"
        if not init_file.is_file():
            result.findings.append(
                ValidationFinding(
                    severity=Severity.WARNING,
                    category=FindingCategory.STRUCTURE,
                    message="Missing __init__.py in plugin root",
                    file_path=str(init_file),
                    suggestion="Add an __init__.py to make the plugin a valid Python package",
                )
            )

        # Check for README
        readme_candidates = ["README.md", "README.rst", "README.txt", "README"]
        has_readme = any((plugin_path / r).is_file() for r in readme_candidates)
        if not has_readme:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.INFO,
                    category=FindingCategory.STRUCTURE,
                    message="No README file found",
                    suggestion="Add a README.md with usage documentation",
                )
            )

    # ------------------------------------------------------------------
    # Python file validation
    # ------------------------------------------------------------------

    def _validate_python_file(
        self, py_file: Path, result: ValidationResult
    ) -> None:
        """Check a single Python file for suspicious patterns."""
        try:
            source = py_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.WARNING,
                    category=FindingCategory.CODE_QUALITY,
                    message=f"Cannot read file: {exc}",
                    file_path=str(py_file),
                )
            )
            return

        self._check_suspicious_patterns(source, str(py_file), result.findings)

        # AST-level checks
        try:
            tree = ast.parse(source, filename=str(py_file))
            self._ast_check(tree, str(py_file), result.findings)
        except SyntaxError as exc:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.ERROR,
                    category=FindingCategory.CODE_QUALITY,
                    message=f"Syntax error: {exc.msg}",
                    file_path=str(py_file),
                    line_number=exc.lineno or 0,
                )
            )

    def _check_suspicious_patterns(
        self,
        source: str,
        filepath: str,
        findings: list[ValidationFinding],
    ) -> None:
        """Regex-based check for suspicious code patterns."""
        lines = source.splitlines()

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            # Skip comments
            if stripped.startswith("#"):
                continue

            for pattern, message in _SUSPICIOUS_CALLS:
                if re.search(pattern, line):
                    findings.append(
                        ValidationFinding(
                            severity=Severity.WARNING,
                            category=FindingCategory.SECURITY,
                            message=message,
                            file_path=filepath,
                            line_number=line_no,
                            suggestion="Consider using safer alternatives",
                        )
                    )

    def _ast_check(
        self,
        tree: ast.Module,
        filepath: str,
        findings: list[ValidationFinding],
    ) -> None:
        """AST-based analysis for deeper code inspection."""
        for node in ast.walk(tree):
            # Check for eval/exec calls
            if isinstance(node, ast.Call):
                func_name = self._get_call_name(node)
                if func_name in ("eval", "exec"):
                    findings.append(
                        ValidationFinding(
                            severity=Severity.WARNING,
                            category=FindingCategory.SECURITY,
                            message=f"Direct {func_name}() call detected",
                            file_path=filepath,
                            line_number=getattr(node, "lineno", 0),
                            suggestion=f"Avoid {func_name}() -- it can execute arbitrary code",
                        )
                    )

            # Check for suspicious imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self._check_import_name(
                        alias.name, filepath, getattr(node, "lineno", 0), findings
                    )
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                self._check_import_name(
                    module, filepath, getattr(node, "lineno", 0), findings
                )

    def _check_import_name(
        self,
        module_name: str,
        filepath: str,
        line_number: int,
        findings: list[ValidationFinding],
    ) -> None:
        """Check if an imported module name is suspicious."""
        if module_name in self._allowed_imports:
            return

        for suspicious_name, message in _SUSPICIOUS_IMPORTS:
            if module_name == suspicious_name or module_name.startswith(
                suspicious_name + "."
            ):
                findings.append(
                    ValidationFinding(
                        severity=Severity.WARNING,
                        category=FindingCategory.SECURITY,
                        message=f"Import '{module_name}': {message}",
                        file_path=filepath,
                        line_number=line_number,
                        suggestion="Review usage -- ensure no unsafe operations",
                    )
                )

    @staticmethod
    def _get_call_name(node: ast.Call) -> str:
        """Extract the function name from a Call node."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            return node.func.attr
        return ""

    # ------------------------------------------------------------------
    # Install hook validation
    # ------------------------------------------------------------------

    def _validate_install_hooks(
        self,
        plugin_path: Path,
        manifest: PluginManifest,
        result: ValidationResult,
    ) -> None:
        """Check install hooks for network access patterns."""
        for hook_name, hook_script in manifest.install_hooks.items():
            hook_file = plugin_path / hook_script
            if not hook_file.is_file():
                result.findings.append(
                    ValidationFinding(
                        severity=Severity.WARNING,
                        category=FindingCategory.STRUCTURE,
                        message=f"Install hook file not found: {hook_script}",
                        file_path=str(hook_file),
                    )
                )
                continue

            try:
                source = hook_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            for pattern, message in _NETWORK_PATTERNS:
                if re.search(pattern, source):
                    result.findings.append(
                        ValidationFinding(
                            severity=Severity.CRITICAL,
                            category=FindingCategory.SECURITY,
                            message=f"Install hook '{hook_name}': {message}",
                            file_path=str(hook_file),
                            suggestion=(
                                "Install hooks must not make network calls. "
                                "Download dependencies via the manifest instead."
                            ),
                        )
                    )

    # ------------------------------------------------------------------
    # Module class inheritance validation
    # ------------------------------------------------------------------

    def _validate_module_classes(
        self,
        plugin_path: Path,
        py_files: list[Path],
        result: ValidationResult,
    ) -> None:
        """Check that module files define classes inheriting from BaseModule.

        This is a static analysis check -- it does not import the modules.
        """
        for py_file in py_files:
            # Skip __init__.py and test files
            if py_file.name in ("__init__.py", "conftest.py"):
                continue
            if py_file.name.startswith("test_"):
                continue

            try:
                source = py_file.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(py_file))
            except (OSError, SyntaxError):
                continue

            # Look for classes that look like modules
            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue

                # Check if any base class references BaseModule
                has_base_module = False
                for base in node.bases:
                    base_name = self._get_base_name(base)
                    if "BaseModule" in base_name:
                        has_base_module = True
                        break

                if has_base_module:
                    # Verify the class has required metadata
                    self._check_module_metadata(
                        node, str(py_file), result
                    )

    def _check_module_metadata(
        self,
        class_node: ast.ClassDef,
        filepath: str,
        result: ValidationResult,
    ) -> None:
        """Check that a BaseModule subclass has required metadata."""
        assigned_attrs: set[str] = set()

        for node in ast.walk(class_node):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned_attrs.add(target.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(
                node.target, ast.Name
            ):
                assigned_attrs.add(node.target.id)

        required_attrs = {"name", "description"}
        missing = required_attrs - assigned_attrs

        if missing:
            result.findings.append(
                ValidationFinding(
                    severity=Severity.WARNING,
                    category=FindingCategory.METADATA,
                    message=(
                        f"Module class '{class_node.name}' is missing "
                        f"metadata attributes: {', '.join(sorted(missing))}"
                    ),
                    file_path=filepath,
                    line_number=class_node.lineno,
                    suggestion="Set 'name' and 'description' class attributes",
                )
            )

    @staticmethod
    def _get_base_name(node: ast.expr) -> str:
        """Extract the name from a base class AST node."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parts: list[str] = [node.attr]
            current = node.value
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
            return ".".join(reversed(parts))
        return ""
