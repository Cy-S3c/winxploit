"""
winxploit.plugins.template - Module Skeleton Generator
=======================================================

Generates boilerplate module files from templates so that plugin authors
can quickly scaffold a new Winxploit module with the correct structure,
class hierarchy, and metadata fields.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import json
import logging
import textwrap
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger("winxploit.plugins.template")


# ---------------------------------------------------------------------------
# Valid categories for template generation
# ---------------------------------------------------------------------------

VALID_CATEGORIES: frozenset[str] = frozenset(
    {
        "recon",
        "exploit",
        "escalate",
        "credential",
        "lateral",
        "persistence",
        "evasion",
        "auxiliary",
        "ad",
        "reporting",
    }
)


# ---------------------------------------------------------------------------
# Template result
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class TemplateResult:
    """Result of module template generation.

    Attributes:
        success:       Whether generation succeeded.
        output_dir:    Directory where files were created.
        files_created: List of created file paths.
        module_path:   The canonical module path (e.g. ``"recon/custom/scanner"``).
        message:       Human-readable status message.
        error:         Error details if generation failed.
    """

    success: bool
    output_dir: str = ""
    files_created: list[str] = field(default_factory=list)
    module_path: str = ""
    message: str = ""
    error: str = ""


# ---------------------------------------------------------------------------
# ModuleTemplate
# ---------------------------------------------------------------------------


class ModuleTemplate:
    """Generate module skeleton files from templates.

    Creates a complete plugin scaffold with:

    * ``module.py``       -- The module implementation.
    * ``test_module.py``  -- A test file for the module.
    * ``manifest.json``   -- Plugin manifest.
    * ``__init__.py``     -- Package initialiser.

    All generated modules inherit from :class:`BaseModule` and follow
    the framework's conventions for metadata, options, and lifecycle
    methods.

    Usage::

        template = ModuleTemplate()
        result = template.generate(
            name="custom_scanner",
            category="recon",
            output_dir="/path/to/output",
            author="Security Team",
            description="Custom network scanner module",
        )
    """

    def __init__(self) -> None:
        pass

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate(
        self,
        name: str,
        category: str,
        output_dir: str,
        *,
        author: str = "Community",
        description: str = "",
        subcategory: str = "",
    ) -> TemplateResult:
        """Generate a module skeleton.

        Args:
            name:         Module name (snake_case, e.g. ``"custom_scanner"``).
            category:     Module category (e.g. ``"recon"``, ``"escalate"``).
            output_dir:   Directory where the plugin package will be created.
            author:       Author name.
            description:  Module description.
            subcategory:  Optional subcategory (e.g. ``"smb"``, ``"kerberos"``).

        Returns:
            A :class:`TemplateResult`.
        """
        # Validate inputs
        validation_error = self._validate_inputs(name, category)
        if validation_error:
            return TemplateResult(success=False, error=validation_error)

        # Build module path
        module_path = f"{category}/{subcategory}/{name}" if subcategory else f"{category}/{name}"

        # Create the class name from the module name
        class_name = self._to_class_name(name)

        if not description:
            description = f"{class_name} module for Winxploit"

        # Prepare the output directory
        out_path = Path(output_dir).resolve() / name
        try:
            out_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return TemplateResult(
                success=False,
                error=f"Cannot create output directory: {exc}",
            )

        # Generate files
        files_created: list[str] = []

        try:
            # __init__.py
            init_path = out_path / "__init__.py"
            init_path.write_text(
                self._render_init(name, class_name),
                encoding="utf-8",
            )
            files_created.append(str(init_path))

            # module.py
            module_file = out_path / "module.py"
            module_file.write_text(
                self._render_module(
                    name=name,
                    class_name=class_name,
                    category=category,
                    subcategory=subcategory,
                    module_path=module_path,
                    author=author,
                    description=description,
                ),
                encoding="utf-8",
            )
            files_created.append(str(module_file))

            # test_module.py
            test_file = out_path / "test_module.py"
            test_file.write_text(
                self._render_test(
                    name=name,
                    class_name=class_name,
                    module_path=module_path,
                ),
                encoding="utf-8",
            )
            files_created.append(str(test_file))

            # manifest.json
            manifest_file = out_path / "manifest.json"
            manifest_file.write_text(
                self._render_manifest(
                    name=name,
                    author=author,
                    description=description,
                    category=category,
                    module_path=module_path,
                ),
                encoding="utf-8",
            )
            files_created.append(str(manifest_file))

        except OSError as exc:
            return TemplateResult(
                success=False,
                output_dir=str(out_path),
                files_created=files_created,
                error=f"Failed to write template file: {exc}",
            )

        logger.info(
            "Generated module template: %s (%d files)", module_path, len(files_created)
        )

        return TemplateResult(
            success=True,
            output_dir=str(out_path),
            files_created=files_created,
            module_path=module_path,
            message=(
                f"Module template generated at {out_path}\n"
                f"  Module path: {module_path}\n"
                f"  Class name:  {class_name}\n"
                f"  Files:       {len(files_created)}"
            ),
        )

    def list_categories(self) -> list[str]:
        """Return all valid module categories."""
        return sorted(VALID_CATEGORIES)

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_inputs(name: str, category: str) -> str:
        """Validate template inputs and return an error message or empty string."""
        if not name:
            return "Module name is required"

        import re
        if not re.match(r"^[a-z][a-z0-9_]*$", name):
            return (
                "Module name must be snake_case: lowercase letters, "
                "digits, and underscores (starting with a letter)"
            )

        if category not in VALID_CATEGORIES:
            return (
                f"Invalid category: {category!r}. "
                f"Valid categories: {', '.join(sorted(VALID_CATEGORIES))}"
            )

        return ""

    @staticmethod
    def _to_class_name(snake_name: str) -> str:
        """Convert a snake_case name to PascalCase."""
        return "".join(part.capitalize() for part in snake_name.split("_"))

    # ------------------------------------------------------------------
    # Template rendering
    # ------------------------------------------------------------------

    @staticmethod
    def _render_init(name: str, class_name: str) -> str:
        """Render the __init__.py file."""
        return textwrap.dedent(f'''\
            """
            {name} - Winxploit Community Module
            """

            from {name}.module import {class_name}

            __all__ = ["{class_name}"]
        ''')

    @staticmethod
    def _render_module(
        *,
        name: str,
        class_name: str,
        category: str,
        subcategory: str,
        module_path: str,
        author: str,
        description: str,
    ) -> str:
        """Render the main module.py file."""
        now = datetime.now(UTC)
        date_str = now.strftime("%Y-%m-%d")

        return textwrap.dedent(f'''\
            """
            {module_path} - {description}
            {"=" * (len(module_path) + len(description) + 3)}

            :author: {author}
            :date: {date_str}
            :category: {category}
            """

            from __future__ import annotations

            import logging
            from typing import Any

            from winxploit.core.module_base import (
                BaseModule,
                ModuleOption,
                OpsecRating,
                OptionType,
                Reliability,
                RequiredAccess,
                SessionProtocol,
            )
            from winxploit.core.module_result import (
                CheckResult,
                ModuleResult,
            )

            logger = logging.getLogger("winxploit.modules.{module_path.replace('/', '.')}")


            class {class_name}(BaseModule):
                """
                {description}

                TODO: Add detailed module documentation here.
                """

                # -- Module metadata --------------------------------------------------
                name = "{module_path}"
                description = "{description}"
                authors = ["{author}"]
                references = []
                mitre_attack = []
                target_os = ["Windows"]
                required_privileges = []
                required_access = RequiredAccess.LOCAL_SHELL
                opsec_rating = OpsecRating.MEDIUM
                opsec_artifacts = []
                reliability = Reliability.EXPERIMENTAL
                cleanup_supported = False
                evasion_chain = []

                # -- Option registration ----------------------------------------------

                def _register_options(self) -> None:
                    """Register module-specific options."""
                    self.register_option(
                        name="RHOST",
                        description="Target host address",
                        option_type=OptionType.ADDRESS,
                        required=True,
                    )
                    # TODO: Add more options as needed
                    # self.register_option(
                    #     name="RPORT",
                    #     description="Target port",
                    #     option_type=OptionType.PORT,
                    #     required=False,
                    #     default=445,
                    # )

                # -- Lifecycle methods ------------------------------------------------

                async def check(self, session: SessionProtocol) -> CheckResult:
                    """Probe the target to determine if the module is applicable.

                    This method must not make any persistent changes on the target.
                    """
                    # TODO: Implement vulnerability check
                    logger.info("Running check for %s", self.name)
                    return CheckResult.not_vulnerable(
                        details="Check not yet implemented"
                    )

                async def run(self, session: SessionProtocol) -> ModuleResult:
                    """Execute the module's primary action.

                    Returns a ModuleResult with all findings and side-effects.
                    """
                    self.ensure_valid()

                    rhost = self.get_option("RHOST")
                    logger.info("Running %s against %s", self.name, rhost)

                    # TODO: Implement module logic
                    #
                    # Example:
                    #   output = await session.execute("whoami")
                    #   return ModuleResult.ok(output=output)

                    return ModuleResult.ok(
                        output=f"Module {{self.name}} executed (not yet implemented)",
                    )

                async def cleanup(self, session: SessionProtocol) -> bool:
                    """Remove artifacts created by a prior run.

                    Only override if cleanup_supported = True.
                    """
                    # TODO: Implement cleanup if needed
                    return False
        ''')

    @staticmethod
    def _render_test(
        *,
        name: str,
        class_name: str,
        module_path: str,
    ) -> str:
        """Render the test_module.py file."""
        return textwrap.dedent(f'''\
            """
            Tests for {module_path}
            """

            from __future__ import annotations

            import pytest

            from {name}.module import {class_name}


            class Test{class_name}:
                """Unit tests for the {class_name} module."""

                def test_instantiation(self) -> None:
                    """Module can be instantiated without errors."""
                    module = {class_name}()
                    assert module.name == "{module_path}"
                    assert module.description != ""

                def test_has_required_options(self) -> None:
                    """Module registers at least the RHOST option."""
                    module = {class_name}()
                    assert "RHOST" in module.options

                def test_metadata_populated(self) -> None:
                    """Module has essential metadata filled in."""
                    module = {class_name}()
                    assert len(module.authors) > 0
                    assert len(module.target_os) > 0

                def test_validation_fails_without_rhost(self) -> None:
                    """Validation fails when required options are not set."""
                    module = {class_name}()
                    errors = module.validate_options()
                    assert len(errors) > 0

                def test_validation_passes_with_options(self) -> None:
                    """Validation passes when required options are set."""
                    module = {class_name}()
                    module.set_option("RHOST", "192.168.1.1")
                    errors = module.validate_options()
                    assert len(errors) == 0

                def test_info_output(self) -> None:
                    """info() returns a non-empty string."""
                    module = {class_name}()
                    info = module.info()
                    assert isinstance(info, str)
                    assert len(info) > 0

                def test_repr(self) -> None:
                    """repr() returns a meaningful string."""
                    module = {class_name}()
                    r = repr(module)
                    assert "{class_name}" in r
        ''')

    @staticmethod
    def _render_manifest(
        *,
        name: str,
        author: str,
        description: str,
        category: str,
        module_path: str,
    ) -> str:
        """Render the manifest.json file."""
        manifest = {
            "name": name.replace("_", "-"),
            "version": "0.1.0",
            "author": author,
            "description": description,
            "module_paths": [module_path],
            "dependencies": [],
            "min_winxploit_version": "0.1.0",
            "api_version": "1.0",
            "license": "",
            "homepage": "",
            "repository": "",
            "categories": [category],
            "tags": [category, name],
            "entry_point": f"{name}.module",
            "hooks": [],
            "install_hooks": {},
        }
        return json.dumps(manifest, indent=2) + "\n"
