"""
winxploit.scripting.parser - Resource Script Parser
====================================================

Parses ``.wxrc`` resource script files into an AST-like structure of
:class:`ScriptLine` and :class:`ScriptBlock` nodes that the
:class:`~winxploit.scripting.engine.ScriptEngine` can traverse and execute.

Supported syntax:

* One command per line.
* ``#`` comments and blank lines are ignored.
* ``set_var NAME value`` -- define a custom variable.
* ``if ${VAR} == value`` / ``elif`` / ``else`` / ``endif`` -- conditional blocks.
* ``foreach ITEM in ${LIST}`` / ``endforeach`` -- loop blocks.
* ``on_error continue|stop|skip_module`` -- error handling directives.
* ``sleep <seconds>`` -- pause execution.
* ``echo <message>`` -- print script output.
* ``include <file>`` -- include another script.
* ``${VAR_NAME}`` variable substitution.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

logger = logging.getLogger("winxploit.scripting.parser")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class DirectiveType(StrEnum):
    """Classification of script directives."""

    COMMAND = "command"
    COMMENT = "comment"
    BLANK = "blank"
    SET_VAR = "set_var"
    IF = "if"
    ELIF = "elif"
    ELSE = "else"
    ENDIF = "endif"
    FOREACH = "foreach"
    ENDFOREACH = "endforeach"
    ON_ERROR = "on_error"
    SLEEP = "sleep"
    ECHO = "echo"
    INCLUDE = "include"


class OnErrorAction(StrEnum):
    """Behaviour when a command fails during script execution."""

    CONTINUE = "continue"
    STOP = "stop"
    SKIP_MODULE = "skip_module"


class ComparisonOp(StrEnum):
    """Supported comparison operators for ``if`` conditions."""

    EQ = "=="
    NEQ = "!="
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    GT = ">"
    LT = "<"
    GE = ">="
    LE = "<="


# ---------------------------------------------------------------------------
# AST nodes
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ScriptLine:
    """Represents a single parsed line from a resource script.

    Attributes:
        line_number:     1-based line number in the source file.
        raw_text:        The original line text (stripped of trailing newline).
        command:         The primary command or directive keyword.
        args:            Positional arguments following the command.
        directive_type:  Classification of this line.
        source_file:     Path to the script file this line came from.
    """

    line_number: int
    raw_text: str
    command: str
    args: list[str] = field(default_factory=list)
    directive_type: DirectiveType = DirectiveType.COMMAND
    source_file: str = ""

    def __repr__(self) -> str:
        return (
            f"<ScriptLine L{self.line_number} "
            f"type={self.directive_type.value} "
            f"cmd={self.command!r}>"
        )


@dataclass(slots=True)
class Condition:
    """A parsed conditional expression for ``if`` / ``elif`` blocks.

    Attributes:
        left:     Left-hand side expression (may contain ``${VAR}`` refs).
        operator: Comparison operator.
        right:    Right-hand side expression.
        raw:      The raw condition string for debugging.
    """

    left: str
    operator: ComparisonOp
    right: str
    raw: str = ""

    def __repr__(self) -> str:
        return f"<Condition {self.left!r} {self.operator.value} {self.right!r}>"


@dataclass(slots=True)
class IfBranch:
    """A single branch within an if/elif/else block.

    Attributes:
        condition:  The condition to evaluate (``None`` for ``else``).
        body:       List of script nodes in this branch.
        line_number: Line where the branch starts.
    """

    condition: Condition | None
    body: list[ScriptLine | ScriptBlock] = field(default_factory=list)
    line_number: int = 0


@dataclass(slots=True)
class ScriptBlock:
    """A block of script lines grouped by a control-flow directive.

    Used for ``if``/``elif``/``else``/``endif`` and ``foreach``/``endforeach``
    constructs.

    Attributes:
        block_type:       ``"if"`` or ``"foreach"``.
        branches:         For ``if`` blocks -- ordered list of
                          :class:`IfBranch` objects.
        loop_var:         For ``foreach`` -- the iteration variable name.
        loop_source:      For ``foreach`` -- the source expression (e.g.
                          ``"${HOSTS}"``).
        body:             For ``foreach`` -- the loop body.
        line_number:      Line where the block opens.
        end_line_number:  Line where the block closes.
        source_file:      Path to the source file.
    """

    block_type: str  # "if" | "foreach"
    branches: list[IfBranch] = field(default_factory=list)
    loop_var: str = ""
    loop_source: str = ""
    body: list[ScriptLine | ScriptBlock] = field(default_factory=list)
    line_number: int = 0
    end_line_number: int = 0
    source_file: str = ""

    def __repr__(self) -> str:
        if self.block_type == "if":
            branch_count = len(self.branches)
            return (
                f"<ScriptBlock type=if branches={branch_count} "
                f"L{self.line_number}-L{self.end_line_number}>"
            )
        return (
            f"<ScriptBlock type=foreach var={self.loop_var!r} "
            f"L{self.line_number}-L{self.end_line_number}>"
        )


@dataclass(slots=True)
class ParseError:
    """Records a single parse error with location context.

    Attributes:
        line_number:  1-based line number where the error occurred.
        message:      Human-readable error description.
        source_file:  Path to the script file.
    """

    line_number: int
    message: str
    source_file: str = ""

    def __str__(self) -> str:
        loc = f"{self.source_file}:" if self.source_file else ""
        return f"{loc}{self.line_number}: {self.message}"


@dataclass(slots=True)
class ParseResult:
    """The complete result of parsing a resource script.

    Attributes:
        nodes:   The top-level AST nodes.
        errors:  Any syntax errors encountered.
        source:  Path to the parsed file.
    """

    nodes: list[ScriptLine | ScriptBlock] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)
    source: str = ""

    @property
    def is_valid(self) -> bool:
        """Return ``True`` if no parse errors were found."""
        return len(self.errors) == 0


# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

_VAR_REF_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_IF_PATTERN = re.compile(
    r"^if\s+(.+?)\s*(==|!=|>=?|<=?|contains|startswith|endswith)\s*(.+)$",
    re.IGNORECASE,
)
_ELIF_PATTERN = re.compile(
    r"^elif\s+(.+?)\s*(==|!=|>=?|<=?|contains|startswith|endswith)\s*(.+)$",
    re.IGNORECASE,
)
_FOREACH_PATTERN = re.compile(
    r"^foreach\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+)$",
    re.IGNORECASE,
)
_SET_VAR_PATTERN = re.compile(
    r"^set_var\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$",
    re.IGNORECASE,
)
_ON_ERROR_PATTERN = re.compile(
    r"^on_error\s+(continue|stop|skip_module)$",
    re.IGNORECASE,
)
_SLEEP_PATTERN = re.compile(r"^sleep\s+(\d+(?:\.\d+)?)$", re.IGNORECASE)
_ECHO_PATTERN = re.compile(r"^echo\s+(.+)$", re.IGNORECASE)
_INCLUDE_PATTERN = re.compile(r"^include\s+(.+)$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# ScriptParser
# ---------------------------------------------------------------------------


class ScriptParser:
    """Parse ``.wxrc`` resource script files into an AST-like structure.

    The parser reads a script file, tokenises each line, validates the
    structure of control-flow blocks, and returns a :class:`ParseResult`
    containing an ordered list of :class:`ScriptLine` and :class:`ScriptBlock`
    nodes.

    Usage::

        parser = ScriptParser()
        result = parser.parse("/path/to/script.wxrc")
        if result.is_valid:
            for node in result.nodes:
                ...

    The parser does **not** execute any commands; that is the job of
    :class:`~winxploit.scripting.engine.ScriptEngine`.
    """

    def __init__(self) -> None:
        self._errors: list[ParseError] = []
        self._source_file: str = ""

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def parse(self, script_path: str) -> ParseResult:
        """Parse a resource script file into AST nodes.

        Args:
            script_path: Filesystem path to the ``.wxrc`` script.

        Returns:
            A :class:`ParseResult` with the parsed nodes and any errors.

        Raises:
            FileNotFoundError: If *script_path* does not exist.
        """
        path = Path(script_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Script file not found: {script_path}")

        self._errors = []
        self._source_file = str(path)

        raw_lines = path.read_text(encoding="utf-8").splitlines()
        tokenised = self._tokenise_lines(raw_lines)
        nodes = self._build_ast(tokenised)

        return ParseResult(
            nodes=nodes,
            errors=list(self._errors),
            source=str(path),
        )

    def parse_string(self, script_text: str, source: str = "<string>") -> ParseResult:
        """Parse a script from a raw string instead of a file.

        Args:
            script_text: The script content.
            source:      Label for error messages.

        Returns:
            A :class:`ParseResult`.
        """
        self._errors = []
        self._source_file = source

        raw_lines = script_text.splitlines()
        tokenised = self._tokenise_lines(raw_lines)
        nodes = self._build_ast(tokenised)

        return ParseResult(
            nodes=nodes,
            errors=list(self._errors),
            source=source,
        )

    def validate(self, script_path: str) -> list[ParseError]:
        """Validate a script file and return any errors.

        This is a convenience wrapper around :meth:`parse` that discards the
        AST and returns only the error list.

        Args:
            script_path: Filesystem path to the script.

        Returns:
            A list of :class:`ParseError` objects (empty if valid).
        """
        result = self.parse(script_path)
        return result.errors

    # ------------------------------------------------------------------
    # Tokenisation
    # ------------------------------------------------------------------

    def _tokenise_lines(self, raw_lines: list[str]) -> list[ScriptLine]:
        """Convert raw text lines into :class:`ScriptLine` tokens."""
        tokens: list[ScriptLine] = []

        for idx, raw in enumerate(raw_lines, start=1):
            stripped = raw.strip()

            # Blank lines
            if not stripped:
                tokens.append(
                    ScriptLine(
                        line_number=idx,
                        raw_text=raw,
                        command="",
                        directive_type=DirectiveType.BLANK,
                        source_file=self._source_file,
                    )
                )
                continue

            # Comments
            if stripped.startswith("#"):
                tokens.append(
                    ScriptLine(
                        line_number=idx,
                        raw_text=raw,
                        command=stripped,
                        directive_type=DirectiveType.COMMENT,
                        source_file=self._source_file,
                    )
                )
                continue

            # Strip inline comments (only if # is preceded by whitespace)
            inline_comment_idx = self._find_inline_comment(stripped)
            if inline_comment_idx >= 0:
                stripped = stripped[:inline_comment_idx].rstrip()

            token = self._classify_line(idx, raw, stripped)
            tokens.append(token)

        return tokens

    def _find_inline_comment(self, line: str) -> int:
        """Find the position of an inline comment ``#`` that is not inside quotes.

        Returns -1 if no inline comment is found.
        """
        in_single = False
        in_double = False
        for i, ch in enumerate(line):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double and i > 0:
                # Must be preceded by whitespace to count as comment
                if line[i - 1] in (" ", "\t"):
                    return i
        return -1

    def _classify_line(
        self, line_number: int, raw: str, stripped: str
    ) -> ScriptLine:
        """Determine the directive type and parse arguments for a line."""
        lower = stripped.lower()

        # --- Control-flow keywords ---

        # if <condition>
        m = _IF_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="if",
                args=[m.group(1).strip(), m.group(2), m.group(3).strip()],
                directive_type=DirectiveType.IF,
                source_file=self._source_file,
            )

        # elif <condition>
        m = _ELIF_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="elif",
                args=[m.group(1).strip(), m.group(2), m.group(3).strip()],
                directive_type=DirectiveType.ELIF,
                source_file=self._source_file,
            )

        # else
        if lower == "else":
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="else",
                directive_type=DirectiveType.ELSE,
                source_file=self._source_file,
            )

        # endif
        if lower == "endif":
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="endif",
                directive_type=DirectiveType.ENDIF,
                source_file=self._source_file,
            )

        # foreach VAR in EXPR
        m = _FOREACH_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="foreach",
                args=[m.group(1), m.group(2).strip()],
                directive_type=DirectiveType.FOREACH,
                source_file=self._source_file,
            )

        # endforeach
        if lower == "endforeach":
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="endforeach",
                directive_type=DirectiveType.ENDFOREACH,
                source_file=self._source_file,
            )

        # --- Directives ---

        # set_var NAME value
        m = _SET_VAR_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="set_var",
                args=[m.group(1), m.group(2)],
                directive_type=DirectiveType.SET_VAR,
                source_file=self._source_file,
            )

        # on_error <action>
        m = _ON_ERROR_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="on_error",
                args=[m.group(1).lower()],
                directive_type=DirectiveType.ON_ERROR,
                source_file=self._source_file,
            )

        # sleep <seconds>
        m = _SLEEP_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="sleep",
                args=[m.group(1)],
                directive_type=DirectiveType.SLEEP,
                source_file=self._source_file,
            )

        # echo <message>
        m = _ECHO_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="echo",
                args=[m.group(1)],
                directive_type=DirectiveType.ECHO,
                source_file=self._source_file,
            )

        # include <file>
        m = _INCLUDE_PATTERN.match(stripped)
        if m:
            return ScriptLine(
                line_number=line_number,
                raw_text=raw,
                command="include",
                args=[m.group(1).strip()],
                directive_type=DirectiveType.INCLUDE,
                source_file=self._source_file,
            )

        # --- Generic command ---
        parts = self._split_command(stripped)
        return ScriptLine(
            line_number=line_number,
            raw_text=raw,
            command=parts[0] if parts else stripped,
            args=parts[1:] if len(parts) > 1 else [],
            directive_type=DirectiveType.COMMAND,
            source_file=self._source_file,
        )

    @staticmethod
    def _split_command(text: str) -> list[str]:
        """Split a command line respecting quoted strings."""
        parts: list[str] = []
        current: list[str] = []
        in_single = False
        in_double = False

        for ch in text:
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch in (" ", "\t") and not in_single and not in_double:
                if current:
                    parts.append("".join(current))
                    current = []
                continue
            else:
                current.append(ch)

        if current:
            parts.append("".join(current))

        return parts

    # ------------------------------------------------------------------
    # AST construction
    # ------------------------------------------------------------------

    def _build_ast(
        self, tokens: list[ScriptLine]
    ) -> list[ScriptLine | ScriptBlock]:
        """Build nested AST from flat token list, handling block nesting."""
        nodes: list[ScriptLine | ScriptBlock] = []
        idx = 0

        while idx < len(tokens):
            token = tokens[idx]

            # Skip blanks and comments at AST level
            if token.directive_type in (DirectiveType.BLANK, DirectiveType.COMMENT):
                idx += 1
                continue

            # If block
            if token.directive_type == DirectiveType.IF:
                block, consumed = self._parse_if_block(tokens, idx)
                if block is not None:
                    nodes.append(block)
                idx += consumed
                continue

            # Foreach block
            if token.directive_type == DirectiveType.FOREACH:
                block, consumed = self._parse_foreach_block(tokens, idx)
                if block is not None:
                    nodes.append(block)
                idx += consumed
                continue

            # Stray closing directives
            if token.directive_type in (
                DirectiveType.ELIF,
                DirectiveType.ELSE,
                DirectiveType.ENDIF,
            ):
                self._error(
                    token.line_number,
                    f"Unexpected '{token.command}' without matching 'if'",
                )
                idx += 1
                continue

            if token.directive_type == DirectiveType.ENDFOREACH:
                self._error(
                    token.line_number,
                    "Unexpected 'endforeach' without matching 'foreach'",
                )
                idx += 1
                continue

            # Regular line
            nodes.append(token)
            idx += 1

        return nodes

    def _parse_if_block(
        self, tokens: list[ScriptLine], start: int
    ) -> tuple[ScriptBlock | None, int]:
        """Parse an ``if`` / ``elif`` / ``else`` / ``endif`` block.

        Returns the constructed block and the number of tokens consumed.
        """
        opening = tokens[start]
        condition = self._parse_condition(opening)
        if condition is None:
            self._error(
                opening.line_number,
                f"Invalid condition syntax: {opening.raw_text.strip()}",
            )
            return None, 1

        block = ScriptBlock(
            block_type="if",
            line_number=opening.line_number,
            source_file=self._source_file,
        )
        current_branch = IfBranch(
            condition=condition, line_number=opening.line_number
        )
        block.branches.append(current_branch)

        idx = start + 1
        while idx < len(tokens):
            token = tokens[idx]

            if token.directive_type in (DirectiveType.BLANK, DirectiveType.COMMENT):
                idx += 1
                continue

            # Nested if
            if token.directive_type == DirectiveType.IF:
                nested, consumed = self._parse_if_block(tokens, idx)
                if nested is not None:
                    current_branch.body.append(nested)
                idx += consumed
                continue

            # Nested foreach
            if token.directive_type == DirectiveType.FOREACH:
                nested, consumed = self._parse_foreach_block(tokens, idx)
                if nested is not None:
                    current_branch.body.append(nested)
                idx += consumed
                continue

            # elif
            if token.directive_type == DirectiveType.ELIF:
                cond = self._parse_condition(token)
                if cond is None:
                    self._error(
                        token.line_number,
                        f"Invalid elif condition: {token.raw_text.strip()}",
                    )
                    idx += 1
                    continue
                current_branch = IfBranch(
                    condition=cond, line_number=token.line_number
                )
                block.branches.append(current_branch)
                idx += 1
                continue

            # else
            if token.directive_type == DirectiveType.ELSE:
                current_branch = IfBranch(
                    condition=None, line_number=token.line_number
                )
                block.branches.append(current_branch)
                idx += 1
                continue

            # endif
            if token.directive_type == DirectiveType.ENDIF:
                block.end_line_number = token.line_number
                return block, idx - start + 1

            # Regular line inside the branch
            current_branch.body.append(token)
            idx += 1

        # Reached end of file without endif
        self._error(
            opening.line_number,
            "Unterminated 'if' block -- missing 'endif'",
        )
        block.end_line_number = tokens[-1].line_number if tokens else opening.line_number
        return block, idx - start

    def _parse_foreach_block(
        self, tokens: list[ScriptLine], start: int
    ) -> tuple[ScriptBlock | None, int]:
        """Parse a ``foreach`` / ``endforeach`` block.

        Returns the constructed block and the number of tokens consumed.
        """
        opening = tokens[start]
        if len(opening.args) < 2:
            self._error(
                opening.line_number,
                f"Invalid foreach syntax: {opening.raw_text.strip()}",
            )
            return None, 1

        block = ScriptBlock(
            block_type="foreach",
            loop_var=opening.args[0],
            loop_source=opening.args[1],
            line_number=opening.line_number,
            source_file=self._source_file,
        )

        idx = start + 1
        while idx < len(tokens):
            token = tokens[idx]

            if token.directive_type in (DirectiveType.BLANK, DirectiveType.COMMENT):
                idx += 1
                continue

            # Nested if
            if token.directive_type == DirectiveType.IF:
                nested, consumed = self._parse_if_block(tokens, idx)
                if nested is not None:
                    block.body.append(nested)
                idx += consumed
                continue

            # Nested foreach
            if token.directive_type == DirectiveType.FOREACH:
                nested, consumed = self._parse_foreach_block(tokens, idx)
                if nested is not None:
                    block.body.append(nested)
                idx += consumed
                continue

            # endforeach
            if token.directive_type == DirectiveType.ENDFOREACH:
                block.end_line_number = token.line_number
                return block, idx - start + 1

            # Regular line inside the loop
            block.body.append(token)
            idx += 1

        # Reached end of file without endforeach
        self._error(
            opening.line_number,
            "Unterminated 'foreach' block -- missing 'endforeach'",
        )
        block.end_line_number = tokens[-1].line_number if tokens else opening.line_number
        return block, idx - start

    @staticmethod
    def _parse_condition(token: ScriptLine) -> Condition | None:
        """Extract a :class:`Condition` from an ``if`` or ``elif`` token."""
        if len(token.args) < 3:
            return None
        left = token.args[0]
        try:
            op = ComparisonOp(token.args[1])
        except ValueError:
            return None
        right = token.args[2]
        return Condition(
            left=left,
            operator=op,
            right=right,
            raw=token.raw_text.strip(),
        )

    # ------------------------------------------------------------------
    # Error helpers
    # ------------------------------------------------------------------

    def _error(self, line_number: int, message: str) -> None:
        """Record a parse error."""
        err = ParseError(
            line_number=line_number,
            message=message,
            source_file=self._source_file,
        )
        self._errors.append(err)
        logger.warning("Parse error at %s", err)

    # ------------------------------------------------------------------
    # Static helpers
    # ------------------------------------------------------------------

    @staticmethod
    def extract_variable_references(text: str) -> list[str]:
        """Return all ``${VAR_NAME}`` references found in *text*.

        Args:
            text: The text to scan.

        Returns:
            A list of variable names (without the ``${}`` wrapper).
        """
        return _VAR_REF_PATTERN.findall(text)

    @staticmethod
    def contains_variables(text: str) -> bool:
        """Return ``True`` if *text* contains any ``${VAR}`` references."""
        return bool(_VAR_REF_PATTERN.search(text))
