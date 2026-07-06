"""
winxploit.attack_path.visualizer - Attack Graph & Path Visualization
====================================================================

Renders attack graphs and escalation paths in multiple output formats:

- **ASCII art** for direct terminal display, with optional colour markers
  for the current position and highlighted paths.
- **Summary tables** of top-ranked paths with score breakdowns.
- **Step-by-step detail** views for individual paths.
- **HTML export** using inline SVG/CSS for shareable reports.

All rendering methods produce plain strings (no Rich dependency required
at runtime), but output is designed to look good when printed through
Rich's ``Console.print()`` as well.

Usage::

    from winxploit.attack_path.visualizer import GraphVisualizer

    viz = GraphVisualizer()
    print(viz.render_ascii(graph, current_position=src_id))
    print(viz.render_summary(ranked_paths))

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import html as html_module
import logging
import textwrap

from winxploit.attack_path.graph_builder import (
    AttackGraph,
    EdgeStatus,
    EscalationEdge,
    PrivilegeLevel,
    PrivilegeNode,
)
from winxploit.attack_path.path_computer import AttackPath
from winxploit.attack_path.path_scorer import ScoredPath

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_CYAN = "\033[36m"
_MAGENTA = "\033[35m"
_BLUE = "\033[34m"
_BG_GREEN = "\033[42m"
_BG_YELLOW = "\033[43m"
_BG_RED = "\033[41m"


def _colour(text: str, colour_code: str, *, use_colour: bool = True) -> str:
    """Wrap *text* in ANSI colour codes if *use_colour* is ``True``."""
    if not use_colour:
        return text
    return f"{colour_code}{text}{_RESET}"


# ---------------------------------------------------------------------------
# Box-drawing constants
# ---------------------------------------------------------------------------

_BOX_TL = "+"
_BOX_TR = "+"
_BOX_BL = "+"
_BOX_BR = "+"
_BOX_H = "-"
_BOX_V = "|"
_ARROW_R = "-->"
_ARROW_D = "|"
_ARROW_TIP = "v"


# ---------------------------------------------------------------------------
# GraphVisualizer
# ---------------------------------------------------------------------------


class GraphVisualizer:
    """Renders attack graphs and paths for terminal and HTML output.

    Example::

        viz = GraphVisualizer()

        # Full ASCII graph
        print(viz.render_ascii(graph, current_position=src_id))

        # Summary table of ranked paths
        print(viz.render_summary(scored_paths))

        # Detailed view of one path
        print(viz.render_path_detail(path, graph=graph))

        # HTML export
        viz.export_html(graph, "/tmp/attack_graph.html")
    """

    def __init__(self, *, use_colour: bool = True, box_width: int = 28) -> None:
        """Initialise the visualiser.

        Args:
            use_colour: Whether to emit ANSI colour codes (default True).
            box_width:  Character width of node boxes (default 28).
        """
        self.use_colour = use_colour
        self.box_width = max(20, box_width)

    # -- ASCII graph rendering -----------------------------------------------

    def render_ascii(
        self,
        graph: AttackGraph,
        *,
        current_position: str | None = None,
        highlight_path: AttackPath | None = None,
    ) -> str:
        """Render the full attack graph as ASCII art.

        Nodes are drawn as boxes and edges as labelled arrows.  The
        current position is marked with ``[*]`` and optionally coloured
        green.  Highlighted path edges are coloured cyan.

        The layout organises nodes by privilege level (rows) and host
        (columns), producing a top-to-bottom escalation flow.

        Args:
            graph:             The attack graph to render.
            current_position:  Node ID of the operator's current state.
            highlight_path:    Optional path whose edges are highlighted.

        Returns:
            A multi-line ASCII string.
        """
        if graph.node_count == 0:
            return "(empty graph)"

        highlight_edges: set[str] = set()
        if highlight_path:
            highlight_edges = {e.edge_id for e in highlight_path.edges}

        # Group nodes by privilege level.
        levels: dict[PrivilegeLevel, list[PrivilegeNode]] = {}
        for node in graph:
            lvl = node.privilege_level
            levels.setdefault(lvl, []).append(node)

        lines: list[str] = []
        lines.append(self._header_line("Attack Graph", graph))
        lines.append("")

        # Render levels from lowest to highest privilege.
        sorted_levels = sorted(levels.keys(), key=lambda l: l.value)
        for level_idx, level in enumerate(sorted_levels):
            nodes = sorted(levels[level], key=lambda n: n.host)
            level_label = f"[{level.name}]"
            lines.append(
                _colour(f"  {level_label}", _BOLD + _YELLOW, use_colour=self.use_colour)
            )

            # Render each node as a box.
            for node in nodes:
                is_current = (node.node_id == current_position)
                box = self._render_node_box(node, is_current=is_current)
                lines.extend(f"    {line}" for line in box)

                # Render outgoing edges.
                outgoing = graph.get_outgoing_edges(node.node_id)
                for edge in outgoing:
                    is_highlighted = edge.edge_id in highlight_edges
                    arrow = self._render_edge_arrow(edge, is_highlighted=is_highlighted)
                    lines.append(f"      {arrow}")

            if level_idx < len(sorted_levels) - 1:
                lines.append("")

        lines.append("")
        lines.append(self._footer_line(graph, current_position))
        return "\n".join(lines)

    def render_graph_legend(self) -> str:
        """Render a legend explaining the graph symbols.

        Returns:
            A multi-line string with symbol explanations.
        """
        lines = [
            "  Legend:",
            f"    {_colour('[*]', _GREEN + _BOLD, use_colour=self.use_colour)} = Current position",
            f"    {_colour('-->', _CYAN, use_colour=self.use_colour)} = Highlighted path edge",
            f"    {_colour('-->', _DIM, use_colour=self.use_colour)} = Available edge",
            f"    {_colour('[BLOCKED]', _RED, use_colour=self.use_colour)} = Blocked edge",
            f"    {_colour('[FAILED]', _YELLOW, use_colour=self.use_colour)} = Previously failed edge",
            f"    {_colour('[OK]', _GREEN, use_colour=self.use_colour)} = Succeeded edge",
        ]
        return "\n".join(lines)

    # -- Summary table rendering ---------------------------------------------

    def render_summary(
        self,
        scored_paths: list[ScoredPath],
    ) -> str:
        """Render a summary table of ranked paths.

        Columns: Rank, Score, Hops, Probability, OPSEC, Time, Modules.

        Args:
            scored_paths: List of scored and ranked paths.

        Returns:
            A formatted multi-line string.
        """
        if not scored_paths:
            return "  No paths to display."

        # Column headers.
        cols = [
            ("Rank", 6),
            ("Score", 7),
            ("Hops", 6),
            ("Prob", 8),
            ("OPSEC", 7),
            ("Time", 7),
            ("Modules", 50),
        ]

        header = "  ".join(f"{name:<{width}}" for name, width in cols)
        sep = "  ".join("-" * width for _, width in cols)

        lines: list[str] = []
        lines.append(
            _colour("  Path Rankings", _BOLD, use_colour=self.use_colour)
        )
        lines.append(f"  {header}")
        lines.append(f"  {sep}")

        for sp in scored_paths:
            path = sp.path
            modules = " -> ".join(e.module_name for e in path.edges)
            if len(modules) > 50:
                modules = modules[:47] + "..."

            rank_str = f"#{sp.rank}"
            score_str = f"{sp.overall_score:.1f}"
            hops_str = str(path.hop_count)
            prob_str = f"{path.cumulative_prob:.0%}"
            opsec_str = f"{sp.opsec_score:.0f}"
            time_str = f"{path.total_time:.0f}s"

            # Colour-code the score.
            if sp.overall_score >= 70:
                score_display = _colour(score_str, _GREEN, use_colour=self.use_colour)
            elif sp.overall_score >= 40:
                score_display = _colour(score_str, _YELLOW, use_colour=self.use_colour)
            else:
                score_display = _colour(score_str, _RED, use_colour=self.use_colour)

            row = (
                f"  {rank_str:<6}  "
                f"{score_display:<7}  "
                f"{hops_str:<6}  "
                f"{prob_str:<8}  "
                f"{opsec_str:<7}  "
                f"{time_str:<7}  "
                f"{modules}"
            )
            lines.append(row)

        lines.append(f"  {sep}")
        lines.append(f"  {len(scored_paths)} path(s) ranked")
        return "\n".join(lines)

    # -- Path detail rendering -----------------------------------------------

    def render_path_detail(
        self,
        path: AttackPath,
        *,
        graph: AttackGraph | None = None,
        scored: ScoredPath | None = None,
    ) -> str:
        """Render a step-by-step detail view of a single path.

        Args:
            path:   The attack path to render.
            graph:  Optional graph for node display names.
            scored: Optional scored path for score annotations.

        Returns:
            A multi-line string with detailed step breakdowns.
        """
        if not path.edges:
            return "  Empty path -- no steps."

        lines: list[str] = []
        sep = "=" * 70

        lines.append(
            _colour(f"  Path Detail ({path.hop_count} steps)", _BOLD, use_colour=self.use_colour)
        )
        lines.append(f"  {sep}")
        lines.append(f"  Cumulative probability: {path.cumulative_prob:.1%}")
        lines.append(f"  Total OPSEC cost:       {path.total_opsec_cost:.1f}")
        lines.append(f"  Estimated total time:   {path.total_time:.0f}s")
        if scored:
            lines.append(f"  Overall score:          {scored.overall_score:.1f}/100")
        lines.append(f"  {sep}")

        for i, edge in enumerate(path.edges):
            step_num = i + 1
            lines.append("")

            # Step header.
            step_header = f"  Step {step_num}/{path.hop_count}: {edge.module_name}"
            lines.append(
                _colour(step_header, _BOLD + _CYAN, use_colour=self.use_colour)
            )
            lines.append(f"  {'-' * 60}")

            # Source / target labels.
            src_label = edge.source_node_id
            tgt_label = edge.target_node_id
            if graph:
                sn = graph.get_node(edge.source_node_id)
                tn = graph.get_node(edge.target_node_id)
                if sn:
                    src_label = sn.display_name
                if tn:
                    tgt_label = tn.display_name

            lines.append(f"    From:           {src_label}")
            lines.append(f"    To:             {tgt_label}")
            lines.append(
                f"    Privilege:      {edge.source_privilege.name} "
                f"-> {edge.target_privilege.name}"
            )

            # Metrics.
            prob_colour = (
                _GREEN if edge.success_probability >= 0.7
                else _YELLOW if edge.success_probability >= 0.4
                else _RED
            )
            lines.append(
                f"    Probability:    "
                f"{_colour(f'{edge.success_probability:.0%}', prob_colour, use_colour=self.use_colour)}"
            )
            lines.append(f"    OPSEC cost:     {edge.opsec_cost:.1f}")
            lines.append(f"    Speed estimate: {edge.speed_estimate:.0f}s")
            lines.append(f"    Reliability:    {edge.reliability}")

            # Status with colour.
            status_colours = {
                EdgeStatus.AVAILABLE: _DIM,
                EdgeStatus.SUCCEEDED: _GREEN,
                EdgeStatus.FAILED: _YELLOW,
                EdgeStatus.BLOCKED: _RED,
            }
            status_colour = status_colours.get(edge.status, _DIM)
            lines.append(
                f"    Status:         "
                f"{_colour(edge.status.value.upper(), status_colour, use_colour=self.use_colour)}"
            )

            # Prerequisites.
            if edge.prerequisites:
                lines.append(f"    Prerequisites:  {', '.join(edge.prerequisites)}")
            else:
                lines.append("    Prerequisites:  None")

            # MITRE techniques.
            if edge.mitre_techniques:
                lines.append(f"    MITRE ATT&CK:   {', '.join(edge.mitre_techniques)}")

            # Edge score (if available).
            if scored and i < len(scored.edge_scores):
                es = scored.edge_scores[i]
                lines.append(
                    f"    Edge score:     {es.get('overall', 0):.1f} "
                    f"(rel={es.get('reliability', 0):.0f}, "
                    f"ops={es.get('opsec', 0):.0f}, "
                    f"spd={es.get('speed', 0):.0f}, "
                    f"det={es.get('detection_risk', 0):.0f})"
                )

        lines.append("")
        lines.append(f"  {sep}")
        return "\n".join(lines)

    # -- HTML export ---------------------------------------------------------

    def export_html(
        self,
        graph: AttackGraph,
        output_path: str,
        *,
        title: str = "Winxploit Attack Graph",
        highlight_path: AttackPath | None = None,
        current_position: str | None = None,
    ) -> str:
        """Export the attack graph as a standalone HTML file.

        The HTML uses inline SVG for the graph layout and CSS for styling.
        No external dependencies are required to view the file.

        Args:
            graph:             The attack graph to export.
            output_path:       File path to write the HTML to.
            title:             HTML page title.
            highlight_path:    Optional path to highlight in the SVG.
            current_position:  Node ID of the current position.

        Returns:
            The *output_path* string (for chaining convenience).
        """
        highlight_edges: set[str] = set()
        if highlight_path:
            highlight_edges = {e.edge_id for e in highlight_path.edges}

        # Compute layout positions.
        positions = self._compute_svg_positions(graph)

        # Build SVG content.
        svg_width = 900
        svg_height = max(600, len(graph.nodes) * 80 + 100)
        svg_elements: list[str] = []

        # Draw edges first (below nodes).
        for edge in graph.edges.values():
            src_pos = positions.get(edge.source_node_id, (50, 50))
            tgt_pos = positions.get(edge.target_node_id, (50, 150))
            is_hl = edge.edge_id in highlight_edges
            svg_elements.append(
                self._svg_edge(edge, src_pos, tgt_pos, is_highlighted=is_hl)
            )

        # Draw nodes.
        for node_id, node in graph.nodes.items():
            pos = positions.get(node_id, (50, 50))
            is_current = (node_id == current_position)
            svg_elements.append(self._svg_node(node, pos, is_current=is_current))

        svg_body = "\n".join(svg_elements)

        html_content = self._html_template(
            title=title,
            svg_width=svg_width,
            svg_height=svg_height,
            svg_body=svg_body,
            graph=graph,
        )

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info("Exported HTML graph to %s", output_path)
        return output_path

    # -- Internal: node box rendering ----------------------------------------

    def _render_node_box(
        self,
        node: PrivilegeNode,
        *,
        is_current: bool = False,
    ) -> list[str]:
        """Render a single node as an ASCII box."""
        w = self.box_width
        inner = w - 2  # Space inside the box borders.

        # Label text.
        user_short = node.user_context
        if len(user_short) > inner:
            user_short = user_short[: inner - 3] + "..."

        host_short = node.host
        if len(host_short) > inner:
            host_short = host_short[: inner - 3] + "..."

        marker = "[*] " if is_current else ""
        line1 = f"{marker}{user_short}"
        line2 = f"@{host_short} [{node.integrity_level.value}]"

        # Pad lines.
        line1 = line1[:inner].ljust(inner)
        line2 = line2[:inner].ljust(inner)

        # Build box.
        top = f"{_BOX_TL}{_BOX_H * inner}{_BOX_TR}"
        mid1 = f"{_BOX_V}{line1}{_BOX_V}"
        mid2 = f"{_BOX_V}{line2}{_BOX_V}"
        bot = f"{_BOX_BL}{_BOX_H * inner}{_BOX_BR}"

        colour = _GREEN + _BOLD if is_current else ""
        return [
            _colour(top, colour, use_colour=self.use_colour),
            _colour(mid1, colour, use_colour=self.use_colour),
            _colour(mid2, colour, use_colour=self.use_colour),
            _colour(bot, colour, use_colour=self.use_colour),
        ]

    def _render_edge_arrow(
        self,
        edge: EscalationEdge,
        *,
        is_highlighted: bool = False,
    ) -> str:
        """Render a single edge as a labelled arrow."""
        status_labels = {
            EdgeStatus.AVAILABLE: "",
            EdgeStatus.SUCCEEDED: " [OK]",
            EdgeStatus.FAILED: " [FAILED]",
            EdgeStatus.BLOCKED: " [BLOCKED]",
        }
        status_label = status_labels.get(edge.status, "")
        prob = f"{edge.success_probability:.0%}"
        label = f"{edge.module_name} ({prob}){status_label}"

        if is_highlighted:
            colour = _CYAN + _BOLD
        elif edge.status == EdgeStatus.BLOCKED:
            colour = _RED
        elif edge.status == EdgeStatus.FAILED:
            colour = _YELLOW
        elif edge.status == EdgeStatus.SUCCEEDED:
            colour = _GREEN
        else:
            colour = _DIM

        arrow = f"{_ARROW_R} {label}"
        return _colour(arrow, colour, use_colour=self.use_colour)

    def _header_line(self, title: str, graph: AttackGraph) -> str:
        """Build the header line for ASCII graph rendering."""
        hosts = ", ".join(graph.get_hosts()) or "none"
        return _colour(
            f"  {title}  ({graph.node_count} nodes, {graph.edge_count} edges, hosts: {hosts})",
            _BOLD,
            use_colour=self.use_colour,
        )

    def _footer_line(
        self,
        graph: AttackGraph,
        current_position: str | None,
    ) -> str:
        """Build the footer line for ASCII graph rendering."""
        parts: list[str] = []
        if current_position:
            node = graph.get_node(current_position)
            if node:
                parts.append(f"Current: {node.display_name}")
        avail = sum(
            1 for e in graph.edges.values()
            if e.status == EdgeStatus.AVAILABLE
        )
        parts.append(f"Available edges: {avail}")
        return "  " + " | ".join(parts)

    # -- Internal: SVG helpers -----------------------------------------------

    def _compute_svg_positions(
        self,
        graph: AttackGraph,
    ) -> dict[str, tuple[int, int]]:
        """Compute SVG (x, y) positions for each node.

        Layout strategy: group by privilege level (y-axis) and host
        (x-axis), evenly spaced.
        """
        positions: dict[str, tuple[int, int]] = {}

        # Collect levels and hosts.
        levels: dict[PrivilegeLevel, list[PrivilegeNode]] = {}
        hosts: list[str] = []
        for node in graph:
            levels.setdefault(node.privilege_level, []).append(node)
            if node.host not in hosts:
                hosts.append(node.host)

        # Level Y positions (bottom = low priv, top = high priv).
        sorted_levels = sorted(levels.keys(), key=lambda l: l.value)
        level_y: dict[PrivilegeLevel, int] = {}
        y_start = 80
        y_step = 120
        for i, level in enumerate(reversed(sorted_levels)):
            level_y[level] = y_start + i * y_step

        # Host X positions.
        host_x: dict[str, int] = {}
        x_start = 120
        x_step = 200
        for i, host in enumerate(sorted(hosts)):
            host_x[host] = x_start + i * x_step

        for node in graph:
            x = host_x.get(node.host, x_start)
            y = level_y.get(node.privilege_level, y_start)
            # Offset within same level/host.
            same = [
                n for n in levels.get(node.privilege_level, [])
                if n.host == node.host
            ]
            idx = same.index(node) if node in same else 0
            positions[node.node_id] = (x + idx * 30, y + idx * 15)

        return positions

    def _svg_node(
        self,
        node: PrivilegeNode,
        pos: tuple[int, int],
        *,
        is_current: bool = False,
    ) -> str:
        """Generate SVG markup for a single node."""
        x, y = pos
        w, h = 160, 50
        fill = "#2ecc71" if is_current else self._level_colour(node.privilege_level)
        stroke = "#27ae60" if is_current else "#555"
        text_colour = "#fff" if is_current else "#333"

        label = html_module.escape(node.user_context)
        sublabel = html_module.escape(f"{node.host} [{node.integrity_level.value}]")

        marker = " [*]" if is_current else ""
        return textwrap.dedent(f"""\
            <g>
              <rect x="{x}" y="{y}" width="{w}" height="{h}"
                    rx="6" ry="6" fill="{fill}" stroke="{stroke}"
                    stroke-width="2"/>
              <text x="{x + w // 2}" y="{y + 20}"
                    text-anchor="middle" font-size="11"
                    fill="{text_colour}" font-family="monospace">
                {label}{html_module.escape(marker)}
              </text>
              <text x="{x + w // 2}" y="{y + 37}"
                    text-anchor="middle" font-size="9"
                    fill="{text_colour}" font-family="monospace">
                {sublabel}
              </text>
            </g>""")

    def _svg_edge(
        self,
        edge: EscalationEdge,
        src_pos: tuple[int, int],
        tgt_pos: tuple[int, int],
        *,
        is_highlighted: bool = False,
    ) -> str:
        """Generate SVG markup for a single edge."""
        x1, y1 = src_pos[0] + 80, src_pos[1] + 50  # Bottom-centre of source.
        x2, y2 = tgt_pos[0] + 80, tgt_pos[1]        # Top-centre of target.

        colour = "#3498db" if is_highlighted else "#999"
        width = "3" if is_highlighted else "1.5"
        label = html_module.escape(
            f"{edge.module_name} ({edge.success_probability:.0%})"
        )
        mid_x = (x1 + x2) // 2
        mid_y = (y1 + y2) // 2

        return textwrap.dedent(f"""\
            <g>
              <line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"
                    stroke="{colour}" stroke-width="{width}"
                    marker-end="url(#arrowhead)"/>
              <text x="{mid_x}" y="{mid_y - 5}"
                    text-anchor="middle" font-size="8"
                    fill="{colour}" font-family="monospace">
                {label}
              </text>
            </g>""")

    @staticmethod
    def _level_colour(level: PrivilegeLevel) -> str:
        """Return a fill colour for a node based on privilege level."""
        colours = {
            PrivilegeLevel.GUEST: "#ecf0f1",
            PrivilegeLevel.USER: "#bdc3c7",
            PrivilegeLevel.POWER_USER: "#f39c12",
            PrivilegeLevel.ADMIN: "#e74c3c",
            PrivilegeLevel.SYSTEM: "#8e44ad",
        }
        return colours.get(level, "#95a5a6")

    @staticmethod
    def _html_template(
        *,
        title: str,
        svg_width: int,
        svg_height: int,
        svg_body: str,
        graph: AttackGraph,
    ) -> str:
        """Generate the complete HTML document."""
        safe_title = html_module.escape(title)
        return textwrap.dedent(f"""\
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8"/>
              <title>{safe_title}</title>
              <style>
                body {{
                  font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                  background: #1a1a2e;
                  color: #e0e0e0;
                  margin: 20px;
                }}
                h1 {{
                  color: #3498db;
                  border-bottom: 2px solid #3498db;
                  padding-bottom: 10px;
                }}
                .stats {{
                  background: #16213e;
                  padding: 15px;
                  border-radius: 8px;
                  margin-bottom: 20px;
                  display: inline-block;
                }}
                .stats span {{
                  margin-right: 20px;
                  font-size: 14px;
                }}
                .stats .label {{
                  color: #999;
                }}
                .stats .value {{
                  color: #3498db;
                  font-weight: bold;
                }}
                svg {{
                  background: #0f3460;
                  border-radius: 8px;
                  border: 1px solid #333;
                }}
                .footer {{
                  margin-top: 20px;
                  font-size: 11px;
                  color: #666;
                }}
              </style>
            </head>
            <body>
              <h1>{safe_title}</h1>
              <div class="stats">
                <span><span class="label">Nodes:</span> <span class="value">{graph.node_count}</span></span>
                <span><span class="label">Edges:</span> <span class="value">{graph.edge_count}</span></span>
                <span><span class="label">Hosts:</span> <span class="value">{', '.join(graph.get_hosts())}</span></span>
              </div>
              <div>
                <svg width="{svg_width}" height="{svg_height}"
                     xmlns="http://www.w3.org/2000/svg">
                  <defs>
                    <marker id="arrowhead" markerWidth="10" markerHeight="7"
                            refX="10" refY="3.5" orient="auto">
                      <polygon points="0 0, 10 3.5, 0 7" fill="#999"/>
                    </marker>
                  </defs>
                  {svg_body}
                </svg>
              </div>
              <div class="footer">
                Generated by Winxploit Attack Path Visualizer
              </div>
            </body>
            </html>
        """)

    # -- Utility: render compact module chain --------------------------------

    @staticmethod
    def render_module_chain(path: AttackPath) -> str:
        """Render a compact one-line module chain for inline display.

        Example output::

            user -> [potato/godpotato] -> system

        Args:
            path: The attack path.

        Returns:
            A single-line string.
        """
        if not path.edges:
            return "(empty path)"

        parts: list[str] = []
        first = path.edges[0]
        parts.append(first.source_privilege.name.lower())
        for edge in path.edges:
            parts.append(f"[{edge.module_name}]")
            parts.append(edge.target_privilege.name.lower())

        # Deduplicate consecutive privilege labels.
        deduped: list[str] = [parts[0]]
        for p in parts[1:]:
            if p != deduped[-1]:
                deduped.append(p)

        return " -> ".join(deduped)
