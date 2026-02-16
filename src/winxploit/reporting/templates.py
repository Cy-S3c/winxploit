"""
winxploit.reporting.templates - Report Template Management
===========================================================

Provides template management for the reporting engine, including:

* :class:`ReportTemplate` dataclass representing a complete report template
  (Jinja2 template string plus CSS).
* :class:`TemplateManager` for loading built-in and user-defined templates
  from ``~/.winxploit/templates/``.
* :class:`ExecutiveSummaryGenerator` for auto-generating executive summary
  text from engagement statistics.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("winxploit.reporting.templates")

# ---------------------------------------------------------------------------
# User template directory
# ---------------------------------------------------------------------------

DEFAULT_TEMPLATE_DIR: Path = Path.home() / ".winxploit" / "templates"


# ---------------------------------------------------------------------------
# ReportTemplate
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ReportTemplate:
    """A named report template consisting of a Jinja2 template and CSS.

    Attributes:
        name:             Machine-friendly template identifier.
        description:      Human-readable description of the template.
        template_string:  The Jinja2 HTML template source.
        css_string:       Embedded CSS for the report.
        metadata:         Optional metadata dict (author, version, etc.).
    """

    name: str
    description: str
    template_string: str
    css_string: str
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Default CSS
# ---------------------------------------------------------------------------

DEFAULT_CSS: str = """\
/* Winxploit Report - Professional Dark Theme */
:root {
    --bg-primary: #0d1117;
    --bg-secondary: #161b22;
    --bg-tertiary: #21262d;
    --bg-card: #1c2128;
    --border-primary: #30363d;
    --border-secondary: #21262d;
    --text-primary: #e6edf3;
    --text-secondary: #8b949e;
    --text-muted: #6e7681;
    --accent-red: #f85149;
    --accent-orange: #db6d28;
    --accent-yellow: #e3b341;
    --accent-green: #3fb950;
    --accent-blue: #58a6ff;
    --accent-purple: #bc8cff;
    --accent-cyan: #39d2c0;
    --severity-critical: #ff4757;
    --severity-high: #ff6b6b;
    --severity-medium: #ffa502;
    --severity-low: #ffd43b;
    --severity-info: #58a6ff;
    --font-mono: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'Consolas', monospace;
    --font-sans: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
}

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: var(--font-sans);
    background-color: var(--bg-primary);
    color: var(--text-primary);
    line-height: 1.6;
    font-size: 14px;
}

.report-container {
    max-width: 1200px;
    margin: 0 auto;
    padding: 2rem;
}

/* Cover Page */
.cover-page {
    text-align: center;
    padding: 4rem 2rem;
    border-bottom: 2px solid var(--accent-blue);
    margin-bottom: 3rem;
}

.cover-page h1 {
    font-size: 2.5rem;
    font-weight: 700;
    color: var(--accent-blue);
    margin-bottom: 0.5rem;
    letter-spacing: -0.02em;
}

.cover-page .subtitle {
    font-size: 1.25rem;
    color: var(--text-secondary);
    margin-bottom: 2rem;
}

.cover-page .engagement-info {
    display: inline-block;
    text-align: left;
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 8px;
    padding: 1.5rem 2rem;
    margin-top: 1rem;
}

.cover-page .engagement-info p {
    margin: 0.3rem 0;
    color: var(--text-secondary);
}

.cover-page .engagement-info strong {
    color: var(--text-primary);
    min-width: 120px;
    display: inline-block;
}

/* Table of Contents */
.toc {
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 8px;
    padding: 2rem;
    margin-bottom: 3rem;
}

.toc h2 {
    font-size: 1.5rem;
    color: var(--accent-blue);
    margin-bottom: 1rem;
    border-bottom: 1px solid var(--border-primary);
    padding-bottom: 0.5rem;
}

.toc ol {
    list-style: none;
    counter-reset: toc-counter;
}

.toc ol li {
    counter-increment: toc-counter;
    padding: 0.4rem 0;
}

.toc ol li::before {
    content: counter(toc-counter) ". ";
    color: var(--accent-blue);
    font-weight: 600;
}

.toc a {
    color: var(--text-primary);
    text-decoration: none;
    transition: color 0.2s;
}

.toc a:hover {
    color: var(--accent-blue);
}

/* Section Headers */
.section {
    margin-bottom: 3rem;
    page-break-inside: avoid;
}

.section h2 {
    font-size: 1.75rem;
    font-weight: 700;
    color: var(--accent-blue);
    margin-bottom: 1rem;
    padding-bottom: 0.5rem;
    border-bottom: 2px solid var(--border-primary);
}

.section h3 {
    font-size: 1.25rem;
    font-weight: 600;
    color: var(--text-primary);
    margin: 1.5rem 0 0.75rem;
}

.section h4 {
    font-size: 1.1rem;
    font-weight: 600;
    color: var(--text-secondary);
    margin: 1rem 0 0.5rem;
}

.section p {
    margin-bottom: 0.75rem;
    color: var(--text-secondary);
    line-height: 1.7;
}

/* Stats Grid */
.stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 1rem;
    margin: 1.5rem 0;
}

.stat-card {
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 8px;
    padding: 1.25rem;
    text-align: center;
    transition: border-color 0.2s;
}

.stat-card:hover {
    border-color: var(--accent-blue);
}

.stat-card .stat-value {
    font-size: 2rem;
    font-weight: 700;
    color: var(--accent-blue);
    line-height: 1.2;
}

.stat-card .stat-label {
    font-size: 0.85rem;
    color: var(--text-secondary);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-top: 0.25rem;
}

.stat-card.critical .stat-value { color: var(--severity-critical); }
.stat-card.high .stat-value { color: var(--severity-high); }
.stat-card.medium .stat-value { color: var(--severity-medium); }
.stat-card.success .stat-value { color: var(--accent-green); }
.stat-card.warning .stat-value { color: var(--accent-yellow); }

/* Tables */
table {
    width: 100%;
    border-collapse: collapse;
    margin: 1rem 0;
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 8px;
    overflow: hidden;
}

thead th {
    background: var(--bg-tertiary);
    color: var(--text-primary);
    font-weight: 600;
    text-align: left;
    padding: 0.75rem 1rem;
    font-size: 0.85rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    border-bottom: 2px solid var(--border-primary);
}

tbody td {
    padding: 0.6rem 1rem;
    border-bottom: 1px solid var(--border-secondary);
    color: var(--text-secondary);
    font-size: 0.9rem;
}

tbody tr:hover {
    background: var(--bg-tertiary);
}

tbody tr:last-child td {
    border-bottom: none;
}

/* Severity Badges */
.severity-badge {
    display: inline-block;
    padding: 0.15rem 0.6rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

.severity-critical {
    background: rgba(255, 71, 87, 0.15);
    color: var(--severity-critical);
    border: 1px solid rgba(255, 71, 87, 0.3);
}

.severity-high {
    background: rgba(255, 107, 107, 0.15);
    color: var(--severity-high);
    border: 1px solid rgba(255, 107, 107, 0.3);
}

.severity-medium {
    background: rgba(255, 165, 2, 0.15);
    color: var(--severity-medium);
    border: 1px solid rgba(255, 165, 2, 0.3);
}

.severity-low {
    background: rgba(255, 212, 59, 0.15);
    color: var(--severity-low);
    border: 1px solid rgba(255, 212, 59, 0.3);
}

.severity-info {
    background: rgba(88, 166, 255, 0.15);
    color: var(--severity-info);
    border: 1px solid rgba(88, 166, 255, 0.3);
}

/* Status Badges */
.status-badge {
    display: inline-block;
    padding: 0.15rem 0.6rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
}

.status-active {
    background: rgba(63, 185, 80, 0.15);
    color: var(--accent-green);
    border: 1px solid rgba(63, 185, 80, 0.3);
}

.status-closed {
    background: rgba(139, 148, 158, 0.15);
    color: var(--text-secondary);
    border: 1px solid rgba(139, 148, 158, 0.3);
}

.status-pending {
    background: rgba(227, 179, 65, 0.15);
    color: var(--accent-yellow);
    border: 1px solid rgba(227, 179, 65, 0.3);
}

.status-cleaned {
    background: rgba(63, 185, 80, 0.15);
    color: var(--accent-green);
    border: 1px solid rgba(63, 185, 80, 0.3);
}

.status-failed {
    background: rgba(248, 81, 73, 0.15);
    color: var(--accent-red);
    border: 1px solid rgba(248, 81, 73, 0.3);
}

/* Timeline */
.timeline {
    position: relative;
    padding-left: 2rem;
    margin: 1rem 0;
}

.timeline::before {
    content: '';
    position: absolute;
    left: 0.5rem;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--border-primary);
}

.timeline-event {
    position: relative;
    padding: 0.75rem 1rem;
    margin-bottom: 0.5rem;
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 6px;
}

.timeline-event::before {
    content: '';
    position: absolute;
    left: -1.65rem;
    top: 1rem;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--accent-blue);
    border: 2px solid var(--bg-primary);
}

.timeline-event.severity-warning::before { background: var(--accent-yellow); }
.timeline-event.severity-error::before { background: var(--accent-red); }
.timeline-event.severity-critical::before { background: var(--severity-critical); }

.timeline-event .event-time {
    font-family: var(--font-mono);
    font-size: 0.8rem;
    color: var(--text-muted);
}

.timeline-event .event-action {
    font-weight: 600;
    color: var(--text-primary);
    margin: 0.25rem 0;
}

.timeline-event .event-details {
    font-size: 0.85rem;
    color: var(--text-secondary);
}

/* Code Blocks */
.code-block {
    background: var(--bg-tertiary);
    border: 1px solid var(--border-primary);
    border-radius: 6px;
    padding: 1rem;
    font-family: var(--font-mono);
    font-size: 0.85rem;
    overflow-x: auto;
    margin: 0.75rem 0;
    color: var(--text-primary);
    line-height: 1.5;
}

/* MITRE ATT&CK Table */
.mitre-badge {
    display: inline-block;
    padding: 0.15rem 0.5rem;
    background: rgba(188, 140, 255, 0.15);
    color: var(--accent-purple);
    border: 1px solid rgba(188, 140, 255, 0.3);
    border-radius: 4px;
    font-family: var(--font-mono);
    font-size: 0.8rem;
    margin: 0.15rem;
}

/* Cards */
.card {
    background: var(--bg-secondary);
    border: 1px solid var(--border-primary);
    border-radius: 8px;
    padding: 1.25rem;
    margin: 1rem 0;
}

.card-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.75rem;
    padding-bottom: 0.5rem;
    border-bottom: 1px solid var(--border-secondary);
}

.card-header h4 {
    margin: 0;
    color: var(--text-primary);
}

/* Host Card */
.host-card {
    border-left: 3px solid var(--accent-blue);
}

.host-card.compromised {
    border-left-color: var(--accent-red);
}

.host-card.dc {
    border-left-color: var(--accent-purple);
}

/* Finding Card */
.finding-card {
    margin: 1rem 0;
}

.finding-card.critical { border-left: 3px solid var(--severity-critical); }
.finding-card.high { border-left: 3px solid var(--severity-high); }
.finding-card.medium { border-left: 3px solid var(--severity-medium); }
.finding-card.low { border-left: 3px solid var(--severity-low); }
.finding-card.info { border-left: 3px solid var(--severity-info); }

/* Remediation */
.remediation-box {
    background: rgba(63, 185, 80, 0.05);
    border: 1px solid rgba(63, 185, 80, 0.2);
    border-radius: 6px;
    padding: 1rem;
    margin: 0.75rem 0;
}

.remediation-box h4 {
    color: var(--accent-green);
    margin-bottom: 0.5rem;
}

/* Attack Path Visualization */
.attack-path-node {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    margin: 0.25rem 0;
}

.attack-path-arrow {
    color: var(--accent-yellow);
    font-weight: bold;
}

/* Footer */
.report-footer {
    margin-top: 3rem;
    padding-top: 1.5rem;
    border-top: 1px solid var(--border-primary);
    text-align: center;
    color: var(--text-muted);
    font-size: 0.85rem;
}

/* Print styles */
@media print {
    body {
        background: white;
        color: #1a1a1a;
    }

    .report-container {
        max-width: none;
    }

    .section {
        page-break-inside: avoid;
    }

    .cover-page {
        page-break-after: always;
    }

    .toc {
        page-break-after: always;
    }

    table {
        page-break-inside: avoid;
    }
}

/* PDF-specific styles */
@page {
    size: A4;
    margin: 2cm;

    @top-center {
        content: "Winxploit Engagement Report";
        font-size: 8pt;
        color: #6e7681;
    }

    @bottom-center {
        content: "Page " counter(page) " of " counter(pages);
        font-size: 8pt;
        color: #6e7681;
    }
}

@page :first {
    @top-center { content: none; }
    @bottom-center { content: none; }
}
"""


# ---------------------------------------------------------------------------
# Default HTML Template
# ---------------------------------------------------------------------------

DEFAULT_TEMPLATE: str = """\
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Winxploit Engagement Report - {{ metadata.workspace }}</title>
    <style>{{ css }}</style>
</head>
<body>
<div class="report-container">

    <!-- Cover Page -->
    <div class="cover-page">
        <h1>Winxploit</h1>
        <p class="subtitle">Penetration Test Engagement Report</p>
        <div class="engagement-info">
            <p><strong>Workspace:</strong> {{ metadata.workspace }}</p>
            <p><strong>Operator:</strong> {{ metadata.operator }}</p>
            <p><strong>Generated:</strong> {{ metadata.generated_at[:19] }}</p>
            {% if statistics.engagement_start %}
            <p><strong>Engagement Start:</strong> {{ statistics.engagement_start[:19] }}</p>
            {% endif %}
            {% if statistics.engagement_end %}
            <p><strong>Engagement End:</strong> {{ statistics.engagement_end[:19] }}</p>
            {% endif %}
            <p><strong>Duration:</strong> {{ statistics.duration_hours }} hours</p>
        </div>
    </div>

    <!-- Table of Contents -->
    <div class="toc">
        <h2>Table of Contents</h2>
        <ol>
            <li><a href="#executive-summary">Executive Summary</a></li>
            <li><a href="#scope-methodology">Scope &amp; Methodology</a></li>
            <li><a href="#statistics">Engagement Statistics</a></li>
            <li><a href="#findings">Findings</a></li>
            <li><a href="#hosts">Host Inventory</a></li>
            <li><a href="#credentials">Credential Summary</a></li>
            <li><a href="#sessions">Sessions</a></li>
            <li><a href="#timeline">Event Timeline</a></li>
            <li><a href="#attack-paths">Attack Paths</a></li>
            <li><a href="#mitre">MITRE ATT&amp;CK Mapping</a></li>
            <li><a href="#artifacts">Artifacts &amp; Cleanup</a></li>
            <li><a href="#remediation">Remediation Recommendations</a></li>
        </ol>
    </div>

    <!-- Executive Summary -->
    <div class="section" id="executive-summary">
        <h2>1. Executive Summary</h2>
        {{ executive_summary }}
    </div>

    <!-- Scope & Methodology -->
    <div class="section" id="scope-methodology">
        <h2>2. Scope &amp; Methodology</h2>
        <p>This engagement was conducted using the Winxploit penetration testing
        framework within workspace <strong>{{ metadata.workspace }}</strong>.
        The assessment targeted {{ statistics.total_hosts }} host(s) and evaluated
        the security posture of Windows systems within the environment.</p>
        <h3>Methodology</h3>
        <p>The engagement followed a structured approach covering reconnaissance,
        enumeration, exploitation, privilege escalation, credential harvesting,
        and lateral movement. {{ statistics.unique_modules_used }} unique modules
        were utilised across {{ statistics.total_module_runs }} execution(s).</p>
        <h3>Tools Used</h3>
        <p>Winxploit v{{ metadata.framework_version }} with integrated modules for
        Windows privilege escalation, credential harvesting, and post-exploitation.</p>
    </div>

    <!-- Engagement Statistics -->
    <div class="section" id="statistics">
        <h2>3. Engagement Statistics</h2>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-value">{{ statistics.total_hosts }}</div>
                <div class="stat-label">Hosts Discovered</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-value">{{ statistics.hosts_compromised }}</div>
                <div class="stat-label">Hosts Compromised</div>
            </div>
            <div class="stat-card warning">
                <div class="stat-value">{{ statistics.total_credentials }}</div>
                <div class="stat-label">Credentials Found</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ statistics.total_sessions }}</div>
                <div class="stat-label">Sessions Opened</div>
            </div>
            <div class="stat-card high">
                <div class="stat-value">{{ statistics.elevated_sessions }}</div>
                <div class="stat-label">Elevated Sessions</div>
            </div>
            <div class="stat-card success">
                <div class="stat-value">{{ statistics.successful_module_runs }}</div>
                <div class="stat-label">Successful Modules</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-value">{{ statistics.total_findings }}</div>
                <div class="stat-label">Findings</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ statistics.total_attack_paths }}</div>
                <div class="stat-label">Attack Paths</div>
            </div>
        </div>

        <h3>Finding Severity Distribution</h3>
        <div class="stats-grid">
            <div class="stat-card critical">
                <div class="stat-value">{{ statistics.critical_findings }}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-value">{{ statistics.high_findings }}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-value">{{ statistics.medium_findings }}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ statistics.low_findings }}</div>
                <div class="stat-label">Low</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{ statistics.info_findings }}</div>
                <div class="stat-label">Info</div>
            </div>
        </div>
    </div>

    <!-- Findings -->
    <div class="section" id="findings">
        <h2>4. Findings</h2>
        {% if findings %}
        {% for finding in findings %}
        <div class="card finding-card {{ finding.severity | lower }}">
            <div class="card-header">
                <h4>{{ finding.title }}</h4>
                <span class="severity-badge severity-{{ finding.severity | lower }}">
                    {{ finding.severity | upper }}
                </span>
            </div>
            {% if finding.description %}
            <p>{{ finding.description }}</p>
            {% endif %}
            {% if finding.evidence %}
            <h4>Evidence</h4>
            <div class="code-block">{{ finding.evidence }}</div>
            {% endif %}
            {% if finding.mitre_techniques %}
            <h4>MITRE ATT&amp;CK Techniques</h4>
            <p>
            {% for tech in finding.mitre_techniques %}
                <span class="mitre-badge">{{ tech }}</span>
            {% endfor %}
            </p>
            {% endif %}
            {% if finding.remediation %}
            <div class="remediation-box">
                <h4>Remediation</h4>
                <p>{{ finding.remediation }}</p>
            </div>
            {% endif %}
            <p style="font-size: 0.8rem; color: var(--text-muted);">
                Discovered: {{ finding.discovered_at[:19] }}
                {% if finding.module_name %} | Module: {{ finding.module_name }}{% endif %}
                {% if finding.host_id %} | Host ID: {{ finding.host_id }}{% endif %}
            </p>
        </div>
        {% endfor %}
        {% else %}
        <p>No findings recorded during this engagement.</p>
        {% endif %}
    </div>

    <!-- Host Inventory -->
    <div class="section" id="hosts">
        <h2>5. Host Inventory</h2>
        {% if hosts %}
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>OS</th>
                    <th>Domain</th>
                    <th>DC</th>
                    <th>Services</th>
                    <th>Sessions</th>
                    <th>Findings</th>
                </tr>
            </thead>
            <tbody>
            {% for host in hosts %}
                <tr>
                    <td style="font-family: var(--font-mono);">{{ host.ip }}</td>
                    <td>{{ host.hostname or '-' }}</td>
                    <td>{{ host.os or 'Unknown' }}</td>
                    <td>{{ host.domain or '-' }}</td>
                    <td>{% if host.is_domain_controller %}<span class="severity-badge severity-critical">DC</span>{% else %}-{% endif %}</td>
                    <td>{{ host.services | length }}</td>
                    <td>{{ host.sessions | length }}</td>
                    <td>{{ host.findings | length }}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>

        {% for host in hosts %}
        {% if host.services or host.findings %}
        <div class="card host-card {% if host.sessions %}compromised{% endif %} {% if host.is_domain_controller %}dc{% endif %}">
            <div class="card-header">
                <h4>{{ host.ip }}{% if host.hostname %} ({{ host.hostname }}){% endif %}</h4>
                <span>{{ host.os or 'Unknown OS' }}</span>
            </div>
            {% if host.services %}
            <h4>Services</h4>
            <table>
                <thead>
                    <tr><th>Port</th><th>Protocol</th><th>Service</th><th>Version</th><th>State</th></tr>
                </thead>
                <tbody>
                {% for svc in host.services %}
                    <tr>
                        <td style="font-family: var(--font-mono);">{{ svc.port }}</td>
                        <td>{{ svc.protocol }}</td>
                        <td>{{ svc.name or '-' }}</td>
                        <td>{{ svc.version or '-' }}</td>
                        <td><span class="status-badge status-{{ svc.state }}">{{ svc.state }}</span></td>
                    </tr>
                {% endfor %}
                </tbody>
            </table>
            {% endif %}
        </div>
        {% endif %}
        {% endfor %}
        {% else %}
        <p>No hosts recorded in this engagement.</p>
        {% endif %}
    </div>

    <!-- Credential Summary -->
    <div class="section" id="credentials">
        <h2>6. Credential Summary</h2>
        {% if credentials %}
        <table>
            <thead>
                <tr>
                    <th>Type</th>
                    <th>Domain</th>
                    <th>Username</th>
                    <th>Value</th>
                    <th>Source</th>
                    <th>Verified</th>
                    <th>Obtained</th>
                </tr>
            </thead>
            <tbody>
            {% for cred in credentials %}
                <tr>
                    <td><span class="mitre-badge">{{ cred.cred_type }}</span></td>
                    <td>{{ cred.domain or '-' }}</td>
                    <td style="font-family: var(--font-mono);">{{ cred.username }}</td>
                    <td style="font-family: var(--font-mono); max-width: 200px; overflow: hidden; text-overflow: ellipsis;">{{ cred.value[:32] }}{% if cred.value | length > 32 %}...{% endif %}</td>
                    <td>{{ cred.source_module or '-' }}</td>
                    <td>{% if cred.verified %}<span class="status-badge status-active">Yes</span>{% else %}<span class="status-badge status-closed">No</span>{% endif %}</td>
                    <td>{{ cred.obtained_at[:19] }}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>
        {% else %}
        <p>No credentials were obtained during this engagement.</p>
        {% endif %}
    </div>

    <!-- Sessions -->
    <div class="section" id="sessions">
        <h2>7. Sessions</h2>
        {% if sessions %}
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Host</th>
                    <th>Transport</th>
                    <th>User Context</th>
                    <th>Integrity</th>
                    <th>Status</th>
                    <th>Created</th>
                </tr>
            </thead>
            <tbody>
            {% for sess in sessions %}
                <tr>
                    <td>{{ sess.id }}</td>
                    <td style="font-family: var(--font-mono);">{{ sess.host_ip or sess.host_id }}</td>
                    <td>{{ sess.transport }}</td>
                    <td style="font-family: var(--font-mono);">{{ sess.user_context or '-' }}</td>
                    <td>{{ sess.integrity_level or '-' }}</td>
                    <td><span class="status-badge status-{{ sess.status }}">{{ sess.status }}</span></td>
                    <td>{{ sess.created_at[:19] }}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>
        {% else %}
        <p>No sessions were established during this engagement.</p>
        {% endif %}
    </div>

    <!-- Event Timeline -->
    <div class="section" id="timeline">
        <h2>8. Event Timeline</h2>
        {% if timeline %}
        <div class="timeline">
            {% for event in timeline[:100] %}
            <div class="timeline-event severity-{{ event.severity }}">
                <span class="event-time">{{ event.timestamp[:19] }}</span>
                <div class="event-action">{{ event.action }}</div>
                <div class="event-details">
                    {% if event.module_name %}Module: {{ event.module_name }}{% endif %}
                    {% if event.operator %} | Operator: {{ event.operator }}{% endif %}
                    {% if event.session_id %} | Session: {{ event.session_id }}{% endif %}
                </div>
            </div>
            {% endfor %}
        </div>
        {% if timeline | length > 100 %}
        <p style="color: var(--text-muted);">Showing first 100 of {{ timeline | length }} events.</p>
        {% endif %}
        {% else %}
        <p>No events recorded in the timeline.</p>
        {% endif %}
    </div>

    <!-- Attack Paths -->
    <div class="section" id="attack-paths">
        <h2>9. Attack Paths</h2>
        {% if attack_paths %}
        <table>
            <thead>
                <tr>
                    <th>Source State</th>
                    <th>Target State</th>
                    <th>Technique</th>
                    <th>Module</th>
                    <th>Success Prob</th>
                    <th>OPSEC</th>
                    <th>Composite</th>
                </tr>
            </thead>
            <tbody>
            {% for path in attack_paths %}
                <tr>
                    <td style="font-family: var(--font-mono);">{{ path.source_state }}</td>
                    <td style="font-family: var(--font-mono);">{{ path.target_state }}</td>
                    <td><span class="mitre-badge">{{ path.technique }}</span></td>
                    <td>{{ path.module_name or '-' }}</td>
                    <td>{{ "%.0f" | format(path.success_prob * 100) }}%</td>
                    <td>{{ "%.0f" | format(path.opsec_score * 100) }}%</td>
                    <td>{{ "%.2f" | format(path.composite_score) }}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>
        {% else %}
        <p>No attack paths were mapped during this engagement.</p>
        {% endif %}
    </div>

    <!-- MITRE ATT&CK Mapping -->
    <div class="section" id="mitre">
        <h2>10. MITRE ATT&amp;CK Mapping</h2>
        {% if statistics.mitre_techniques_used %}
        <p>The following MITRE ATT&amp;CK techniques were observed during this engagement:</p>
        <p>
        {% for tech in statistics.mitre_techniques_used %}
            <span class="mitre-badge">{{ tech }}</span>
        {% endfor %}
        </p>
        {% else %}
        <p>No MITRE ATT&amp;CK technique mappings were recorded.</p>
        {% endif %}
    </div>

    <!-- Artifacts & Cleanup -->
    <div class="section" id="artifacts">
        <h2>11. Artifacts &amp; Cleanup</h2>
        {% if artifacts %}
        <table>
            <thead>
                <tr>
                    <th>Type</th>
                    <th>Path</th>
                    <th>Action</th>
                    <th>Module</th>
                    <th>Cleanup Status</th>
                    <th>Created</th>
                </tr>
            </thead>
            <tbody>
            {% for artifact in artifacts %}
                <tr>
                    <td>{{ artifact.artifact_type }}</td>
                    <td style="font-family: var(--font-mono); max-width: 300px; overflow: hidden; text-overflow: ellipsis;">{{ artifact.path }}</td>
                    <td>{{ artifact.action }}</td>
                    <td>{{ artifact.module_name or '-' }}</td>
                    <td><span class="status-badge status-{{ artifact.cleanup_status }}">{{ artifact.cleanup_status }}</span></td>
                    <td>{{ artifact.created_at[:19] }}</td>
                </tr>
            {% endfor %}
            </tbody>
        </table>
        {% else %}
        <p>No artifacts were created during this engagement.</p>
        {% endif %}
    </div>

    <!-- Remediation Recommendations -->
    <div class="section" id="remediation">
        <h2>12. Remediation Recommendations</h2>
        {% if findings %}
        {% for finding in findings %}
        {% if finding.remediation %}
        <div class="remediation-box">
            <h4>{{ finding.title }}</h4>
            <p>{{ finding.remediation }}</p>
        </div>
        {% endif %}
        {% endfor %}
        {% endif %}
        <div class="remediation-box">
            <h4>General Recommendations</h4>
            <p>Based on the engagement results, consider the following general
            hardening measures:</p>
            <ul style="margin-left: 1.5rem; color: var(--text-secondary);">
                <li>Apply the principle of least privilege across all accounts and services.</li>
                <li>Implement credential guard and protected users group for sensitive accounts.</li>
                <li>Enable and monitor Windows event logging for lateral movement indicators.</li>
                <li>Deploy endpoint detection and response (EDR) across all endpoints.</li>
                <li>Regularly rotate service account passwords and implement managed service accounts.</li>
                <li>Segment the network to limit lateral movement opportunities.</li>
                <li>Conduct regular vulnerability assessments and penetration tests.</li>
            </ul>
        </div>
    </div>

    <!-- Footer -->
    <div class="report-footer">
        <p>Generated by Winxploit v{{ metadata.framework_version }} |
        Report version {{ metadata.report_version }} |
        {{ metadata.generated_at[:19] }} UTC</p>
        <p>Hackchive Labs - Penetration Testing Department</p>
    </div>

</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# TemplateManager
# ---------------------------------------------------------------------------


class TemplateManager:
    """Manages built-in and user-defined report templates.

    Templates are loaded from two sources:

    1. **Built-in templates** shipped with Winxploit.
    2. **User templates** stored in ``~/.winxploit/templates/``.  Each
       user template is a directory containing ``template.html`` and
       optionally ``style.css`` and ``meta.json``.

    Args:
        template_dir: Path to the user template directory.  Defaults to
                      ``~/.winxploit/templates/``.
    """

    def __init__(self, template_dir: Path | None = None) -> None:
        self._template_dir: Path = template_dir or DEFAULT_TEMPLATE_DIR
        self._templates: dict[str, ReportTemplate] = {}
        self._load_builtins()

    # -- Built-in templates --------------------------------------------------

    def _load_builtins(self) -> None:
        """Register the built-in default template."""
        self._templates["default"] = ReportTemplate(
            name="default",
            description="Professional dark-themed engagement report",
            template_string=DEFAULT_TEMPLATE,
            css_string=DEFAULT_CSS,
            metadata={
                "author": "Hackchive Labs",
                "version": "1.0",
            },
        )
        logger.debug("Loaded built-in template: default")

    # -- User template loading -----------------------------------------------

    def load_user_templates(self) -> int:
        """Scan the user template directory and load any valid templates.

        A valid user template directory contains at least a ``template.html``
        file.  Optionally, a ``style.css`` file can override the CSS and a
        ``meta.json`` file can provide metadata.

        Returns:
            The number of user templates loaded.
        """
        if not self._template_dir.is_dir():
            logger.debug(
                "User template directory does not exist: %s", self._template_dir
            )
            return 0

        loaded = 0
        for entry in sorted(self._template_dir.iterdir()):
            if not entry.is_dir():
                continue

            template_file = entry / "template.html"
            if not template_file.is_file():
                logger.debug("Skipping %s: no template.html found", entry.name)
                continue

            template_string = template_file.read_text(encoding="utf-8")
            css_string = DEFAULT_CSS

            css_file = entry / "style.css"
            if css_file.is_file():
                css_string = css_file.read_text(encoding="utf-8")

            metadata: dict[str, Any] = {}
            meta_file = entry / "meta.json"
            if meta_file.is_file():
                import json

                try:
                    metadata = json.loads(meta_file.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError) as exc:
                    logger.warning(
                        "Failed to parse meta.json for template %s: %s",
                        entry.name,
                        exc,
                    )

            self._templates[entry.name] = ReportTemplate(
                name=entry.name,
                description=metadata.get("description", f"User template: {entry.name}"),
                template_string=template_string,
                css_string=css_string,
                metadata=metadata,
            )
            loaded += 1
            logger.info("Loaded user template: %s", entry.name)

        return loaded

    # -- Template access -----------------------------------------------------

    def get_template(self, name: str = "default") -> ReportTemplate:
        """Retrieve a template by name.

        Args:
            name: The template name.  Falls back to ``"default"``.

        Returns:
            The :class:`ReportTemplate` instance.

        Raises:
            KeyError: If the template name is not found.
        """
        if name not in self._templates:
            raise KeyError(
                f"Template {name!r} not found. "
                f"Available: {', '.join(sorted(self._templates.keys()))}"
            )
        return self._templates[name]

    def list_templates(self) -> list[dict[str, str]]:
        """Return a list of available template summaries.

        Returns:
            A list of dicts with ``name`` and ``description`` keys.
        """
        return [
            {"name": t.name, "description": t.description}
            for t in self._templates.values()
        ]

    def register_template(self, template: ReportTemplate) -> None:
        """Register a template programmatically.

        Args:
            template: The :class:`ReportTemplate` to register.
        """
        self._templates[template.name] = template
        logger.info("Registered template: %s", template.name)

    @property
    def template_dir(self) -> Path:
        """The user template directory path."""
        return self._template_dir


# ---------------------------------------------------------------------------
# ExecutiveSummaryGenerator
# ---------------------------------------------------------------------------


class ExecutiveSummaryGenerator:
    """Auto-generates an executive summary from engagement statistics.

    The generated summary is an HTML fragment suitable for embedding
    directly into the report template.
    """

    def generate(self, data: dict[str, Any]) -> str:
        """Generate an executive summary HTML fragment.

        Args:
            data: The full report data dict as returned by
                  :meth:`ReportDataCollector.collect_all`.

        Returns:
            An HTML string containing the executive summary.
        """
        stats = data.get("statistics", {})
        data.get("findings", [])
        metadata = data.get("metadata", {})

        total_hosts = stats.get("total_hosts", 0)
        hosts_compromised = stats.get("hosts_compromised", 0)
        total_creds = stats.get("total_credentials", 0)
        total_findings = stats.get("total_findings", 0)
        critical = stats.get("critical_findings", 0)
        high = stats.get("high_findings", 0)
        medium = stats.get("medium_findings", 0)
        elevated = stats.get("elevated_sessions", 0)
        stats.get("duration_hours", 0)
        dc_found = stats.get("domain_controllers_found", 0)

        # Determine overall risk level
        if critical > 0 or (hosts_compromised > 0 and elevated > 0):
            risk_level = "Critical"
            risk_class = "severity-critical"
        elif high > 0 or hosts_compromised > 0:
            risk_level = "High"
            risk_class = "severity-high"
        elif medium > 0:
            risk_level = "Medium"
            risk_class = "severity-medium"
        elif total_findings > 0:
            risk_level = "Low"
            risk_class = "severity-low"
        else:
            risk_level = "Informational"
            risk_class = "severity-info"

        lines: list[str] = []
        lines.append(
            f'<p>Overall Risk Assessment: <span class="severity-badge {risk_class}">'
            f"{risk_level}</span></p>"
        )

        lines.append("<p>")
        lines.append(
            f"During this penetration test engagement within workspace "
            f"<strong>{metadata.get('workspace', 'default')}</strong>, "
        )

        if total_hosts > 0:
            compromise_pct = (
                round((hosts_compromised / total_hosts) * 100)
                if total_hosts > 0
                else 0
            )
            lines.append(
                f"a total of <strong>{total_hosts}</strong> host(s) were "
                f"identified, of which <strong>{hosts_compromised}</strong> "
                f"({compromise_pct}%) were successfully compromised. "
            )
        else:
            lines.append("no hosts were discovered in scope. ")

        if total_creds > 0:
            lines.append(
                f"The assessment recovered <strong>{total_creds}</strong> "
                f"credential(s) ({stats.get('unique_users_compromised', 0)} "
                f"unique user accounts). "
            )

        if elevated > 0:
            lines.append(
                f"<strong>{elevated}</strong> elevated (High/SYSTEM integrity) "
                f"session(s) were obtained, indicating significant privilege "
                f"escalation was achieved. "
            )

        if dc_found > 0:
            lines.append(
                f"<strong>{dc_found}</strong> domain controller(s) were "
                f"identified in the environment. "
            )

        lines.append("</p>")

        if total_findings > 0:
            lines.append("<p>")
            lines.append(
                f"A total of <strong>{total_findings}</strong> security "
                f"finding(s) were documented: "
            )
            parts: list[str] = []
            if critical > 0:
                parts.append(f'<span class="severity-badge severity-critical">{critical} Critical</span>')
            if high > 0:
                parts.append(f'<span class="severity-badge severity-high">{high} High</span>')
            if medium > 0:
                parts.append(f'<span class="severity-badge severity-medium">{medium} Medium</span>')
            low = stats.get("low_findings", 0)
            if low > 0:
                parts.append(f'<span class="severity-badge severity-low">{low} Low</span>')
            info = stats.get("info_findings", 0)
            if info > 0:
                parts.append(f'<span class="severity-badge severity-info">{info} Info</span>')
            lines.append(" ".join(parts))
            lines.append("</p>")

        if critical > 0 or high > 0:
            lines.append(
                "<p><strong>Immediate attention is recommended</strong> to "
                "address the critical and high severity findings identified "
                "in this report. The detailed findings section below provides "
                "specific remediation guidance for each issue.</p>"
            )

        return "\n".join(lines)
