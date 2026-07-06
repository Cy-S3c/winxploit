# API Reference

Winxploit provides a REST API and WebSocket interface for programmatic access,
integration with external tools, and building custom frontends. The API server
is powered by FastAPI and runs alongside the framework.

---

## Table of Contents

1. [Starting the API Server](#starting-the-api-server)
2. [Authentication](#authentication)
3. [REST API Endpoints](#rest-api-endpoints)
4. [WebSocket Events](#websocket-events)
5. [Python Client Library](#python-client-library)
6. [Code Examples](#code-examples)

---

## Starting the API Server

### From the Console

```bash
winxploit --api --api-port 8443
```

### Configuration

```yaml
# ~/.winxploit/config.yaml
api:
  enabled: true
  host: 127.0.0.1
  port: 8443
  api_key: "your-secret-api-key"
  ssl_cert: /path/to/cert.pem    # Optional: enable HTTPS
  ssl_key: /path/to/key.pem
```

### OpenAPI Documentation

When the API server is running, interactive documentation is available at:

- Swagger UI: `http://127.0.0.1:8443/docs`
- ReDoc: `http://127.0.0.1:8443/redoc`
- OpenAPI JSON: `http://127.0.0.1:8443/openapi.json`

---

## Authentication

All API requests require an API key passed via the `X-API-Key` header.

```bash
curl -H "X-API-Key: your-secret-api-key" http://127.0.0.1:8443/api/v1/status
```

If no API key is configured, one is auto-generated on first startup and printed
to the console. Store it securely.

### API Key via Environment Variable

```bash
export WINXPLOIT_API_KEY="your-secret-api-key"
```

---

## REST API Endpoints

### Status

#### GET /api/v1/status

Return the framework status including version, uptime, module count, session
count, and active workspace.

**Response 200:**

```json
{
  "version": "1.0.0",
  "uptime_seconds": 3600,
  "module_count": 156,
  "session_count": 3,
  "credential_count": 42,
  "workspace": "pentest-acme",
  "opsec_profile": "PROFESSIONAL"
}
```

---

### Modules

#### GET /api/v1/modules

List all loaded modules. Supports filtering by category, OPSEC rating, and
keyword.

**Query parameters:**

| Parameter  | Type   | Description                           |
|------------|--------|---------------------------------------|
| `category` | string | Filter by category (e.g. `escalation`)|
| `opsec`    | string | Filter by OPSEC rating                |
| `keyword`  | string | Search keyword                        |
| `limit`    | int    | Maximum results (default: 100)        |
| `offset`   | int    | Pagination offset                     |

**Response 200:**

```json
{
  "modules": [
    {
      "name": "escalation/potato/godpotato",
      "description": "GodPotato privilege escalation via SeImpersonatePrivilege",
      "category": "escalation",
      "opsec_rating": "medium",
      "reliability": "stable"
    }
  ],
  "total": 156
}
```

#### GET /api/v1/modules/{module_path}

Get detailed information about a specific module.

**Response 200:**

```json
{
  "name": "escalation/potato/godpotato",
  "description": "GodPotato privilege escalation via SeImpersonatePrivilege",
  "authors": ["Hackchive Labs"],
  "references": ["https://github.com/BeichenDream/GodPotato"],
  "mitre_attack": ["T1068"],
  "opsec_rating": "medium",
  "reliability": "stable",
  "required_access": "local_shell",
  "cleanup_supported": true,
  "options": [
    {
      "name": "COMMAND",
      "description": "Command to execute as SYSTEM",
      "type": "string",
      "required": true,
      "default": "whoami /all",
      "current": "whoami /all"
    }
  ]
}
```

#### POST /api/v1/modules/{module_path}/run

Execute a module with the given options and session.

**Request body:**

```json
{
  "session_id": 1,
  "options": {
    "COMMAND": "whoami /all"
  }
}
```

**Response 200:**

```json
{
  "success": true,
  "output": "nt authority\\system ...",
  "credentials_found": [],
  "artifacts_created": [],
  "mitre_techniques_used": ["T1068"],
  "duration_seconds": 2.5
}
```

#### POST /api/v1/modules/{module_path}/check

Run the module's vulnerability check against a session.

**Request body:**

```json
{
  "session_id": 1,
  "options": {}
}
```

**Response 200:**

```json
{
  "vulnerable": true,
  "confidence": 0.95,
  "details": "SeImpersonatePrivilege is enabled"
}
```

---

### Sessions

#### GET /api/v1/sessions

List all sessions.

**Query parameters:**

| Parameter | Type   | Description                     |
|-----------|--------|---------------------------------|
| `status`  | string | Filter by status (active, dead) |
| `host`    | string | Filter by host IP               |

**Response 200:**

```json
{
  "sessions": [
    {
      "id": 1,
      "host": "10.10.10.50",
      "transport": "smb",
      "user_context": "ACME\\admin",
      "integrity_level": "High",
      "status": "active",
      "created_at": "2026-02-16T10:30:00Z"
    }
  ]
}
```

#### GET /api/v1/sessions/{session_id}

Get detailed session information.

#### POST /api/v1/sessions/{session_id}/execute

Execute a command on a session.

**Request body:**

```json
{
  "command": "whoami /all",
  "timeout": 30
}
```

**Response 200:**

```json
{
  "stdout": "nt authority\\system\n...",
  "stderr": "",
  "return_code": 0,
  "execution_time": 0.45
}
```

#### DELETE /api/v1/sessions/{session_id}

Close a session.

---

### Credentials

#### GET /api/v1/credentials

List all credentials.

**Query parameters:**

| Parameter  | Type   | Description                 |
|------------|--------|-----------------------------|
| `username` | string | Filter by username          |
| `domain`   | string | Filter by domain            |
| `type`     | string | Filter by credential type   |

#### POST /api/v1/credentials

Add a credential manually.

**Request body:**

```json
{
  "cred_type": "plaintext",
  "domain": "ACME",
  "username": "admin",
  "value": "P@ssw0rd!",
  "source": "manual"
}
```

#### DELETE /api/v1/credentials/{credential_id}

Delete a credential.

---

### Hosts

#### GET /api/v1/hosts

List all discovered hosts.

#### GET /api/v1/hosts/{host_id}

Get detailed host information including services, sessions, and findings.

---

### Workspaces

#### GET /api/v1/workspaces

List all workspaces.

#### POST /api/v1/workspaces

Create a new workspace.

**Request body:**

```json
{
  "name": "pentest-q4",
  "description": "Q4 penetration test"
}
```

#### PUT /api/v1/workspaces/{name}/switch

Switch to a workspace.

#### DELETE /api/v1/workspaces/{name}

Delete a workspace.

---

### Reports

#### POST /api/v1/reports/generate

Generate a report.

**Request body:**

```json
{
  "format": "html",
  "include_credentials": false,
  "redact_passwords": true
}
```

**Response 200:**

```json
{
  "report_path": "/tmp/engagement-report.html",
  "format": "html",
  "findings_count": 12,
  "generated_at": "2026-02-16T12:00:00Z"
}
```

---

### Attack Paths

#### GET /api/v1/attack-paths

Get the computed attack path graph for the current workspace.

#### POST /api/v1/attack-paths/compute

Recompute attack paths based on current findings and credentials.

---

### OPSEC

#### GET /api/v1/opsec/profile

Get the active OPSEC profile.

#### PUT /api/v1/opsec/profile

Set the active OPSEC profile.

**Request body:**

```json
{
  "profile": "GHOST"
}
```

#### GET /api/v1/opsec/artifacts

List all artifacts tracked by the OPSEC engine.

---

### Jobs

#### GET /api/v1/jobs

List background jobs.

#### DELETE /api/v1/jobs/{job_id}

Cancel a background job.

---

## WebSocket Events

Connect to `ws://127.0.0.1:8443/ws` with the API key as a query parameter
or in the initial message.

### Connection

```javascript
const ws = new WebSocket("ws://127.0.0.1:8443/ws?api_key=your-key");
```

### Event Format

All events follow this structure:

```json
{
  "event": "module.completed",
  "data": {
    "module": "escalation/potato/godpotato",
    "success": true
  },
  "timestamp": "2026-02-16T10:30:00Z",
  "source": "console"
}
```

### Subscribable Events

| Event                  | Description                          |
|------------------------|--------------------------------------|
| `module.started`       | Module execution began               |
| `module.completed`     | Module execution finished            |
| `module.failed`        | Module execution failed              |
| `credential.found`     | New credential discovered            |
| `session.opened`       | New session established              |
| `session.closed`       | Session closed                       |
| `artifact.created`     | Forensic artifact created on target  |
| `host.discovered`      | New host discovered                  |
| `service.discovered`   | New service discovered               |
| `opsec.warning`        | OPSEC threshold exceeded             |
| `workspace.switched`   | Active workspace changed             |

### Subscribing to Specific Events

Send a subscription message after connecting:

```json
{
  "action": "subscribe",
  "patterns": ["module.*", "credential.found"]
}
```

To receive all events:

```json
{
  "action": "subscribe",
  "patterns": ["*"]
}
```

---

## Python Client Library

### Installation

The Python client is included with Winxploit:

```python
from winxploit.api.client import WinxploitClient
```

### Basic Usage

```python
import asyncio
from winxploit.api.client import WinxploitClient

async def main():
    client = WinxploitClient(
        url="http://127.0.0.1:8443",
        api_key="your-secret-api-key",
    )

    # Get framework status
    status = await client.get_status()
    print(f"Modules: {status['module_count']}")

    # List modules
    modules = await client.list_modules(category="escalation")
    for mod in modules:
        print(f"  {mod['name']}")

    # Run a module
    result = await client.run_module(
        "escalation/potato/godpotato",
        session_id=1,
        options={"COMMAND": "whoami"},
    )
    print(f"Success: {result['success']}")
    print(result["output"])

    # Subscribe to events
    async for event in client.subscribe(["credential.found"]):
        print(f"Event: {event['event']} - {event['data']}")

asyncio.run(main())
```

---

## Code Examples

### cURL -- List Modules

```bash
curl -s -H "X-API-Key: $API_KEY" \
  "http://127.0.0.1:8443/api/v1/modules?category=escalation" | jq .
```

### cURL -- Run a Module

```bash
curl -s -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"session_id": 1, "options": {"COMMAND": "whoami"}}' \
  "http://127.0.0.1:8443/api/v1/modules/escalation/potato/godpotato/run" | jq .
```

### cURL -- Execute Command on Session

```bash
curl -s -X POST \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"command": "whoami /all", "timeout": 30}' \
  "http://127.0.0.1:8443/api/v1/sessions/1/execute" | jq .
```

### Python -- Automated Escalation Workflow

```python
import asyncio
from winxploit.api.client import WinxploitClient

async def auto_escalate():
    client = WinxploitClient(
        url="http://127.0.0.1:8443",
        api_key="your-key",
    )

    # Check multiple escalation modules
    escalation_modules = await client.list_modules(category="escalation")

    for mod in escalation_modules:
        check = await client.check_module(mod["name"], session_id=1)
        if check["vulnerable"]:
            print(f"[+] {mod['name']} -- vulnerable (confidence: {check['confidence']})")
            result = await client.run_module(mod["name"], session_id=1)
            if result["success"]:
                print(f"[+] Escalation successful via {mod['name']}")
                break
        else:
            print(f"[-] {mod['name']} -- not vulnerable")

asyncio.run(auto_escalate())
```

### JavaScript -- WebSocket Event Listener

```javascript
const ws = new WebSocket("ws://127.0.0.1:8443/ws?api_key=your-key");

ws.onopen = () => {
  ws.send(JSON.stringify({
    action: "subscribe",
    patterns: ["credential.found", "session.opened"]
  }));
};

ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  console.log(`[${data.event}] ${JSON.stringify(data.data)}`);
};
```
