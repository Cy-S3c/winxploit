---
layout: default
title: REST API
---

# REST API Reference

[Back to Home](./)

Winxploit includes a built-in REST API and WebSocket server for programmatic access, integration with other tools, and building custom automation workflows.

---

## Overview

| Property | Details |
|---|---|
| **Framework** | FastAPI (Python) |
| **Default Port** | 8443 (HTTPS) |
| **Authentication** | API key (Bearer token) |
| **Protocols** | REST (JSON) + WebSocket |
| **Documentation** | Auto-generated OpenAPI/Swagger at `/docs` |
| **TLS** | Self-signed certificate by default; custom cert supported |
| **Web UI** | React-based frontend available via `winxploit-web` (v1.1.0+) |

---

## Starting the API Server

### From the Console

```bash
winxploit > set API_ENABLED true
winxploit > set API_PORT 8443
winxploit > set API_KEY mysecretapikey123
```

### From the CLI

```bash
winxploit --api --api-port 8443 --api-key mysecretapikey123
```

### From Docker Compose

The API is enabled by default in the Docker Compose configuration. See the [Docker Guide](docker) for details.

### Startup Output

```
[*] Starting REST API server on https://0.0.0.0:8443
[*] API key: mysecretapikey123
[*] Swagger docs: https://localhost:8443/docs
[*] WebSocket endpoint: wss://localhost:8443/ws
[+] API server ready.
```

---

## Authentication

All API requests require a valid API key passed in the `Authorization` header as a Bearer token.

```bash
curl -k -H "Authorization: Bearer mysecretapikey123" \
  https://localhost:8443/api/v1/sessions
```

Requests without a valid API key will receive a `401 Unauthorized` response:

```json
{
  "detail": "Invalid or missing API key"
}
```

---

## API Endpoints

### Sessions

#### List Sessions

```
GET /api/v1/sessions
```

Returns all active sessions.

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/sessions
```

**Response:**

```json
{
  "sessions": [
    {
      "id": 1,
      "transport": "winrm",
      "target": "10.10.10.50",
      "port": 5985,
      "username": "CORP\\administrator",
      "arch": "x64",
      "integrity": "High",
      "opened_at": "2025-03-15T14:30:00Z",
      "last_active": "2025-03-15T14:35:22Z"
    }
  ],
  "total": 1
}
```

#### Get Session Details

```
GET /api/v1/sessions/{id}
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/sessions/1
```

#### Create Session (Connect)

```
POST /api/v1/sessions
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "transport": "winrm",
    "target": "10.10.10.50",
    "port": 5985,
    "username": "administrator",
    "password": "P@ssw0rd!",
    "domain": "corp.local"
  }' \
  https://localhost:8443/api/v1/sessions
```

**Response:**

```json
{
  "id": 2,
  "transport": "winrm",
  "target": "10.10.10.50",
  "status": "connected",
  "message": "Session 2 opened (WinRM) -> 10.10.10.50 as CORP\\administrator"
}
```

#### Close Session

```
DELETE /api/v1/sessions/{id}
```

```bash
curl -k -X DELETE -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/sessions/1
```

---

### Modules

#### List Modules

```
GET /api/v1/modules
GET /api/v1/modules?category=escalation
GET /api/v1/modules?search=potato
GET /api/v1/modules?opsec_max=low
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/modules?category=escalation
```

**Response:**

```json
{
  "modules": [
    {
      "path": "escalation/potato/sweet",
      "name": "Sweet Potato",
      "category": "escalation",
      "description": "Sweet Potato escalation via COM/DCOM NTLM reflection",
      "opsec_level": "MEDIUM",
      "author": "D4RK V0RT3X",
      "options": [
        {"name": "SESSION", "required": true, "default": null, "description": "Session ID"}
      ]
    }
  ],
  "total": 32
}
```

#### Get Module Info

```
GET /api/v1/modules/{path}
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/modules/escalation%2Fpotato%2Fsweet
```

#### Run Module

```
POST /api/v1/modules/{path}/run
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "options": {
      "SESSION": 1
    },
    "background": false
  }' \
  https://localhost:8443/api/v1/modules/escalation%2Fpotato%2Fsweet/run
```

**Response:**

```json
{
  "job_id": "a1b2c3d4",
  "module": "escalation/potato/sweet",
  "status": "completed",
  "result": {
    "success": true,
    "message": "Session 2 opened (WinRM) -> 10.10.10.50 as NT AUTHORITY\\SYSTEM",
    "session_id": 2,
    "output": "..."
  }
}
```

#### Check Module (Pre-flight)

```
POST /api/v1/modules/{path}/check
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"options": {"SESSION": 1}}' \
  https://localhost:8443/api/v1/modules/escalation%2Fpotato%2Fsweet/check
```

---

### Credentials

#### List Credentials

```
GET /api/v1/credentials
GET /api/v1/credentials?type=ntlm
GET /api/v1/credentials?search=admin
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/credentials
```

**Response:**

```json
{
  "credentials": [
    {
      "id": 1,
      "type": "password",
      "username": "CORP\\administrator",
      "secret": "P@ssw0rd!",
      "source": "lsass/nanodump",
      "host": "10.10.10.50",
      "created_at": "2025-03-15T14:35:00Z"
    }
  ],
  "total": 1
}
```

#### Add Credential

```
POST /api/v1/credentials
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "type": "password",
    "username": "CORP\\admin",
    "secret": "P@ssw0rd!",
    "source": "manual"
  }' \
  https://localhost:8443/api/v1/credentials
```

#### Delete Credential

```
DELETE /api/v1/credentials/{id}
```

---

### Hosts

#### List Hosts

```
GET /api/v1/hosts
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/hosts
```

**Response:**

```json
{
  "hosts": [
    {
      "id": 1,
      "address": "10.10.10.50",
      "hostname": "DC01",
      "os": "Windows Server 2019",
      "domain": "corp.local",
      "sessions": 2,
      "credentials": 5,
      "discovered_at": "2025-03-15T14:30:00Z"
    }
  ],
  "total": 1
}
```

#### Add Host

```
POST /api/v1/hosts
```

#### Delete Host

```
DELETE /api/v1/hosts/{id}
```

---

### Workspaces

#### List Workspaces

```
GET /api/v1/workspaces
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/workspaces
```

**Response:**

```json
{
  "workspaces": [
    {"name": "default", "active": false, "created_at": "2025-03-01T00:00:00Z"},
    {"name": "client_engagement", "active": true, "created_at": "2025-03-15T14:00:00Z"}
  ],
  "total": 2
}
```

#### Create Workspace

```
POST /api/v1/workspaces
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "new_engagement"}' \
  https://localhost:8443/api/v1/workspaces
```

#### Switch Workspace

```
POST /api/v1/workspaces/{name}/activate
```

#### Delete Workspace

```
DELETE /api/v1/workspaces/{name}
```

---

### Reports

#### Generate Report

```
POST /api/v1/reports
```

```bash
curl -k -X POST -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "format": "html",
    "sections": ["summary", "hosts", "credentials", "sessions", "loot"],
    "workspace": "client_engagement"
  }' \
  https://localhost:8443/api/v1/reports
```

**Response:**

```json
{
  "report_id": "rpt_abc123",
  "format": "html",
  "status": "generated",
  "download_url": "/api/v1/reports/rpt_abc123/download",
  "size_bytes": 245760
}
```

#### Download Report

```
GET /api/v1/reports/{id}/download
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  -o report.html \
  https://localhost:8443/api/v1/reports/rpt_abc123/download
```

#### List Reports

```
GET /api/v1/reports
```

---

### Loot

#### List Loot

```
GET /api/v1/loot
GET /api/v1/loot?type=hashes
```

```bash
curl -k -H "Authorization: Bearer $API_KEY" \
  https://localhost:8443/api/v1/loot
```

**Response:**

```json
{
  "loot": [
    {
      "id": 1,
      "type": "hashes",
      "description": "SAM database dump",
      "host": "10.10.10.50",
      "path": "loot/sam_dump_01.txt",
      "size_bytes": 1024,
      "created_at": "2025-03-15T14:35:00Z"
    }
  ],
  "total": 1
}
```

#### Download Loot File

```
GET /api/v1/loot/{id}/download
```

---

## WebSocket API

The WebSocket endpoint provides real-time event streaming for monitoring framework activity.

### Connection

```
wss://localhost:8443/ws?token=mysecretapikey123
```

### JavaScript Example

```javascript
const ws = new WebSocket("wss://localhost:8443/ws?token=mysecretapikey123");

ws.onopen = () => {
  console.log("Connected to Winxploit WebSocket");

  // Subscribe to events
  ws.send(JSON.stringify({
    action: "subscribe",
    events: ["session", "module", "credential", "job"]
  }));
};

ws.onmessage = (event) => {
  const data = JSON.parse(event.data);
  console.log(`[${data.type}] ${data.message}`);
};
```

### Python Example

```python
import asyncio
import websockets
import json

async def monitor():
    uri = "wss://localhost:8443/ws?token=mysecretapikey123"
    async with websockets.connect(uri, ssl=True) as ws:
        # Subscribe to all events
        await ws.send(json.dumps({
            "action": "subscribe",
            "events": ["session", "module", "credential", "job"]
        }))

        async for message in ws:
            event = json.loads(message)
            print(f"[{event['type']}] {event['message']}")

asyncio.run(monitor())
```

### Event Types

| Event Type | Description | Payload Fields |
|---|---|---|
| `session.opened` | New session established | `session_id`, `transport`, `target`, `user` |
| `session.closed` | Session closed | `session_id`, `reason` |
| `module.started` | Module execution began | `job_id`, `module`, `session_id` |
| `module.completed` | Module execution finished | `job_id`, `module`, `success`, `result` |
| `module.failed` | Module execution failed | `job_id`, `module`, `error` |
| `credential.added` | New credential stored | `cred_id`, `type`, `username`, `source` |
| `job.started` | Background job started | `job_id`, `module` |
| `job.completed` | Background job finished | `job_id`, `module`, `success` |
| `host.discovered` | New host identified | `host_id`, `address`, `hostname` |
| `loot.collected` | New loot captured | `loot_id`, `type`, `description` |
| `opsec.warning` | OPSEC threshold warning | `module`, `level`, `message` |
| `opsec.artifact` | New artifact created | `artifact_id`, `type`, `path` |
| `transport.connected` | Transport connection established | `session_id`, `transport`, `target` |
| `transport.disconnected` | Transport connection lost | `session_id`, `reason` |
| `transport.retry` | Transport retrying connection | `session_id`, `attempt`, `max_retries` |
| `relay.started` | Relay server started | `listener_host`, `listener_port` |
| `relay.captured` | NTLM hash captured | `source`, `hash_type`, `username` |
| `relay.relayed` | Authentication relayed | `source`, `target`, `result` |
| `report.generated` | Report generation completed | `report_id`, `format`, `path` |

### Event Payload Example

```json
{
  "type": "session.opened",
  "timestamp": "2025-03-15T14:30:00Z",
  "message": "Session 1 opened (WinRM) -> 10.10.10.50 as CORP\\administrator",
  "data": {
    "session_id": 1,
    "transport": "winrm",
    "target": "10.10.10.50",
    "port": 5985,
    "user": "CORP\\administrator",
    "arch": "x64",
    "integrity": "High"
  }
}
```

---

## Web UI

*New in v1.1.0*

Winxploit includes a React-based Web UI that connects to the REST API and provides a graphical interface for the framework. The Web UI is inspired by BRC4 (Brute Ratel C4) and provides real-time session management, module browsing, credential viewing, and live event streaming via WebSocket.

### Starting the Web UI

```bash
# Start the Web UI (requires [full] install)
winxploit-web

# Or start with custom options
winxploit-web --port 3443 --api-url https://localhost:8443 --api-key mysecretapikey123
```

The Web UI is served at `https://localhost:3443` by default and communicates with the Winxploit REST API backend.

### Web UI Features

- Real-time session list with status indicators
- Module browser with search and filtering
- Credential store viewer
- Host and network map
- Live event stream (WebSocket)
- Report generation and download
- OPSEC status dashboard

---

## Error Handling

All API errors follow a consistent format:

```json
{
  "detail": "Error description",
  "error_code": "MODULE_NOT_FOUND",
  "status_code": 404
}
```

### Common Error Codes

| HTTP Status | Error Code | Description |
|---|---|---|
| 400 | `INVALID_REQUEST` | Malformed request body or missing required fields |
| 401 | `UNAUTHORIZED` | Missing or invalid API key |
| 404 | `NOT_FOUND` | Resource (session, module, credential) not found |
| 409 | `CONFLICT` | Resource already exists (duplicate workspace, etc.) |
| 422 | `VALIDATION_ERROR` | Request body fails validation |
| 500 | `INTERNAL_ERROR` | Unexpected server error |
| 503 | `MODULE_BUSY` | Module is already running on the target session |

---

## Rate Limiting

The API does not enforce rate limiting by default. In production deployments, consider placing the API behind a reverse proxy with rate limiting configured.

---

## Custom TLS Certificate

To use a custom TLS certificate instead of the self-signed default:

```bash
winxploit --api \
  --api-cert /path/to/cert.pem \
  --api-key-file /path/to/key.pem \
  --api-key mysecretapikey123
```

---

[Back to Home](./) | [Previous: Attack Workflows](attack-workflows) | [Next: Docker](docker)
