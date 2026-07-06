---
layout: default
title: Docker
---

# Docker

[Back to Home](./)

Winxploit provides full Docker support for consistent, reproducible deployments. The Docker Compose setup includes Winxploit, PostgreSQL for persistent storage, and optional Neo4j for Active Directory graph visualization.

---

## Quick Start

```bash
cd Winxploit
docker compose up -d
docker attach winxploit
```

This starts all services and attaches you to the Winxploit interactive console. To detach without stopping the container, press `Ctrl+P` followed by `Ctrl+Q`.

---

## Building from Source

If you want to build the Docker image locally instead of using a pre-built image:

```bash
# Build the image
docker build -t winxploit:latest .

# Run standalone (SQLite, no external services)
docker run -it --name winxploit \
  -v winxploit_data:/root/.winxploit \
  winxploit:latest

# Run with a specific workspace
docker run -it --name winxploit \
  -v winxploit_data:/root/.winxploit \
  winxploit:latest \
  winxploit -w my_engagement
```

---

## Docker Compose Configuration

The `docker-compose.yml` defines three services:

### Services

#### winxploit (Main Application)

The primary Winxploit framework container.

```yaml
services:
  winxploit:
    build: .
    image: winxploit:latest
    container_name: winxploit
    stdin_open: true
    tty: true
    environment:
      - WINXPLOIT_DB_URL=postgresql://winxploit:winxploit@postgres:5432/winxploit
      - WINXPLOIT_API_ENABLED=true
      - WINXPLOIT_API_PORT=8443
      - WINXPLOIT_API_KEY=${API_KEY:-changeme}
    ports:
      - "8443:8443"
    volumes:
      - winxploit_data:/root/.winxploit
      - winxploit_loot:/root/.winxploit/loot
      - ./modules:/opt/winxploit/modules:ro
    depends_on:
      postgres:
        condition: service_healthy
    networks:
      - winxploit_net
```

#### postgres (Database)

PostgreSQL database for persistent storage of sessions, credentials, hosts, and loot metadata.

```yaml
  postgres:
    image: postgres:16-alpine
    container_name: winxploit_db
    environment:
      - POSTGRES_USER=winxploit
      - POSTGRES_PASSWORD=winxploit
      - POSTGRES_DB=winxploit
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U winxploit"]
      interval: 5s
      timeout: 5s
      retries: 5
    networks:
      - winxploit_net
```

#### neo4j (Optional - AD Graph)

Neo4j graph database for Active Directory attack path visualization. This service is optional and can be disabled by commenting it out or using a profile.

```yaml
  neo4j:
    image: neo4j:5
    container_name: winxploit_neo4j
    environment:
      - NEO4J_AUTH=neo4j/bloodhound
      - NEO4J_PLUGINS=["apoc"]
    ports:
      - "7474:7474"
      - "7687:7687"
    volumes:
      - neo4j_data:/data
    profiles:
      - graph
    networks:
      - winxploit_net
```

### Volumes

```yaml
volumes:
  winxploit_data:
  winxploit_loot:
  postgres_data:
  neo4j_data:
```

### Networks

```yaml
networks:
  winxploit_net:
    driver: bridge
```

---

## Starting Services

### All Services (without Neo4j)

```bash
docker compose up -d
```

### All Services (with Neo4j)

```bash
docker compose --profile graph up -d
```

### Winxploit Only (SQLite)

If you do not need PostgreSQL:

```bash
docker compose up -d winxploit
```

Note: When running without PostgreSQL, Winxploit automatically falls back to SQLite storage at `/root/.winxploit/winxploit.db`.

---

## Attaching to the Console

```bash
# Attach to the running container
docker attach winxploit

# Alternatively, execute a new shell
docker exec -it winxploit bash

# Run a specific command
docker exec -it winxploit winxploit -q -x "show modules" -x "exit"
```

To detach from the console without stopping the container: `Ctrl+P`, `Ctrl+Q`.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `WINXPLOIT_DB_URL` | `sqlite:///~/.winxploit/winxploit.db` | Database connection URL |
| `WINXPLOIT_API_ENABLED` | `false` | Enable REST API server on startup |
| `WINXPLOIT_API_PORT` | `8443` | API server port |
| `WINXPLOIT_API_KEY` | (none) | API authentication key |
| `WINXPLOIT_API_CERT` | (auto-generated) | Path to TLS certificate for API |
| `WINXPLOIT_API_KEY_FILE` | (auto-generated) | Path to TLS private key for API |
| `WINXPLOIT_WORKSPACE` | `default` | Default workspace name |
| `WINXPLOIT_OPSEC_PROFILE` | `professional` | Default OPSEC profile |
| `WINXPLOIT_LOG_LEVEL` | `info` | Logging level (debug, info, warning, error) |
| `WINXPLOIT_LOG_FILE` | `~/.winxploit/winxploit.log` | Log file path |
| `WINXPLOIT_MODULE_PATH` | `/opt/winxploit/modules` | Additional module search path |
| `WINXPLOIT_NO_COLOUR` | `false` | Disable colored output |
| `WINXPLOIT_WEB_ENABLED` | `false` | Enable the React Web UI server |
| `WINXPLOIT_WEB_PORT` | `3443` | Web UI server port |
| `NEO4J_URI` | `bolt://neo4j:7687` | Neo4j connection URI |
| `NEO4J_USER` | `neo4j` | Neo4j username |
| `NEO4J_PASSWORD` | `bloodhound` | Neo4j password |

### Using a .env File

Create a `.env` file in the project root:

```bash
# .env
API_KEY=mysupersecretkey
WINXPLOIT_OPSEC_PROFILE=ghost
WINXPLOIT_LOG_LEVEL=debug
```

Docker Compose automatically reads this file.

---

## Volume Mounts

### Data Volume (`winxploit_data`)

Stores Winxploit configuration, database (SQLite mode), history, and workspace data.

- **Container path:** `/root/.winxploit`
- **Contents:** `winxploit.db`, `config.yml`, `history`, workspace directories

### Loot Volume (`winxploit_loot`)

Stores collected loot files (dumps, hashes, tickets, configs).

- **Container path:** `/root/.winxploit/loot`
- **Contents:** Downloaded files, credential dumps, exported data

### Module Mount (Read-Only)

The local `modules/` directory is mounted read-only into the container. This allows you to develop modules on the host and have them immediately available inside the container.

- **Host path:** `./modules`
- **Container path:** `/opt/winxploit/modules`
- **Mode:** Read-only (`:ro`)

### PostgreSQL Data

PostgreSQL data is persisted in a named volume:

- **Volume:** `postgres_data`
- **Container path:** `/var/lib/postgresql/data`

---

## PostgreSQL vs SQLite

| Feature | SQLite | PostgreSQL |
|---|---|---|
| Setup | Zero configuration | Requires Docker Compose or external server |
| Performance | Good for single user | Better for concurrent access |
| Team use | Single operator only | Multiple operators supported |
| Data persistence | Local file | Docker volume or external server |
| Backup | Copy the `.db` file | `pg_dump` or volume backup |
| Recommended for | Solo engagements, CTF | Team engagements, production |

### Switching Databases

#### Use PostgreSQL (Docker Compose)

This is the default when using `docker compose up`. The `WINXPLOIT_DB_URL` environment variable is set automatically.

#### Use SQLite

Remove or unset the `WINXPLOIT_DB_URL` variable:

```bash
docker run -it --name winxploit \
  -v winxploit_data:/root/.winxploit \
  winxploit:latest
```

#### Use External PostgreSQL

```bash
docker run -it --name winxploit \
  -e WINXPLOIT_DB_URL="postgresql://user:pass@dbhost:5432/winxploit" \
  winxploit:latest
```

---

## Networking

The Docker Compose setup creates a bridge network (`winxploit_net`) that connects all services. To access targets on your host network or other Docker networks:

### Host Network Mode

For engagements where you need direct network access to targets:

```bash
docker run -it --network host \
  -v winxploit_data:/root/.winxploit \
  winxploit:latest
```

### Connecting to External Networks

```bash
# Connect the winxploit container to an additional network
docker network connect target_network winxploit
```

---

## Updating

```bash
# Pull latest changes
cd Winxploit
git pull

# Rebuild the image
docker compose build

# Restart services
docker compose down
docker compose up -d
```

Data in named volumes (credentials, loot, database) is preserved across rebuilds.

---

## Troubleshooting

### Cannot attach to container

```bash
# Check if the container is running
docker ps | grep winxploit

# View logs
docker logs winxploit

# Restart the container
docker compose restart winxploit
```

### Database connection failed

```bash
# Check if PostgreSQL is healthy
docker compose ps
docker logs winxploit_db

# Verify connectivity
docker exec winxploit pg_isready -h postgres -U winxploit
```

### Modules not loading

```bash
# Check module mount
docker exec winxploit ls -la /opt/winxploit/modules/

# Reload modules inside the console
winxploit > reload
```

### Port conflicts

If port 8443 is already in use, change the port mapping in `docker-compose.yml` or use an environment variable:

```bash
WINXPLOIT_API_PORT=9443 docker compose up -d
```

---

## Web UI in Docker

*New in v1.1.0*

To enable the Web UI in Docker, add the Web UI environment variables and expose the Web UI port:

```bash
docker run -it --name winxploit \
  -e WINXPLOIT_API_ENABLED=true \
  -e WINXPLOIT_WEB_ENABLED=true \
  -e WINXPLOIT_WEB_PORT=3443 \
  -p 8443:8443 \
  -p 3443:3443 \
  winxploit:latest
```

In Docker Compose, add the Web UI port to the `ports` section of the winxploit service:

```yaml
ports:
  - "8443:8443"
  - "3443:3443"
```

Access the Web UI at `https://localhost:3443` after the container starts.

---

## Security Considerations

- **Change the default API key** before exposing the API to any network.
- **Change the default PostgreSQL password** in production deployments.
- The API uses a self-signed TLS certificate by default. For production, provide your own certificate.
- Consider using Docker secrets for sensitive values instead of environment variables.
- The Winxploit container runs as root by default. For hardened deployments, configure a non-root user in the Dockerfile.

---

[Back to Home](./) | [Previous: REST API](api) | [Next: Contributing](contributing)
