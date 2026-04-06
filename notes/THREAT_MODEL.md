# RAGFlow Threat Model

## Project Overview

RAGFlow is an open-source RAG (Retrieval-Augmented Generation) engine that provides document understanding, chunking, and LLM-powered question answering. It's a self-hosted platform deployed via Docker.

## Architecture

- **Backend**: Python/Flask web application (`api/`)
- **Frontend**: React web UI (`web/`)
- **RAG Pipeline**: Document parsing, chunking, embedding (`rag/`, `deepdoc/`)
- **Agent System**: Workflow/canvas-based agent orchestration (`agent/`)
- **Storage**: MinIO/S3 for files, MySQL/PostgreSQL for metadata, Elasticsearch for vector search, Redis for caching
- **LLM Integration**: Multiple LLM providers via configurable API keys and base URLs

## Deployment Model

- **Docker Compose** based self-hosted deployment
- Binds to `0.0.0.0` on port 9380 by default
- Internal services: MySQL, Elasticsearch, MinIO, Redis all on default credentials
- RPC server for model inference listens on all interfaces

## Trust Boundaries

### Actors
1. **Anonymous**: Can access unauthenticated endpoints (several exist due to commented-out `@login_required`)
2. **Authenticated User**: Has JWT session, belongs to a tenant. Can upload documents, create knowledge bases, chat
3. **API Token Holder**: Has a `ragflow-*` API token for programmatic access. Scoped to a tenant/dialog
4. **Admin/Superuser**: Has elevated privileges (tenant management)
5. **LLM**: External language model whose output is consumed by the system
6. **Document Content**: Uploaded documents are parsed and processed server-side

### Trust Boundary Diagram

```
[Internet] --> [Nginx/Docker] --> [Flask API (0.0.0.0:9380)]
                                      |
                                      +--> [MySQL/PostgreSQL]
                                      +--> [Elasticsearch]
                                      +--> [MinIO/S3]
                                      +--> [Redis]
                                      +--> [RPC Server (pickle-based IPC)]
                                      +--> [External LLM APIs]
```

### Key Trust Assumptions
1. All internal services (MySQL, ES, MinIO, Redis) are trusted and on an internal Docker network
2. The Flask API is the only internet-facing service
3. User-uploaded documents are untrusted
4. LLM output is semi-trusted but should not be executed as code
5. API tokens scope access to specific dialogs/canvases
6. Each tenant's data should be isolated from other tenants

## Expected vs Unexpected Behavior

### Expected
- Users upload documents, which are parsed and chunked
- Users chat with their documents via LLM
- API tokens allow programmatic access to specific dialogs
- Admins manage tenants and LLM configurations

### Unexpected (Violations = Vulnerabilities)
- Anonymous access to documents/files
- Cross-tenant data access via IDOR
- LLM output executed as code/SQL
- Pickle deserialization from network allowing RCE
- User-controlled URLs causing SSRF
- Path traversal in file operations
- Arbitrary code execution via eval() on config data
