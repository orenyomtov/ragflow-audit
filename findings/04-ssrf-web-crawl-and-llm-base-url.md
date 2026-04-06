# Finding 04: Server-Side Request Forgery (SSRF) via Web Crawl and LLM Base URL

## Severity: HIGH

## Component
- `api/apps/document_app.py:85-102` - Web crawl endpoint
- `api/utils/web_utils.py:80` - URL validation
- `api/apps/llm_app.py:49-116` - LLM base_url configuration

## Description

### SSRF via Web Crawl

The `/web_crawl` endpoint accepts a URL and fetches it server-side using Selenium/headless browser. The URL validation regex accepts `file://` protocol:

```python
# web_utils.py:80
def is_valid_url(url: str) -> bool:
    return bool(re.match(
        r"(https?|ftp|file)://[-A-Za-z0-9+&@#/%?=~_|!:,.;]+[-A-Za-z0-9+&@#/%=~_|]", url))
```

The regex explicitly allows `file://`, `ftp://`, and has no blocklist for internal IPs.

### SSRF via LLM Base URL

The `/set_api_key` endpoint allows authenticated users to configure LLM providers with a user-supplied `base_url`:

```python
# llm_app.py:~61
mdl = EmbeddingModel[factory](
    req["api_key"], llm.llm_name, base_url=req.get("base_url"))
arr, tc = mdl.encode(["Test if the api key is available"])
```

The server immediately makes an HTTP request to the attacker-controlled URL. The `base_url` is also persisted to the database and used for all subsequent LLM calls, creating a persistent SSRF gadget.

## Impact

### Web Crawl SSRF
- Read local files via `file:///etc/passwd`
- Access internal Docker services: `http://es01:9200`, `http://minio:9000`, `http://mysql:3306`
- Access cloud metadata endpoints: `http://169.254.169.254/latest/meta-data/`
- Port scanning of internal network

### LLM Base URL SSRF
- Exfiltrate document content to attacker-controlled server (all embeddings and chat completions routed through attacker URL)
- Persistent: survives across requests since base_url is saved to database
- Probe internal network on every LLM call

## Remediation

1. Remove `file://` and `ftp://` from allowed URL schemes
2. Implement SSRF protection: blocklist private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16)
3. Resolve DNS before connecting and verify the IP is not internal
4. Validate LLM base URLs against a whitelist of known providers
5. Use a network-isolated proxy for outbound requests
