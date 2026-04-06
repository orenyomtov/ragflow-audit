# Finding 08: API Token Forgery via Predictable Secret

## Severity: MEDIUM-HIGH

## Component
- `api/apps/api_app.py:49-51`

## Description

API tokens are generated using `URLSafeTimedSerializer` with the `tenant_id` as both the secret key and salt:

```python
def generate_confirmation_token(tenent_id):
    serializer = URLSafeTimedSerializer(tenent_id)
    return "ragflow-" + serializer.dumps(get_uuid(), salt=tenent_id)[2:34]
```

The `tenant_id` is a UUID that is used as the cryptographic secret for token generation. If an attacker obtains or guesses a tenant_id (which may be leaked via other IDOR endpoints or API responses), they can forge valid API tokens for that tenant.

## Impact

- API token forgery for any tenant whose ID is known
- Combined with Finding 06 (IDOR), an attacker can chain: enumerate tenant IDs -> forge tokens -> access all tenant data
- Tokens are truncated to 32 chars which reduces entropy but still requires knowing the tenant_id

## Remediation

1. Use a server-side secret (not tenant_id) as the signing key
2. Store a hash of the token server-side and validate against it
3. Use cryptographically random tokens (e.g., `secrets.token_urlsafe(32)`) instead of serializer-based generation
