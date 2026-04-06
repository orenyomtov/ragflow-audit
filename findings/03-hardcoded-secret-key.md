# Finding 03: Hardcoded Default SECRET_KEY Enables JWT Forgery

## Severity: CRITICAL

## Component
- `api/settings.py:144-148`
- `api/apps/__init__.py:105-121`

## Description

The Flask application's `SECRET_KEY` - used for JWT token signing and session security - defaults to the hardcoded string `"infiniflow"` when not explicitly configured:

```python
# settings.py:144-148
SECRET_KEY = get_base_config(
    RAG_FLOW_SERVICE_NAME,
    {}).get(
        "secret_key",
    "infiniflow")  # HARDCODED DEFAULT
```

This key is used to sign/verify authentication tokens:

```python
# __init__.py:107
jwt = Serializer(secret_key=SECRET_KEY)
# ...
access_token = str(jwt.loads(authorization))
```

## Impact

Any attacker who knows the default secret key (it's in the public source code) can:
1. Forge valid JWT tokens for any user
2. Impersonate any user, including administrators
3. Gain full access to the system without valid credentials

The `service_conf.yaml` template does NOT include a `secret_key` field, meaning many deployments will use the default.

## Attack Vector

1. Attacker creates a `URLSafeTimedSerializer` with secret `"infiniflow"`
2. Generates a token containing a valid `access_token` value
3. Sends requests with `Authorization: <forged_token>` header
4. Server validates the token successfully, granting full access

## Additional Issues

The JWT implementation also lacks expiration enforcement:
```python
access_token = str(jwt.loads(authorization))  # No max_age parameter
```

Tokens never expire even though `TOKEN_EXPIRE_IN = 3600` is configured in settings.

## Remediation

1. Generate a cryptographically random `SECRET_KEY` at deployment time
2. Fail to start if no explicit secret key is configured (don't use a default)
3. Add `max_age=TOKEN_EXPIRE_IN` to `jwt.loads()` calls
4. Rotate the secret key periodically
