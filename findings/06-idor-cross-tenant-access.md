# Finding 06: IDOR / Cross-Tenant Data Access via Missing Ownership Checks

## Severity: HIGH

## Component
- `api/utils/api_utils.py:278-290` - `token_required` decorator
- `api/apps/user_app.py:411-422` - `set_tenant_info`
- `api/apps/sdk/doc.py:54-72` - `save_doc` (document update)
- `api/apps/api_app.py:185-196` - `completion` (conversation access)
- `api/apps/chunk_app.py:189-206` - `rm` (chunk deletion)

## Description

Multiple API endpoints accept object IDs (document IDs, conversation IDs, tenant IDs) from user input but fail to verify that the requesting user/token actually owns or has access to those objects.

### token_required Decorator (SDK APIs)

```python
# api_utils.py:278-290
def token_required(func):
    @wraps(func)
    def decorated_function(*args, **kwargs):
        token = flask_request.headers.get('Authorization').split()[1]
        objs = APIToken.query(token=token)
        if not objs:
            return get_json_result(data=False, retmsg='Token is not valid!')
        kwargs['tenant_id'] = objs[0].tenant_id
        return func(*args, **kwargs)  # tenant_id passed but NOT enforced
```

The decorator extracts `tenant_id` from the token but does NOT verify that the requested resources belong to that tenant. Individual endpoints must implement their own checks, and many don't.

### set_tenant_info - Arbitrary Tenant Modification

```python
# user_app.py:411-422
def set_tenant_info():
    req = request.json
    tid = req["tenant_id"]  # User-supplied tenant_id
    del req["tenant_id"]
    TenantService.update_by_id(tid, req)  # NO OWNERSHIP CHECK
```

Any authenticated user can modify any tenant's LLM configuration.

### Completion Endpoint - Cross-Conversation Access

```python
# api_app.py:185-196
def completion():
    token = request.headers.get('Authorization').split()[1]
    objs = APIToken.query(token=token)
    # ...
    e, conv = API4ConversationService.get_by_id(req["conversation_id"])
    # MISSING: Verify conv.dialog_id == objs[0].dialog_id
```

### Mass Assignment in User Settings

```python
# user_app.py:248-272
def setting_user():
    for k in request_data.keys():
        if k in ["password", "new_password"]:
            continue
        update_dict[k] = request_data[k]  # All other fields accepted
```

Users can potentially set `is_superuser`, `is_admin`, or other sensitive attributes.

## Impact

- **Cross-tenant data access**: Tenant A's API token can read/modify Tenant B's documents
- **Privilege escalation**: Regular users can modify other tenants' configurations
- **Data destruction**: Users can delete chunks/documents belonging to other tenants
- **Account takeover**: Mass assignment may allow escalation to admin

## Remediation

1. Enforce tenant ownership in the `token_required` decorator itself
2. Add ownership checks before every read/update/delete operation
3. Implement field whitelisting for all update endpoints (never accept arbitrary fields)
4. Add a centralized authorization layer that maps user -> tenant -> resource
