# Finding 02: Unauthenticated Document/File Download (IDOR)

## Severity: HIGH

## Component
- `api/apps/document_app.py:388-410` - `/get/<doc_id>`
- `api/apps/document_app.py:456-465` - `/image/<image_id>`
- `api/apps/document_app.py:223-235` - `/thumbnails`
- `api/apps/file_app.py:328-348` - `/get/<file_id>`
- `api/apps/document_app.py:215-220` - `/infos`

## Description

Multiple document/file download endpoints have `@login_required` commented out, allowing completely unauthenticated access to any document, image, or file in the system by ID.

```python
# document_app.py:388
@manager.route('/get/<doc_id>', methods=['GET'])
# @login_required  # COMMENTED OUT
def get(doc_id):
    e, doc = DocumentService.get_by_id(doc_id)
    b, n = File2DocumentService.get_minio_address(doc_id=doc_id)
    response = flask.make_response(STORAGE_IMPL.get(b, n))
    return response
```

Similarly for images:
```python
# document_app.py:456
@manager.route('/image/<image_id>', methods=['GET'])
# @login_required  # COMMENTED OUT
def get_image(image_id):
    bkt, nm = image_id.split("-")
    response = flask.make_response(STORAGE_IMPL.get(bkt, nm))
```

And file downloads:
```python
# file_app.py:328
@manager.route('/get/<file_id>', methods=['GET'])
# @login_required  # COMMENTED OUT
def get(file_id):
```

And document info disclosure:
```python
# document_app.py:215
@manager.route('/infos', methods=['POST'])
def docinfos():  # NO @login_required at all
    doc_ids = req["doc_ids"]
    docs = DocumentService.get_by_ids(doc_ids)
```

## Impact

- Any unauthenticated user can download any document from any tenant
- Document IDs are UUIDs but can be enumerated via the `/infos` endpoint or leaked in URLs
- Complete bypass of the multi-tenant data isolation model
- Sensitive business documents exfiltrated without authentication

## Attack Vector

1. Obtain or enumerate document IDs (via `/infos` endpoint or other information leaks)
2. Send GET request to `/v1/document/get/<doc_id>` without any authentication
3. Receive full document contents from MinIO storage

## Remediation

1. Uncomment `@login_required` on all document/file download endpoints
2. Add tenant ownership verification: verify `current_user.tenant_id` matches the document's tenant
3. Add the `/infos` endpoint to require authentication
