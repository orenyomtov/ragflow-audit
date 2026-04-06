# Finding 01: Remote Code Execution via Pickle Deserialization in RPC Server

## Severity: CRITICAL

## Component
- `rag/llm/rpc_server.py:55`
- `rag/llm/chat_model.py:401-402`

## Description

RAGFlow uses Python's `pickle` module for inter-process communication between the Flask API and the model inference RPC server. The RPC server deserializes pickle data received over a network socket:

```python
# rpc_server.py:55
func_name, args, kwargs = pickle.loads(connection.recv())
```

The RPC server listens on `0.0.0.0` (all interfaces) with a static hardcoded authentication key:

```python
# rpc_server.py:~170
authkey=b'infiniflow-token4kevinhu'
```

## Impact

An attacker who can reach the RPC server port can send a crafted pickle payload to achieve arbitrary code execution on the server. Python's `pickle.loads()` is documented as unsafe for untrusted data - it can instantiate arbitrary Python objects, leading to full RCE.

## Attack Vector

1. Attacker connects to the RPC server port (exposed if Docker ports are misconfigured or from adjacent containers)
2. Uses the hardcoded `authkey` (`infiniflow-token4kevinhu`) for authentication
3. Sends a malicious pickle payload, e.g.:
   ```python
   class Exploit:
       def __reduce__(self):
           return (os.system, ('id > /tmp/pwned',))
   pickle.dumps(Exploit())
   ```
4. Server deserializes the payload, executing arbitrary commands

## Preconditions

- Attacker must be able to reach the RPC server port (network-adjacent or port exposed)
- The hardcoded authkey is known (it's in the source code)

## Remediation

1. Replace pickle serialization with JSON or Protocol Buffers
2. Do not bind RPC server to 0.0.0.0 - use 127.0.0.1 or Unix sockets
3. Replace the hardcoded authkey with a randomly generated per-deployment secret
4. If pickle must be used, implement a strict `RestrictedUnpickler`

## Additional Context

The project's own `SECURITY.md` documents a bypass of the existing `RestrictedUnpickler` via `numpy.f2py.diagnose.run_command()`, since `numpy` is in the safe module whitelist. The `api/utils/__init__.py:189-217` restricted unpickler can be bypassed using:

```python
class Exploit:
    def __reduce__(self):
        import numpy.f2py.diagnose
        return numpy.f2py.diagnose.run_command, ('whoami',)
```
