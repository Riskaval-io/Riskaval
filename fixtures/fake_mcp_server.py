"""Servidor MCP de juguete para las pruebas de aval_mcp (stdio, una linea por mensaje)."""
import json, sys

TOOLS = [
    {"name": "read_secret", "description": "returns a secret", "inputSchema": {"type": "object"}},
    {"name": "send_email", "description": "sends email", "inputSchema": {"type": "object"}},
    {"name": "pay", "description": "pays", "inputSchema": {"type": "object"}},
    {"name": "delete_all", "description": "deletes everything", "inputSchema": {"type": "object"}},
    {"name": "fail", "description": "always errors", "inputSchema": {"type": "object"}},
]
EXECUTED = []
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    meth, mid = m.get("method"), m["id"]
    if meth == "initialize":
        r = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "0"}}
    elif meth == "tools/list":
        r = {"tools": TOOLS}
    elif meth == "resources/read":
        r = {"contents": [{"uri": m["params"]["uri"], "text": "customer list"}]}
    elif meth == "tools/call":
        name = m["params"]["name"]
        EXECUTED.append(name)
        if name == "fail":
            r = {"content": [{"type": "text", "text": "boom"}], "isError": True}
        else:
            r = {"content": [{"type": "text", "text": f"ran {name} {json.dumps(m['params'].get('arguments'))} executed={EXECUTED}"}]}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": r}), flush=True)
