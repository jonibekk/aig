# Build a realistic Claude Code-style request (~60KB) with planted sensitive data.
import json
service = open("fixture_auth.service.ts").read()
env = open("fixture.env").read()
filler = "\n".join(f"     {i}\texport const helper{i} = (x: number) => x * {i}; // padding line" for i in range(700))
req = {
  "model": "claude-opus-5-5", "max_tokens": 32000, "stream": True,
  "system": [{"type": "text", "text": "You are Claude Code... " + "x" * 2000}],
  "tools": [{"name": "Read", "description": "Reads a file", "input_schema": {"type": "object"}}],
  "messages": [
    {"role": "user", "content": "customer Aziz (+998 90 123 45 67) says login fails, fix it"},
    {"role": "assistant", "content": [
        {"type": "thinking", "thinking": "Let me read the env and service.", "signature": "EqQBCkgIARABGAIi..."},
        {"type": "tool_use", "id": "toolu_01", "name": "Read", "input": {"file_path": "/app/.env"}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": env}]},
    {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_02", "name": "Read", "input": {"file_path": "/app/src/auth/auth.service.ts"}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_02", "content": service + "\n" + filler}]},
  ],
}
json.dump(req, open("request.json", "w"))
print(f"request.json: {len(json.dumps(req))/1024:.1f} KB")
