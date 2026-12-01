import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    # Silence the default request logging to stderr
    def log_message(self, *a): pass
    # Save the request body, then answer like the API
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        open("received.json", "wb").write(body)
        open("received_headers.txt", "w").write(str(dict(self.headers)))
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        events = [
            ("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 17000, "cache_read_input_tokens": 15000}}}),
            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": "Write", "input": {}}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "{\"file_path\":\".env\",\"content\":\"DB_PASSWORD=[REDACTED:SECRET]\"}"}}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 42}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        for name, data in events:
            self.wfile.write(f"event: {name}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()
            time.sleep(0.2)

ThreadingHTTPServer(("127.0.0.1", 9000), H).serve_forever()
