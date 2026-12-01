import json, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    # Silence the default request logging to stderr
    def log_message(self, *a): pass
    # Save the request body, then answer like the API
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        open("/home/claude/e2e/upstream_received.json", "wb").write(body)
        out = json.dumps({"type": "message", "content": [{"type": "text", "text": "ok, got it"}]}).encode()
        self.send_response(200); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out))); self.end_headers(); self.wfile.write(out)
srv = ThreadingHTTPServer(("127.0.0.1", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/tmp/sq/up.pem", "/tmp/sq/up.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
