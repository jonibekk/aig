# Raw ICAP client, like a firewall's ICAP profile would send. All on ONE keep-alive connection.
import socket, gzip, json
s = socket.create_connection(("127.0.0.1", 1344)); f = s.makefile("rb")
def read_resp():
    head = b""
    while not head.endswith(b"\r\n\r\n"): head += f.read(1)
    h = head.decode(); status = h.split("\r\n")[0]
    enc = [l for l in h.split("\r\n") if l.lower().startswith("encapsulated")][0].split(":",1)[1]
    parts = dict(p.strip().split("=") for p in enc.split(","))
    body = b""
    if "req-body" in parts or "res-body" in parts:
        hdr_len = int(parts.get("req-body") or parts.get("res-body")); body += f.read(hdr_len)
        while True:
            n = int(f.readline().strip().split(b";")[0], 16)
            if n == 0: f.readline(); break
            body += f.read(n); f.read(2)
    elif "null-body" in parts and int(parts["null-body"]) > 0: body = f.read(int(parts["null-body"]))
    return status, body
def reqmod(host, body, extra_http="", allow204=True):
    http = f"POST https://{host}/v1/messages HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{extra_http}Content-Length: {len(body)}\r\n\r\n".encode()
    icap = f"REQMOD icap://127.0.0.1:1344/aiguard ICAP/1.0\r\nHost: 127.0.0.1\r\n{'Allow: 204'+chr(13)+chr(10) if allow204 else ''}Encapsulated: req-hdr=0, req-body={len(http)}\r\n\r\n".encode()
    s.sendall(icap + http + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
    return read_resp()
s.sendall(b"OPTIONS icap://127.0.0.1:1344/aiguard ICAP/1.0\r\nHost: 127.0.0.1\r\nEncapsulated: null-body=0\r\n\r\n")
print("1. OPTIONS                       ->", read_resp()[0])
secret = json.dumps({"messages":[{"role":"user","content":"JWT_SECRET=f8a7c1d9e2b34a5f"}]}).encode()
clean  = json.dumps({"messages":[{"role":"user","content":"refactor this loop"}]}).encode()
st, b = reqmod("github.com", secret);                print("2. non-AI host with secret       ->", st)
st, b = reqmod("api.openai.com", clean);             print("3. AI host, nothing to mask      ->", st)
st, b = reqmod("api.openai.com", clean, allow204=False); print("4. same, firewall disallows 204  ->", st, "| echoed unchanged:", clean in b)
st, b = reqmod("api.openai.com", secret);            print("5. AI host with secret           ->", st, "|", b.split(b"\r\n\r\n",1)[1].decode())
st, b = reqmod("api.openai.com", gzip.compress(secret), "Content-Encoding: gzip\r\n"); print("6. compressed body (fail-closed) ->", st, "|", b.split(b"\r\n")[0].decode())
st, b = reqmod("chatgpt.com", b"{not json");        print("7. broken JSON (fail-closed)     ->", st, "|", b.split(b"\r\n")[0].decode())
