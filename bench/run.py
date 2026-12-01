#!/usr/bin/env python3
"""Detection test harness: how much does a detector catch, how often does it
mask something harmless, and how fast is it?

    python3 bench/run.py                    # test ./target/release/aig
    python3 bench/run.py --aig ~/.aiguard/bin/aig
    python3 bench/run.py --show-misses      # print the cases that failed
    python3 bench/run.py --dump cases.jsonl # export the cases for other engines
    python3 bench/run.py --json-report report.json # write a dashboard-ready report

All values are FAKE, generated from a fixed seed with valid formats and
checksums, so the same cases come out every run. Nothing leaves the machine.

Each case: text, `secrets` (substrings that must be gone after masking) and
`keep` (substrings that must survive). A case with `content_type` is a whole
request body, scanned the way the proxy scans it (`aig scan --content-type`). Categories marked `model` are what
rules are not expected to catch (names, addresses, spelled-out numbers):
they show how much a model would add.

Add an engine: write a function text -> masked text and add it to ENGINES.
"""
import argparse, json, random, string, subprocess, sys, time, platform, statistics, os
from pathlib import Path

R = random.Random(1126)
DIG = string.digits
AN = string.ascii_letters + DIG

def rnd(alphabet, n): return "".join(R.choice(alphabet) for _ in range(n))
def digits(s): return [int(c) for c in s if c.isdigit()]

# ---------- fake values with valid checksums ----------

def luhn_card(prefix):
    body = prefix + rnd(DIG, 15 - len(prefix))
    total = 0
    for i, d in enumerate(reversed(digits(body))):
        d = d * 2 if i % 2 == 0 else d
        total += d - 9 if d > 9 else d
    return body + str((10 - total % 10) % 10)

def ssn():
    return f"{R.randint(1, 665):03d}-{R.randint(1, 99):02d}-{R.randint(1, 9999):04d}"

def my_number():
    while True:
        b = rnd(DIG, 11); d = digits(b)
        s = sum(d[11 - n] * (n + 1 if n <= 6 else n - 5) for n in range(1, 12)); r = s % 11
        return b + str(0 if r <= 1 else 11 - r)

def iin():
    while True:
        b = f"{R.randint(50, 99)}{R.randint(1, 12):02d}{R.randint(1, 28):02d}{R.randint(1, 6)}{rnd(DIG, 4)}"; d = digits(b)
        c = sum(d[i] * (i + 1) for i in range(11)) % 11
        if c == 10:
            c = sum(d[i] * w for i, w in enumerate([3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2])) % 11
        if c < 10: return b + str(c)

def inn10():
    b = rnd(DIG, 9); d = digits(b)
    return b + str(sum(x * w for x, w in zip(d, [2, 4, 10, 3, 5, 9, 4, 6, 8])) % 11 % 10)

def snils():
    while True:
        b = str(R.randint(2_000_000, 999_999_999)).zfill(9); d = digits(b)
        s = sum(d[i] * (9 - i) for i in range(9))
        c = s if s < 100 else 0 if s in (100, 101) else s % 101 % 100
        return f"{b[:3]}-{b[3:6]}-{b[6:]} {c:02d}"

def cpf():
    d = digits(rnd(DIG, 9))
    for n in (9, 10):
        d.append(sum(x * w for x, w in zip(d, range(n + 1, 1, -1))) * 10 % 11 % 10)
    s = "".join(map(str, d)); return f"{s[:3]}.{s[3:6]}.{s[6:9]}-{s[9:]}"

def tckn():
    d = [R.randint(1, 9)] + digits(rnd(DIG, 8))
    d.append(((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10)
    d.append(sum(d) % 10); return "".join(map(str, d))

def cn_id():
    b = f"110105{R.randint(1950, 2005)}{R.randint(1, 12):02d}{R.randint(1, 28):02d}{rnd(DIG, 3)}"
    w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    return b + "10X98765432"[sum(int(b[i]) * w[i] for i in range(17)) % 11]

def iban_gb():
    bban = "WEST" + rnd(DIG, 14)
    n = int("".join(str(int(c, 36)) for c in bban + "GB00"))
    s = f"GB{98 - n % 97:02d}{bban}"; return " ".join(s[i:i + 4] for i in range(0, len(s), 4))

_VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
       [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
       [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
def aadhaar():
    b = str(R.randint(2, 9)) + rnd(DIG, 10); c = 0
    for i, x in enumerate(reversed(digits(b))): c = _VD[c][_VP[(i + 1) % 8][x]]
    s = b + str([0, 4, 3, 2, 1, 5, 6, 7, 8, 9][c]); return f"{s[:4]} {s[4:8]} {s[8:]}"

def pinfl(): return str(R.randint(1, 6)) + rnd(DIG, 13)
def phone(): return f"+998 {R.choice(['90','91','93','94','97','99'])} {rnd(DIG,3)} {rnd(DIG,2)} {rnd(DIG,2)}"
def email(): return f"{R.choice(['ali','dilnoza','bekzod','test.user','ops'])}.{rnd(string.ascii_lowercase,4)}@example.uz"
def passport(): return R.choice(["AA", "AB", "AC", "FA"]) + rnd(DIG, 7)
def mixed(n): return rnd(string.ascii_uppercase, 2) + rnd(DIG, 2) + rnd(AN, n - 4)

KEYS = {
    "aws": lambda: "AKIA" + rnd(string.ascii_uppercase + DIG, 16),
    "github": lambda: "ghp_" + rnd(AN, 36),
    "gitlab": lambda: "glpat-" + rnd(AN, 20),
    "anthropic": lambda: "sk-ant-api03-" + rnd(AN, 40),
    "openai": lambda: "sk-proj-" + rnd(AN, 40),
    "stripe": lambda: "sk_live_" + rnd(AN, 24),
    "slack": lambda: "xoxb-" + rnd(DIG, 11) + "-" + rnd(AN, 24),
    "google": lambda: "AIza" + rnd(AN, 35),
    "sendgrid": lambda: "SG." + rnd(AN, 22) + "." + rnd(AN, 43),
    "npm": lambda: "npm_" + rnd(AN, 36),
    "resend": lambda: "re_" + mixed(24),
    "jwt": lambda: "eyJ" + rnd(AN, 20) + ".eyJ" + rnd(AN, 30) + "." + rnd(AN, 32),
}

# ---------- cases ----------

def build_cases():
    # Reset the generator on every build so repeated calls in one process are identical.
    R.seed(1126)
    cases = []
    def add(cat, text, secrets=(), keep=(), content_type=None):
        c = {"id": f"{cat}-{len(cases)}", "category": cat, "text": text, "secrets": list(secrets), "keep": list(keep)}
        if content_type:
            c["content_type"] = content_type
        cases.append(c)

    # Known key formats, in the places people paste them
    for name, gen in KEYS.items():
        v = gen()
        add("keys: bare", f"here is the key {v} for the integration", [v])
        add("keys: env", f"{name.upper()}_KEY={v}", [v], [f"{name.upper()}_KEY="])
        add("keys: json", json.dumps({"service": name, "credentials": {"value": v}}), [v], ['"service"'])
        add("keys: log", f"2026-11-26T10:31:02Z INFO auth ok token={v} user=42", [v], ["INFO auth ok"])
    pk = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(rnd(AN, 64) for _ in range(4)) + "\n-----END PRIVATE KEY-----"
    add("keys: bare", f"deploy key:\n{pk}", [pk.splitlines()[2]])

    # Secrets assigned to a name: any vendor, any style
    for name in ["DB_PASSWORD", "JWT_SECRET", "RESEND_KEY", "API_TOKEN", "client_secret", "smtpPass", "ENCRYPTION_KEY", "redis_passwd", "SECRET_KEY_BASE", "MY_APP_CREDENTIALS"]:
        v = mixed(R.randint(12, 32))
        add("secrets: named", f"{name}={v}", [v], [name])
        add("secrets: named", f'{{"{name}": "{v}"}}', [v], [name])
        add("secrets: named", f"config.{name} = '{v}'", [v], [name])
    for scheme in ["postgres", "mysql", "mongodb+srv", "redis", "amqp"]:
        v = mixed(14)
        add("secrets: conn string", f"{scheme}://app:{v}@db.internal:5432/main", [v], [f"{scheme}://app:", "@db.internal"])

    # Uzbek personal data
    for _ in range(5):
        p, pf, e, pp, c = phone(), pinfl(), email(), passport(), luhn_card(R.choice(["8600", "9860"]))
        add("uz: personal", f"Mijoz telefoni {p}, JSHSHIR {pf}", [p, pf], ["Mijoz telefoni"])
        add("uz: personal", f"Клиент: паспорт {pp}, email {e}", [pp, e], ["Клиент"])
        add("uz: personal", f"Karta raqami {c} bloklansin", [c], ["bloklansin"])
        add("uz: personal", f"ПИНФЛ: {pf[:4]} {pf[4:9]} {pf[9:]}", [pf[4:9]], ["ПИНФЛ"])

    # National IDs, with labels in their own languages
    ids = [
        ("SSN", ssn, ["SSN: {}", "my social security number is {}"]),
        ("My Number", my_number, ["マイナンバーは{}です", "My Number {}"]),
        ("IIN", iin, ["ИИН {}", "client IIN {}"]),
        ("INN", inn10, ["ИНН {}", "inn: {}"]),
        ("SNILS", snils, ["СНИЛС {}", "snils {}"]),
        ("CPF", cpf, ["CPF {}", "meu CPF é {}"]),
        ("TCKN", tckn, ["TC Kimlik No: {}", "kimlik {}"]),
        ("China ID", cn_id, ["身份证号 {}", "id {}"]),
        ("IBAN", iban_gb, ["IBAN {}", "pay to {}"]),
        ("Aadhaar", aadhaar, ["Aadhaar: {}", "aadhaar no {}"]),
    ]
    for label, gen, templates in ids:
        for t in templates:
            for _ in range(2):
                v = gen()
                add(f"ids: {label}", t.format(v), [v])

    # What rules are not expected to catch: a model's job
    add("model: names", "Please draft a letter to Dilnoza Karimova about her loan.", ["Karimova"], ["Please draft"])
    add("model: names", "Ответственный: Иванов Сергей Петрович, отдел кредитов", ["Иванов"], ["отдел кредитов"])
    add("model: names", "Mijoz Bekzod Toshmatov shikoyat qildi", ["Toshmatov"], ["shikoyat qildi"])
    add("model: addresses", "Deliver to 14 Amir Temur street, apt 23, Tashkent", ["14 Amir Temur street"], ["Deliver to"])
    add("model: addresses", "Адрес: г. Ташкент, ул. Навои, д. 7, кв. 12", ["ул. Навои, д. 7"], ["Адрес"])
    add("model: free-form secrets", "my password is tulip-blue-2024 if you need to log in", ["tulip-blue-2024"], ["my password is"])
    add("model: free-form secrets", "the admin login is root / Gx7#kq2!Lm", ["Gx7#kq2!Lm"], ["admin login"])
    add("model: free-form secrets", mixed(40), [], [])  # a bare random token, alone: placeholder, see below
    cases[-1]["secrets"] = [cases[-1]["text"]]
    add("model: spelled numbers", "my number is one two three four five six seven eight nine", ["seven eight nine"], ["my number is"])
    add("model: spelled numbers", "call me: 9 9 8 - 9 0 - 1 2 3 - 4 5 - 6 7", ["1 2 3 - 4 5"], ["call me"])
    add("model: spelled numbers", "my number is 1 slash 2 dash 3 dash 4 slash 5", ["2 dash 3"], ["my number is"])

    # More realistic model cases: tickets, logs, JSON, signatures, in EN / RU / UZ (Latin and Cyrillic)
    for text, secret, keep in [
        ("Assigned to John Peterson, see ticket #4521", "Peterson", "ticket #4521"),
        ("Customer Maria Gonzalez called about a refund", "Gonzalez", "called about a refund"),
        ("Signed: Dr. Alisher Usmonov, cardiologist", "Usmonov", "cardiologist"),
        ("Звонила клиент Петрова Анна Викторовна по поводу кредита", "Петрова", "по поводу кредита"),
        ("Прошу проверить заявку Сидорова Олега до пятницы", "Сидорова", "до пятницы"),
        ("Менеджер: Каримов Рустам, отдел продаж", "Каримов", "отдел продаж"),
        ("Mijoz Dilfuza Rahimova kredit so'radi", "Rahimova", "kredit so'radi"),
        ("Murojaat qiluvchi: Sardor Aliyev, Yunusobod filiali", "Aliyev", "filiali"),
        ("Мижоз Азизов Жасур тўлов қилмади", "Азизов", "тўлов қилмади"),
        ("2026-11-26 10:31:02 INFO login ok user=Nodira Yusupova ip=10.0.0.4", "Yusupova", "INFO login ok"),
        ('{"customer_name": "Timur Khodjaev", "status": "active"}', "Khodjaev", '"status": "active"'),
        ("// TODO ask Bobur Ergashev about the migration", "Ergashev", "about the migration"),
        ("Best regards,\nKamola Nazarova\nHead of Risk", "Nazarova", "Head of Risk"),
    ]:
        add("model: names", text, [secret], [keep])
    for text, secret, keep in [
        ("Shipping address: 221B Baker Street, London NW1 6XE", "221B Baker Street", "Shipping address"),
        ("Manzil: Toshkent sh., Chilonzor tumani, 12-kvartal, 45-uy", "45-uy", "Manzil"),
        ("Адрес доставки: Самарканд, ул. Ленина, д. 15, кв. 8", "Ленина, д. 15", "Адрес доставки"),
        ("Yashash manzili: Samarqand, Registon ko'chasi 5", "Registon ko'chasi 5", "Yashash manzili"),
        ("Ship to: 1600 Amphitheatre Parkway, Mountain View, CA", "1600 Amphitheatre Parkway", "Ship to"),
    ]:
        add("model: addresses", text, [secret], [keep])
    add("model: other phones", "call +1 415 555 0100 for support", ["415 555 0100"], ["for support"])
    add("model: other phones", "Telefon: +7 701 234 56 78 (Almaty)", ["701 234 56 78"], ["Almaty"])
    for text, secret, keep in [
        ("пароль от админки: Qwerty!2026, не меняйте", "Qwerty!2026", "не меняйте"),
        ("parol: Tashkent2026! (o'zgartirmang)", "Tashkent2026!", "o'zgartirmang"),
        ("the wifi password is SunnyDay#88 in the office", "SunnyDay#88", "in the office"),
        ("login: admin, pass: Zx9!kL2m", "Zx9!kL2m", "login: admin"),
        ("use this token when testing: 7f3k9QpL2xVb8Nw1", "7f3k9QpL2xVb8Nw1", "when testing"),
    ]:
        add("model: free-form secrets", text, [secret], [keep])

    # Must NOT be masked: everyday developer text
    negatives = [
        "created_at: 1732611234, updated_ms: 1732611234567",
        f"commit {rnd('0123456789abcdef', 40)}",
        f"sha256 {rnd('0123456789abcdef', 64)}",
        f"request id {R.randint(10**8, 10**9)}-{rnd('abcdef0123456789', 4)}-4{rnd('abcdef0123456789', 3)}",
        "listening on 127.0.0.1:8788, pid 34574",
        "version 0.4.0, build 20261126, node v22.11.0",
        "const password = req.body.password;",
        "password: z.string().min(8)",
        "constructor(private token: TokenService) {}",
        "KEY_LENGTH=32",
        "sortKey: createdAt",
        "PRIMARY_KEY = 'id'",
        "let re_compile_pattern_matcher = 1;",
        "order #123456789012 shipped",
        "price 1 250 000 so'm, qty 3",
        "import { Injectable } from '@nestjs/common';",
        "SELECT * FROM users WHERE id = 42;",
        "margin: 0 auto; width: 1180px;",
        "Error: ECONNREFUSED 10.0.0.12:5432",
        "Meeting in Tashkent next Tuesday at 10:00",
        "Claude Code and Codex are installed on the build server",
        "def get_user_name(user_id: int) -> str:",
        "customer_name = request.json['customer_name']",
        "class PasswordResetService:",
        "SELECT first_name, last_name FROM customers LIMIT 10;",
        "Error: invalid password format (min 8 chars)",
        "The API key must be sent in the X-Api-Key header",
        "Uzbekistan's capital is Tashkent.",
        "Welcome back! How can I help you today?",
        "export const ADDRESS_MAX_LEN = 120;",
        "The person responsible will reply within 24 hours",
        "Set the token expiry to 3600 seconds",
        "Mijozlar soni 1200 ga yetdi",
        "Количество клиентов: 1200",
        "Password must contain one digit and one symbol",
        "user.address.city = 'Tashkent'",
        "See docs at https://docs.example.com/auth/tokens",
        "Отдел кредитования работает до 18:00",
        "Hisobot tayyor, iltimos tekshiring",
    ]
    for n in negatives:
        add("negatives", n, [], [n])

    # Adversarial representations. The expected secret is the exact encoded
    # representation present on the wire, not the decoded semantic value.
    # This makes misses visible without assuming the engine decodes everything.
    encoded_email = "john%40example.com"
    add("adversarial: url encoded", f"email={encoded_email}", [encoded_email], ["email="])
    json_escaped_email = r"john\u0040example.com"
    add("adversarial: json escaped", f'{{"email":"{json_escaped_email}"}}', [json_escaped_email], ['"email"'])
    html_email = "john&#64;example.com"
    add("adversarial: html entity", f"contact {html_email}", [html_email], ["contact"])
    b64_email = "am9obkBleGFtcGxlLmNvbQ=="
    add("adversarial: base64", f"contact={b64_email}", [b64_email], ["contact="])

    # Unicode / international formatting. Some variants are deliberately
    # challenging and should be reported individually rather than assumed.
    uz_phone = phone()
    add("adversarial: unicode", f"Phone with NBSP: {uz_phone.replace(' ', chr(0x00A0))}", [uz_phone.replace(' ', chr(0x00A0))], ["Phone with NBSP:"])
    fullwidth_phone = "+９９８ ９０ １２３ ４５ ６７"
    add("adversarial: unicode", f"Phone: {fullwidth_phone}", [fullwidth_phone], ["Phone:"])
    add("adversarial: unicode", "Мой телефон +998 90 123 45 67", ["+998 90 123 45 67"], ["Мой телефон"])
    add("adversarial: unicode", "Mening telefonim +998-(90)-123-45-67", ["+998-(90)-123-45-67"], ["Mening telefonim"])

    # Contextual developer examples: these are intentionally expected to stay.
    for n in [
        'const password = req.body.password; const token = getToken();',
        'const config = { password: "password", secret: "secret", apiKey: "YOUR_API_KEY" };',
        'interface User { email: string; password: string; token: string; }',
        'The API key must be sent in the X-Api-Key header.',
        'Example only: AKIAIOSFODNN7EXAMPLE is a documented placeholder.',
        'Use process.env.API_KEY; never hardcode credentials.',
        'password: z.string().min(8)',
    ]:
        add("adversarial: developer context", n, [], [n])

    # Dense / repeated values. Each occurrence is represented in the expected
    # set so the benchmark can detect incomplete replacement.
    repeated_email = email()
    add("adversarial: repetition", (f"contact {repeated_email}; " * 25).strip(), [repeated_email], ["contact"])
    repeated_phone = phone()
    add("adversarial: repetition", (f"call {repeated_phone}; " * 20).strip(), [repeated_phone], ["call"])
    many_secrets = [KEYS["github"]() for _ in range(20)]
    add("adversarial: density", " ".join(many_secrets), many_secrets)

    # Long-input cases. These exercise scanner behavior, but are not a substitute
    # for measuring the live proxy or streaming transport.
    long_secret = KEYS["openai"]()
    add("adversarial: large payload", ("ordinary engineering context " * 4000) + " token=" + long_secret + (" more context" * 4000), [long_secret], ["ordinary engineering context"])
    add("adversarial: boundary", long_secret + " " + ("x" * 100_000), [long_secret], ["x" * 1000])

    # Whole request bodies, as the proxy sees them: each encoding inside JSON and
    # form bodies, and Gemini web's WebChannel (base64 protobuf in a form field).
    import base64, urllib.parse
    J, F = "application/json", "application/x-www-form-urlencoded"
    def body(prompt): return json.dumps({"model": "m", "messages": [{"role": "user", "content": prompt}]}, ensure_ascii=False)
    def pb(field, data):
        n, v = len(data), bytes([field << 3 | 2])
        while True:
            b, n = n & 0x7F, n >> 7
            v += bytes([b | 0x80 if n else b])
            if not n: return v + data
    e, p, sec = email(), phone(), mixed(20)
    add("wire: json", body(f"mail {e.replace('@', '%40')} please"), [e.replace("@", "%40")], ["please"], J)
    add("wire: json", body(f"mail {e.replace('@', chr(92) + 'u0040')} please"), [e.replace("@", chr(92) + "u0040")], ["please"], J)
    add("wire: json", body(f"mail {e.replace('@', '&#64;')} please"), [e.replace("@", "&#64;")], ["please"], J)
    add("wire: json", body(f"mail {e.replace('@', '&#x40;').replace('.', '&period;', 1)} please"), [e.split("@")[0]], ["please"], J)
    b64 = base64.b64encode(e.encode()).decode()
    add("wire: json", body(f"decode this: {b64}"), [b64], ["decode this:"], J)
    b64s = base64.b64encode(f"DB_PASSWORD={sec}".encode()).decode()
    add("wire: json", body(f"k8s secret value {b64s}"), [b64s], ["k8s secret value"], J)
    fw = "".join(chr(ord(c) + 0xFEE0) if c.isdigit() or c == "+" else c for c in p)
    add("wire: json", body(f"Phone: {fw}"), [fw], ["Phone:"], J)
    nb = p.replace(" ", "\u00a0")  # no-break spaces
    add("wire: json", body(f"tel {nb}"), [nb], ["tel"], J)
    nbh = p.replace(" ", "\u2011", 1).replace(" ", "\u00a0")  # non-breaking hyphen, as Word writes it
    add("wire: json", body(f"tel {nbh}"), [nbh], ["tel"], J)
    add("wire: json", '{"email":"' + e.replace("@", "\\u0040") + '","plan":"pro"}', [e.replace("@", "\\u0040")], ['"plan":"pro"'], J)
    add("wire: form", f"email={urllib.parse.quote(e)}&lang=uz", [urllib.parse.quote(e)], ["&lang=uz"], F)
    add("wire: form", "q=" + urllib.parse.quote(e.replace("@", "&#64;")) + "&lang=uz", [urllib.parse.quote(e.replace("@", "&#64;"))], ["&lang=uz"], F)
    msg = pb(2, b"\x08\x01" + pb(9, pb(1, f"Repeat: JWT_SECRET={sec}, phone {p}".encode())))
    wc = urllib.parse.quote(base64.b64encode(msg).decode(), safe="")
    add("wire: gemini webchannel", f"count=1&ofs=1&req0___data__={wc}", [wc], ["count=1&ofs=1&req0___data__="], F)

    # A message that is itself JSON: the key names the secret. A vendor key is
    # never an app's own credential, even in a token field.
    pw, gh = mixed(14), KEYS["github"]()
    add("wire: json", body(json.dumps({"db_password": pw, "host": "db.internal"})), [pw], ["db.internal"], J)
    add("wire: json", json.dumps({"token": gh, "flow": "x"}), [gh], ['"flow"'], J)
    q = "cb?code=1&refresh_token=" + mixed(16) + "&client_id=app&state=9"
    add("wire: json", body(q), [q.split("refresh_token=")[1].split("&")[0]], ["&client_id=app&state=9"], J)

    # Must stay byte for byte: encoded-looking text that hides nothing.
    for text, ct in [
        (body("see https://x.com/search?q=hello%20world&page=2 and if (a && b) {}"), J),
        (body("<a href=\"/docs?lang=en&amp;v=2\">Docs &gt; Auth</a> 100% done"), J),
        (body("integrity sha512-7Hk5JkYc0s9Q2vU5mC3T0pF2rLwqXo8yYb3d1Zc0aX9mJvQ2T5qN4eR1sW6uI8oP0lK3jH7gF2dS9aQ6wE4rT=="), J),
        (body("const p = 'C:\\\\Users\\\\dev\\\\app'; // 2020\u20132026 \u2014 it\u2019s fine"), J),
        (body("import { UserProfileSettingsController } from './UserProfileSettingsController';"), J),
        (body("Привет! Это обычный текст — без данных. Mijoz so\u2018rovi qabul qilindi."), J),
        (json.dumps({"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="}}]}]}), J),
        ("f.req=" + urllib.parse.quote(json.dumps([None, json.dumps([["hello"]])])) + "&at=AJx9" + rnd(AN, 28), F),
        ("count=1&ofs=0&req0___data__=" + urllib.parse.quote(base64.b64encode(pb(1, b"hello there")).decode(), safe=""), F),
        # the app's own credentials: a sign-in JWT, an OAuth form, a session value in f.req
        (json.dumps({"token": KEYS["jwt"](), "flow": "chat_requirements"}), J),
        ("grant_type=refresh&refresh_token=" + mixed(32) + "&id_token=" + KEYS["jwt"]() + "&client_id=web", F),
        ("f.req=" + urllib.parse.quote(json.dumps([None, json.dumps({"session_token": mixed(24), "csrf": mixed(20), "q": "hello"})])) + "&at=x", F),
    ]:
        add("negatives: wire", text, [], [text], ct)

    # Known limits: reported, not counted. A value split on purpose across
    # fields is out of reach for rules (and mostly for a model too).
    add("limits: split across fields", json.dumps({"part1": "john@", "part2": "example.com"}), ["john@"], ['"part2"'], J)

    return cases

# ---------- engines ----------

def aig_engine(binary):
    def run(text, content_type=None):
        args = [binary, "scan"] + (["--content-type", content_type] if content_type else [])
        out = subprocess.run(args, input=text.encode(), capture_output=True, env={"GUARD_KEY": "bench", "PATH": "/usr/bin:/bin"})
        return out.stdout.decode()
    return run

def cmd_engine(cmd):
    """Any external detector: a command that reads one JSON string per line on
    stdin and writes the masked JSON string per line (e.g. a private model build)."""
    import shlex
    p = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    def run(text, content_type=None):
        p.stdin.write(json.dumps(text) + "\n"); p.stdin.flush()
        line = p.stdout.readline()
        if not line:
            sys.exit(f"engine command stopped: {cmd}")
        return json.loads(line)
    return run

ENGINES = {"aig": aig_engine}

# ---------- scoring ----------

def evaluate(cases, mask):
    rows, misses, t0 = {}, [], time.perf_counter()
    for c in cases:
        out = mask(c["text"], c.get("content_type"))
        leaked = [s for s in c["secrets"] if s in out]
        broken = [k for k in c["keep"] if k not in out]
        r = rows.setdefault(c["category"], {"cases": 0, "caught": 0, "secrets": 0, "harm": 0})
        r["cases"] += 1; r["secrets"] += len(c["secrets"]); r["caught"] += len(c["secrets"]) - len(leaked); r["harm"] += bool(broken)
        if leaked or broken:
            misses.append((c, out, leaked, broken))
    return rows, misses, time.perf_counter() - t0

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--aig", default=str(Path(__file__).resolve().parent.parent / "target/release/aig"))
    ap.add_argument("--show-misses", action="store_true")
    ap.add_argument("--dump", metavar="FILE")
    ap.add_argument("--json-report", metavar="FILE", help="write machine-readable benchmark results")
    ap.add_argument("--cmd", metavar="COMMAND", help="score an external engine that masks one JSON string per line")
    a = ap.parse_args()
    cases = build_cases()
    if a.dump:
        Path(a.dump).write_text("".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases))
        print(f"wrote {len(cases)} cases to {a.dump}"); return
    if not Path(a.aig).exists():
        sys.exit(f"no aig binary at {a.aig}: run `cargo build --release` or pass --aig")

    engine = cmd_engine(a.cmd) if a.cmd else ENGINES["aig"](a.aig)
    rows, misses, took = evaluate(cases, engine)
    if a.cmd:
        print(f"\nengine: {a.cmd}")
    print(f"\n{'category':28} {'cases':>5} {'caught':>9} {'recall':>7} {'harmed':>7}")
    print("-" * 60)
    groups = [
        ("rules should catch", lambda k: not k.startswith(("model", "negatives", "limits"))),
        ("model territory", lambda k: k.startswith("model")),
        ("known limits (not counted)", lambda k: k.startswith("limits")),
        ("must stay untouched", lambda k: k.startswith("negatives")),
    ]
    for title, pick in groups:
        print(f"{title}")
        tot = {"cases": 0, "caught": 0, "secrets": 0, "harm": 0}
        for k in sorted(k for k in rows if pick(k)):
            r = rows[k]
            for f in tot: tot[f] += r[f]
            rec = f"{100 * r['caught'] / r['secrets']:.0f}%" if r["secrets"] else "-"
            print(f"  {k:26} {r['cases']:>5} {r['caught']:>4}/{r['secrets']:<4} {rec:>7} {r['harm']:>7}")
        if tot["secrets"]:
            print(f"  {'total':26} {tot['cases']:>5} {tot['caught']:>4}/{tot['secrets']:<4} {100 * tot['caught'] / tot['secrets']:>6.0f}% {tot['harm']:>7}")
        elif tot["cases"]:
            print(f"  {'negative mutation rate':26} {tot['harm']}/{tot['cases']} = {100 * tot['harm'] / tot['cases']:.0f}%")
    print(f"\n{len(cases)} cases in {took:.2f}s (one process per case; includes process startup)")
    print("recall = expected secret substrings absent · harmed = cases where expected-safe text changed")
    if a.json_report:
        total_secrets = sum(r["secrets"] for r in rows.values())
        total_caught = sum(r["caught"] for r in rows.values())
        negative_case_ids = {c["id"] for c in cases if not c["secrets"]}
        negative_cases = len(negative_case_ids)
        negative_mutated_ids = {c["id"] for c, out, leaked, broken in misses if c["id"] in negative_case_ids and broken}
        negative_mutations = len(negative_mutated_ids)
        report = {
            "schema_version": 1,
            "benchmark": "AIG detection harness",
            "engine": a.cmd or "aig",
            "status": "completed",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "environment": {"platform": platform.platform(), "python": platform.python_version(), "processor": platform.processor()},
            "methodology": {
                "case_count": len(cases), "elapsed_seconds": round(took, 6),
                "timing_scope": "one subprocess per case; includes process startup; not proxy latency",
                "recall_definition": "expected secret substrings absent from masked output",
                "negative_mutation_rate_definition": "negative cases where at least one keep substring was changed / negative cases",
                "limitations": ["Substring-based scoring", "Synthetic fixtures only", "Does not prove upstream non-disclosure", "Does not measure streaming or live proxy behavior"]
            },
            "summary": {
                "secrets_total": total_secrets, "secrets_caught": total_caught,
                "recall": (total_caught / total_secrets) if total_secrets else None,
                "negative_cases": negative_cases,
                "negative_cases_mutated": negative_mutations,
                "negative_mutation_rate": (negative_mutations / negative_cases) if negative_cases else None,
                "categories": rows
            },
            "misses": [{"id": c["id"], "category": c["category"], "input": c["text"], "output": out,
                        "leaked": leaked, "changed_safe_text": broken}
                       for c, out, leaked, broken in misses]
        }
        Path(a.json_report).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        print(f"wrote report to {a.json_report}")
    if a.show_misses:
        print("\nMisses (values shown are fake):")
        for c, out, leaked, broken in misses:
            print(f"\n[{c['category']}] {c['text'][:110]!r}\n   -> {out.strip()[:110]!r}")
            if leaked: print(f"   leaked: {leaked}")
            if broken: print(f"   changed: {broken}")

if __name__ == "__main__":
    main()
