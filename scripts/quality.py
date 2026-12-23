"""قياس التصنيف على مستوى السطر في عينة اصطناعية ثابتة، دون طباعة أي مدخل."""
import base64
import json
import random
import string
import subprocess
from pathlib import Path

rng = random.Random(307)
rows = []


def token(n, alphabet=string.ascii_letters + string.digits):
    return "".join(rng.choices(alphabet, k=n))


for _ in range(32):
    value = token(40)
    positive = [
        "ASIA" + token(16, string.ascii_uppercase + string.digits),
        "aws_secret_access_key = " + value,
        'AZURE_CLIENT_SECRET="' + value + '"',
        "DefaultEndpointsProtocol=https;AccountKey=" + token(86) + "==;",
        "apiKey: 'AIza" + token(35) + "'",
        "firebase_secret=" + token(32),
        "github_pat_" + token(82),
        "Authorization: Bearer glpat-" + token(20),
        "OPENAI_API_KEY=sk-proj-" + token(96),
        "rk_live_" + token(24),
        "xoxp-12345678-" + token(24),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIwIn0." + token(43),
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "mongodb+srv://user:" + token(12) + "@example.invalid/db",
        'const password = "' + token(14) + '";',
        "accessToken: " + token(20),
        "مفتاح_الوصول = " + token(18),
        "opaque = " + token(48),
        base64.b64encode(("api_key=" + value).encode()).decode(),
        ("password=" + value).encode().hex(),
        "pwd=" + token(rng.randint(5, 10)),
        "vault_material=" + token(rng.randint(18, 36)),
    ]
    negative = [
        'console.log("welcome")', "secret = null", "password = os.getenv('DB_PASSWORD')",
        "token: ${TOKEN}", "api_key: <YOUR_API_KEY>", "password=your_password_here",
        "password=changeme", "api_key=sk_test_" + value, "ssh-rsa " + token(80),
        "sha256=" + token(64, "0123456789abcdef"), "checksum = " + value,
        "public_key = " + token(44), "commit = " + token(40, "0123456789abcdef"),
        "-----BEGIN PUBLIC KEY-----", "postgres://db.invalid:5432/db",
        "https://example.invalid/docs/" + token(18), "trace_id=" + token(36),
        "token = process.env.AUTH_TOKEN", "const password = getPassword();",
        "let username = " + token(14), "version=" + token(24),
        "comment=" + base64.b64encode(("ordinary text " + token(15)).encode()).decode(),
        "const password = 'placeholder';",
    ]
    rows.extend((True, line) for line in positive)
    rows.extend((False, line) for line in negative)

# نعرض عينة الضبط منفصلة عن القوالب الإضافية المخصصة للتقييم.
def evaluate(rows, label_name):
    print(label_name, len(rows))
    rng.shuffle(rows)
    payload = "\n".join(line for _, line in rows).encode()
    result = subprocess.run([Path("bin/codeguard"), "scan", "-"], input=payload, capture_output=True, timeout=60)
    if result.returncode != 1 or result.stderr:
        raise RuntimeError("فشل تشغيل عينة القياس")
    hits = {item["line"] for item in json.loads(result.stdout)["findings"]}
    tp = fp = tn = fn = 0
    for i, (label, _) in enumerate(rows, 1):
        if label:
            if i in hits:
                tp += 1
            else:
                fn += 1
        elif i in hits:
            fp += 1
        else:
            tn += 1
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"Precision={tp/(tp+fp):.4%} Recall={tp/(tp+fn):.4%} "
          f"F1={2*tp/(2*tp+fp+fn):.4%} FPR={fp/(fp+tn):.4%}")

evaluate(rows, "عينة الضبط")
rng.seed(8731)
holdout = []
for _ in range(40):
    value = token(38)
    secret = token(17)
    positives = [
        f'const config = {{"apiKey": "{value}"}};',
        f"export DB_PASSWORD='{secret}'",
        f'let clientSecret = "{value}";',
        "Authorization: Bearer " + token(48),
        "key = 'ghs_" + token(36) + "'",
        "GITLAB_TOKEN=glpat-" + token(24),
        "client = OpenAI(api_key='sk-" + token(48) + "')",
        "REDIS_URL=rediss://:" + secret + "@cache.invalid:6380",
        "private_key: -----BEGIN EC PRIVATE KEY-----",
        "firebase_api_key: " + token(39),
        "azureClientSecret: " + token(35),
        "token = '" + token(7) + "'",
        'كلمة_المرور: "' + secret + '"',
        "signing_material=" + token(35),
        "header=Bearer " + base64.urlsafe_b64encode(value.encode()).decode(),
        base64.b64encode(("ACCESS_TOKEN=" + secret).encode().hex().encode()).decode(),
        ("postgres://service:" + secret + "@db.invalid").encode().hex(),
        "access_token: " + token(22),
        "aws_secret_access_key: '" + value + "XY'",
        "sk_live_" + token(26),
    ]
    negatives = [
        'API_KEY = os.environ["SERVICE_KEY"]', "token: <VALUE>", "accessToken: undefined",
        "password = config.get('db')", "password=********", "secret = REDACTED",
        "user_name = '" + token(9) + "'", "client_id = " + value,
        "request_id = " + value, "hash=sha256:" + value,
        "git_commit=" + token(40, "0123456789abcdef"),
        "example_config = " + value, "version = " + token(50),
        "-----BEGIN CERTIFICATE-----", "mysql://localhost:3306/db",
        "ssh-ed25519 " + token(68), "class PasswordValidator:", "public_key=" + token(52),
        "كلمة_المرور = <قيمة>", "message = " + base64.b64encode(b"an ordinary help message").decode(),
    ]
    holdout.extend((True, line) for line in positives)
    holdout.extend((False, line) for line in negatives)

evaluate(holdout, "عينة الانحدار")

# قوالب إضافية مستقلة عن أمثلة الضبط. نقيس وجود أي اكتشاف في السطر.
rng.seed(99231)
audit = []
for _ in range(50):
    key = token(34)
    positives = [
        f"export SERVICE_API_KEY='{key}'",
        f'{{"password":"{token(12)}"}}',
        f"passWord := \"{token(16)}\"",
        "mysql://app:" + token(24) + "@db.invalid:3306/sample",
        "Server=local;Password=" + token(15) + ";",
        "Authorization: Bearer gho_" + token(36),
        "client=sk-svcacct-" + token(52),
        "access_token: xoxb-" + token(12) + "-" + token(32),
        "session: " + token(28),
        "signing_key = " + token(28),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        base64.urlsafe_b64encode(("glpat-" + key).encode()).decode().rstrip("="),
        ("api_key=" + key).encode().hex(),
        "export AWS_ACCESS_KEY_ID=AKIA" + token(16, string.ascii_uppercase + string.digits),
        "Authorization: Bearer " + token(30),
        "pwd = '" + token(rng.randrange(6, 13)) + "'",
        "api_key: sk_live_" + token(28),
        "credentials = ya29." + token(80),
        "AZURE_CLIENT_SECRET: " + token(24),
        "مفتاح_الوصول = " + key,
    ]
    negatives = [
        "token = os.getenv('KEY')", "password = \"replace_me\"",
        "const apiKey = process.env.MY_APP_API_KEY", "export TOKEN=${CI_SECRET}",
        "session_id: " + key, "publicKey: " + token(50), "checksum: " + key,
        "ETag: " + token(60), "build_id=" + token(32, "0123456789abcdef"),
        "id: " + token(20), "environment = production",
        "url = https://invalid.example/assets/main.css",
        "Documentation: -----BEGIN PUBLIC KEY-----", "-----END PRIVATE KEY-----",
        "service = 'firebase'", "AzureAccountName=" + token(15),
        "git_sha256=" + token(64, "0123456789abcdef"),
        "price_id=price_" + token(16),
        "notes = " + ("text for release " + key[:8]).encode().hex(),
        "const DATABASE_URL = 'postgres://db.invalid/app'",
    ]
    audit.extend((True, line) for line in positives)
    audit.extend((False, line) for line in negatives)
evaluate(audit, "عينة المراجعة السابقة")
