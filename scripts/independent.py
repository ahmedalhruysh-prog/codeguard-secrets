"""مجموعة تقييم مستقلة ذات وسوم فئوية. لا تستورد مولد الضبط أو سجل المحرك."""
import base64
import collections
import json
import random
import string
import subprocess

rng = random.Random(519773)
alpha = string.ascii_letters + string.digits
upper = string.ascii_uppercase + string.digits


def word(size, alphabet=alpha):
    return "".join(rng.choices(alphabet, k=size))


def pairs(i):
    """عينة موجبة وأخرى سالبة لكل فئة. تتضمن القوالب حالات صعبة."""
    v = word(42)
    k = word(35, alpha + "_-")
    short = word(5 + i % 7)
    return {
        "aws-access-key": ("export BUILD_ID=ASIA" + word(16, upper), "ASIA" + word(11, upper)),
        "aws-secret-key": ("AWS_SECRET_ACCESS_KEY = '" + word(40, alpha + "/+") + "'", "aws_secret_access_key=${KEY}"),
        "azure-client-secret": ("azure-client-secret: " + word(31, alpha + "~."), "AzureClientId=" + word(20)),
        "azure-storage": ("AccountName=demo;AccountKey=" + word(86) + "==;", "AccountKey=REDACTED"),
        "azure-sas": ("https://x.blob.core.windows.net/f?sp=r&sig=" + word(43) + "%3D", "url?sig=none"),
        "google-api-key": ("mapsKey='AIza" + k + "'", "mapsKey=AIza" + word(13)),
        "google-oauth": ("ya29." + word(19 + i % 8), "oauth_client_id=" + word(24)),
        "firebase-key": ("firebaseToken: " + k, "firebaseToken=process.env.FCM_KEY"),
        "firebase-messaging": ("AAAA" + word(9) + ":" + word(97), "FCM_PROJECT=" + word(14)),
        "github-token": ("ghu_" + word(36), "github_pat_" + word(12)),
        "gitlab-token": ("PRIVATE-TOKEN: glpat-" + word(20, alpha + "-_"), "glpat-" + word(10)),
        "openai-key": ("sk-admin-" + word(65), "sk-demo-" + word(8)),
        "stripe-key": ("payments = rk_live_" + word(28), "rk_test_" + word(28)),
        "slack-token": ("xoxa-" + word(20) + "-" + word(21), "slack_team_id=" + word(14)),
        "slack-webhook": ("https://hooks.slack.com/services/T" + word(9, upper) + "/B" + word(9, upper) + "/" + word(24), "https://hooks.slack.com/services/help"),
        "jwt": ("eyJ0eXAiOiJKV1QifQ.eyJhdWQiOiJ0ZXN0In0." + word(40), "eyJpZCI6MX0.f.a"),
        "ssh-private-key": ("key: | -----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 " + v),
        "private-key": ("  -----BEGIN DSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----"),
        "database-uri": ("jdbc:postgresql://reader:" + short + "@host.invalid/app", "redis://cache.invalid/2"),
        "database-dsn": ("Data Source=local;Password=" + short + ";", "Server=local;Integrated Security=true;"),
        "bearer-token": ("authorization: bearer " + word(10 + i % 18), "Authorization: Bearer ${SERVICE_TOKEN}"),
        "credential-assignment": ('const passwd = "' + short + '"', "credentials.password = loadSecret()"),
        "high-entropy": ("vault_blob = " + word(23 + i % 12), "asset_id = " + word(24 + i % 14)),
    }


rows = []
for i in range(40):
    for label, (positive, negative) in pairs(i).items():
        if i % 5 == 0:
            positive = base64.b64encode(positive.encode()).decode()
        elif i % 5 == 1:
            positive = positive.encode().hex()
        rows.extend([(label, positive), (None, negative)])
rng.shuffle(rows)
result = subprocess.run(["bin/codeguard", "scan", "--explain", "-"],
                        input="\n".join(x[1] for x in rows).encode(), capture_output=True, timeout=60)
if result.returncode != 1:
    raise RuntimeError("لم يكتمل فحص العينة المستقلة")
predictions = collections.defaultdict(set)
for item in json.loads(result.stdout)["findings"]:
    if not 1 <= item["line"] <= len(rows):
        raise RuntimeError("رقم سطر خارج العينة")
    predictions[item["line"]].add(item["rule"])

labels = {label for label, _ in rows if label}
print("rule TP FP TN FN Precision Recall F1 FPR")
for label in sorted(labels | set().union(*predictions.values())) + [None]:
    counts = collections.Counter()
    for n, (truth, _) in enumerate(rows, 1):
        actual = truth == label if label else bool(truth)
        predicted = label in predictions[n] if label else bool(predictions[n])
        counts[actual, predicted] += 1
    tp, fp = counts[True, True], counts[False, True]
    tn, fn = counts[False, False], counts[True, False]
    print(label or "any", tp, fp, tn, fn,
          f"{tp/(tp+fp):.2%}" if tp+fp else "—",
          f"{tp/(tp+fn):.2%}" if tp+fn else "—",
          f"{2*tp/(2*tp+fp+fn):.2%}", f"{fp/(fp+tn):.2%}")
