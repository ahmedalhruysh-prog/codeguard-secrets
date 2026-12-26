"""تقييم مستقل ثابت البذرة. وحدة القياس حالة، ولا تخرج المدخلات أو القيم."""
import base64
from collections import defaultdict
import json
from pathlib import Path
import random
import string
import subprocess
import sys
import tempfile

rng = random.Random(7183421)
binary = Path(sys.argv[1] if len(sys.argv) > 1 else "bin/codeguard").resolve()
scores = defaultdict(lambda: [0, 0, 0, 0])
cases = []


def word(n, chars=string.ascii_letters + string.digits):
    return "".join(rng.choices(chars, k=n))


def pair(rule, provider, good, bad, lang="text"):
    cases.extend([(rule, provider, lang, True, good), (rule, provider, lang, False, bad)])


for i in range(12):
    v = word(36)
    for rule, provider, prefix, length in [
        ("github-token","GitHub","ghr_",36), ("gitlab-token","GitLab","glpat-",22),
        ("openai-key","OpenAI","sk-proj-",55), ("google-oauth","Google","ya29.",17),
        ("google-api-key","Google","AIza",35), ("stripe-key","Stripe","rk_live_",29),
        ("slack-token","Slack","xoxb-",23), ("digitalocean-token","DigitalOcean","dop_v1_",64),
        ("docker-token","Docker","dckr_pat_",29), ("npm-token","npm","npm_",36),
        ("pypi-token","PyPI","pypi-AgEI",65), ("anthropic-key","Anthropic","sk-ant-api03-",76),
        ("huggingface-token","HuggingFace","hf_",34), ("groq-key","Groq","gsk_",52),
        ("vault-token","Vault","hvs.",28), ("bearer-token","Bearer","Bearer ",19),
    ]:
        suffix = word(length, "abcdef0123456789") if provider == "DigitalOcean" else word(length)
        pair(rule, provider, "# مثال " + prefix + suffix, prefix + word(4))
    for rule,provider,key in [
        ("cloudflare-token","Cloudflare","CLOUDFLARE_API_TOKEN"),
        ("oracle-token","Oracle","OCI_AUTH_TOKEN"),
        ("alibaba-secret","Alibaba","ALIBABA_CLOUD_ACCESS_KEY_SECRET"),
        ("bitbucket-token","Bitbucket","BITBUCKET_ACCESS_TOKEN"),
        ("atlassian-token","Atlassian","ATLASSIAN_API_TOKEN"),
        ("cohere-key","Cohere","COHERE_API_KEY"), ("mistral-key","Mistral","MISTRAL_API_KEY"),
        ("paypal-secret","PayPal","PAYPAL_CLIENT_SECRET"), ("twilio-token","Twilio","TWILIO_AUTH_TOKEN"),
        ("mailgun-key","Mailgun","MAILGUN_API_KEY"), ("discord-token","Discord","DISCORD_BOT_TOKEN"),
        ("kubernetes-token","Kubernetes","KUBE_TOKEN"), ("elastic-key","Elasticsearch","ELASTIC_API_KEY"),
        ("firebase-key","Firebase","firebaseSecret"), ("azure-client-secret","Azure","azureClientSecret"),
        ("credential-assignment","OAuth","client_secret"),
    ]:
        value = word(32,"abcdef0123456789") if provider == "Twilio" else word(34)
        pair(rule, provider, f'{key} = "{value}"', f'{key} = process.env.SERVICE_KEY', "env")
    pair("gemini-key","Gemini","GEMINI_API_KEY=AIza"+word(35),"GEMINI_API_KEY=${KEY}")
    pair("aws-access-key","AWS","ASIA"+word(16,string.ascii_uppercase+string.digits),"ASIA"+word(12))
    pair("aws-secret-key","AWS","AWS_SECRET_ACCESS_KEY="+word(40),"AWS_SECRET_ACCESS_KEY=REDACTED")
    pair("azure-storage","Azure","AccountKey="+word(86)+"==","AccountKey=short")
    pair("azure-sas","Azure","?sv=2023&sig="+v,"?sv=2023&sig=docs")
    pair("firebase-messaging","Firebase","AAAA"+word(8)+":"+word(72),"AAAA"+word(8)+":help")
    pair("jwt","JWT","eyJ"+word(15)+"."+word(22)+"."+word(18),"eyJ"+word(12)+".abc")
    pair("slack-webhook","Slack","https://hooks.slack.com/services/T12345678/B12345678/"+word(21),"https://hooks.slack.com/services/help")
    pair("telegram-token","Telegram",word(9,string.digits)+":"+word(35),"1234:docs")
    pair("sendgrid-key","SendGrid","SG."+word(22)+"."+word(43),"SG."+word(12)+".doc")
    for scheme in ("postgresql","mysql","mongodb","redis"):
        pair("database-uri",scheme,scheme+"://reader:"+word(15)+"@test.invalid/db",scheme+"://reader@test.invalid/db")
    pair("database-dsn","DSN","Host=example;Password="+word(14),"Host=example;Integrated Security=true")
    for kind in ("RSA","EC","PGP","OPENSSH"):
        tail = " BLOCK" if kind=="PGP" else ""
        pair("ssh-private-key" if kind=="OPENSSH" else "private-key",kind,
             f"-----BEGIN {kind} PRIVATE KEY{tail}-----", f"-----BEGIN {kind} PUBLIC KEY{tail}-----")
    pair("high-entropy","entropy","session_key="+word(29),"correlationId="+word(37))
    for lang, pattern in [
        ("go",'password := "{}"'),("py",'password = "{}"'),("js",'let password = "{}";'),
        ("ts",'const password: string = "{}";'),("java",'String password = "{}";'),
        ("cs",'var password = "{}";'),("php",'$password = "{}";'),("rb",'password = "{}"'),
        ("rs",'let password: &str = "{}";'),("c",'char *password = "{}";'),
        ("cpp",'auto password = "{}";'),("sh",'export PASSWORD="{}"'),
        ("ps1",'$env:PASSWORD = "{}"'),("json",'{{"password":"{}"}}'),
        ("yaml",'password: "{}"'),("toml",'password = "{}"'),
        ("xml",'<password>{}</password>'),("ini",'password={}'),("env",'PASSWORD={}'),
        ("Dockerfile",'ENV PASSWORD="{}"'),("compose",'  - PASSWORD={}'),
        ("tf",'password = "{}"'),("k8s",'  password: "{}"'),("log",'مثال password={}'),
    ]:
        pair("credential-assignment","Password",pattern.format(word(13)),pattern.format("REDACTED"),lang)
    pair("credential-assignment","Password",'passphrase="77777777"',"password=System.getenv('NAME')","weak")
    pair("credential-assignment","Password",'password="a4!x"',"password=process.env.TEST_PASSWORD","short")
    pair("credential-assignment","OAuth","client_secret='"+word(14)+"'", r"client_secret=\${CLIENT_SECRET}","reference")
    pair("github-token","GitHub","Bearer gho_"+v,"trace_id="+word(48),"overlap")
    value = "ghp_"+v
    for name,fn in [
        ("base64",lambda s:base64.b64encode(s.encode()).decode()),
        ("url64",lambda s:base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")),
        ("hex",lambda s:s.encode().hex()),("url",lambda s:"".join("%%%02X"%ord(c) for c in s)),
        ("unicode",lambda s:"".join("\\u%04x"%ord(c) for c in s)),
        ("nested",lambda s:base64.b64encode(s.encode().hex().encode()).decode()),
        ("joined",lambda s:'"'+s[:10]+'" + "'+s[10:]+'"'),
        ("multiline",lambda s:'"'+s[:10]+'" +\n "'+s[10:]+'"'),
    ]:
        pair("github-token","GitHub",fn(value),fn("ordinary"),name)

rng.shuffle(cases)
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    ranges = {}
    lines = []
    for idx, (_,_,_,_,text) in enumerate(cases):
        for line in text.splitlines():
            lines.append(line)
            ranges[len(lines)] = idx
        lines.append("")
    payload = "\n".join(lines)
    (root/"ملف اختبار.txt").write_text(payload,encoding="utf8")
    p = subprocess.run([binary,"scan","."],cwd=root,capture_output=True,timeout=60)
    if p.returncode not in (1,2):
        raise RuntimeError("تعذر الفحص")
    result = json.loads(p.stdout)
    print("complete",result["complete"],"errors",result["errors"])
    found = defaultdict(set)
    for x in result["findings"]:
        found[ranges[x["line"]]].add(x["rule"])
    labels = sorted({x[0] for x in cases})
    for idx,(rule,provider,lang,positive,_) in enumerate(cases):
        for label,hit in [("any",bool(found[idx])),("provider/"+provider,bool(found[idx])),
                          ("format/"+lang,bool(found[idx]))]:
            scores[label][(0 if positive else 1) if hit else (3 if positive else 2)] += 1
        for candidate in labels:
            truth = positive and candidate == rule
            scores["rule/"+candidate][(0 if truth else 1) if candidate in found[idx] else (3 if truth else 2)] += 1
print("group TP FP TN FN Precision Recall F1 FPR")
for name,(tp,fp,tn,fn) in sorted(scores.items()):
    print(name,tp,fp,tn,fn,*(f"{100*n/d:.2f}" if d else "NA" for n,d in
          [(tp,tp+fp),(tp,tp+fn),(2*tp,2*tp+fp+fn),(fp,fp+tn)]))
