package detectors

// قواعد موثوقة مرتبة حسب التخصص. المجموعة الأولى إن وجدت تحدد موضع القيمة.
func builtins() []Rule {
	return []Rule{
		{"aws-access-key", "high", "a", `\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`, 80},
		{"aws-secret-key", "high", "aws", `(?i)aws[_-]?secret[_-]?access[_-]?key["']?\s*[:=]\s*["']?([a-z0-9/+=]{40})`, 94},
		{"azure-storage", "high", "accountkey", `(?i)accountkey["']?\s*[:=]\s*["']?([a-z0-9+/]{43,88}={0,2})`, 90},
		{"azure-sas", "high", "sig=", `(?i)[?&]sig=([a-z0-9%+/=_-]{24,})`, 72},
		{"azure-client-secret", "high", "azure", `(?i)azure[_-]?client[_-]?secret["']?\s*[:=]\s*["']?([a-z0-9~_.-]{16,})`, 90},
		{"firebase-messaging", "high", "aaaa", `\bAAAA[A-Za-z0-9_-]{7,16}:[A-Za-z0-9_-]{64,}`, 91},
		{"firebase-key", "medium", "firebase", `(?i)firebase[_-]?(?:api[_-]?)?(?:key|secret|token)["']?\s*[:=]\s*["']?([a-z0-9_-]{16,})`, 72},
		{"google-api-key", "medium", "aiza", `\bAIza[0-9A-Za-z_-]{35}`, 77},
		{"google-oauth", "high", "ya29.", `\bya29\.[A-Za-z0-9._-]{15,}`, 90},
		{"github-token", "high", "", `\b(?:gh[pousr]_[a-zA-Z0-9]{36,}|github_pat_[a-zA-Z0-9_]{40,})\b`, 95},
		{"gitlab-token", "high", "glpat-", `\bglpat-[a-zA-Z0-9_-]{20,}`, 95},
		{"openai-key", "high", "sk-", `\bsk-(?:(?:proj|svcacct|admin)-)?[a-zA-Z0-9_-]{20,}`, 76},
		{"stripe-key", "high", "_live_", `\b[sr]k_live_[a-zA-Z0-9]{16,}\b`, 96},
		{"slack-token", "high", "xox", `\bxox[baprs]-[0-9A-Za-z-]{12,}`, 94},
		{"slack-webhook", "high", "hooks.slack.com", `https://hooks\.slack\.com/services/[A-Z0-9]{6,}/[A-Z0-9]{6,}/[a-zA-Z0-9_-]{12,}`, 95},
		{"jwt", "high", "eyj", `\beyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{4,}\.[a-zA-Z0-9_-]{8,}`, 82},
		{"ssh-private-key", "high", "openssh", `-----BEGIN OPENSSH PRIVATE KEY-----`, 98},
		{"private-key", "high", "private key", `-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`, 96},
		{"database-uri", "high", "://", `(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis[s]?|amqp[s]?|mssql|sqlserver)://[^\s:/@]*:([^\s/@\"']+)@[^\s/]+`, 92},
		{"database-dsn", "high", "password", `(?i)(?:server|data source|host)\s*=\s*[^\r\n]{1,256}?[; ]\s*password\s*=\s*([^;\s"']+)`, 90},
		{"bearer-token", "high", "bearer", `(?i)\bbearer\s+([a-z0-9._~+/=-]{8,})`, 75},
	}
}

func assignmentRule() Rule {
	return Rule{"credential-assignment", "high", "", `(?i)(?:^|[^a-z0-9])(?:aws[_-]?secret[_-]?key|session[_-]?id|api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|pwd|passphrase|secret|client[_-]?secret|كلمة_المرور|مفتاح_الوصول)["']?\s*(?::\s*&?(?:string|str)\s*)?(?::?[:=]|>)\s*["']?([^\s"'\x60,;{}()<>]{4,})`, 60}
}
