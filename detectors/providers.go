package detectors

// عندما لا يضمن المزوّد بادئة ثابتة نطلب اسم اعتماد محدداً وقيمة حرفية.
// حدود الطول مرشحات محلية وليست مواصفات إصدار أو تحقق من صلاحية الرمز.
func providerRules() []Rule {
	rules := []Rule{
		{"digitalocean-token", "high", "do", `\bdo[por]_v1_[a-f0-9]{64}\b`, 96},
		{"docker-token", "high", "dckr_pat_", `\bdckr_pat_[A-Za-z0-9_-]{20,}`, 94},
		{"npm-token", "high", "npm_", `\bnpm_[A-Za-z0-9]{36,}\b`, 95},
		{"pypi-token", "high", "pypi-", `\bpypi-AgEI[A-Za-z0-9_-]{32,}`, 95},
		{"anthropic-key", "high", "sk-ant-", `\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{24,}`, 96},
		{"huggingface-token", "high", "hf_", `\bhf_[A-Za-z0-9]{30,}\b`, 90},
		{"groq-key", "high", "gsk_", `\bgsk_[A-Za-z0-9]{32,}\b`, 90},
		{"sendgrid-key", "high", "sg.", `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, 97},
		{"telegram-token", "high", ":", `\b(?:bot)?([0-9]{6,12}:[A-Za-z0-9_-]{35})`, 90},
		{"vault-token", "high", "hv", `\bhv[sb]\.[A-Za-z0-9_-]{20,}`, 90},
	}
	return append(rules, contextualRules()...)
}

func contextualRules() []Rule {
	var rules []Rule
	for _, spec := range []struct{ id, hint, key string }{
		{"cloudflare-token", "cloudflare", `cloudflare[_-]?api[_-]?token`},
		{"oracle-token", "oci", `oci[_-]?auth[_-]?token`},
		{"alibaba-secret", "alibaba", `alibaba[_-]?cloud[_-]?access[_-]?key[_-]?secret`},
		{"bitbucket-token", "bitbucket", `bitbucket[_-]?(?:access[_-]?token|app[_-]?password|api[_-]?token)`},
		{"atlassian-token", "atlassian", `atlassian[_-]?api[_-]?token`},
		{"gemini-key", "gemini", `gemini[_-]?api[_-]?key`},
		{"cohere-key", "co", `co(?:here)?[_-]?api[_-]?key`},
		{"mistral-key", "mistral", `mistral[_-]?api[_-]?key`},
		{"paypal-secret", "paypal", `paypal[_-]?client[_-]?secret`},
		{"twilio-token", "twilio", `twilio[_-]?auth[_-]?token`},
		{"mailgun-key", "mailgun", `mailgun[_-]?api[_-]?key`},
		{"discord-token", "discord", `discord[_-]?bot[_-]?token`},
		{"kubernetes-token", "kube", `kube(?:rnetes)?[_-]?(?:bearer[_-]?)?token`},
		{"elastic-key", "elastic", `elastic(?:search)?[_-]?api[_-]?key`},
	} {
		pattern := `(?i)(?:^|[^a-z0-9])` + spec.key + `["']?\s*:?[:=]\s*["']?([^\s"'\x60,;{}()<>]{16,})`
		rules = append(rules, Rule{spec.id, "high", spec.hint, pattern, 82})
	}
	return rules
}

func catalog() []Rule { return append(append(builtins(), providerRules()...), structuredRules()...) }

var contextualIDs = func() map[string]bool {
	ids := make(map[string]bool)
	for _, r := range contextualRules() {
		ids[r.ID] = true
	}
	return ids
}()

// Contextual يميّز التصنيف المبني على اسم اعتماد المزوّد عن مطابقة بنية الرمز.
func Contextual(id string) bool { return contextualIDs[id] }

// لا نأخذ بادئة بطول صحيح من قيمة أطول ذات أبجدية متصلة.
func continuesToken(id string, c byte) bool {
	switch id {
	case "square-secret", "linear-key", "shopify-token", "mailgun-legacy", "twilio-key-sid", "basic-auth", "google-api-key", "sendgrid-key", "telegram-token", "aws-secret-key", "azure-storage":
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return true
		}
		if id == "basic-auth" || id == "aws-secret-key" || id == "azure-storage" {
			return c == '/' || c == '+' || c == '='
		}
		return c == '_' || c == '-'
	}
	return false
}
