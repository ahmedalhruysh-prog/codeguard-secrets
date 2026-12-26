# مراجعة المرحلة السابعة

**تحديث طلب المراجعة الثامن** — يعرض [التقرير الأمني اللاحق](review.md) الإصلاحات والقياسات بعد الالتزام `682f27d`. تمثل الأرقام أدناه نتائج التسليم الأول للمقارنة التاريخية.

## مصفوفة التغطية ومراجع التصميم

تدل الروابط على نوع الاعتماد أو بروتوكول النقل أو مثال استخدام رسمي. لا يضمن المزوّد ثبات أطوال الرموز أو بادئاتها. الحدود في [السجل الأصلي](../detectors/catalog.go) و[السجل الإضافي](../detectors/providers.go) تقديرات محلية. لا يدل التطابق على صلاحية اعتماد. لا تتحقق الأداة منه عبر الشبكة. أسماء الحقول بدائل محلية أيضاً حين لا يحدد المزوّد متغير بيئة بعينه. تسرد [بيانات GitHub الرسمية](https://github.com/github/docs/blob/main/src/secret-scanning/data/pattern-docs/fpt/public-docs.yml) أنواعاً مدعومة دون نشر عبارات المطابقة. لا نستخدمها محركاً أو بيانات تقييم.

| المرجع | القاعدة | الدليل المطلوب |
|---|---|---|
| [AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) | `aws-access-key`، `aws-secret-key` | معرّف وصول أو إسناد مفتاح سري |
| [Azure](https://learn.microsoft.com/azure/storage/common/storage-configure-connection-string) و[Entra](https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials) | `azure-storage`، `azure-sas`، `azure-client-secret` | AccountKey أو توقيع SAS بسياق أو سر عميل |
| [Google](https://cloud.google.com/docs/authentication/token-types) | `google-oauth`، `google-api-key` | بادئة ya29 أو AIza |
| [Firebase](https://firebase.google.com/docs/projects/api-keys) | `firebase-key`، `firebase-messaging` | سياق إعداد أو صيغة مراسلة قديمة |
| [DigitalOcean](https://github.com/digitalocean/godo) | `digitalocean-token` | بادئة dop أو doo أو dor وإصدار v1 وحمولة سداسية |
| [Cloudflare](https://github.com/cloudflare/cloudflare-python) | `cloudflare-token` | CLOUDFLARE_API_TOKEN |
| [Oracle](https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/managingcredentials.htm) | `oracle-token` | OCI_AUTH_TOKEN |
| [Alibaba](https://github.com/aliyun/credentials-python) | `alibaba-secret` | ALIBABA_CLOUD_ACCESS_KEY_SECRET |
| [GitHub](https://docs.github.com/authentication/keeping-your-account-and-data-secure/about-authentication-to-github) و[GitLab](https://docs.gitlab.com/security/tokens/) | `github-token`، `gitlab-token` | بادئات رموز الوصول |
| [Bitbucket](https://support.atlassian.com/bitbucket-cloud/docs/access-tokens/) | `bitbucket-token` | رمز أو كلمة مرور تطبيق باسم الخدمة |
| [Atlassian](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/) | `atlassian-token` | ATLASSIAN_API_TOKEN |
| [Docker](https://docs.docker.com/security/access-tokens/) | `docker-token` | dckr_pat_ |
| [npm](https://docs.npmjs.com/about-access-tokens/) | `npm-token` | npm_ |
| [PyPI](https://pypi.org/help/#apitoken) | `pypi-token` | pypi-AgEI |
| [OpenAI](https://github.com/openai/openai-python) و[Anthropic](https://github.com/anthropics/anthropic-sdk-python) | `openai-key`، `anthropic-key` | sk- مع فصل عائلة sk-ant- |
| [Gemini](https://github.com/googleapis/python-genai) | `gemini-key` | GEMINI_API_KEY له أولوية على النمط المشترك |
| [Hugging Face](https://huggingface.co/docs/hub/security-tokens) و[Groq](https://github.com/groq/groq-python) | `huggingface-token`، `groq-key` | hf_ أو gsk_ |
| [Cohere](https://github.com/cohere-ai/cohere-python) و[Mistral](https://github.com/mistralai/client-python) | `cohere-key`، `mistral-key` | CO_API_KEY أو COHERE_API_KEY أو MISTRAL_API_KEY |
| [Stripe](https://docs.stripe.com/keys) | `stripe-key` | مفتاح حي عادي أو مقيد |
| [PayPal](https://developer.paypal.com/api/rest/) | `paypal-secret` | PAYPAL_CLIENT_SECRET |
| [Twilio](https://github.com/twilio/twilio-python) | `twilio-token` | TWILIO_AUTH_TOKEN |
| [SendGrid](https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys) | `sendgrid-key` | SG وجزآن |
| [Mailgun](https://github.com/mailgun/mailgun.js) | `mailgun-key` | MAILGUN_API_KEY |
| [Slack](https://api.slack.com/authentication/token-types) و[الروابط](https://api.slack.com/messaging/webhooks) | `slack-token`، `slack-webhook` | عائلة xox أو رابط استقبال |
| [Discord](https://docs.discord.com/developers/quick-start/getting-started) | `discord-token` | DISCORD_BOT_TOKEN |
| [Telegram](https://core.telegram.org/bots/api#authorizing-your-bot) | `telegram-token` | رقم البوت ونقطتان ورمز، بما في ذلك روابط bot |
| [PostgreSQL](https://www.postgresql.org/docs/current/libpq-connect.html) و[MySQL](https://dev.mysql.com/doc/refman/8.4/en/connecting-using-uri-or-key-value-pairs.html) و[MongoDB](https://www.mongodb.com/docs/manual/reference/connection-string/) و[Redis](https://redis.io/docs/latest/develop/tools/cli/) | `database-uri`، `database-dsn` | كلمة مرور في URI أو حقل اتصال بعد اسم المضيف |
| [Elasticsearch](https://www.elastic.co/docs/api/doc/elasticsearch/authentication) | `elastic-key` | ELASTIC_API_KEY أو ELASTICSEARCH_API_KEY |
| [Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/authentication/) | `kubernetes-token` | إسناد رمز باسم الخدمة أو اختصار kube |
| [Vault](https://developer.hashicorp.com/vault/docs/concepts/tokens) | `vault-token` | hvs أو hvb |
| [PEM](https://www.rfc-editor.org/rfc/rfc7468) و[PGP](https://www.rfc-editor.org/rfc/rfc9580) و[SSH](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key) | `private-key`، `ssh-private-key` | ترويسة خاصة تشمل RSA وEC |
| [JWT](https://www.rfc-editor.org/rfc/rfc7519) و[Bearer](https://www.rfc-editor.org/rfc/rfc6750) | `jwt`، `bearer-token` | بنية ثلاثية أو حامل رمز |
| [OAuth](https://www.rfc-editor.org/rfc/rfc6749) و[السياق المحلي](../detectors/context.go) | `credential-assignment`، `high-entropy` | إسناد كلمة مرور أو مفتاح أو سر عميل أو عشوائية مع قرائن بنيوية وسياقية |

تضيف المرحلة عشر قواعد بنيوية وأربع عشرة سياقية. تتطلب السياقية قيمة بطول 16 بايت على الأقل، وتستبعد مراجع شائعة. لا تغطي كل الأسماء أو الرموز المجرّدة. قد تشبه قيمة عامة رمزاً متخصصاً. حد طول نمط المزوّد قد يقتطع قيمة أطول من المتوقع. لا نتعامل مع أي بادئة أو مثال منشور على أنه عقد إصدار دائم. أمكن فحص وثائق عدد من المكتبات الرسمية، وتعذّر التحقق المباشر من بعض الصفحات ومنها صفحة DigitalOcean. لا ندّعي توثيق كل طول من المزوّد.

## منهج القياس

المقارنة مع `fea1d72` بعد دمج طلب المراجعة السابع. ثُبّت [مولّد التقييم](holdout.py) في `1f06e64` قبل تعديل الكاشف. صحح `b0be22d` تمثيل الشرطة العكسية دون تغيير بايتات العينة. لم نعدّل نصوص مجموعات المراحل السابقة أو تسمياتها. تعيد الأوامر التالية إنتاج القياس مع توفير ملف تنفيذي مرجعي مبني من الالتزام المذكور.

```sh
make build
python3 evaluation/holdout.py /tmp/base8
python3 evaluation/holdout.py bin/codeguard
make quality
go test -run '^$' -bench=BenchmarkAdvanced -benchmem -count=3 ./detectors
python3 scripts/findings-quality.py --matrix /tmp/base8 /tmp/base8
```

تضم المجموعة الجديدة 2112 حالة ثابتة البذرة، لكل قاعدة أمثلة موجبة وسالبة. تعني خانتا المزوّد والصيغة كشف أي نتيجة في الحالة، وتختبر خانة القاعدة صحة التصنيف مقابل جميع الحالات الأخرى. قد تُكتشف القيمة مع خطأ في التصنيف. يمثل NA مقاماً صفرياً. تتكرر بعض القوالب 12 مرة بقيم مختلفة، وتُحاكى صيغ اللغات نصياً في ملف واحد. لا تمثل هذه النسب تقديراً إحصائياً لأداء الإنتاج. يفحص اختبار المشاريع السابق ملفات مستقلة. التفاصيل لكل فئة في [قبل](before.txt) و[بعد](after.txt)، ولعينات المراحل السابقة في [قبل](legacy-before.txt) و[بعد](legacy-after.txt).

| العينة | TP/FP/TN/FN قبل | بعد | Precision قبل ← بعد % | Recall قبل ← بعد % | F1 قبل ← بعد % | FPR قبل ← بعد % |
|---|---|---|---|---|---|---|
| التقييم المثبّت | 931/0/1056/125 | 1056/0/1056/0 | 100 ← 100 | 88.16 ← 100 | 93.71 ← 100 | 0 ← 0 |
| الضبط | 727/0/736/9 | 732/0/736/4 | 100 ← 100 | 98.78 ← 99.46 | 99.38 ← 99.73 | 0 ← 0 |
| الانحدار | 800/0/800/0 | 800/0/800/0 | 100 ← 100 | 100 ← 100 | 100 ← 100 | 0 ← 0 |
| المراجعة السابقة | 1000/30/970/0 | 1000/0/1000/0 | 97.09 ← 100 | 100 ← 100 | 98.52 ← 100 | 3 ← 0 |
| التقييم السابق | 919/0/920/1 | 920/0/920/0 | 100 ← 100 | 99.89 ← 100 | 99.95 ← 100 | 0 ← 0 |
| المشاريع | 1052/0/1080/28 | 1080/0/1080/0 | 100 ← 100 | 97.41 ← 100 | 98.69 ← 100 | 0 ← 0 |
| سجل Git | 400/0/400/0 | 400/0/400/0 | 100 ← 100 | 100 ← 100 | 100 ← 100 | 0 ← 0 |
| إدارة النتائج | 4000/0/4000/0 | 4000/0/4000/0 | 100 ← 100 | 100 ← 100 | 100 ← 100 | 0 ← 0 |
| التدقيق المستقل للمرحلة الثالثة | 90/0/90/0 | 90/0/90/0 | 100 ← 100 | 100 ← 100 | 100 ← 100 | 0 ← 0 |

## تفسير حالات الإخفاق

- في المشاريع فاتت 25 لاحقة OAuth من 15 محرفاً بسبب اشتراط 16. توزعت على Python وYAML بخمس لكل منهما، وGo وRuby وPHP بأربع لكل منها، وJavaScript بثلاث. خُفض الحد المحلي محرفاً واحداً. فاتت قيمتا جلسة بطولي 23 في Python و20 في Go بسبب اجتماع شروط تنوع المحارف والعشوائية، وكلمة مرور مقتبسة من خمسة بايتات في YAML. عالجناها بتكييف حد العشوائية مع الطول وتقوية دلالة اسم حقل كلمة المرور والاقتباس.
- الإنذارات الثلاثون كلها معرّفات جلسة بطول 34 مرّت بقاعدة العشوائية. رفعنا شرط العشوائية لهذا الاسم تحديداً دون حجب قواعد الرموز المتخصصة. قد تكون معرّفات الجلسة نفسها حساسة، وقد تفوت رموزاً حقيقية دون العتبة. لا تعدّ أسماء الاختبار سبباً كافياً للتجاهل.
- في الضبط فاتت سابقاً ثلاث قيم مادة سرية بطول 18 أو 19 وست كلمات مرور قصيرة غير مقتبسة. بقيت ثلاث بطول خمسة وواحدة بطول ستة في حقل pwd. لا يكفي الاسم وحده لإثبات أن كلمة قصيرة غير مقتبسة قيمة فعلية. كانت الحالة الوحيدة الفائتة في التقييم السابق من الإسناد العام.
- من 125 حالة في التقييم الجديد فاتت سابقاً 29 في النص العام و12 في كل من Rust وTypeScript وXML والتجزئة عبر الأسطر والتهريب بصيغتي Unicode وURL والقيم القصيرة والضعيفة. يبيّن جدول القواعد أيضاً أخطاء الإسناد إلى مزوّد آخر التي لم تُحتسب كفقدان كامل.
- نحن نفحص نصاً دون مفسّر لغة. قد تُفهم بعض النسب المئوية والشرطات العكسية الحرفية كتهريب، وقد تختلف هوية القيمة بعد التطبيع. لا ندعم كل حالات Unicode المركبة أو تتبع المتغيرات أو كل قيم YAML المتعددة الأسطر. تُقيّد محاولة الفك بميزانية مشتركة ويؤثر تجاوزها في اكتمال التقرير. تُحفظ حدود الفحص بين الملفات دون مشاركة سياق أسطرها.
- لم يتوفر سجل تفصيلي لإخفاق CLI السابق على Windows بسبب رفض تنزيل السجل. أبقينا تشغيل المجموعة معاً وأضفنا عشر دورات منفصلة لكل اختبار مع إعلان اسم الاختبار وموضع الفشل دون المدخلات. يفشل العمل عند أي إخفاق. نجاح التشغيل لا يحسم السبب التاريخي.

## الأداء والأمان

وسيط ثلاث دورات من BenchmarkAdvanced على Linux amd64 وGo 1.26.12 وأربعة معالجات منطقية متاحة لـGo. السرعة بالميغابايت العشري في الثانية، والبايتات والتخصيصات لكل عملية. راجع [القياس المرجعي](bench-before.txt) و[القياس الجديد](bench-after.txt).

| الحمل | سرعة قبل | بعد | بايت قبل | بعد | تخصيصات قبل | بعد |
|---|---:|---:|---:|---:|---:|---:|
| نظيف | 290.47 | 227.29 | 0 | 0 | 0 | 0 |
| مختلط | 62.69 | 56.25 | 2613466 | 2601642 | 22574 | 22570 |
| إيجابي | 2.75 | 2.86 | 1922 | 1924 | 15 | 15 |
| مرمّز | 2.98 | 2.69 | 2062 | 2074 | 19 | 19 |

انخفض وسيط الحمل المختلط بنحو 10.3% والنظيف بنحو 21.8%. يمر السطر الآن بفحص أولي للتهريب حتى في مسار الرفض السريع، ويزداد عدد قرائن الأنماط التي يختبرها المسار المرشح. هذه أسباب محتملة دون قياس منفصل لكلفة كل تغيير. يتأثر التوقيت بجدولة المعالج، فلا نعدّ تحسن الحمل الإيجابي الصغير ضماناً. لم نقلّص التغطية لتعويض الكلفة.

تقارن [المصفوفة](matrix.txt) 5964000 بايت و4000 موضع و100 هوية عبر 80 ملفاً. استُخدم نفس الملف التنفيذي السابق للخانتين base وinitial لأن الأداة تقبل ثلاثة إصدارات. تشير review إلى النسخة الجديدة، وتشير بادئة report إلى التوليد الموحّد. تتغير أولوية التشغيل دورياً. لكل صف عشرة قياسات بعد الإحماء. الأعمدة هي عدد العمال، النسخة، وسيط السرعة، وسيط ذروة RSS بالكيبيبايت، زمن المعالج والزمن الفعلي بالثواني، بايتات التقرير، ثم أدنى وأعلى سرعة. تشمل هذه الأرقام تشغيل الواجهة والإخراج. لا تصلح أزمنة تشغيل الجودة المتزامنة مع اختبارات أخرى بديلاً عن المصفوفة.

هبط وسيط فحص إدارة النتائج من 25.55 إلى 22.61 بعامل، ومن 23.16 إلى 19.74 بأربعة. تداخلت نطاقات السرعة. لم تستفد هذه العينة الصغيرة دائماً من التوازي. أعاد wait4 وسيط ذروة موحداً قدره 30284 كيبيبايت في كل الصفوف، وقد يتأثر بذروة العملية الأب قبل تنفيذ الأداة. لا نستنتج أن ذاكرة المحرك ثابتة من هذا الرقم. نجحت اختبارات السباق وقيود الذاكرة والإجهاد ومخططات JSON وSARIF وDocker دون شبكة وأهداف التوليد العشوائي التسعة محلياً. لا توجد مقارنة مع أدوات أخرى.

لتفادي أثر العملية الأب أعدنا القياس مباشرة من VmHWM للعملية المنفّذة كل مللي ثانيتين على Linux بواسطة `python3 evaluation/rss.py /tmp/base8 bin/codeguard`. بعد إحماء منفصل وتبديل الترتيب ست مرات ارتفع وسيط الذروة المرصودة من 25312 إلى 25696 كيبيبايت بعامل، ومن 25474 إلى 26236 بأربعة عمال. يحتوي [السجل](rss.txt) عدد العمال والإصدار والوسيط ثم القراءات الست. قد يفوت أخذ العينات ارتفاعاً في آخر لحظات العملية. النتائج تخص المشروع الاصطناعي المحدد فقط.

## متابعة Windows

فشل [تشغيل الدفع](https://github.com/ahmedalhruysh-prog/codeguard-secrets/actions/runs/51872335303/job/160372242776) عند `0198824` في خطوة الواجهة المجمّعة وخطوة التشخيص المنفصل، ونجحتا في [تشغيل طلب المراجعة](https://github.com/ahmedalhruysh-prog/codeguard-secrets/actions/runs/51872341537) لنفس رأس الفرع. أكملت حزم الكشف والفحص والمخزن اختباراتها. لم يظهر في تعليقات المهمة موضع فشل Go ورفض خادم السجل التنزيل برمز 403. هذا لا يثبت فشل بدء العملية أو وجود سباق. فصلنا vet والبناء عن التنفيذ، وشغّلنا البرنامج نفسه للمجموعة ولكل اختبار على حدة. تُعدّ بدايات الاختبارات ويُرفض نقص العدد حتى لو عاد البرنامج بنجاح. عند الفشل نُبلغ عن رمز الخروج وعدد الاختبارات التي بدأت أو نوع استثناء التشغيل ورمز النظام ووجود الملف فقط، دون تمرير نص خطأ النظام الخام. لا نغيّر صلاحيات النظام ولا نعيد محاولة مهمة فاشلة.

في أول تجربة فصل عند `59823a8` نجح البناء في التشغيلين وأعاد البرنامج الرمز 2 قبل بدء أي اختبار في الحالات الخمس. ظهر ذلك بعد إدخال استدعاء PowerShell مباشر بوسائط منقوطة غير مقتبسة. انتقلنا إلى مصفوفة سلاسل صريحة لضمان حدود الوسائط وأضاف التشخيص فئات آمنة لأخطاء الوسائط ووقت التشغيل والنظام. لا ننسب إلى هذه التجربة سبب فشل الأمر الأصلي الذي كان يستعمل go test.

بعد تمرير الوسائط صراحة بدأ التنفيذ فعلاً. في [مهمة Windows](https://github.com/ahmedalhruysh-prog/codeguard-secrets/actions/runs/51873142871/job/160374846021) ظهر خطأ وقت تشغيل بعد بدء الاختبار الرابع في المجموعة وفي الدورة الأولى من TestReportsPolicyBoundaries منفرداً. لم يتكرر في مهمتي التشخيص التاليتين عند زيادة عدد دوراته إلى 50، ولذلك لم نحصل على مكدس يثبت السبب التاريخي.

وجدنا في مسار رفض الخيارات المكررة خللاً مستقلاً قابلاً للإثبات. تنشئ flag غلافاً صفرياً عند عرض الاستخدام وتستدعي String حتى مع تجاهل المخرج. كانت الإحالة إلى الواجهة المضمّنة الفارغة تثير panic تستدركه المكتبة على Linux. فشل TestOnceFlagUsage قبل الإصلاح. أضفنا String آمنة للغلاف الصفري، ونجح اختبار الانحدار واختبار حدود السياسات 100 مرة على Linux. لا نعتبر استدراك المكتبة دليلاً على أن هذا الخلل وحده سبب خروج Windows. تتحقق مهمة Windows النهائية من خمسة اختبارات معاً ثم 50 دورة لحدود السياسات وعشر لكل من الأربعة الباقية. هذه تشغيلات إلزامية، وكل إخفاق يفشل المهمة.
