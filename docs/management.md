# إدارة النتائج والسياسات والتقارير

## إدارة النتائج

شغّل الأوامر من جذر المشروع المراد فحصه. استخدم مساراً مطلقاً جديداً للمخزن تحت دليل موثوق موجود، خارج المشروع. المثال التالي يفترض أن مجلد المنزل ليس جذر المشروع. استخدم مخزناً مختلفاً لكل مشروع ونطاق.

```sh
STORE="$HOME/.codeguard-service-a"
codeguard baseline init --store "$STORE"
codeguard baseline scan --store "$STORE" --mode both --workers 4 .
codeguard baseline create --store "$STORE" --mode both .
codeguard baseline validate --store "$STORE"
codeguard baseline show --store "$STORE"
codeguard baseline compare --store "$STORE" --mode both .
```

راجع نتائج `scan` قبل اختيار `create`، لأن اعتماد نتيجة معروفة قد يحجبها عن عداد النتائج الجديدة. يعيد `create` الفحص ويحفظ خط الأساس عند اكتماله، وقد يخرج بالرمز 1 بعد الحفظ إذا وُجدت نتائج. لا يكتب فوق خط أساس موجود. لا تنفّذ أوامر الإنشاء تلقائياً عقب المقارنة.

| الخيار | الأثر |
|---|---|
| `--mode worktree` | الافتراضي. الملفات الحالية دون الثقة بقواعد تجاهل المشروع |
| `--mode git` | كل المراجع المتاحة محلياً وفق نطاق `git --all` مع تمييز لقطة HEAD |
| `--mode both` | الشجرة الحالية ثم السجل. تُحفظ المواضع في المصدرين حتى إذا كان المحتوى متطابقاً |
| `--workers N` | من 1 إلى 8، والافتراضي 4 |
| `--max-findings N` | من 1 إلى 10000 موضع إجمالاً، والافتراضي 10000 |
| `--allowlist` | قراءة `allowlist.json` من المخزن المحدد فقط، في `scan` أو `compare` |
| `--allow-rule-wide` | موافقة إضافية مع `--allowlist` على قاعدة بلا بصمة، حتى مع تحديد الملف. لا تسري إلا عند مقارنة موضع معتمد سابقاً |
| `--expected-mac HEX` | تحقق اختياري في `validate` و`show` و`compare` من وسم خط الأساس المعتمد المحفوظ خارج المخزن |

بالنسبة للفحص والإدارة، يشير الرمز 2 إلى خطأ أو نقص التغطية. يشير الرمز 1 إلى وجود مواضع نشطة. يشير الرمز 0 إلى عدم وجود مواضع نشطة أو نجاح أمر إداري. عند المقارنة قد تبقى نتائج معروفة أو مستثناة ظاهرة مع الرمز 0. ترجع `show` وثيقة خط الأساس بعد التحقق، وتفحص `validate` صحتها ومصادقتها بالمفتاح المحلي. تجري مطابقة النطاق مع المشروع عند `compare`.

في `findings-2` يبقى السر المعروف في موضع جديد نشطاً للمراجعة. افحص `locationStatus` داخل المواضع. لا تستنتج الغياب إلا عند `absenceEvaluated=true` حتى إن اكتمل الفحص. يقبل المحرك قراءة `baseline-1` لكنه لا يستطيع إثبات المواضع القديمة منه. راجع النتائج قبل إنشاء خط جديد في مخزن مستقل.

يشترط Linux أباً يملكه المستخدم ولا تقبل صلاحياته كتابة الآخرين. استخدم في Windows دليلاً خاصاً يورّث الصلاحيات لحسابك والنظام والمسؤولين فقط. احتفظ بقيمة `mac` من `show` عند اعتماد الخط في سجل منفصل موثوق. تمرير قيمة مستخرجة من المخزن لحظة المقارنة لا يحمي من استعادة نسخة قديمة.

### مثال سياسة استثناء محدودة

أنشئ الملف يدوياً داخل المخزن. استبدل مواضع التوضيح بمعرّفات من تقرير موثوق، واختر تاريخاً مستقبلياً محدوداً يناسب فترة المراجعة. لا تنقل قيمة سر أو مساراً أو تعليقاً حراً إلى السياسة.

```json
{
  "version": "allowlist-1",
  "scope": "<scope>",
  "entries": [
    {
      "fingerprint": "<secretId>",
      "fileToken": "<fileToken>",
      "reason": "false-positive",
      "expires": "2027-03-01"
    }
  ]
}
```

```sh
chmod 600 "$STORE/allowlist.json"
codeguard baseline compare --store "$STORE" --mode both --allowlist .
```

اقرأ [دليل البصمات والمفاتيح والحدود](../findings/README.md) قبل نشر تقارير الإدارة أو تدوير المفتاح. العقود الجديدة هي [التقرير](../schema/report-findings-v2.json) و[خط الأساس](../schema/baseline-v2.json) و[الاستثناءات](../schema/allowlist-v1.json). لا تتطلب أوامر `scan` و`git` السابقة مخزناً ولا تتضمن مخرجاتها الهويات المستقرة.

## التقارير والسياسات والإعدادات

شغّل الأوامر من جذر المشروع. يجري كل أمر فحصاً جديداً محلياً. لا يلزم مخزن لإنتاج تقرير عابر.

```sh
codeguard report generate --format text .
codeguard report generate --mode both --format sarif --workers 4 .
codeguard policy evaluate --policy balanced --format json .
codeguard policy validate --policy custom --min-severity high --min-confidence medium --max-new 1
codeguard report generate --format html --summary-only .
codeguard report generate --format csv --max-files 5000 .
```

لإعداد مخزن جديد، اختر أباً خاصاً موثوقاً خارج المشروع. لا تستبدل الأداة ملفات قائمة.

```sh
STORE="$HOME/.codeguard-reports"
codeguard baseline init --store "$STORE"
codeguard config init --store "$STORE"
codeguard config validate --store "$STORE"
codeguard config show --store "$STORE"
codeguard report generate --store "$STORE" --config --format text .
```

يطبع `config init` بلا خيارات قالب JSON. يقرأ الفحص `config.json` من المخزن المحدد عند تمرير `--config` فقط. تعلو خيارات CLI على الملف، ويعلو الملف على القيم الافتراضية. راجع التغطية والخيارات الفعلية قبل تمرير `--approve-policy`. يُحظر تعطيل القواعد ضمنياً.

| السياسة | أدنى خطورة | أدنى ثقة | المواضع النشطة المطابقة المسموحة |
|---|---|---|---|
| `strict` الافتراضية | low | low | 0 |
| `balanced` | medium | medium | 0 |
| `permissive` | high | high | 0 |
| `custom` | يحدده المستخدم | يحدده المستخدم | `--max-new` من 0 إلى 10000 |

يعني رمز الخروج `0` القبول أو نجاح أمر إداري، و`1` مخالفة السياسة، و`2` فحصاً غير مكتمل، و`3` خطأ إعدادات أو تشغيل. لا تقبل أي سياسة فحصاً جزئياً. تستمر أوامر المراحل السابقة بعقودها الأصلية عند عدم اختيار واجهة التقارير.

راجع [دليل التشغيل والأمان والقياسات](../reporting/README.md) و[مخطط الإعدادات والسياسات](../schema/config-v1.json) و[مخطط التقارير](../schema/reporting-v1.json).

### مراجعة أمان المرحلة السادسة

ترفض واجهة التقارير تكرار الخيار نفسه ولو اختلفت صيغة كتابته. يتحقق `policy validate --store "$STORE"` من ملف الإعدادات الفعلي. تبقى قراءة الملف أثناء الفحص مشروطة بالخيار `--config`. يوضح [تقرير المراجعة](../reporting/review.md) مشكلة عمر عمليات Git، وحدود الاستنتاج من الإخفاق القديم، وقياس تخصيصات الذاكرة وأداء النسخ المتعاقبة.
