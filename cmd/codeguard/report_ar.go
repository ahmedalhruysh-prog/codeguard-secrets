package main

import (
	"fmt"
	"io"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

// نفصل الشرح البشري عن بيانات التقرير ولا نطبع أي نص مأخوذ من المدخلات.
func explainArabic(w io.Writer, report scan.Report) error {
	if len(report.Findings) == 0 {
		_, err := fmt.Fprintln(w, "لم ترصد القواعد الحالية أسراراً محتملة.")
		return err
	}
	for _, finding := range report.Findings {
		if err := explainFinding(w, finding); err != nil {
			return err
		}
	}
	return nil
}

func explainFinding(w io.Writer, finding scan.Finding) error {
	var message string
	switch finding.Rule {
	case "private-key", "ssh-private-key":
		message = "ترويسة مفتاح خاص. تحقّق من وجود مادة مفتاح فعلية واستبدل المفتاح المكشوف وأزل الثقة بالمفتاح السابق."
	case "database-uri", "database-dsn":
		message = "بيانات اعتماد ضمن اتصال بقاعدة بيانات. بدّل كلمة المرور المكشوفة وانقلها إلى مدير أسرار."
	case "high-entropy":
		message = "قيمة مرتفعة العشوائية. راجع استخدامها محلياً واستبعد المعرّفات العامة قبل تدوير أي سر."
	case "google-api-key", "firebase-key", "aws-access-key":
		message = "مفتاح أو معرّف خدمة محتمل. راجع قيود الاستخدام والصلاحيات وابحث عن أي سر مرافق."
	case "jwt", "bearer-token":
		message = "رمز وصول محتمل. راجع نطاق الصلاحيات وأبطل الجلسة المكشوفة."
	case "credential-assignment":
		message = "بيانات اعتماد محتملة مكتوبة مباشرة. قد تتيح وصولاً غير مصرّح به. إذا تأكدت من صحتها، فألغها واستبدلها واحفظ البديل في مدير أسرار."
	default:
		message = "تطابق نمط اعتماد لخدمة خارجية. راجع الصلاحيات وألغِ القيمة المكشوفة واحفظ البديل في مدير أسرار."
		if detectors.Contextual(finding.Rule) {
			message = "اسم إعداد اعتماد خاص بالمزوّد وقيمة حرفية محتملة. تحقّق محلياً من الصلاحيات ودوّر السر عند تأكيده."
		}
	}
	_, err := fmt.Fprintf(w, "السطر %d — %s\n", finding.Line, message)
	return err
}
