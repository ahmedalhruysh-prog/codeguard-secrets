package main

import (
	"fmt"
	"io"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

// نفصل الشرح البشري عن بيانات التقرير ولا نطبع أي نص مأخوذ من المدخلات.
func explainArabic(w io.Writer, report scan.Report) error {
	if len(report.Findings) == 0 {
		_, err := fmt.Fprintln(w, "لم ترصد القواعد الحالية أسراراً محتملة.")
		return err
	}
	for _, finding := range report.Findings {
		message := "سر محتمل. راجع موضعه بأمان وتحقق من نطاق تعرضه."
		if finding.Rule == "credential-assignment" {
			message = "بيانات اعتماد محتملة مكتوبة مباشرة. قد تتيح وصولاً غير مصرّح به. إذا تأكدت من صحتها، فألغها واستبدلها واحفظ البديل في مدير أسرار."
		}
		if _, err := fmt.Fprintf(w, "السطر %d — %s\n", finding.Line, message); err != nil {
			return err
		}
	}
	return nil
}
