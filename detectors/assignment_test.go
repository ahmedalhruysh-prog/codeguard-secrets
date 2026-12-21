package detectors

import "testing"

func TestAssignment(t *testing.T) {
	for line, want := range map[string]bool{
		`"api_key": "example123"`:   true,
		"ACCESS_TOKEN='example123'": true,
		"client-secret: synthetic":  true,
		"password=short":            false,
		"password=${VARIABLE}":      false,
		"notpassword=example123":    false,
	} {
		if (Assignment{}).Match([]byte(line)) != want {
			t.Error("تصنيف غير متوقع للإسناد")
		}
	}
}

func BenchmarkAssignment(b *testing.B) {
	line := []byte("func example() { return }")
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		Assignment{}.Match(line)
	}
}

func TestAssignmentMetadata(t *testing.T) {
	rule := Assignment{}
	if rule.ID() != "credential-assignment" || rule.Severity() != "high" || rule.Confidence() != "medium" {
		t.Fatal("تغيرت خصائص قاعدة بيانات الاعتماد")
	}
}
