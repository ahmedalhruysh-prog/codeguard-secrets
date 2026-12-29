package detectors

// الهدف هو إثبات تحقق شرط الرفض القديم قبل تخصيص حالة التحليل.
// يمثل ٢ محرفاً يستدعي الفحص، و١ محرفاً قد يكوّن مرشح ترميز.
var classes = func() [256]byte {
	var table [256]byte
	for i := range table {
		c := byte(i)
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '/' || c == '~' || c == '+' {
			table[i] = 1
		}
	}
	for _, c := range []byte(":=.-Bb<%\\\"'") {
		table[c] = 2
	}
	return table
}()

func candidate(data []byte) bool {
	// حذف كتل الفراغ الختامية هنا فقط يحافظ على النص الأصلي للتحليل.
	for len(data) >= 16 && string(data[len(data)-16:]) == "                " {
		data = data[:len(data)-16]
	}
	n := 0
	for _, c := range data {
		switch classes[c] {
		case 2:
			return true
		case 1:
			n++
			if n >= 16 {
				return true
			}
		default:
			n = 0
		}
	}
	return false
}
