package cluster

// 형식을 믿을 수 없는 JSON(Agent 인벤토리)을 너그럽게 읽는 도우미. 없거나 형식이 틀린 값은 0·""·nil.

// M은 객체다.
func M(v any) map[string]any { m, _ := v.(map[string]any); return m }

// A는 배열이다.
func A(v any) []any { a, _ := v.([]any); return a }

// S는 문자열이다.
func S(v any) string { s, _ := v.(string); return s }

// I는 정수다 (실수는 버림).
func I(v any) int {
	switch x := v.(type) {
	case float64:
		if x > 1<<31 || x < -(1<<31) {
			return 0
		}
		return int(x)
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// B는 참거짓이다.
func B(v any) bool { b, _ := v.(bool); return b }
