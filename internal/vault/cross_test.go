package vault

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// tests/e2e/vaultbox.py(Python cryptography)와 서로 풀리는지 — 형식이 세 구현(Go·브라우저·Python)에서 같은지
func TestCrossWithPython(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(file), "../../tests/e2e/vaultbox.py")
	if exec.Command("python3", "-c", "import cryptography").Run() != nil {
		t.Skip("python3 cryptography 없음")
	}
	k, err := LoadOrCreate(filepath.Join(t.TempDir(), KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", script, "seal", PublicKey(k), `douve-secret:v1\n5\nx.y`, "파이썬 값 $1").Output()
	if err != nil {
		t.Fatal(err)
	}
	box, _ := Decode(strings.TrimSpace(string(out)))
	pt, err := Open(k, box, SecretAAD(5, "x.y"))
	if err != nil || string(pt) != "파이썬 값 $1" {
		t.Fatalf("%q %v", pt, err)
	}
	kg, _ := exec.Command("python3", script, "keygen").Output()
	f := strings.Fields(string(kg))
	pub, err := ParsePublicKey(f[1])
	if err != nil {
		t.Fatal(err)
	}
	gbox, _ := Seal(pub, []byte("고 값"), RevealAAD(5, "x.y"))
	got, err := exec.Command("python3", script, "open", f[0], `douve-reveal:v1\n5\nx.y`, Encode(gbox)).Output()
	if err != nil || string(got) != "고 값" {
		t.Fatalf("%q %v", got, err)
	}
}
