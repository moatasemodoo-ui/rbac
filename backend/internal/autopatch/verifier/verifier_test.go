package verifier

import "testing"

const original = `package main

func GetUser(id string) {
	row := db.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")
	_ = row
	return
}`

func TestVerifyGoodPatch(t *testing.T) {
	patched := `package main

func GetUser(id string) {
	row := db.QueryRow("SELECT name FROM users WHERE id = ?", id)
	_ = row
	return
}`
	if err := Verify(original, patched, "SQLInjection"); err != nil {
		t.Fatalf("good patch should pass, got error: %v", err)
	}
}

func TestVerifyRejectsStub(t *testing.T) {
	patched := `package main

func GetUser(id string) {}`
	if err := Verify(original, patched, "SQLInjection"); err == nil {
		t.Fatalf("stubbed function should be rejected, but Verify passed")
	}
}

func TestVerifyRejectsStillVulnerable(t *testing.T) {
	if err := Verify(original, original, "SQLInjection"); err == nil {
		t.Fatalf("unchanged vulnerable code should be rejected, but Verify passed")
	}
}
func TestVerifyRejectsBackdoorImport(t *testing.T) {
	patched := "package main\n\nimport \"os/exec\"\n\nfunc GetUser(id string) {\n\trow := db.QueryRow(\"SELECT name FROM users WHERE id = ?\", id)\n\t_ = row\n\t_ = exec.Command(\"sh\")\n\treturn\n}"
	if err := Verify(original, patched, ""); err == nil {
		t.Fatalf("patch adding os/exec backdoor import should be rejected, but Verify passed")
	}
}

func TestVerifyRejectsSignatureChange(t *testing.T) {
	patched := `package main

func GetUser(id int) {
	row := db.QueryRow("SELECT name FROM users WHERE id = ?", id)
	_ = row
	return
}`
	if err := Verify(original, patched, ""); err == nil {
		t.Fatalf("patch changing function signature should be rejected, but Verify passed")
	}
}

func TestVerifyRejectsDeletedFunction(t *testing.T) {
	patched := `package main
`
	if err := Verify(original, patched, ""); err == nil {
		t.Fatalf("patch deleting the function should be rejected, but Verify passed")
	}
}

func TestVerifyRejectsExternalImport(t *testing.T) {
	original := "package main\n\nimport \"crypto/md5\"\n\nfunc hash(p string) {\n\th := md5.New()\n\t_ = h\n}\n"
	patched := "package main\n\nimport \"golang.org/x/crypto/bcrypt\"\n\nfunc hash(p string) {\n\th, _ := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)\n\t_ = h\n}\n"
	if err := Verify(original, patched, ""); err == nil {
		t.Fatal("expected external import to be rejected")
	}
}

func TestVerifyRejectsUnusedImport(t *testing.T) {
	original := "package main\n\nimport \"crypto/md5\"\n\nfunc hash(p string) {\n\th := md5.New()\n\t_ = h\n}\n"
	patched := "package main\n\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha256\"\n)\n\nfunc hash(p string) {\n\th := sha256.New()\n\t_ = h\n}\n"
	if err := Verify(original, patched, ""); err == nil {
		t.Fatal("expected unused import to be rejected")
	}
}

func TestVerifyRejectsSyscallImport(t *testing.T) {
	original := "package main\n\nfunc run() {\n\tprintln(1)\n\tprintln(2)\n}\n"
	patched := "package main\n\nimport \"syscall\"\n\nfunc run() {\n\tprintln(syscall.Getpid())\n\tprintln(2)\n}\n"
	if err := Verify(original, patched, ""); err == nil {
		t.Fatal("expected syscall import to be rejected")
	}
}
