package detector

import "testing"

func TestDetectSQLInjection(t *testing.T) {
	vulnerable := `package main

func GetUser(id string) {
	db.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")
}`

	findings, err := Detect(vulnerable)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].ID != "SQLInjection" {
		t.Fatalf("expected SQLInjection, got %s", findings[0].ID)
	}

	fixed := `package main

func GetUser(id string) {
	db.QueryRow("SELECT name FROM users WHERE id = ?", id)
}`

	findings, err = Detect(fixed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings after fix, got %d", len(findings))
	}
}

func TestDetectMultipleFindings(t *testing.T) {
	code := `package main

func GetUser(id string) {
	db.QueryRow("SELECT name FROM users WHERE id = '" + id + "'")
}

func GetAdmin(id string) {
	db.QueryRow("SELECT name FROM admins WHERE id = '" + id + "'")
}`

	findings, err := Detect(code)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
}
