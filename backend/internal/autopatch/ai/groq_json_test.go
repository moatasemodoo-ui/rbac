package ai

import "testing"

func TestExtractJSONWithFencesAndExtraText(t *testing.T) {
	got := extractJSON("Here is the fix:\n```json\n[{\"id\":\"a\"}]\n```")
	want := "[{\"id\":\"a\"}]"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestNormalizeReplacementDoubleEscaped(t *testing.T) {
	got := normalizeReplacement("\tdb.QueryRow(\\\"SELECT name FROM users WHERE id = ?\\\", id)\\n")
	want := "\tdb.QueryRow(\"SELECT name FROM users WHERE id = ?\", id)\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDecodeHunksConsecutiveObjects(t *testing.T) {
	hunks, err := decodeHunks("{\"id\":\"a\",\"startLine\":1,\"endLine\":1,\"replacement\":\"x\"}\n{\"id\":\"b\",\"startLine\":2,\"endLine\":2,\"replacement\":\"y\"}")
	if err != nil {
		t.Fatal(err)
	}
	if len(hunks) != 2 || hunks[0].ID != "a" || hunks[1].ID != "b" {
		t.Fatalf("unexpected hunks: %+v", hunks)
	}
}
