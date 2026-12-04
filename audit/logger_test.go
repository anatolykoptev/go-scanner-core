package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeEvent(tool, target string) AuditEvent {
	return AuditEvent{
		CallerID: "test-caller",
		Tool:     tool,
		Target:   target,
	}
}

// verifyHash recomputes the self_hash for e and returns an error if it doesn't match.
func verifyHash(e AuditEvent) error {
	want := e.SelfHash
	e.SelfHash = ""
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append([]byte(e.PrevHash), data...))
	got := fmt.Sprintf("%x", sum)
	if got != want {
		return fmt.Errorf("want %s, got %s", want, got)
	}
	return nil
}

func readEvents(t *testing.T, path string) []AuditEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Errorf("close %s: %v", path, err)
		}
	})

	var events []AuditEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		events = append(events, e)
	}
	return events
}

func TestLogger_NewError(t *testing.T) {
	// Use a temp file itself as "directory" — MkdirAll will fail on Linux.
	f, err := os.CreateTemp(t.TempDir(), "notadir")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = New(filepath.Join(f.Name(), "audit.jsonl"), 0)
	if err == nil {
		t.Fatal("expected error when path parent is a file, got nil")
	}
}

func TestLogger_CloseIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path, 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestLogger_AppendsJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path, 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := l.Log(makeEvent("nmap", "192.168.1.1")); err != nil {
		t.Fatalf("Log 1: %v", err)
	}
	if err := l.Log(makeEvent("dns", "example.com")); err != nil {
		t.Fatalf("Log 2: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	events := readEvents(t, path)
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	if events[0].Tool != "nmap" {
		t.Errorf("event[0].Tool = %q, want nmap", events[0].Tool)
	}
	if events[1].Tool != "dns" {
		t.Errorf("event[1].Tool = %q, want dns", events[1].Tool)
	}
	if events[0].Seq != 1 {
		t.Errorf("event[0].Seq = %d, want 1", events[0].Seq)
	}
	if events[1].Seq != 2 {
		t.Errorf("event[1].Seq = %d, want 2", events[1].Seq)
	}
}

func TestLogger_HashChainLinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path, 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := l.Log(makeEvent("tls", "target1")); err != nil {
		t.Fatalf("Log 1: %v", err)
	}
	if err := l.Log(makeEvent("http", "target2")); err != nil {
		t.Fatalf("Log 2: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	events := readEvents(t, path)
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	if events[0].PrevHash != zeroHash {
		t.Errorf("event[0].PrevHash = %q, want zero hash", events[0].PrevHash)
	}
	if events[1].PrevHash != events[0].SelfHash {
		t.Errorf("chain broken: event[1].PrevHash=%q != event[0].SelfHash=%q",
			events[1].PrevHash, events[0].SelfHash)
	}
	for i, e := range events {
		if err := verifyHash(e); err != nil {
			t.Errorf("event[%d] hash invalid: %v", i, err)
		}
	}
}

// writeThreeRecords writes three chained records with New and returns the path.
func writeThreeRecords(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path, 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, e := range []AuditEvent{makeEvent("nmap", "192.0.2.1"), makeEvent("dns", "example.com"), makeEvent("tls", "example.org")} {
		if err := l.Log(e); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func TestLogger_OpenResumesChain(t *testing.T) {
	path := writeThreeRecords(t)

	l, err := Open(path, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, e := range []AuditEvent{makeEvent("http", "example.net"), makeEvent("nuclei", "example.com")} {
		if err := l.Log(e); err != nil {
			t.Fatalf("Log after Open: %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	events := readEvents(t, path)
	if len(events) != 5 {
		t.Fatalf("expected 5 events, got %d", len(events))
	}
	// The resumed records must continue the chain: seq 4 linked to record 3's hash.
	if events[3].Seq != 4 {
		t.Errorf("event[3].Seq = %d, want 4", events[3].Seq)
	}
	if events[3].PrevHash != events[2].SelfHash {
		t.Errorf("resumed chain broken: event[3].PrevHash=%q != event[2].SelfHash=%q",
			events[3].PrevHash, events[2].SelfHash)
	}

	n, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify after resume: %v", err)
	}
	if n != 5 {
		t.Errorf("Verify count = %d, want 5", n)
	}
}

// tamper writes three chained records, rewrites the file through mutate, and
// returns the tampered path.
func tamper(t *testing.T, mutate func(lines []string) []string) string {
	t.Helper()
	path := writeThreeRecords(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	lines = mutate(lines)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), filePerm); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestVerify_DetectsTampering(t *testing.T) {
	t.Run("edited field", func(t *testing.T) {
		path := tamper(t, func(lines []string) []string {
			var ev AuditEvent
			if err := json.Unmarshal([]byte(lines[1]), &ev); err != nil {
				t.Fatalf("unmarshal middle line: %v", err)
			}
			ev.Target = "evil.example" // silent edit of a chained field
			out, err := json.Marshal(ev)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			lines[1] = string(out)
			return lines
		})
		n, err := Verify(path)
		if err == nil {
			t.Fatal("Verify accepted an edited record, want error")
		}
		if n != 1 {
			t.Errorf("Verify count = %d, want 1 valid record before the break", n)
		}
		t.Logf("detected: %v", err)
	})

	t.Run("deleted middle line", func(t *testing.T) {
		path := tamper(t, func(lines []string) []string {
			return append(lines[:1], lines[2:]...)
		})
		n, err := Verify(path)
		if err == nil {
			t.Fatal("Verify accepted a deleted record, want error")
		}
		if n != 1 {
			t.Errorf("Verify count = %d, want 1 valid record before the break", n)
		}
		t.Logf("detected: %v", err)
	})

	t.Run("swapped lines", func(t *testing.T) {
		path := tamper(t, func(lines []string) []string {
			lines[1], lines[2] = lines[2], lines[1]
			return lines
		})
		n, err := Verify(path)
		if err == nil {
			t.Fatal("Verify accepted swapped records, want error")
		}
		if n != 1 {
			t.Errorf("Verify count = %d, want 1 valid record before the break", n)
		}
		t.Logf("detected: %v", err)
	})
}

// TestVerify_NewLogOnly is the regression: a file written by New+Log alone
// (no Open) must verify clean.
func TestVerify_NewLogOnly(t *testing.T) {
	path := writeThreeRecords(t)
	n, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify on New+Log file: %v", err)
	}
	if n != 3 {
		t.Errorf("Verify count = %d, want 3", n)
	}
}
