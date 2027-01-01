package log

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newTestLog(t *testing.T, backups int) *RotatingFile {
	t.Helper()
	file, err := NewRotatingFile(filepath.Join(t.TempDir(), "logs", "test.log"), 4, backups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	return file
}

func writeRecord(t *testing.T, file *RotatingFile, s string) {
	t.Helper()
	if n, err := file.Write([]byte(s)); err != nil || n != len(s) {
		t.Fatalf("write = %d, %v", n, err)
	}
}

func checkLog(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned temporary file
	if err != nil || string(data) != want {
		t.Errorf("%s = %q, %v, want %q", filepath.Base(path), data, err, want)
	}
}

func TestRotatingFile(t *testing.T) {
	f := newTestLog(t, 2)
	writeRecord(t, f, "ab")
	writeRecord(t, f, "cd")
	checkLog(t, f.path, "abcd")
	writeRecord(t, f, "next")
	writeRecord(t, f, "last")
	checkLog(t, f.path+".2", "abcd")
	writeRecord(t, f, "end")
	checkLog(t, f.path, "end")
	checkLog(t, f.path+".1", "last")
	checkLog(t, f.path+".2", "next")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("more")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close = %v, want closed", err)
	}
}

func TestRotatingFileNoBackups(t *testing.T) {
	f := newTestLog(t, 0)
	if err := os.WriteFile(f.path+".0", []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, f, "full")
	writeRecord(t, f, "new")
	checkLog(t, f.path, "new")
	checkLog(t, f.path+".0", "unrelated")
	if _, err := os.Stat(f.path + ".1"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected backup, stat = %v", err)
	}
}

func TestRotatingFileKeepsOpenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "active")
	if err := os.WriteFile(path, []byte("ab"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := NewRotatingFile(path, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	writeRecord(t, f, "cd")
	checkLog(t, path, "abcd")

	// Model the path resolving to a different file after the log was opened.
	f.path = filepath.Join(dir, "replacement")
	if err := os.WriteFile(f.path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, f, "new")
	checkLog(t, path, "new")
	checkLog(t, f.path, "keep")
}

func TestRotatingFileOversizedRecord(t *testing.T) {
	f := newTestLog(t, 1)
	writeRecord(t, f, "oversized")
	writeRecord(t, f, "")
	checkLog(t, f.path, "oversized")
	if _, err := os.Stat(f.path + ".1"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected backup, stat = %v", err)
	}
	writeRecord(t, f, "new")
	checkLog(t, f.path+".1", "oversized")
}

func TestRotatingFileRenameError(t *testing.T) {
	f := newTestLog(t, 1)
	writeRecord(t, f, "full")
	// An existing directory at the backup path must survive a failed rename.
	if err := os.Mkdir(f.path+".1", 0700); err != nil {
		t.Fatal(err)
	}
	if n, err := f.Write([]byte("x")); n != 0 || err == nil {
		t.Fatalf("write into blocked backup path = %d, %v", n, err)
	}
	checkLog(t, f.path, "full")
	if info, err := os.Stat(f.path + ".1"); err != nil || !info.IsDir() {
		t.Fatalf("backup directory changed, stat = %v", err)
	}
}
