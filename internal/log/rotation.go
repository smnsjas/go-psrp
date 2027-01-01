package log

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// RotatingFile is an io.WriteCloser that writes to a file and rotates it when it reaches a certain size.
type RotatingFile struct {
	mu sync.Mutex

	path       string
	maxSize    int64 // bytes
	maxBackups int

	file *os.File
	size int64
}

// NewRotatingFile creates a new RotatingFile.
// maxSize is a positive byte limit. Records larger than maxSize stay intact.
// maxBackups is the number of old files to keep. Zero keeps only the active log.
func NewRotatingFile(path string, maxSize int64, maxBackups int) (*RotatingFile, error) {
	if maxSize <= 0 || maxBackups < 0 {
		return nil, errors.New("log size must be positive and backup count nonnegative")
	}
	rf := &RotatingFile{
		path:       path,
		maxSize:    maxSize,
		maxBackups: maxBackups,
	}

	if err := rf.open(); err != nil {
		return nil, err
	}

	return rf, nil
}

func (rf *RotatingFile) open() error {
	// Ensure directory exists
	dir := filepath.Dir(rf.path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}

	// Zero backups requires truncating the original handle. Windows
	// append-only handles cannot truncate.
	flags := os.O_CREATE | os.O_WRONLY
	if rf.maxBackups > 0 {
		flags |= os.O_APPEND
	}
	f, err := os.OpenFile(rf.path, flags, 0600)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}

	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to seek to end of log: %w", err)
	}

	rf.file = f
	rf.size = size
	return nil
}

// Write implements io.Writer. It writes p to the file, rotating if necessary.
func (rf *RotatingFile) Write(p []byte) (n int, err error) {
	rf.mu.Lock()
	defer rf.mu.Unlock()

	if rf.file == nil {
		return 0, os.ErrClosed
	}
	if rf.size > 0 && len(p) > 0 && int64(len(p)) > rf.maxSize-rf.size {
		if err := rf.rotate(); err != nil {
			return 0, fmt.Errorf("failed to rotate log: %w", err)
		}
	}

	n, err = rf.file.Write(p)
	rf.size += int64(n)
	return n, err
}

// rotate clears the active log or moves it to the first backup.
// Must be called with mu locked.
func (rf *RotatingFile) rotate() error {
	if rf.maxBackups == 0 {
		if err := rf.file.Truncate(0); err != nil {
			return err
		}
		if _, err := rf.file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		rf.size = 0
		return nil
	}

	err := rf.file.Close()
	rf.file = nil
	if err != nil {
		return err
	}

	// Rename from oldest to newest. Each move replaces the previous backup.
	for i := rf.maxBackups - 1; i >= 1; i-- {
		oldPath := fmt.Sprintf("%s.%d", rf.path, i)
		newPath := fmt.Sprintf("%s.%d", rf.path, i+1)
		if err := os.Rename(oldPath, newPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(rf.path, rf.path+".1"); err != nil {
		return err
	}
	return rf.open()
}

// Close implements io.Closer.
func (rf *RotatingFile) Close() error {
	rf.mu.Lock()
	defer rf.mu.Unlock()

	if rf.file == nil {
		return nil
	}

	err := rf.file.Close()
	rf.file = nil
	return err
}
