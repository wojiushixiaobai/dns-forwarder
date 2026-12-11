package forwarder

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type rotatingLog struct {
	path    string
	file    *os.File
	size    int64
	maxSize int64
}

func openRotatingLog(path string) (*rotatingLog, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, err
	}
	return &rotatingLog{path: path, file: f, size: info.Size(), maxSize: 10 * 1024 * 1024}, nil
}

func (l *rotatingLog) Write(p []byte) (int, error) {
	now := time.Now()
	if l.size > 0 && l.size+int64(len(p)) > l.maxSize {
		if err := l.rotate(now); err != nil {
			fmt.Fprintf(os.Stderr, "%s ERROR log rotation failed err=%v\n", now.Format("2006-01-02T15:04:05.000Z07:00"), err)
		}
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	return n, err
}

func (l *rotatingLog) Close() error { return l.file.Close() }

func (l *rotatingLog) rotate(now time.Time) error {
	// Copy before truncating so a failed archive never discards the active log.
	in, err := os.Open(l.path)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".dns-forwarder-log-*.tmp")
	if err != nil {
		return err
	}
	tempPath := tmp.Name()
	defer os.Remove(tempPath)
	gz := gzip.NewWriter(tmp)
	_, copyErr := io.Copy(gz, in)
	gzipErr := gz.Close()
	closeErr := tmp.Close()
	if copyErr != nil {
		return copyErr
	}
	if gzipErr != nil {
		return gzipErr
	}
	if closeErr != nil {
		return closeErr
	}
	archive := fmt.Sprintf("%s.%s.gz", l.path, now.Format("20060102.150405.000000000"))
	if err := os.Rename(tempPath, archive); err != nil {
		return err
	}
	if err := l.file.Truncate(0); err != nil {
		return err
	}
	if _, err := l.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	l.size = 0
	return l.prune()
}

func (l *rotatingLog) prune() error {
	entries, err := os.ReadDir(filepath.Dir(l.path))
	if err != nil {
		return err
	}
	prefix := filepath.Base(l.path) + "."
	var archives []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".gz") {
			continue
		}
		stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".gz")
		if _, err := time.Parse("20060102.150405.000000000", stamp); err == nil {
			archives = append(archives, name)
		}
	}
	sort.Strings(archives)
	for len(archives) > 7 {
		if err := os.Remove(filepath.Join(filepath.Dir(l.path), archives[0])); err != nil {
			return err
		}
		archives = archives[1:]
	}
	return nil
}
