package forwarder

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogDoesNotRotateOnDateChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	if err := os.WriteFile(path, []byte("old\n"), 0644); err != nil {
		t.Fatalf("log setup failed err=%v", err)
	}
	yesterday := time.Now().AddDate(0, 0, -1)
	if err := os.Chtimes(path, yesterday, yesterday); err != nil {
		t.Fatalf("log timestamp setup failed err=%v", err)
	}
	log, err := openRotatingLog(path)
	if err != nil {
		t.Fatalf("log open failed err=%v", err)
	}
	defer log.Close()
	if _, err := log.Write([]byte("new\n")); err != nil {
		t.Fatalf("log write failed err=%v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "old\nnew\n" {
		t.Fatalf("log content mismatch got=%q err=%v", content, err)
	}
	archives, err := filepath.Glob(path + ".*.gz")
	if err != nil || len(archives) != 0 {
		t.Fatalf("log archives mismatch want=0 got=%d err=%v", len(archives), err)
	}
}

func TestLogRotationAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.log")
	if err := os.WriteFile(path, []byte("old log\n"), 0644); err != nil {
		t.Fatalf("log setup failed err=%v", err)
	}
	yesterday := time.Now().AddDate(0, 0, -1)
	if err := os.Chtimes(path, yesterday, yesterday); err != nil {
		t.Fatalf("log timestamp setup failed err=%v", err)
	}
	log, err := openRotatingLog(path)
	if err != nil {
		t.Fatalf("log open failed err=%v", err)
	}
	defer log.Close()
	log.maxSize = 10
	if _, err := log.Write([]byte("new log\n")); err != nil {
		t.Fatalf("log write failed err=%v", err)
	}
	active, err := os.ReadFile(path)
	if err != nil || string(active) != "new log\n" {
		t.Fatalf("active log mismatch got=%q err=%v", active, err)
	}
	archives, err := filepath.Glob(path + ".*.gz")
	if err != nil || len(archives) != 1 {
		t.Fatalf("log archives mismatch want=1 got=%d err=%v", len(archives), err)
	}
	f, err := os.Open(archives[0])
	if err != nil {
		t.Fatalf("archive open failed err=%v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("archive decode failed err=%v", err)
	}
	defer gz.Close()
	content, err := io.ReadAll(gz)
	if err != nil || string(content) != "old log\n" {
		t.Fatalf("archive content mismatch got=%q err=%v", content, err)
	}
}

func TestLogRotationRetention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dns.log")
	log, err := openRotatingLog(path)
	if err != nil {
		t.Fatalf("log open failed err=%v", err)
	}
	defer log.Close()
	for i := 0; i < 9; i++ {
		name := path + "." + time.Date(2026, 1, i+1, 0, 0, 0, 0, time.UTC).Format("20060102.150405.000000000") + ".gz"
		if err := os.WriteFile(name, nil, 0644); err != nil {
			t.Fatalf("archive setup failed err=%v", err)
		}
	}
	if err := log.prune(); err != nil {
		t.Fatalf("archive cleanup failed err=%v", err)
	}
	archives, err := filepath.Glob(path + ".*.gz")
	if err != nil || len(archives) != 7 || !strings.Contains(filepath.Base(archives[0]), ".20260103.") {
		t.Fatalf("archive retention mismatch want=7 got=%v err=%v", archives, err)
	}
}
