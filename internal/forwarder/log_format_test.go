package forwarder

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLogFormat(t *testing.T) {
	var output bytes.Buffer
	logger.SetOutput(&output)
	defer logger.SetOutput(os.Stderr)
	logInfo("query client=%s", "127.0.0.1")
	line := strings.TrimSuffix(output.String(), "\n")
	fields := strings.SplitN(line, " ", 3)
	if len(fields) != 3 {
		t.Fatalf("log line invalid value=%q", line)
	}
	if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", fields[0]); err != nil {
		t.Fatalf("log timestamp invalid err=%v", err)
	}
	if fields[1] != "INFO" || fields[2] != "query client=127.0.0.1" {
		t.Fatalf("log line invalid value=%q", line)
	}
}
