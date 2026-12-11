package forwarder

import (
	"fmt"
	"log"
	"os"
	"time"
)

var logger = log.New(os.Stderr, "", 0)

func logLine(level, format string, args ...any) {
	logger.Printf("%s %s %s",
		time.Now().Format("2006-01-02T15:04:05.000Z07:00"),
		level, fmt.Sprintf(format, args...))
}

func logInfo(format string, args ...any)  { logLine("INFO", format, args...) }
func logError(format string, args ...any) { logLine("ERROR", format, args...) }

// Log file changes require a restart.
func setupLogFile(path string) error {
	if path == "" {
		return nil
	}
	f, err := openRotatingLog(path)
	if err != nil {
		return err
	}
	logger.SetOutput(f)
	return nil
}
