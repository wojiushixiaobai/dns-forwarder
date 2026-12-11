package forwarder

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "dns-forwarder.exe")
	cmd := exec.Command("go", "build", "-ldflags=-X main.version=1.2.3 -X main.commit=bb14dabe", "-o", binary, ".")
	cmd.Dir = filepath.Join("..", "..")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("binary build failed err=%v output=%s", err, output)
	}
	cmd = exec.Command(binary, "--version")
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil || string(output) != "1.2.3-bb14dabe\n" {
		t.Fatalf("version output mismatch want=%q got=%q err=%v", "1.2.3-bb14dabe\n", output, err)
	}
}
