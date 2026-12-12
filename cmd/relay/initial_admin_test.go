package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInitialAdminPasswordFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.db.initial-admin-password")
	password, err := initialAdminPassword(path)
	if err != nil || len(password) < 26 {
		t.Fatalf("password generation failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("password file permissions: %o", info.Mode().Perm())
	}
	if again, err := initialAdminPassword(path); err != nil || again != password {
		t.Fatal("restart changed the initial password")
	}
	if another, err := initialAdminPassword(filepath.Join(dir, "other.db.initial-admin-password")); err != nil || another == password {
		t.Fatal("a separate installation must get its own password")
	}
}
