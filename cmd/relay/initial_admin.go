package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Keep the initial password out of the service logs. The file is published
// before the account commits, so a restart can recover the same credentials.
func initialAdminPassword(path string) (string, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
			return "", fmt.Errorf("initial administrator password file has unsafe permissions: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		password := strings.TrimSpace(string(data))
		if len(password) < 26 || len(password) > 72 {
			return "", fmt.Errorf("initial administrator password file is incomplete: %s", path)
		}
		return password, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	password := rand.Text()
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(password + "\n")
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return "", err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return "", err
	}
	return password, nil
}
