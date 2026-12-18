// Package localstate provides private, atomically replaced local state files.
package localstate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func Dir() (string, error) {
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(d, "iectl"), nil
}

// Write replaces a private file without exposing a partial write. The parent
// directory must be private too. Callers must hold their store's process lock.
func Write(name string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return err
	}

	f, err := os.CreateTemp(filepath.Dir(name), ".iectl-*")
	if err != nil {
		return err
	}

	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}

	if _, err = f.Write(data); err != nil {
		return err
	}

	if err = f.Sync(); err != nil {
		return err
	}

	if err = f.Close(); err != nil {
		return err
	}

	if err = os.Rename(tmp, name); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}

	return syncDirectory(filepath.Dir(name))
}

func WriteJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}

	return Write(name, append(b, '\n'))
}
