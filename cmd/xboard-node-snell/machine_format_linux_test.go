//go:build linux && xboard_snell_preview

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMachineStateFormatReadOnly(t *testing.T) {
	for _, name := range []string{".ha-initialized", "traffic-state.json", "sealed-old.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			child := filepath.Join(dir, "node-123")
			if err := os.Mkdir(child, 0700); err != nil {
				t.Fatal(err)
			}
			if f, e := machineStateFormat(dir); e != nil || f != "ha1:empty" {
				t.Fatal(f, e)
			}
			if err := os.WriteFile(filepath.Join(child, name), []byte("evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			if f, e := machineStateFormat(dir); e != nil || f != "ha1:protected" {
				t.Fatal(f, e)
			}
			if files, e := os.ReadDir(child); e != nil || len(files) != 1 {
				t.Fatal("probe created files")
			}
			if data, e := os.ReadFile(filepath.Join(child, name)); e != nil || string(data) != "evidence" {
				t.Fatal("probe modified evidence")
			}
		})
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "node-7")); err != nil {
		t.Fatal(err)
	}
	if _, e := machineStateFormat(dir); e == nil {
		t.Fatal("followed child directory alias")
	}
}
