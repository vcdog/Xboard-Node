//go:build linux && xboard_snell_preview

package main

import (
	"os"
	"path/filepath"
	"strings"
)

// Only a provably pre-HA directory may be given to an older binary.
// Treat every checkpoint as protected, including ambiguous legacy files.
// This probe never opens a writer, sends requests or creates files.
func machineStateFormat(dir string) (string, error) {
	if err := validateDir(dir); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.Name() == ".node-recovery-v1.json" || e.Name() == machineMarker {
			return "ha1:protected", nil
		}
		if !strings.HasPrefix(e.Name(), "node-") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if !e.IsDir() {
			return "", os.ErrInvalid
		}
		if err := validateDir(path); err != nil {
			return "", err
		}
		children, err := os.ReadDir(path)
		if err != nil {
			return "", err
		}
		for _, f := range children {
			if f.Name() == ".ha-initialized" || strings.HasPrefix(f.Name(), "sealed-") || f.Name() == "traffic-state.json" {
				return "ha1:protected", nil
			}
		}
	}
	return "ha1:empty", nil
}
