package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveConfigKeepsAdminTokenPrivate(t *testing.T) {
	previousConfig, previousFile := config, configFile
	t.Cleanup(func() { config, configFile = previousConfig, previousFile })
	configFile = filepath.Join(t.TempDir(), "honeymesh.json")
	config = Config{AdminToken: "synthetic-token"}
	if !saveConfig() {
		t.Fatal("saveConfig failed")
	}
	info, err := os.Stat(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("config permissions = %o; want 600", info.Mode().Perm())
	}
	var saved Config
	data, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.AdminToken != config.AdminToken {
		t.Fatal("admin token was not persisted")
	}
}
