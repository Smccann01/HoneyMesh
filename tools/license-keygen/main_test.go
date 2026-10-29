package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateLicenseSignsCurrentPayloadAndProtectsFile(t *testing.T) {
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "private.key")
	publicPath := filepath.Join(dir, "public.key")
	outputPath := filepath.Join(dir, "license.json")
	if err := os.WriteFile(privatePath, []byte(base64.StdEncoding.EncodeToString(private)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, []byte(base64.StdEncoding.EncodeToString(public)), 0644); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if err := createLicense(privatePath, publicPath, outputPath, "test-cluster", "pro", 3, expiry); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("license permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	var license LicenseFile
	if err := json.Unmarshal(data, &license); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(license.Signature)
	if err != nil || !ed25519.Verify(public, []byte(payload(license)), signature) {
		t.Fatal("license signature is invalid")
	}
	if err := createLicense(privatePath, publicPath, outputPath, "test-cluster", "pro", 3, expiry); err == nil {
		t.Fatal("existing license was overwritten")
	}
	if err := createLicense(privatePath, publicPath, filepath.Join(dir, "other.json"), "test-cluster", "pro", 0, expiry); err == nil {
		t.Fatal("zero-node license was allowed")
	}
}
