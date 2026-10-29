package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// LicenseFile matches HoneyMesh internal/license.LicenseFile.
type LicenseFile struct {
	ClusterID string    `json:"cluster_id"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxNodes  int       `json:"max_nodes"`
	Tier      string    `json:"tier"`
	Signature string    `json:"signature"`
}

func payload(license LicenseFile) string {
	return fmt.Sprintf("%s|%s|%d|%s", license.ClusterID,
		license.ExpiresAt.Format(time.RFC3339), license.MaxNodes,
		strings.ToUpper(license.Tier))
}

func readSigningKey(privatePath, publicPath string) (ed25519.PrivateKey, error) {
	encodedPrivate, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	privateBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encodedPrivate)))
	if err != nil || len(privateBytes) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	private := ed25519.NewKeyFromSeed(privateBytes[:ed25519.SeedSize])
	if !bytes.Equal(private, privateBytes) {
		return nil, errors.New("private key is inconsistent with its seed")
	}
	encodedPublic, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	publicBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encodedPublic)))
	if err != nil || len(publicBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	if !bytes.Equal(private.Public().(ed25519.PublicKey), publicBytes) {
		return nil, errors.New("private and public keys do not match")
	}
	return private, nil
}

func createLicense(privatePath, publicPath, outputPath, clusterID, tier string, maxNodes int, expiresAt time.Time) error {
	clusterID = strings.TrimSpace(clusterID)
	tier = strings.ToUpper(strings.TrimSpace(tier))
	if clusterID == "" || strings.ContainsAny(clusterID, "|\n\r") {
		return errors.New("cluster ID must be nonempty and contain no payload delimiters")
	}
	if tier != "PRO" && tier != "FREE" {
		return errors.New("tier must be pro or free")
	}
	if maxNodes < 1 {
		return errors.New("max nodes must be at least one")
	}
	if !expiresAt.After(time.Now()) {
		return errors.New("expiry must be in the future")
	}
	private, err := readSigningKey(privatePath, publicPath)
	if err != nil {
		return err
	}
	license := LicenseFile{
		ClusterID: clusterID,
		ExpiresAt: expiresAt.UTC().Truncate(time.Second),
		MaxNodes:  maxNodes,
		Tier:      tier,
	}
	license.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(payload(license))))
	data, err := json.MarshalIndent(license, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create license without replacing an existing file: %w", err)
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		os.Remove(outputPath)
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	return nil
}

func main() {
	privatePath := flag.String("private-key", "", "path to existing base64 Ed25519 private key")
	publicPath := flag.String("public-key", "", "path to matching base64 Ed25519 public key")
	outputPath := flag.String("output", "", "new license JSON path (must not exist)")
	clusterID := flag.String("cluster-id", "", "HoneyMesh cluster ID")
	tier := flag.String("tier", "pro", "free or pro")
	maxNodes := flag.Int("max-nodes", 3, "maximum nodes")
	duration := flag.Duration("duration", 365*24*time.Hour, "license duration from now")
	flag.Parse()
	if *privatePath == "" || *publicPath == "" || *outputPath == "" || *clusterID == "" || *duration <= 0 {
		fmt.Fprintln(os.Stderr, "required: --private-key, --public-key, --output, --cluster-id, and a positive --duration")
		os.Exit(2)
	}
	expiry := time.Now().UTC().Add(*duration).Truncate(time.Second)
	if err := createLicense(*privatePath, *publicPath, *outputPath, *clusterID, *tier, *maxNodes, expiry); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("license created: %s; cluster=%s; tier=%s; max_nodes=%d; expires=%s\n",
		*outputPath, *clusterID, strings.ToUpper(*tier), *maxNodes, expiry.Format(time.RFC3339))
}
