//go:build linux

package node

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallAssetAutoUpdatesWhenChecksumChanges(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "awg")

	v1 := []byte("old-binary-v1")
	v2 := []byte("new-binary-v2")
	sumV2 := sha256.Sum256(v2)
	checksumV2 := hex.EncodeToString(sumV2[:]) + "  awg\n"

	if err := os.WriteFile(dest, v1, 0o700); err != nil {
		t.Fatal(err)
	}

	downloads := 0
	fetchFn := func(url string, _ time.Duration) ([]byte, error) {
		if url == "https://example.com/awg.sha256" {
			return []byte(checksumV2), nil
		}
		downloads++
		return v2, nil
	}

	if err := installAssetFromBase("https://example.com/", "awg", "amneziawg-tools", dest, 1, 1024, fetchFn); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	if downloads != 1 {
		t.Fatalf("expected 1 binary download on checksum change, got %d", downloads)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(v2) {
		t.Fatalf("upgraded binary mismatch: got=%q err=%v", got, err)
	}

	// Matching checksum skips binary download.
	if err := installAssetFromBase("https://example.com/", "awg", "amneziawg-tools", dest, 1, 1024, fetchFn); err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if downloads != 1 {
		t.Fatalf("expected no binary download when checksum matches, got %d", downloads)
	}

	// Offline checksum lookup falls back cleanly when binary already exists.
	offlineFetch := func(string, time.Duration) ([]byte, error) {
		return nil, errors.New("offline")
	}
	if err := installAssetFromBase("https://example.com/", "awg", "amneziawg-tools", dest, 1, 1024, offlineFetch); err != nil {
		t.Fatalf("offline fallback should keep existing asset, got %v", err)
	}
}
