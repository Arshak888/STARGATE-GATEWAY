package controller

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func encryptBackupForTest(t *testing.T, payload []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "plain.tar.gz")
	dst := filepath.Join(dir, "backup.enc")
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := encryptFullBackupFile(src, dst, "a sufficiently long test passphrase"); err != nil {
		t.Fatalf("encryptFullBackupFile: %v", err)
	}
	encrypted, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return encrypted
}

func TestFullBackupEncryptionRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		size int
	}{
		{name: "empty", size: 0},
		{name: "one-byte", size: 1},
		{name: "exact-chunk", size: fullBackupChunkSize},
		{name: "multiple-chunks", size: fullBackupChunkSize*2 + 37},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain := make([]byte, tc.size)
			for i := range plain {
				plain[i] = byte((i*31 + 7) % 251)
			}
			encrypted := encryptBackupForTest(t, plain)
			var restored bytes.Buffer
			if err := decryptFullBackup(bytes.NewReader(encrypted), &restored, "a sufficiently long test passphrase"); err != nil {
				t.Fatalf("decryptFullBackup: %v", err)
			}
			if !bytes.Equal(restored.Bytes(), plain) {
				t.Fatalf("round-trip mismatch: got %d bytes, want %d", restored.Len(), len(plain))
			}
		})
	}
}

func TestFullBackupEncryptionRejectsWrongPassphraseAndTampering(t *testing.T) {
	plain := bytes.Repeat([]byte("stargate-backup-integrity-"), fullBackupChunkSize/24+5)
	encrypted := encryptBackupForTest(t, plain)

	t.Run("wrong-passphrase", func(t *testing.T) {
		var restored bytes.Buffer
		if err := decryptFullBackup(bytes.NewReader(encrypted), &restored, "a different sufficiently long passphrase"); err == nil {
			t.Fatal("expected wrong passphrase to fail authentication")
		}
	})

	t.Run("modified-ciphertext", func(t *testing.T) {
		modified := append([]byte(nil), encrypted...)
		modified[fullBackupHeaderSize+4+3] ^= 0x40
		var restored bytes.Buffer
		if err := decryptFullBackup(bytes.NewReader(modified), &restored, "a sufficiently long test passphrase"); err == nil {
			t.Fatal("expected modified ciphertext to fail authentication")
		}
	})

	t.Run("trailing-data", func(t *testing.T) {
		modified := append(append([]byte(nil), encrypted...), 0x01)
		var restored bytes.Buffer
		if err := decryptFullBackup(bytes.NewReader(modified), &restored, "a sufficiently long test passphrase"); err == nil {
			t.Fatal("expected trailing data to be rejected")
		}
	})

	t.Run("truncated-terminal-tag", func(t *testing.T) {
		truncated := encrypted[:len(encrypted)-1]
		var restored bytes.Buffer
		if err := decryptFullBackup(bytes.NewReader(truncated), &restored, "a sufficiently long test passphrase"); err == nil {
			t.Fatal("expected truncated backup to fail")
		}
	})
}
