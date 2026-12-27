package controller

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

var fullBackupMagic = []byte("SGFBKAE1")

const (
	fullBackupSaltSize       = 16
	fullBackupNoncePrefixLen = 8
	fullBackupChunkSize      = 1 << 20
	fullBackupPBKDF2Rounds   = 600000
	fullBackupHeaderSize     = 8 + fullBackupSaltSize + fullBackupNoncePrefixLen + 4
)

func backupNonce(prefix []byte, counter uint32) []byte {
	nonce := make([]byte, 12)
	copy(nonce, prefix)
	binary.BigEndian.PutUint32(nonce[8:], counter)
	return nonce
}

func backupAAD(header []byte, counter uint32, size uint32, final bool) []byte {
	aad := make([]byte, len(header)+9)
	copy(aad, header)
	binary.BigEndian.PutUint32(aad[len(header):], counter)
	binary.BigEndian.PutUint32(aad[len(header)+4:], size)
	if final {
		aad[len(header)+8] = 1
	}
	return aad
}

// encryptFullBackupFile writes a versioned, chunked AES-256-GCM stream.
// Each chunk is independently authenticated; the final authenticated marker
// prevents silent truncation. PBKDF2-HMAC-SHA256 derives the key from the
// user-supplied passphrase and a fresh random salt.
func encryptFullBackupFile(source, destination, passphrase string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = out.Close()
		if !ok {
			_ = os.Remove(destination)
		}
	}()

	salt := make([]byte, fullBackupSaltSize)
	prefix := make([]byte, fullBackupNoncePrefixLen)
	if _, err = io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	if _, err = io.ReadFull(rand.Reader, prefix); err != nil {
		return err
	}
	header := make([]byte, fullBackupHeaderSize)
	copy(header, fullBackupMagic)
	copy(header[8:], salt)
	copy(header[8+fullBackupSaltSize:], prefix)
	binary.BigEndian.PutUint32(header[len(header)-4:], fullBackupChunkSize)

	key := pbkdf2.Key([]byte(passphrase), salt, fullBackupPBKDF2Rounds, 32, sha256.New)
	defer func() { for i := range key { key[i] = 0 } }()
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if _, err = out.Write(header); err != nil {
		return err
	}

	buf := make([]byte, fullBackupChunkSize)
	var counter uint32
	for {
		n, readErr := io.ReadFull(in, buf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n > 0 {
			if counter == ^uint32(0) {
				return errors.New("backup exceeds maximum encrypted chunk count")
			}
			size := uint32(n)
			sealed := aead.Seal(nil, backupNonce(prefix, counter), buf[:n], backupAAD(header, counter, size, false))
			var frame [4]byte
			binary.BigEndian.PutUint32(frame[:], size)
			if _, err = out.Write(frame[:]); err != nil {
				return err
			}
			if _, err = out.Write(sealed); err != nil {
				return err
			}
			counter++
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}
	// An authenticated terminal frame makes truncation distinguishable from EOF.
	finalTag := aead.Seal(nil, backupNonce(prefix, counter), nil, backupAAD(header, counter, 0, true))
	var end [4]byte
	if _, err = out.Write(end[:]); err != nil {
		return err
	}
	if _, err = out.Write(finalTag); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

// decryptFullBackup reads the authenticated stream. Callers must write to a
// private temporary file and publish it only after this function returns nil,
// because a later chunk can fail authentication after earlier chunks were read.
func decryptFullBackup(r io.Reader, w io.Writer, passphrase string) error {
	header := make([]byte, fullBackupHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return fmt.Errorf("invalid backup header: %w", err)
	}
	if string(header[:8]) != string(fullBackupMagic) {
		return errors.New("unsupported encrypted backup format")
	}
	chunkSize := binary.BigEndian.Uint32(header[len(header)-4:])
	if chunkSize != fullBackupChunkSize {
		return errors.New("invalid encrypted backup chunk size")
	}
	salt := header[8 : 8+fullBackupSaltSize]
	prefix := header[8+fullBackupSaltSize : 8+fullBackupSaltSize+fullBackupNoncePrefixLen]
	key := pbkdf2.Key([]byte(passphrase), salt, fullBackupPBKDF2Rounds, 32, sha256.New)
	defer func() { for i := range key { key[i] = 0 } }()
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	var counter uint32
	for {
		var frame [4]byte
		if _, err := io.ReadFull(r, frame[:]); err != nil {
			return fmt.Errorf("truncated encrypted backup frame: %w", err)
		}
		size := binary.BigEndian.Uint32(frame[:])
		if size == 0 {
			tag := make([]byte, aead.Overhead())
			if _, err := io.ReadFull(r, tag); err != nil {
				return fmt.Errorf("truncated encrypted backup terminator: %w", err)
			}
			if _, err := aead.Open(nil, backupNonce(prefix, counter), tag, backupAAD(header, counter, 0, true)); err != nil {
				return errors.New("encrypted backup authentication failed")
			}
			var trailing [1]byte
			n, trailingErr := io.ReadFull(r, trailing[:])
			if n != 0 || trailingErr != io.EOF {
				return errors.New("unexpected data after encrypted backup terminator")
			}
			return nil
		}
		if size > fullBackupChunkSize || counter == ^uint32(0) {
			return errors.New("invalid encrypted backup chunk")
		}
		sealed := make([]byte, int(size)+aead.Overhead())
		if _, err := io.ReadFull(r, sealed); err != nil {
			return fmt.Errorf("truncated encrypted backup chunk: %w", err)
		}
		plain, err := aead.Open(nil, backupNonce(prefix, counter), sealed, backupAAD(header, counter, size, false))
		if err != nil {
			return errors.New("encrypted backup authentication failed")
		}
		if len(plain) != int(size) {
			return errors.New("invalid decrypted backup chunk size")
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
		counter++
	}
}

// DecryptFullBackup exposes the authenticated backup reader to the standalone
// recovery utility. The caller must write to a private temporary file and publish
// it only after this function returns nil.
func DecryptFullBackup(r io.Reader, w io.Writer, passphrase string) error {
	return decryptFullBackup(r, w, passphrase)
}
