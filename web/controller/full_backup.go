package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const fullBackupDownloadDir = "/var/backups/stargate-ui/downloads"

var (
	fullBackupTokenPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	fullBackupExportMu     sync.Mutex
)

type fullBackupExportRequest struct {
	Passphrase string `json:"passphrase"`
}

// createFullBackup creates a fresh panel backup using the installed, integrity-
// checking backup script, then encrypts the archive before making it downloadable.
// The passphrase is accepted only in the request body and is never persisted.
func (a *ServerController) createFullBackup(c *gin.Context) {
	fullBackupExportMu.Lock()
	defer fullBackupExportMu.Unlock()

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var req fullBackupExportRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "msg": "Invalid backup request"})
		return
	}
	passphraseBytes := []byte(req.Passphrase)
	if len(passphraseBytes) < 16 || len(passphraseBytes) > 1024 ||
		strings.ContainsAny(req.Passphrase, "\r\n\x00") {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "msg": "Use a passphrase between 16 and 1024 bytes without line breaks"})
		return
	}
	defer func() { req.Passphrase = "" }()

	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Minute)
	defer cancel()

	backupCmd := exec.CommandContext(ctx, "/usr/local/sbin/stargate-ui-backup")
	backupOutput, err := backupCmd.CombinedOutput()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not create a fresh backup"})
		return
	}

	backupDir := ""
	for _, line := range strings.Split(string(backupOutput), "\n") {
		if strings.HasPrefix(line, "BACKUP_OK=") {
			backupDir = strings.TrimSpace(strings.TrimPrefix(line, "BACKUP_OK="))
			break
		}
	}
	if backupDir == "" || filepath.Clean(backupDir) == "." ||
		!strings.HasPrefix(filepath.Clean(backupDir)+string(os.PathSeparator), "/var/backups/stargate-ui/") {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Backup completed but its output could not be verified"})
		return
	}

	archives, err := filepath.Glob(filepath.Join(backupDir, "stargate-ui-*.tar.gz"))
	if err != nil || len(archives) != 1 {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "The generated backup archive could not be found"})
		return
	}

	if err := os.MkdirAll(fullBackupDownloadDir, 0700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not prepare secure download storage"})
		return
	}
	if err := os.Chmod(fullBackupDownloadDir, 0700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not secure download storage"})
		return
	}
	pruneFullBackupDownloads()

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not create a download token"})
		return
	}
	token := hex.EncodeToString(tokenBytes)
	encryptedPath := filepath.Join(fullBackupDownloadDir, token+".enc")
	outFile, err := os.OpenFile(encryptedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not create the encrypted backup"})
		return
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not prepare the encrypted backup"})
		return
	}

	// OpenSSL's PBKDF2-based AES-256-CBC format is interoperable with OpenSSL
	// on Windows, macOS, and Linux. The passphrase is supplied over stdin, never
	// as a process argument or in a URL.
	encryptCmd := exec.CommandContext(ctx, "openssl", "enc", "-aes-256-cbc", "-salt",
		"-pbkdf2", "-iter", "600000", "-md", "sha256", "-pass", "stdin",
		"-in", archives[0], "-out", encryptedPath)
	encryptCmd.Stdin = strings.NewReader(req.Passphrase + "\n")
	if output, err := encryptCmd.CombinedOutput(); err != nil {
		_ = os.Remove(encryptedPath)
		_ = output
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not encrypt the backup"})
		return
	}
	if err := os.Chmod(encryptedPath, 0600); err != nil {
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not secure the encrypted backup"})
		return
	}

	// Keep the full-backup retention copy encrypted at rest as well. Only remove
	// the plaintext archive after its encrypted replacement and checksum exist.
	localEncryptedPath := filepath.Join(backupDir, strings.TrimSuffix(filepath.Base(archives[0]), ".tar.gz")+".tar.gz.enc")
	if err := copyBackupFile(encryptedPath, localEncryptedPath); err != nil {
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not store the encrypted backup locally"})
		return
	}
	localChecksum, err := fileSHA256(localEncryptedPath)
	if err != nil {
		_ = os.Remove(localEncryptedPath)
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not verify the local encrypted backup"})
		return
	}
	sumLine := localChecksum + "  " + filepath.Base(localEncryptedPath) + "\\n"
	if err := os.WriteFile(filepath.Join(backupDir, "SHA256SUMS"), []byte(sumLine), 0600); err != nil {
		_ = os.Remove(localEncryptedPath)
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not write the local backup checksum"})
		return
	}
	if err := os.Remove(archives[0]); err != nil {
		_ = os.Remove(localEncryptedPath)
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not remove the plaintext backup archive"})
		return
	}

	checksum, err := fileSHA256(encryptedPath)
	if err != nil {
		_ = os.Remove(encryptedPath)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "msg": "Could not verify the encrypted backup"})
		return
	}

	filename := "stargate-full-backup-" + time.Now().UTC().Format("20060102T150405Z") + ".tar.gz.enc"
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"obj": gin.H{
			"token":    token,
			"filename": filename,
			"sha256":   checksum,
		},
	})
}

// downloadFullBackup serves an encrypted backup to an authenticated super admin.
// Download tokens are random, time-limited, and do not replace session auth.
func (a *ServerController) downloadFullBackup(c *gin.Context) {
	token := c.Param("token")
	if !fullBackupTokenPattern.MatchString(token) {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	path := filepath.Join(fullBackupDownloadDir, token+".enc")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if time.Since(info.ModTime()) > 7*24*time.Hour {
		_ = os.Remove(path)
		c.AbortWithStatus(http.StatusGone)
		return
	}
	filename := "stargate-full-backup-" + info.ModTime().UTC().Format("20060102T150405Z") + ".tar.gz.enc"
	c.Header("Cache-Control", "no-store, private")
	c.Header("X-Content-Type-Options", "nosniff")
	c.FileAttachment(path, filename)
}

func pruneFullBackupDownloads() {
	entries, err := os.ReadDir(fullBackupDownloadDir)
	if err != nil {
		return
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	var files []candidate
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".enc") ||
			!fullBackupTokenPattern.MatchString(strings.TrimSuffix(entry.Name(), ".enc")) {
			continue
		}
		path := filepath.Join(fullBackupDownloadDir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) > 7*24*time.Hour {
			_ = os.Remove(path)
			continue
		}
		files = append(files, candidate{path: path, mod: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	if len(files) > 5 {
		for _, file := range files[5:] {
			_ = os.Remove(file.path)
		}
	}
}

func copyBackupFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destination)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destination)
		return closeErr
	}
	return os.Chmod(destination, 0600)
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
