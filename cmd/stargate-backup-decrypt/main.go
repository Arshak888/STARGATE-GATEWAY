// stargate-backup-decrypt restores an authenticated Stargate full-backup archive.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"golang.org/x/term"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run() error {
	input := flag.String("in", "", "encrypted .tar.gz.enc input file")
	output := flag.String("out", "", "restored .tar.gz output path (default: input without .enc)")
	force := flag.Bool("force", false, "replace an existing output file")
	flag.Parse()
	if *input == "" || flag.NArg() != 0 {
		return fmt.Errorf("usage: stargate-backup-decrypt -in backup.tar.gz.enc [-out backup.tar.gz] [-force]")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("run this command in an interactive terminal so the passphrase is not exposed")
	}
	dest := *output
	if dest == "" {
		dest = strings.TrimSuffix(*input, ".enc")
		if dest == *input {
			dest = *input + ".restored.tar.gz"
		}
	}
	inPath, err := filepath.Abs(*input)
	if err != nil { return err }
	dest, err = filepath.Abs(dest)
	if err != nil { return err }
	if inPath == dest { return fmt.Errorf("input and output paths must differ") }
	if !*force {
		if _, err := os.Lstat(dest); err == nil {
			return fmt.Errorf("output already exists (use -force to replace it)")
		} else if !os.IsNotExist(err) { return err }
	}

	in, err := os.Open(inPath)
	if err != nil { return err }
	defer in.Close()

	fmt.Fprint(os.Stderr, "Backup passphrase: ")
	passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil { return fmt.Errorf("could not read passphrase: %w", err) }
	defer func() { for i := range passphrase { passphrase[i] = 0 } }()

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".stargate-restore-*.tmp")
	if err != nil { return err }
	tmpName := tmp.Name()
	published := false
	defer func() {
		_ = tmp.Close()
		if !published { _ = os.Remove(tmpName) }
	}()
	if err := tmp.Chmod(0600); err != nil { return err }
	if err := controller.DecryptFullBackup(in, tmp, string(passphrase)); err != nil {
		return fmt.Errorf("restore verification failed; output was not published: %w", err)
	}
	if err := tmp.Sync(); err != nil { return err }
	if err := tmp.Close(); err != nil { return err }

	if *force {
		if err := os.Rename(tmpName, dest); err != nil { return err }
	} else {
		// Hard-link publication is atomic and refuses to overwrite an existing path.
		if err := os.Link(tmpName, dest); err != nil { return err }
		if err := os.Remove(tmpName); err != nil {
			_ = os.Remove(dest)
			return err
		}
	}
	published = true
	if d, err := os.Open(dir); err == nil { _ = d.Sync(); _ = d.Close() }
	fmt.Printf("RESTORE_OK=%s\n", dest)
	return nil
}
