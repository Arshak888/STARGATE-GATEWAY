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
	input := flag.String("in", "", "encrypted .tar.gz.enc input file")
	output := flag.String("out", "", "restored .tar.gz output path (default: input without .enc)")
	force := flag.Bool("force", false, "replace an existing output file")
	flag.Parse()
	if *input == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Usage: stargate-backup-decrypt -in backup.tar.gz.enc [-out backup.tar.gz] [-force]")
		os.Exit(2)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "Error: run this command in an interactive terminal so the passphrase is not exposed.")
		os.Exit(2)
	}
	dest := *output
	if dest == "" {
		dest = strings.TrimSuffix(*input, ".enc")
		if dest == *input {
			dest = *input + ".restored.tar.gz"
		}
	}
	inPath, err := filepath.Abs(*input)
	if err != nil { fail(err) }
	dest, err = filepath.Abs(dest)
	if err != nil { fail(err) }
	if inPath == dest { fail(fmt.Errorf("input and output paths must differ")) }
	if !*force {
		if _, err := os.Lstat(dest); err == nil {
			fail(fmt.Errorf("output already exists (use -force to replace it)"))
		} else if !os.IsNotExist(err) { fail(err) }
	}

	in, err := os.Open(inPath)
	if err != nil { fail(err) }
	defer in.Close()

	fmt.Fprint(os.Stderr, "Backup passphrase: ")
	passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil { fail(fmt.Errorf("could not read passphrase: %w", err)) }
	defer func() { for i := range passphrase { passphrase[i] = 0 } }()

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".stargate-restore-*.tmp")
	if err != nil { fail(err) }
	tmpName := tmp.Name()
	published := false
	defer func() {
		_ = tmp.Close()
		if !published { _ = os.Remove(tmpName) }
	}()
	if err := tmp.Chmod(0600); err != nil { fail(err) }
	if err := controller.DecryptFullBackup(in, tmp, string(passphrase)); err != nil {
		fail(fmt.Errorf("restore verification failed; output was not published: %w", err))
	}
	if err := tmp.Sync(); err != nil { fail(err) }
	if err := tmp.Close(); err != nil { fail(err) }

	if *force {
		if err := os.Rename(tmpName, dest); err != nil { fail(err) }
	} else {
		// Hard-link publication is atomic and refuses to overwrite an existing path.
		if err := os.Link(tmpName, dest); err != nil { fail(err) }
		if err := os.Remove(tmpName); err != nil { _ = os.Remove(dest); fail(err) }
	}
	published = true
	if d, err := os.Open(dir); err == nil { _ = d.Sync(); _ = d.Close() }
	fmt.Printf("RESTORE_OK=%s\n", dest)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}
