# Restoring an encrypted Stargate full backup

The panel's **Encrypted Full Backup** download is an authenticated AES-256-GCM
stream. Keep the passphrase separately from the backup file. If the passphrase is
lost, the backup cannot be decrypted.

## 1. Verify the downloaded file

On Linux:

```sh
sha256sum -c backup.tar.gz.enc.sha256
```

If the panel displays the SHA-256 value, compare it with:

```sh
sha256sum backup.tar.gz.enc
```

## 2. Decrypt it

Download the matching `stargate-backup-decrypt` executable from the same
pre-release artifact as the panel binary. Run it from a terminal:

```sh
chmod 0755 ./stargate-backup-decrypt
./stargate-backup-decrypt -in backup.tar.gz.enc -out backup.tar.gz
```

The utility prompts for the passphrase without echoing it. It writes to a
mode-0600 temporary file and publishes the output only after every chunk and the
authenticated end marker have been verified. Existing output files are not
overwritten unless `-force` is explicitly supplied.

## 3. Inspect and extract

Before restoring over a live installation, inspect the archive and confirm that
the destination paths and backup timestamp are expected:

```sh
tar -tzf backup.tar.gz | less
mkdir -m 0700 restore-staging
tar -xzf backup.tar.gz -C restore-staging
```

The archive contains sensitive configuration, database and TLS private-key
material. Keep the decrypted archive and extracted directory private (root-only
on a server), and do not upload them to public storage.

The utility only decrypts and authenticates the archive; it does not overwrite
system files or restart services. Perform an application/database restore only
after taking a separate current backup and following the deployment-specific
restore procedure.
