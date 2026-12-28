# Keystore files and recovery

The keystore file alone cannot restore your keys. Back it up together
with its `.secondary` copy and the [token directory](#the-token-directory)
in one snapshot.

## The token directory

A [token][tokens] stores keys and performs operations with them. Keymason
uses SoftHSM2 to do this in software. For a keystore named `keys.kks`,
SoftHSM2 stores the keys in files under `keys.kks.token/`.

SoftHSM2 can overwrite an unrelated file if a link redirects a write.
Keymason creates a private directory and rejects the store if any of
these conditions apply.

- The directory contains a symbolic link, a hard-linked file or a special file.
- It contains a file larger than 1 MiB or a second SoftHSM2 token.
- Another account can modify existing or future entries in the directory.
- Another account can rename entries in the directory that holds the
  store. A root-owned directory such as `/tmp` can qualify when its sticky
  bit prevents other users from replacing your entries.

Hard-link snapshots can prevent the store from opening because the backup
and the original share the same files. Configure your backup tool to copy
the files instead.

`Keystore::salvage` skips the token directory. `Salvaged::write_new`
applies the checks above before copying it.

One process opens one token directory at a time. Close all handles before
you switch stores.

## Windows paths

[Windows junctions][paths] and other reparse points can redirect file access.
Use a local drive letter path without those entries in any parent
directory. The FIPS provider bundled with SoftHSM2 requires an ASCII path.

Windows can leave a program with permission to change file attributes
after the owner tightens permissions. The patched SoftHSM2 module checks
paths each time it opens them. If you supply your own module, rebuild it
with this version of `keymason-sys`. Keymason rejects older modules.

## Recovery

If creation fails, inspect the reported paths and retry at a fresh path.
Keymason keeps the `.lock` file and `.token` directory because their names
alone cannot establish who created their current contents.

If Keymason crashes after recording a pending write but before replacing
the keystore file, the next open may report a [rollback][rollback].
If you have confirmed which copy to keep, open it with `restore` and
call `accept_restore`. For a damaged store, pass the same options to
`Keystore::salvage` and `Salvaged::write_new`.

## Revoking access

Changing a password or removing a slot leaves old copies usable with the
old credentials. To protect future writes, `reencrypt` replaces the
master key, token key and token credentials. If someone may have copied
a key, [rotate that key][rotate] too.

[rotate]: ../../../docs/GLOSSARY.md#wrapping-and-rotation
[rollback]: ../../../docs/GLOSSARY.md#detecting-a-rollback
[tokens]: ../../../docs/GLOSSARY.md#tokens
[paths]: https://learn.microsoft.com/en-us/windows/win32/fileio/hard-links-and-junctions
