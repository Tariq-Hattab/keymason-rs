# Create a keystore

1. [Build OpenSSL and SoftHSM2][build] before compiling the crate.
   Keymason embeds the patched SoftHSM2 module from that installation.
2. To prevent another user from substituting a different keystore, choose
   a local directory where other users cannot replace your files or any
   parent directory. See [token directory checks](storage.md#the-token-directory).
3. Create a store with `Keystore::create`. Each slot can unlock the entire
   store. If you create a recovery slot, save the returned recovery key
   separately. You cannot retrieve it later.
4. Create a named key with `NewMaterial::Generate`. Use `encrypt`, `mac`
   or `sign` through the open handle. If you encrypted with
   [associated data][messages], supply the same bytes when decrypting.
5. To detect a different keystore at the same path, save its identity
   separately at creation and pass it as `OpenOptions::expected`. To
   detect an older copy of the same store, keep a [record of writes][rollback]
   outside the backup. Restoring both together hides the rollback.

If several hardware tokens are present, set `OpenOptions::token_serial`
so the PIN reaches the intended device. The slot index alone cannot
identify it. Keymason checks the public key before sending the PIN.

[build]: ../../../docs/building.md
[messages]: https://datatracker.ietf.org/doc/html/rfc5116#section-2.1
[rollback]: ../../../docs/GLOSSARY.md#detecting-a-rollback
