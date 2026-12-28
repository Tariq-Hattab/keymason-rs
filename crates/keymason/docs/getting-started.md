# Getting started with Keymason

## Build and runtime requirements

Run `keymason-sys` to build OpenSSL and SoftHSM2.
Set `OPENSSL_DIR`, `OPENSSL_STATIC` and `OPENSSL_LIBS` to the values it
prints before compiling this crate. A system OpenSSL installation alone
will fail verification.

Keymason extracts the provider and runs the embedded OpenSSL utility in
the provider cache. To prevent another account from replacing these files,
choose a private local directory with `set_provider_cache_directory`
before initialization. The cache rejects network, cloud-sync and unknown
storage. Initial setup verifies the provider and runs `fipsinstall`.

Keymason locks memory for secret keys and passwords by default to keep
those pages out of swap. Linux normally requires `memfd_secret` for
these private pages. On Windows, creating secrets fails if the system
reports a hibernation file. Check `Error::kind()` for environment requirements
and keep exposed views short. Copies made by your application have their own
lifetime and memory protections. On Linux a child process forked without
`exec` does not inherit the `memfd_secret` memory, so it must not use the
secrets of its parent.

## Authenticate a message

An HMAC over `paid` alone would also verify for a different invoice.
Include the invoice ID so changing it invalidates the tag.

```rust
use keymason::{DigestAlgorithm, Hmac, random_key};

let key = random_key(32)?;
let mut sender = Hmac::new(DigestAlgorithm::Sha256, &key.expose())?;
sender.update(b"invoice/42/paid")?;
let tag = sender.finish()?;

let verify = |message: &[u8]| -> Result<bool, keymason::Error> {
    let mut receiver = Hmac::new(DigestAlgorithm::Sha256, &key.expose())?;
    receiver.update(message)?;
    receiver.verify(&tag)
};
assert!(verify(b"invoice/42/paid")?);
assert!(!verify(b"invoice/43/paid")?);
# Ok::<(), keymason::Error>(())
```

## Wrap a data key

To prevent one account from using another's wrapped key, bind the key
to the account ID. Get that ID from trusted application data when
unwrapping. Store the wrapping key separately.

```rust
use keymason::{KEY_ENCRYPTION_KEY_BYTES, random_key, unwrap_key, wrap_key};

let wrapping_key = random_key(KEY_ENCRYPTION_KEY_BYTES)?;
let data_key = random_key(32)?;
let context = b"documents/v1/account-42";
let wrapped = wrap_key(&wrapping_key.expose(), context, &data_key.expose())?;
let recovered = unwrap_key(&wrapping_key.expose(), context, &wrapped)?;
assert_eq!(&*recovered.expose(), &*data_key.expose());
assert!(unwrap_key(&wrapping_key.expose(), b"documents/v1/account-43", &wrapped).is_err());
# Ok::<(), keymason::Error>(())
```

## Verify a signature

Supply the public key from a trusted source. Treat a mismatched signature
and a verification error as separate reasons to reject the message.

```rust
use keymason::VerifyingKey;

fn verify_release(public_key_pem: &[u8], manifest: &[u8], signature: &[u8])
    -> Result<bool, keymason::Error>
{
    VerifyingKey::load(public_key_pem)?.verify(manifest, signature)
}
```
