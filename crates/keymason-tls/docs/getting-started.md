# Connect to a TLS server

The Tokio client uses Keymason's [approved-only policy](../../keymason/docs/providers.md#keymason-policies).
You can [require hybrid key exchange](#key-exchange) or allow connections
to servers that support only classical key exchange.

## Usage

Build a `TlsClient` with `keymason::Library::approved_only()`. The client
rejects an [unrestricted library](../../keymason/docs/providers.md#keymason-policies)
and any extra algorithm or key-size restrictions the TLS stack cannot
enforce.

### Server identity

`TlsClient::connect` opens a TCP connection. `TlsClient::handshake` uses
an open stream. In both calls, `host` is the identity you expect the
server certificate to prove. The address you connect to can differ.

Pass a DNS name or an unbracketed IP address without a port. Use the
ASCII form of internationalized names such as `xn--bcher-kva.example`.
The host must match one of the certificate's [subject alternative names][names].
A match in the common name alone fails.

`Roots::Mozilla` uses Mozilla's list of certificate authorities.
`Roots::Pem` uses only the certificates you supply. For [mutual TLS][mutual],
pass a `ClientIdentity` with the client certificate and private key.

[names]: https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.6
[mutual]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.2

## Key exchange

The final argument to `TlsClient::new` controls which [key exchange groups][hybrid]
the server can choose. The handshake fails if the two sides have no group
in common.

| `require_post_quantum_key_exchange` | Allowed groups | TLS versions |
| --- | --- | --- |
| `true` | Hybrid only | 1.3 |
| `false` | Hybrid or classical | 1.3 or 1.2 |

Keymason sets the [preference order][groups]. The server can choose
any mutually supported group on the list. The hybrid groups use the
Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).

| Client preference | Group | Key exchange |
| --- | --- | --- |
| 1 | `SecP384r1MLKEM1024` | P-384 with ML-KEM-1024 |
| 2 | `SecP256r1MLKEM768` | P-256 with ML-KEM-768 |
| 3 | `X25519MLKEM768` | X25519 with ML-KEM-768 |
| 4 | `P-384` | Classical only |
| 5 | `P-256` | Classical only |

A server that supports only `P-384` can connect with `false`.
With `true`, the client omits both classical groups and the handshake
fails. Read `stream.session().group` to see which group the server selected.

[groups]: ../../../docs/GLOSSARY.md#tls-preferences
[hybrid]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.7

## Limits

The client sets no timeouts and no message length limits. Set them in your
application. A server signals a clean shutdown with the `close_notify`
alert. If it disconnects without that alert, a read can return
`UnexpectedEof` after delivering the available data. Check for a truncated
message before using the data.
