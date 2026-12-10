# ML-DSA Certificate Chain with OpenSSL

A minimal lab setup for a three-tier post-quantum PKI using ML-DSA (FIPS 204) with OpenSSL. No configuration file: each certificate is created with a single `openssl` command.

```
Root CA     ML-DSA-87   6 years   self-signed
Issuing CA  ML-DSA-65   3 years   pathlen:0, signed by Root CA
Leaf        ML-DSA-44   1 year    TLS server certificate, signed by Issuing CA
```

> [!WARNING]
> **Lab and testing use only. Do not use this setup in a real environment.**
>
> - All private keys are created and stored as files on disk. In Option A they are not even encrypted.
> - In a real PKI, CA keys must be generated and kept in an HSM (FIPS 140-3 or Common Criteria validated, with ML-DSA support). The Root CA must be offline.
> - A real PKI also needs things this lab skips: a key ceremony, a CP/CPS, revocation (CRL and OCSP), key backup and recovery, access control and audit logging.
> - Do not reuse these keys or certificates outside the lab.

## Requirements

- OpenSSL 3.5 or later (ML-DSA is built in, no oqs-provider needed)

```bash
openssl version
openssl list -signature-algorithms | grep -i ml-dsa
```

## Option A: keys without a password

```bash
# Root CA: ML-DSA-87 key + self-signed certificate (6 years)
openssl req -x509 -newkey ML-DSA-87 -noenc -keyout root.key -out root.crt \
  -subj "/CN=Lab PQC Root CA ML-DSA-87" -days 2190 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Issuing CA: ML-DSA-65 key + certificate signed by Root CA (3 years)
openssl req -x509 -newkey ML-DSA-65 -noenc -keyout issuing.key -out issuing.crt \
  -subj "/CN=Lab PQC Issuing CA ML-DSA-65" -days 1095 \
  -CA root.crt -CAkey root.key \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Leaf: ML-DSA-44 key + TLS server certificate signed by Issuing CA (1 year)
openssl req -x509 -newkey ML-DSA-44 -noenc -keyout leaf.key -out leaf.crt \
  -subj "/CN=pqc.lab.local" -days 365 \
  -CA issuing.crt -CAkey issuing.key \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:pqc.lab.local,DNS:localhost"
```

## Option B: password-protected keys (AES-256-CBC, interactive)

Passwords are entered at the prompt, so they do not end up in shell history. Keys are generated separately with `genpkey` because `req -newkey` has no option to choose the encryption cipher.

```bash
# Root CA: encrypted ML-DSA-87 key (asks for a new password twice)
openssl genpkey -algorithm ML-DSA-87 -aes-256-cbc -out root.key

# Root CA: self-signed certificate, 6 years (asks for the root.key password)
openssl req -x509 -key root.key -out root.crt \
  -subj "/CN=Lab PQC Root CA ML-DSA-87" -days 2190 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Issuing CA: encrypted ML-DSA-65 key
openssl genpkey -algorithm ML-DSA-65 -aes-256-cbc -out issuing.key

# Issuing CA: certificate signed by Root CA, 3 years
# (asks for the issuing.key password, then the root.key password)
openssl req -x509 -key issuing.key -out issuing.crt \
  -subj "/CN=Lab PQC Issuing CA ML-DSA-65" -days 1095 \
  -CA root.crt -CAkey root.key \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# Leaf: encrypted ML-DSA-44 key
openssl genpkey -algorithm ML-DSA-44 -aes-256-cbc -out leaf.key

# Leaf: TLS server certificate signed by Issuing CA, 1 year
# (asks for the leaf.key password, then the issuing.key password)
openssl req -x509 -key leaf.key -out leaf.crt \
  -subj "/CN=pqc.lab.local" -days 365 \
  -CA issuing.crt -CAkey issuing.key \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:pqc.lab.local,DNS:localhost"

# Optional: confirm the key is encrypted
head -1 leaf.key
openssl asn1parse -in leaf.key | grep OBJECT
```

> **Automation note:** `req` has a single `-passin`, and it applies to both `-key` and `-CAkey`. If the two keys have different passwords, non-interactive signing this way fails. Use the CSR flow instead (`req -new` + `x509 -req`).

## Verify

```bash
# Chain validation
openssl verify -CAfile root.crt -untrusted issuing.crt leaf.crt

# Validate as a TLS server certificate (checks serverAuth EKU and hostname)
openssl verify -CAfile root.crt -untrusted issuing.crt \
  -purpose sslserver -verify_hostname pqc.lab.local leaf.crt

# Algorithms
openssl x509 -in leaf.crt -noout -text | grep -E "Signature Algorithm|Public Key Algorithm"

# Validity periods
for c in root issuing leaf; do echo "== $c"; openssl x509 -in $c.crt -noout -startdate -enddate; done

# Extensions
openssl x509 -in leaf.crt -noout \
  -ext basicConstraints,keyUsage,extendedKeyUsage,subjectAltName,subjectKeyIdentifier,authorityKeyIdentifier

# Certificate sizes in bytes (DER)
for c in root issuing leaf; do echo -n "$c: "; openssl x509 -in $c.crt -outform DER | wc -c; done
```

## TLS 1.3 test

```bash
# Terminal 1: server presents leaf + Issuing CA
# (Option B asks for the leaf.key password)
openssl s_server -accept 4433 -cert leaf.crt -key leaf.key -cert_chain issuing.crt -www

# Terminal 2: client with hybrid ML-KEM key exchange
openssl s_client -connect localhost:4433 -CAfile root.crt \
  -groups X25519MLKEM768 -verify_return_error -verify_hostname localhost -brief
```

The result is a fully post-quantum handshake: ML-DSA for authentication and hybrid ML-KEM (X25519MLKEM768) for key exchange.

To test in a browser, import `root.crt` into the OS or browser trust store and open `https://localhost:4433/`.

> [!CAUTION]
> Import `root.crt` only on a lab machine or a disposable VM, never on a workstation you use every day. A trusted root makes that machine trust every certificate signed with `root.key`, and in this lab that key is a file on disk. **Remove `root.crt` from the trust store when you finish testing.**

## Notes

- **Validity:** 2190 days (Root CA), 1095 days (Issuing CA), 365 days (leaf). Leap days are not counted.
- **Leaf profile:** `extendedKeyUsage` is `serverAuth` only. `keyUsage` is `digitalSignature` only, because ML-DSA is a signature-only algorithm (`keyEncipherment` does not apply). Host names are in `subjectAltName`.
- **`CA:FALSE` on the leaf is required:** `req -x509` applies the defaults from `openssl.cnf` (`v3_ca`), which set `CA:TRUE`. `-addext` overrides that value.
- **Subject Key Identifier and Authority Key Identifier** are added automatically. The Authority Key Identifier points to the issuer's Subject Key Identifier.
- **No `-sha256`:** pure ML-DSA takes no separate digest.
- **No CSR step:** `req -x509` with `-CA`/`-CAkey` generates and signs in one command. This is fine for a lab, but it skips the CSR and proof-of-possession step of a real enrollment.
- **No revocation:** no CRL Distribution Point or AIA extensions, so CRL and OCSP are not tested.

## ML-DSA sizes (FIPS 204)

| Parameter set | Public key | Signature |
|---|---|---|
| ML-DSA-44 | 1312 bytes | 2420 bytes |
| ML-DSA-65 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | 2592 bytes | 4627 bytes |

In this chain the server sends the leaf (ML-DSA-44 key, ML-DSA-65 signature), the Issuing CA certificate (ML-DSA-65 key, ML-DSA-87 signature) and an ML-DSA-44 CertificateVerify signature.

## Client and server support (as of December 2026)

| Software | ML-DSA certificates in TLS |
|---|---|
| OpenSSL | 3.5 and later |
| nginx | When built with OpenSSL 3.5 or later |
| Chrome | 150 and later, private PKI only ([CQRP FAQ](https://googlechrome.github.io/chromerootprogram/cqrp/testing/)) |
| Firefox | Added in November 2026, private PKI ([Mozilla blog](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)) |
| Windows 11 (Schannel client) | With the July 28, 2026 updates (KB5101684 for 24H2/25H2, KB5101681 for 26H1) |
| Windows Server 2025 (Schannel, IIS) | Unclear: Microsoft sources conflict, test before relying on it ([summary](https://postquantum.com/security-pqc/windows-post-quantum-tls/)) |

Clients without ML-DSA support fail the handshake with no fallback. In production, serve an ML-DSA certificate alongside a classical one.

## References

- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://doi.org/10.6028/NIST.FIPS.204)
- [RFC 9881: ML-DSA in X.509](https://datatracker.ietf.org/doc/rfc9881/)
- [draft-ietf-tls-mldsa: Use of ML-DSA in TLS 1.3](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
- [OpenSSL: EVP_PKEY-ML-DSA](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/)
- [Cloudflare: PQC support in software](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/)
