# ARRL CA certificates

Four public CA certificates from ARRL's certificate hierarchy, in DER. They are
CA certificates only. No callsign certificate and no private key is here.
`TestVerifyChainARRL` and `TestVerifyChainMatchesTrustedQSL` (`chain_test.go`)
verify chains built from them, and `../pem/` builds PEM texts from `0a.der`.

| File | Subject CN | Serial | Not before (GMT) | Not after (GMT) | SHA-256 of the DER |
|---|---|---|---|---|---|
| `b6dc0911164d9c51.der` | Logbook of the World Root CA | B6DC0911164D9C51 | 2023-06-28 12:28:35 | 2033-06-25 12:28:35 | `0fb96275eaca03ef29ff509d9e545b1f3861f4468f0687becc593ed00604b2e6` |
| `0a.der` | Logbook of the World Production CA | 0A | 2023-06-29 15:00:19 | 2027-06-29 15:00:19 | `98ea7dc6b14d8ea6a5b726830d45e2b5a5e0ed5b5db9b126e8ad132d335d9a8c` |
| `83ff0d4bede0cb43.der` | Logbook of the World Root CA | 83FF0D4BEDE0CB43 | 2015-06-09 15:34:28 | 2025-06-06 15:34:28 | `2e35f96ef18626dc901a2cf31bfb56dafadc7030d733d9b307d0db8e87c79a0f` |
| `577d40a73374699002690b7b146076e8cbb9b789.der` | Logbook of the World Production CA | 577D40A73374699002690B7B146076E8CBB9B789 | 2019-06-19 14:17:58 | 2023-06-19 14:17:58 | `a689d0b4edc4f1afdd2c62c501c8136e1f354c9d7ded064d91c9d62af8bdec93` |

The rest of each subject is the same: `C=US, ST=CT, L=Newington,
O=American Radio Relay League, OU=Logbook of the World, DC=arrl.org,
emailAddress=lotw@arrl.org`. The roots are self-signed RSA-4096 keys with
SHA-512 signatures. The Production CAs are RSA-2048 keys, signed by their root
with SHA-256.

## Source

The files come from <https://github.com/Mihara/lotw-trust> (MIT, Copyright (c)
2023 by Eugene Medvedev (R2AZE)), directory `roots/`, at commit
`546ab9c38ac2260355735eed206e42ab5067ec78`. `NOTICE` carries its license.

## What confirms them

- `83ff0d4bede0cb43.der` and `577d40a73374699002690b7b146076e8cbb9b789.der`
  are byte for byte the DER of the two certificates TrustedQSL 2.8.8 embeds
  as PEM in `src/location.cpp`: `rootcertpem` (lines 354-395) and
  `cacertpem` (lines 316-352).
- `b6dc0911164d9c51.der` and `0a.der` cannot be checked that way, because
  TrustedQSL does not embed them. The root is self-signed: it verifies under
  itself, and `openssl verify -no_check_time` accepts `0a.der` under it.
  `0a.der` does not verify under `83ff0d4bede0cb43.der`, and
  `577d40a73374699002690b7b146076e8cbb9b789.der` verifies under
  `83ff0d4bede0cb43.der` but not under `b6dc0911164d9c51.der`.
