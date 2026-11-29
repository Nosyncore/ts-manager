"""Arquivo de CA: um único certificado PEM, sem chave privada; fingerprint igual ao do openssl."""

from __future__ import annotations

import pytest

from tsm_common.x509 import MAX_CA_BYTES, CertificateFileError, fingerprint, single_certificate


def test_single_certificate_and_fingerprint(test_certs):
    data = test_certs.ca_cert.read_bytes().replace(b"\r\n", b"\n")
    pem = single_certificate(data)
    assert pem.startswith("-----BEGIN CERTIFICATE-----\n") and pem.endswith("-----\n")
    assert fingerprint(pem) == test_certs.ca_fingerprint
    crlf = single_certificate(data.replace(b"\n", b"\r\n"))
    assert crlf == pem


@pytest.mark.parametrize("name", ["vazio", "texto", "dois", "chave junto", "só chave",
                                  "outro bloco", "base64 inválido", "não ascii", "grande",
                                  "der inválido"])
def test_invalid_files_are_refused(test_certs, name):
    ca = test_certs.ca_cert.read_bytes()
    key = test_certs.key.read_bytes()
    data = {
        "vazio": b"",
        "texto": b"nada aqui\n",
        "dois": ca + test_certs.cert.read_bytes(),
        "chave junto": ca + key,
        "só chave": key,
        "outro bloco": ca + b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n",
        "base64 inválido": b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        "não ascii": ca + "é".encode(),
        "grande": b"A" * (MAX_CA_BYTES + 1),
        "der inválido": b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    }[name]
    with pytest.raises(CertificateFileError):
        single_certificate(data)


def test_private_key_message_names_the_right_file(test_certs):
    with pytest.raises(CertificateFileError, match="chave privada.*ca.crt"):
        single_certificate(test_certs.ca_cert.read_bytes() + test_certs.key.read_bytes())
