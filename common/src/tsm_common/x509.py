"""Arquivo de CA do Manager: um único certificado PEM e o fingerprint SHA-256.

O arquivo que o administrador entrega com o convite precisa ter exatamente um bloco
``CERTIFICATE`` e nenhum outro (uma chave privada mandada por engano é recusada antes de
ser copiada). O fingerprint é o SHA-256 do DER, no formato do
``openssl x509 -fingerprint -sha256`` com o prefixo ``SHA256:``; o Manager (``tls status``)
e o Client (``enroll``, ``doctor``) calculam com esta mesma função, para a conferência fora
de banda.
"""

from __future__ import annotations

import hashlib
import re
import ssl

MAX_CA_BYTES = 64 * 1024
_BLOCK_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)\r?\n-----END \1-----",
                       re.DOTALL)
_BEGIN = "-----BEGIN "


class CertificateFileError(ValueError):
    """Arquivo de CA inválido: vazio, com outro conteúdo ou com mais de um certificado."""


def single_certificate(data: bytes) -> str:
    """PEM normalizado (LF, quebra final) do único certificado de ``data``."""
    if len(data) > MAX_CA_BYTES:
        raise CertificateFileError(f"arquivo maior que {MAX_CA_BYTES // 1024} KiB")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CertificateFileError("arquivo com bytes fora do ASCII") from exc
    blocks = _BLOCK_RE.findall(text)
    if "PRIVATE KEY" in text:
        raise CertificateFileError("o arquivo contém uma chave privada; use só o certificado "
                                   "da CA (ca.crt)")
    if text.count(_BEGIN) != len(blocks) or any(kind != "CERTIFICATE" for kind, _ in blocks):
        raise CertificateFileError("esperado só um bloco PEM CERTIFICATE")
    if len(blocks) != 1:
        raise CertificateFileError(f"esperado exatamente um certificado, encontrado(s) "
                                   f"{len(blocks)}")
    body = "\n".join(line.strip() for line in blocks[0][1].splitlines() if line.strip())
    pem = f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
    try:
        ssl.PEM_cert_to_DER_cert(pem)
        ssl.create_default_context(cadata=pem)
    except (ValueError, ssl.SSLError) as exc:
        raise CertificateFileError("certificado PEM ilegível") from exc
    return pem


def fingerprint(pem: str) -> str:
    """``SHA256:AA:BB:…`` do certificado PEM (32 bytes em hex maiúsculo)."""
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()
    return "SHA256:" + ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
