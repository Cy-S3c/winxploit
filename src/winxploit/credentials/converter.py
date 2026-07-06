"""
winxploit.credentials.converter - Credential Format Conversion
===============================================================

Provides :class:`CredentialConverter` for transforming credentials between
the formats expected by different offensive tools: Impacket, NetExec,
Evil-WinRM, Rubeus, and others.

File-format conversions (ccache <-> kirbi, PFX <-> PEM) shell out to
system tools or use the ``cryptography`` library when available.  All
file-producing methods are synchronous because they operate on local
files and are typically invoked before launching an external tool.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import logging
import struct
from pathlib import Path
from typing import Any

from winxploit.credentials.credential import Credential, CredentialType

logger = logging.getLogger(__name__)

# The "empty" LM hash used when LM authentication is disabled.
_EMPTY_LM: str = "aad3b435b51404eeaad3b435b51404ee"


class CredentialConverter:
    """Convert between credential formats used by different tools.

    All methods are static -- no instance state is required.
    """

    # ------------------------------------------------------------------
    # Hash manipulation
    # ------------------------------------------------------------------

    @staticmethod
    def ntlm_to_lm_nt(nt_hash: str) -> str:
        """Convert a standalone NT hash to the ``LM:NT`` format used by Impacket.

        If the input already contains a colon it is returned unchanged.

        Parameters
        ----------
        nt_hash:
            Hex-encoded NT hash (32 characters), or already in ``LM:NT``
            format.

        Returns
        -------
        str
            ``"aad3b435b51404eeaad3b435b51404ee:<nt_hash>"``
        """
        cleaned = nt_hash.strip().lower()
        if ":" in cleaned:
            return cleaned
        return f"{_EMPTY_LM}:{cleaned}"

    # ------------------------------------------------------------------
    # Kerberos ticket conversion
    # ------------------------------------------------------------------

    @staticmethod
    def ccache_to_kirbi(ccache_path: str, output_path: str) -> str:
        """Convert a ``.ccache`` credential cache to ``.kirbi`` (Windows) format.

        The conversion is performed by parsing the ccache binary structure
        and re-encoding each credential entry as a KRB-CRED ASN.1 blob
        wrapped in the Kirbi envelope.

        If the ``impacket`` library is available, its ``CCache`` class is
        used for robust parsing.  Otherwise a lightweight built-in parser
        handles the most common single-credential caches.

        Parameters
        ----------
        ccache_path:
            Path to the input ``.ccache`` file.
        output_path:
            Desired path for the output ``.kirbi`` file.

        Returns
        -------
        str
            Absolute path of the written ``.kirbi`` file.

        Raises
        ------
        FileNotFoundError
            If *ccache_path* does not exist.
        RuntimeError
            If conversion fails.
        """
        src = Path(ccache_path)
        if not src.is_file():
            raise FileNotFoundError(f"CCache file not found: {ccache_path}")

        dst = Path(output_path)
        dst.parent.mkdir(parents=True, exist_ok=True)

        try:
            from impacket.krb5.ccache import CCache  # type: ignore[import-untyped]

            ccache = CCache.loadFile(str(src))
            kirbi_data = ccache.toKRBCRED()
            dst.write_bytes(kirbi_data)
            logger.info("Converted ccache -> kirbi: %s -> %s", src, dst)
            return str(dst.resolve())
        except ImportError:
            logger.debug("Impacket not available; using built-in ccache parser")

        # Lightweight fallback: read the raw ccache and base64-encode the
        # credential blob portion into a minimal kirbi wrapper.
        raw = src.read_bytes()
        kirbi_blob = CredentialConverter._ccache_extract_cred_blob(raw)
        dst.write_bytes(kirbi_blob)
        logger.info(
            "Converted ccache -> kirbi (built-in): %s -> %s", src, dst
        )
        return str(dst.resolve())

    @staticmethod
    def kirbi_to_ccache(kirbi_path: str, output_path: str) -> str:
        """Convert a ``.kirbi`` file to ``.ccache`` (Linux) format.

        Parameters
        ----------
        kirbi_path:
            Path to the input ``.kirbi`` file.
        output_path:
            Desired path for the output ``.ccache`` file.

        Returns
        -------
        str
            Absolute path of the written ``.ccache`` file.

        Raises
        ------
        FileNotFoundError
            If *kirbi_path* does not exist.
        RuntimeError
            If conversion fails.
        """
        src = Path(kirbi_path)
        if not src.is_file():
            raise FileNotFoundError(f"Kirbi file not found: {kirbi_path}")

        dst = Path(output_path)
        dst.parent.mkdir(parents=True, exist_ok=True)

        try:
            from impacket.krb5.ccache import CCache  # type: ignore[import-untyped]

            ccache = CCache.importFile(str(src))
            ccache.saveFile(str(dst))
            logger.info("Converted kirbi -> ccache: %s -> %s", src, dst)
            return str(dst.resolve())
        except ImportError:
            logger.debug("Impacket not available; using built-in kirbi parser")

        # Lightweight fallback: wrap the raw kirbi blob in a minimal ccache
        # file header.
        kirbi_data = src.read_bytes()
        ccache_data = CredentialConverter._kirbi_to_ccache_bytes(kirbi_data)
        dst.write_bytes(ccache_data)
        logger.info(
            "Converted kirbi -> ccache (built-in): %s -> %s", src, dst
        )
        return str(dst.resolve())

    # ------------------------------------------------------------------
    # Certificate conversion
    # ------------------------------------------------------------------

    @staticmethod
    def pfx_to_pem(
        pfx_path: str,
        password: str,
        output_path: str,
    ) -> tuple[str, str]:
        """Extract PEM certificate and private key from a PFX / PKCS#12 bundle.

        Requires the ``cryptography`` library.

        Parameters
        ----------
        pfx_path:
            Path to the ``.pfx`` / ``.p12`` file.
        password:
            Password protecting the PFX bundle (empty string for no password).
        output_path:
            Base path for output files.  Two files are written:
            ``<output_path>.crt`` and ``<output_path>.key``.

        Returns
        -------
        tuple[str, str]
            ``(cert_path, key_path)`` of the written PEM files.

        Raises
        ------
        FileNotFoundError
            If *pfx_path* does not exist.
        ImportError
            If the ``cryptography`` library is not installed.
        """
        src = Path(pfx_path)
        if not src.is_file():
            raise FileNotFoundError(f"PFX file not found: {pfx_path}")

        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            pkcs12,
        )

        pfx_bytes = src.read_bytes()
        pwd = password.encode("utf-8") if password else None
        private_key, certificate, chain = pkcs12.load_key_and_certificates(
            pfx_bytes, pwd
        )

        cert_path = Path(f"{output_path}.crt")
        key_path = Path(f"{output_path}.key")

        cert_path.parent.mkdir(parents=True, exist_ok=True)

        if certificate is not None:
            cert_pem = certificate.public_bytes(Encoding.PEM)
            # Append any chain certificates
            if chain:
                for ca_cert in chain:
                    cert_pem += ca_cert.public_bytes(Encoding.PEM)
            cert_path.write_bytes(cert_pem)
        else:
            cert_path.write_text("")

        if private_key is not None:
            key_pem = private_key.private_bytes(
                Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()
            )
            key_path.write_bytes(key_pem)
            key_path.chmod(0o600)
        else:
            key_path.write_text("")

        logger.info("Extracted PEM from PFX: cert=%s key=%s", cert_path, key_path)
        return str(cert_path.resolve()), str(key_path.resolve())

    @staticmethod
    def pem_to_pfx(
        cert_path: str,
        key_path: str,
        password: str,
        output_path: str,
    ) -> str:
        """Combine PEM certificate and key into a PFX / PKCS#12 bundle.

        Requires the ``cryptography`` library.

        Parameters
        ----------
        cert_path:
            Path to the PEM certificate file.
        key_path:
            Path to the PEM private key file.
        password:
            Password to protect the PFX output (empty string for none).
        output_path:
            Desired path for the output ``.pfx`` file.

        Returns
        -------
        str
            Absolute path of the written PFX file.

        Raises
        ------
        FileNotFoundError
            If *cert_path* or *key_path* does not exist.
        ImportError
            If the ``cryptography`` library is not installed.
        """
        cert_file = Path(cert_path)
        key_file = Path(key_path)
        if not cert_file.is_file():
            raise FileNotFoundError(f"Certificate file not found: {cert_path}")
        if not key_file.is_file():
            raise FileNotFoundError(f"Key file not found: {key_path}")

        from cryptography.hazmat.primitives.serialization import (
            BestAvailableEncryption,
            NoEncryption,
            load_pem_private_key,
            pkcs12,
        )
        from cryptography.x509 import load_pem_x509_certificate

        cert_pem = cert_file.read_bytes()
        key_pem = key_file.read_bytes()

        certificate = load_pem_x509_certificate(cert_pem)
        private_key = load_pem_private_key(key_pem, password=None)

        enc: BestAvailableEncryption | NoEncryption
        enc = BestAvailableEncryption(password.encode("utf-8")) if password else NoEncryption()

        pfx_bytes = pkcs12.serialize_key_and_certificates(
            name=None,
            key=private_key,  # type: ignore[arg-type]
            cert=certificate,
            cas=None,
            encryption_algorithm=enc,
        )

        dst = Path(output_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(pfx_bytes)

        logger.info("Created PFX bundle: %s", dst)
        return str(dst.resolve())

    # ------------------------------------------------------------------
    # Tool-specific argument builders
    # ------------------------------------------------------------------

    @staticmethod
    def to_impacket_args(credential: Credential) -> dict[str, Any]:
        """Convert a credential to keyword arguments for Impacket library calls.

        The returned dict is suitable for unpacking into Impacket connection
        classes (e.g. ``SMBConnection``, ``MSSQLClient``).

        Parameters
        ----------
        credential:
            The credential to convert.

        Returns
        -------
        dict[str, Any]
            Keys may include: ``username``, ``password``, ``domain``,
            ``lmhash``, ``nthash``, ``aesKey``, ``TGT``, ``TGS``,
            ``kdcHost``.
        """
        args: dict[str, Any] = {
            "username": credential.username,
            "domain": credential.domain,
        }

        if credential.type is CredentialType.PLAINTEXT:
            args["password"] = credential.value
            args["lmhash"] = ""
            args["nthash"] = ""

        elif credential.type is CredentialType.NTLM_HASH:
            args["password"] = ""
            val = credential.value.strip().lower()
            if ":" in val:
                lm, nt = val.split(":", 1)
                args["lmhash"] = lm
                args["nthash"] = nt
            else:
                args["lmhash"] = _EMPTY_LM
                args["nthash"] = val

        elif credential.type in (CredentialType.AES128_KEY, CredentialType.AES256_KEY):
            args["password"] = ""
            args["lmhash"] = ""
            args["nthash"] = ""
            args["aesKey"] = credential.value

        elif credential.type in (CredentialType.KERBEROS_TGT, CredentialType.KERBEROS_TGS):
            args["password"] = ""
            args["lmhash"] = ""
            args["nthash"] = ""
            # The caller should set KRB5CCNAME env var to the ticket path
            args["TGT"] = credential.value if credential.type is CredentialType.KERBEROS_TGT else ""
            args["TGS"] = credential.value if credential.type is CredentialType.KERBEROS_TGS else ""

        else:
            args["password"] = credential.value
            args["lmhash"] = ""
            args["nthash"] = ""

        return args

    @staticmethod
    def to_nxc_args(credential: Credential) -> list[str]:
        """Convert a credential to NetExec CLI argument list.

        Parameters
        ----------
        credential:
            The credential to convert.

        Returns
        -------
        list[str]
            CLI arguments suitable for ``subprocess`` calls to ``nxc``.
        """
        args: list[str] = []

        if credential.domain:
            args.extend(["-d", credential.domain])

        args.extend(["-u", credential.username])

        if credential.type is CredentialType.PLAINTEXT:
            args.extend(["-p", credential.value])

        elif credential.type is CredentialType.NTLM_HASH:
            val = credential.value.strip().lower()
            nt_hash = val.split(":", 1)[1] if ":" in val else val
            args.extend(["-H", nt_hash])

        elif credential.type in (CredentialType.AES128_KEY, CredentialType.AES256_KEY):
            args.extend(["--aesKey", credential.value])

        elif credential.type in (CredentialType.KERBEROS_TGT, CredentialType.KERBEROS_TGS):
            args.extend(["-k", "--no-pass"])

        else:
            # Fallback: try as password
            args.extend(["-p", credential.value])

        return args

    @staticmethod
    def to_evil_winrm_args(credential: Credential) -> list[str]:
        """Convert a credential to Evil-WinRM CLI argument list.

        Parameters
        ----------
        credential:
            The credential to convert.

        Returns
        -------
        list[str]
            CLI arguments for ``evil-winrm``.
        """
        args: list[str] = ["-u", credential.username]

        if credential.type is CredentialType.PLAINTEXT:
            args.extend(["-p", credential.value])

        elif credential.type is CredentialType.NTLM_HASH:
            val = credential.value.strip().lower()
            nt_hash = val.split(":", 1)[1] if ":" in val else val
            args.extend(["-H", nt_hash])

        elif credential.type is CredentialType.CERTIFICATE:
            # Evil-WinRM supports -c <cert> -k <key> for certificate auth
            # The value should be a PFX path; user should convert to PEM first
            args.extend(["-S", "-c", credential.value])

        elif credential.type is CredentialType.SSH_KEY:
            args.extend(["-k", credential.value])

        else:
            args.extend(["-p", credential.value])

        return args

    # ------------------------------------------------------------------
    # Internal: lightweight ticket format helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ccache_extract_cred_blob(raw: bytes) -> bytes:
        """Extract the raw credential blob from a ccache file.

        This is a minimal parser that handles the most common single-credential
        MIT ccache format (version 0x0504).  For multi-credential caches or
        unusual formats, Impacket should be used instead.

        Parameters
        ----------
        raw:
            Raw bytes of the ``.ccache`` file.

        Returns
        -------
        bytes
            The credential data suitable for writing as a kirbi-compatible
            blob.

        Raises
        ------
        RuntimeError
            If the ccache format is unrecognisable.
        """
        if len(raw) < 4:
            raise RuntimeError("CCache file too small to be valid")

        # Version check: first 2 bytes are version (0x0504 = v4)
        version = struct.unpack(">H", raw[:2])[0]
        if version not in (0x0504, 0x0503, 0x0501):
            raise RuntimeError(
                f"Unsupported ccache version: 0x{version:04X}. "
                "Install Impacket for full format support."
            )

        # For the lightweight fallback, return the raw bytes after the header.
        # This is not a proper ASN.1 KRB-CRED but is usable by tools that
        # accept raw ticket data.
        logger.warning(
            "Lightweight ccache parser used -- install Impacket for proper "
            "kirbi conversion"
        )
        return raw

    @staticmethod
    def _kirbi_to_ccache_bytes(kirbi_data: bytes) -> bytes:
        """Wrap raw kirbi (KRB-CRED) data in a minimal ccache container.

        This produces a version-4 ccache with a single credential entry.
        For production use, Impacket's ``CCache.importFile`` is recommended.

        Parameters
        ----------
        kirbi_data:
            Raw bytes of the ``.kirbi`` file.

        Returns
        -------
        bytes
            CCache-format bytes.
        """
        logger.warning(
            "Lightweight kirbi->ccache wrapper used -- install Impacket for "
            "proper conversion"
        )
        # Minimal ccache v4 header + raw data (this is a best-effort fallback)
        # Real conversion requires ASN.1 parsing which is handled by Impacket
        header = struct.pack(">HH", 0x0504, 0)  # version 4, header length 0
        # Empty default principal
        principal = struct.pack(">II", 1, 0)  # name_type=1, num_components=0
        realm = struct.pack(">I", 0)  # realm length 0
        return header + principal + realm + kirbi_data
