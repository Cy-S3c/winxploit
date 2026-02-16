"""
winxploit.utils.crypto - Cryptographic Utilities
==================================================

Low-level cryptographic primitives used across the Winxploit framework:

* NTLM / LM password hashing (for hash generation and relay attacks).
* MD4, HMAC-MD5 (building blocks for NTLM authentication sequences).
* Secure random string generation.
* SHA-256 file checksums.

All functions are synchronous and self-contained -- they rely only on the
Python standard library (``hashlib``, ``hmac``, ``secrets``, ``ctypes``)
and the system's OpenSSL library (for DES used in LM hashing).

Note on MD4
-----------
Python 3.9+ deprecated MD4 in ``hashlib`` and may raise
:class:`ValueError` depending on the OpenSSL policy.  The
:func:`compute_md4` function attempts ``hashlib`` first, then falls back
to a pure-Python MD4 implementation bundled inline.

:copyright: (c) 2026 Hackchive Labs
:license: Proprietary
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import string
import struct
from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def ntlm_hash(password: str) -> str:
    """Compute the NT (NTLM) hash of a password.

    The NT hash is the MD4 digest of the password encoded as UTF-16-LE,
    returned as a lowercase hex string (32 characters).

    Parameters
    ----------
    password:
        Cleartext password.

    Returns
    -------
    str
        32-character lowercase hex NT hash.
    """
    encoded = password.encode("utf-16-le")
    digest = compute_md4(encoded)
    return digest.hex()


def lm_hash(password: str) -> str:
    """Compute the LM (LAN Manager) hash of a password.

    The LM hash algorithm:

    1. Convert password to uppercase, truncate/pad to 14 bytes.
    2. Split into two 7-byte halves.
    3. Use each half as a DES key to encrypt the constant
       ``"KGS!@#$%"`` (``0x4B47532140232425``).
    4. Concatenate the two 8-byte ciphertexts.

    If the password exceeds 14 characters the LM hash is undefined --
    this function returns the "empty" LM hash
    ``aad3b435b51404eeaad3b435b51404ee`` in that case.

    Parameters
    ----------
    password:
        Cleartext password.

    Returns
    -------
    str
        32-character lowercase hex LM hash.
    """
    _LM_MAGIC: bytes = b"KGS!@#$%"

    upper = password.upper()
    if len(upper) > 14:
        # Passwords > 14 chars have an undefined LM hash
        return "aad3b435b51404eeaad3b435b51404ee"

    padded = upper.encode("latin-1", errors="replace").ljust(14, b"\x00")[:14]
    first_half = _des_encrypt_ecb(padded[:7], _LM_MAGIC)
    second_half = _des_encrypt_ecb(padded[7:], _LM_MAGIC)
    return (first_half + second_half).hex()


def compute_md4(data: bytes) -> bytes:
    """Compute the MD4 digest of *data*.

    Attempts ``hashlib.new("md4")`` first.  If that fails (common on
    systems with restrictive OpenSSL policies), falls back to a
    pure-Python MD4 implementation.

    Parameters
    ----------
    data:
        Arbitrary bytes to hash.

    Returns
    -------
    bytes
        16-byte MD4 digest.
    """
    try:
        md4 = hashlib.new("md4", data, usedforsecurity=False)
        return md4.digest()
    except (ValueError, TypeError):
        pass

    # Pure-Python MD4 fallback
    return _md4_pure(data)


def compute_hmac_md5(key: bytes, data: bytes) -> bytes:
    """Compute HMAC-MD5.

    Parameters
    ----------
    key:
        HMAC key bytes.
    data:
        Message bytes to authenticate.

    Returns
    -------
    bytes
        16-byte HMAC-MD5 digest.
    """
    return hmac.new(key, data, hashlib.md5).digest()


def random_string(length: int = 16, *, alphabet: str | None = None) -> str:
    """Generate a cryptographically random string.

    Parameters
    ----------
    length:
        Desired string length.
    alphabet:
        Character set to draw from.  Defaults to ASCII letters + digits.

    Returns
    -------
    str
        Random string of the requested length.
    """
    chars = alphabet or (string.ascii_letters + string.digits)
    return "".join(secrets.choice(chars) for _ in range(length))


def sha256_file(path: str | Path) -> str:
    """Compute the SHA-256 hex digest of a file.

    Reads the file in 64 KiB chunks to keep memory usage bounded.

    Parameters
    ----------
    path:
        Filesystem path to hash.

    Returns
    -------
    str
        64-character lowercase hex SHA-256 digest.

    Raises
    ------
    FileNotFoundError
        If *path* does not exist.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    sha = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha.update(chunk)
    return sha.hexdigest()


# ---------------------------------------------------------------------------
# Internal: DES helper for LM hash
# ---------------------------------------------------------------------------

# We use OpenSSL's DES implementation via ctypes for correctness and
# performance.  Every Linux distribution that can run this framework
# ships OpenSSL.  A pure-Python fallback is included for exotic
# environments.

import ctypes
import ctypes.util as _ctypes_util

_libcrypto: ctypes.CDLL | None = None


def _get_libcrypto() -> ctypes.CDLL | None:
    """Lazy-load libcrypto (OpenSSL)."""
    global _libcrypto
    if _libcrypto is not None:
        return _libcrypto
    path = _ctypes_util.find_library("crypto")
    if path is None:
        return None
    try:
        _libcrypto = ctypes.CDLL(path)
        return _libcrypto
    except OSError:
        return None


def _des_encrypt_ecb(key_7: bytes, plaintext_8: bytes) -> bytes:
    """DES-encrypt a single 8-byte block using a 7-byte key.

    The 7-byte key is expanded to 8 bytes (with parity bits) as required
    by the LM hash algorithm.

    Tries OpenSSL via ctypes first, then falls back to a pure-Python
    implementation.

    Parameters
    ----------
    key_7:
        7-byte key material.
    plaintext_8:
        8-byte plaintext block.

    Returns
    -------
    bytes
        8-byte ciphertext.
    """
    key_8 = _expand_des_key(key_7)

    # Try OpenSSL
    lib = _get_libcrypto()
    if lib is not None:
        try:
            return _des_openssl(lib, key_8, plaintext_8)
        except (OSError, ctypes.ArgumentError):
            pass

    # Pure-Python fallback
    return _des_block_encrypt(key_8, plaintext_8)


def _des_openssl(lib: ctypes.CDLL, key_8: bytes, plaintext_8: bytes) -> bytes:
    """DES ECB encrypt via OpenSSL's ``DES_ecb_encrypt``."""
    # DES_key_schedule is an opaque struct; 256 bytes is more than enough.
    ks = ctypes.create_string_buffer(256)
    lib.DES_set_key_unchecked(key_8, ks)
    output = ctypes.create_string_buffer(8)
    lib.DES_ecb_encrypt(plaintext_8, output, ks, 1)  # 1 = DES_ENCRYPT
    return output.raw


def _expand_des_key(key_7: bytes) -> bytes:
    """Expand a 7-byte key to 8 bytes with parity bits.

    Each output byte contains 7 bits of key material (in the high bits)
    plus an odd-parity bit in the LSB.  This is the standard NTLM / LM
    DES key schedule expansion.
    """
    key_7 = key_7.ljust(7, b"\x00")[:7]
    expanded = bytearray(8)
    expanded[0] = key_7[0] >> 1
    expanded[1] = ((key_7[0] & 0x01) << 6) | (key_7[1] >> 2)
    expanded[2] = ((key_7[1] & 0x03) << 5) | (key_7[2] >> 3)
    expanded[3] = ((key_7[2] & 0x07) << 4) | (key_7[3] >> 4)
    expanded[4] = ((key_7[3] & 0x0F) << 3) | (key_7[4] >> 5)
    expanded[5] = ((key_7[4] & 0x1F) << 2) | (key_7[5] >> 6)
    expanded[6] = ((key_7[5] & 0x3F) << 1) | (key_7[6] >> 7)
    expanded[7] = key_7[6] & 0x7F

    # Shift left by 1 so the 7 data bits sit in the high position
    for i in range(8):
        expanded[i] = (expanded[i] << 1) & 0xFE

    # Set odd parity on bit 0
    for i in range(8):
        b = expanded[i]
        parity = bin(b).count("1") % 2
        if parity == 0:
            expanded[i] |= 1
    return bytes(expanded)


# ---------------------------------------------------------------------------
# Pure-Python DES fallback (only used if OpenSSL is unavailable)
# ---------------------------------------------------------------------------

# Initial permutation (IP)
_IP: tuple[int, ...] = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

# Final permutation (IP^-1)
_FP: tuple[int, ...] = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

# Expansion table (E)
_E: tuple[int, ...] = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

# Permutation (P) in the Feistel function
_P: tuple[int, ...] = (
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
)

# S-boxes (FIPS 46-3)
_S: tuple[tuple[tuple[int, ...], ...], ...] = (
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 2, 0, 14, 9, 11),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)

# Permuted choice 1 (PC-1) for key schedule
_PC1: tuple[int, ...] = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

# Permuted choice 2 (PC-2) for key schedule
_PC2: tuple[int, ...] = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

# Left shifts per round
_SHIFTS: tuple[int, ...] = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)


def _bits_of(data: bytes, nbits: int | None = None) -> list[int]:
    """Convert bytes to a list of bit values (MSB first)."""
    if nbits is None:
        nbits = len(data) * 8
    bits: list[int] = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
            if len(bits) >= nbits:
                return bits
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    """Convert a list of bit values back to bytes."""
    result = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte = (byte << 1) | bits[i + j]
            else:
                byte <<= 1
        result.append(byte)
    return bytes(result)


def _permute(bits: list[int], table: tuple[int, ...]) -> list[int]:
    """Apply a permutation table to a bit array."""
    return [bits[t - 1] for t in table]


def _des_block_encrypt(key_8: bytes, block_8: bytes) -> bytes:
    """Pure-Python DES encrypt a single 8-byte block with an 8-byte key.

    This is a fallback used only when OpenSSL is unavailable.
    """
    key_bits = _bits_of(key_8, 64)
    block_bits = _bits_of(block_8, 64)

    # Generate 16 round subkeys
    subkeys = _generate_subkeys(key_bits)

    # Initial permutation
    permuted = _permute(block_bits, _IP)
    left = permuted[:32]
    right = permuted[32:]

    # 16 Feistel rounds
    for i in range(16):
        expanded = _permute(right, _E)
        xored = [expanded[j] ^ subkeys[i][j] for j in range(48)]

        # S-box substitution
        sbox_out: list[int] = []
        for s in range(8):
            chunk = xored[s * 6 : s * 6 + 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = _S[s][row][col]
            for bit_pos in range(3, -1, -1):
                sbox_out.append((val >> bit_pos) & 1)

        p_out = _permute(sbox_out, _P)
        new_right = [left[j] ^ p_out[j] for j in range(32)]
        left = right
        right = new_right

    # Combine (note the swap) and apply final permutation
    combined = right + left
    final = _permute(combined, _FP)
    return _bits_to_bytes(final)


def _generate_subkeys(key_bits: list[int]) -> list[list[int]]:
    """Generate 16 DES round subkeys from 64-bit key bits."""
    pc1 = _permute(key_bits, _PC1)
    c = pc1[:28]
    d = pc1[28:]

    subkeys: list[list[int]] = []
    for shift in _SHIFTS:
        c = c[shift:] + c[:shift]
        d = d[shift:] + d[:shift]
        subkeys.append(_permute(c + d, _PC2))

    return subkeys


# ---------------------------------------------------------------------------
# Internal: pure-Python MD4 fallback
# ---------------------------------------------------------------------------


def _md4_pure(data: bytes) -> bytes:
    """Pure-Python MD4 implementation (RFC 1320).

    Used as a fallback when ``hashlib.new("md4")`` is unavailable due to
    OpenSSL policy restrictions.
    """
    # Padding
    msg = bytearray(data)
    orig_len = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack("<Q", orig_len)

    # Initial state
    a0: int = 0x67452301
    b0: int = 0xEFCDAB89
    c0: int = 0x98BADCFE
    d0: int = 0x10325476

    mask32 = 0xFFFFFFFF

    def _left_rotate(x: int, n: int) -> int:
        return ((x << n) | (x >> (32 - n))) & mask32

    def _f(x: int, y: int, z: int) -> int:
        return (x & y) | (~x & z) & mask32

    def _g(x: int, y: int, z: int) -> int:
        return (x & y) | (x & z) | (y & z)

    def _h(x: int, y: int, z: int) -> int:
        return x ^ y ^ z

    # Process each 64-byte block
    for offset in range(0, len(msg), 64):
        block = msg[offset : offset + 64]
        x = list(struct.unpack("<16I", block))

        a, b, c, d = a0, b0, c0, d0

        # Round 1
        for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
            k = i
            if i % 4 == 0:
                a = _left_rotate((a + _f(b, c, d) + x[k]) & mask32, 3)
            elif i % 4 == 1:
                d = _left_rotate((d + _f(a, b, c) + x[k]) & mask32, 7)
            elif i % 4 == 2:
                c = _left_rotate((c + _f(d, a, b) + x[k]) & mask32, 11)
            else:
                b = _left_rotate((b + _f(c, d, a) + x[k]) & mask32, 19)

        # Round 2
        for i, k in enumerate((0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)):
            val = 0x5A827999
            if i % 4 == 0:
                a = _left_rotate((a + _g(b, c, d) + x[k] + val) & mask32, 3)
            elif i % 4 == 1:
                d = _left_rotate((d + _g(a, b, c) + x[k] + val) & mask32, 5)
            elif i % 4 == 2:
                c = _left_rotate((c + _g(d, a, b) + x[k] + val) & mask32, 9)
            else:
                b = _left_rotate((b + _g(c, d, a) + x[k] + val) & mask32, 13)

        # Round 3
        for i, k in enumerate((0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)):
            val = 0x6ED9EBA1
            if i % 4 == 0:
                a = _left_rotate((a + _h(b, c, d) + x[k] + val) & mask32, 3)
            elif i % 4 == 1:
                d = _left_rotate((d + _h(a, b, c) + x[k] + val) & mask32, 9)
            elif i % 4 == 2:
                c = _left_rotate((c + _h(d, a, b) + x[k] + val) & mask32, 11)
            else:
                b = _left_rotate((b + _h(c, d, a) + x[k] + val) & mask32, 15)

        a0 = (a0 + a) & mask32
        b0 = (b0 + b) & mask32
        c0 = (c0 + c) & mask32
        d0 = (d0 + d) & mask32

    return struct.pack("<4I", a0, b0, c0, d0)
