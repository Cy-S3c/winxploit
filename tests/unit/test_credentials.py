"""Unit tests for winxploit.credentials components.

Tests cover:
- Credential dataclass creation with all types
- CredentialDetector auto-detection of credential formats
- CredentialStore add, search, dedup, provenance
- CredentialConverter format conversions
"""

from __future__ import annotations

import pytest

from winxploit.credentials.credential import Credential, CredentialType
from winxploit.credentials.detector import CredentialDetector
from winxploit.credentials.store import CredentialStore
from winxploit.credentials.converter import CredentialConverter


# =============================================================================
# Credential Dataclass Tests
# =============================================================================


class TestCredential:
    """Tests for the Credential dataclass."""

    def test_plaintext_credential(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT,
            domain="CORP",
            username="admin",
            value="Password123!",
        )
        assert cred.type is CredentialType.PLAINTEXT
        assert cred.domain == "CORP"
        assert cred.username == "admin"
        assert cred.value == "Password123!"
        assert cred.id is None
        assert cred.verified is False

    def test_ntlm_hash_credential(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH,
            domain="CORP",
            username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        assert cred.type is CredentialType.NTLM_HASH

    def test_kerberos_tgt_credential(self):
        cred = Credential(
            type=CredentialType.KERBEROS_TGT,
            domain="CORP",
            username="admin",
            value="/tmp/admin.ccache",
        )
        assert cred.type is CredentialType.KERBEROS_TGT

    def test_all_credential_types(self):
        """Verify all CredentialType enum values can be used."""
        for cred_type in CredentialType:
            cred = Credential(type=cred_type, username="test", value="test")
            assert cred.type is cred_type

    def test_credential_matches_same(self):
        cred1 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        cred2 = Credential(
            type=CredentialType.PLAINTEXT, domain="corp", username="ADMIN", value="pass"
        )
        assert cred1.matches(cred2)

    def test_credential_matches_different_value(self):
        cred1 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass1"
        )
        cred2 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass2"
        )
        assert not cred1.matches(cred2)

    def test_credential_matches_different_type(self):
        cred1 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="val"
        )
        cred2 = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin", value="val"
        )
        assert not cred1.matches(cred2)

    def test_credential_matches_hash_case_insensitive(self):
        cred1 = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="AAD3B435B51404EEAAD3B435B51404EE:8846F7EAEE8FB117AD06BDD830B7586C",
        )
        cred2 = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        assert cred1.matches(cred2)

    def test_to_impacket_format_plaintext(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        assert cred.to_impacket_format() == "CORP/admin:pass"

    def test_to_impacket_format_ntlm(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        fmt = cred.to_impacket_format()
        assert "CORP/admin" in fmt
        assert "-hashes" in fmt

    def test_to_impacket_format_nt_only(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="8846f7eaee8fb117ad06bdd830b7586c",
        )
        fmt = cred.to_impacket_format()
        assert "aad3b435b51404eeaad3b435b51404ee:" in fmt

    def test_to_nxc_format_plaintext(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        fmt = cred.to_nxc_format()
        assert "-d CORP" in fmt
        assert "-u admin" in fmt
        assert "-p pass" in fmt

    def test_to_nxc_format_hash(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        fmt = cred.to_nxc_format()
        assert "-H" in fmt
        assert "-d CORP" in fmt

    def test_to_display_masked(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="Password123!"
        )
        display = cred.to_display()
        assert "[PLAINTEXT]" in display
        assert "CORP\\admin" in display
        assert "Password123!" not in display  # should be masked

    def test_to_display_verified(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin",
            value="pass", verified=True,
        )
        assert "[VERIFIED]" in cred.to_display()

    def test_clone(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        cloned = cred.clone(verified=True, notes="test note")
        assert cloned.verified is True
        assert cloned.notes == "test note"
        assert cloned.username == "admin"  # preserved

    def test_credential_repr(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        r = repr(cred)
        assert "Credential" in r
        assert "CORP" in r
        assert "admin" in r


# =============================================================================
# CredentialDetector Tests
# =============================================================================


class TestCredentialDetector:
    """Tests for auto-detection of credential formats."""

    def test_detect_plaintext(self):
        cred_type, components = CredentialDetector.detect("Password123!")
        assert cred_type is CredentialType.PLAINTEXT
        assert components["value"] == "Password123!"

    def test_detect_ntlm_hash_pair(self):
        value = "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"
        cred_type, components = CredentialDetector.detect(value)
        assert cred_type is CredentialType.NTLM_HASH
        assert "lm" in components
        assert "nt" in components

    def test_detect_standalone_nt_hash(self):
        cred_type, components = CredentialDetector.detect("8846f7eaee8fb117ad06bdd830b7586c")
        assert cred_type is CredentialType.NTLM_HASH
        assert components.get("ambiguous") is True

    def test_detect_aes256_key(self):
        key = "a" * 64  # 64 hex characters
        cred_type, _ = CredentialDetector.detect(key)
        assert cred_type is CredentialType.AES256_KEY

    def test_detect_dpapi_masterkey(self):
        key = "b" * 128  # 128 hex characters
        cred_type, _ = CredentialDetector.detect(key)
        assert cred_type is CredentialType.DPAPI_MASTERKEY

    def test_detect_ccache_file(self):
        cred_type, components = CredentialDetector.detect("/tmp/krbtgt.ccache")
        assert cred_type is CredentialType.KERBEROS_TGT
        assert "path" in components

    def test_detect_kirbi_file(self):
        cred_type, _ = CredentialDetector.detect("/tmp/admin.kirbi")
        assert cred_type is CredentialType.KERBEROS_TGT

    def test_detect_tgs_kirbi_file(self):
        cred_type, _ = CredentialDetector.detect("/tmp/cifs_dc01.kirbi")
        assert cred_type is CredentialType.KERBEROS_TGS

    def test_detect_pfx_certificate(self):
        cred_type, _ = CredentialDetector.detect("/tmp/admin.pfx")
        assert cred_type is CredentialType.CERTIFICATE

    def test_detect_pem_certificate(self):
        cred_type, _ = CredentialDetector.detect("/tmp/cert.pem")
        assert cred_type is CredentialType.CERTIFICATE

    def test_detect_ssh_key(self):
        cred_type, _ = CredentialDetector.detect("/home/user/.ssh/id_rsa")
        assert cred_type is CredentialType.SSH_KEY

    def test_parse_slash_format(self):
        cred = CredentialDetector.parse_credential_string("CORP/admin:Password123!")
        assert cred.domain == "CORP"
        assert cred.username == "admin"
        assert cred.value == "Password123!"
        assert cred.type is CredentialType.PLAINTEXT

    def test_parse_backslash_format(self):
        cred = CredentialDetector.parse_credential_string("CORP\\admin:Password123!")
        assert cred.domain == "CORP"
        assert cred.username == "admin"
        assert cred.type is CredentialType.PLAINTEXT

    def test_parse_hashes_format(self):
        cred = CredentialDetector.parse_credential_string(
            "CORP/admin -hashes aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"
        )
        assert cred.type is CredentialType.NTLM_HASH
        assert cred.domain == "CORP"
        assert ":" in cred.value

    def test_parse_aeskey_format(self):
        key = "a" * 64
        cred = CredentialDetector.parse_credential_string(f"CORP/admin -aesKey {key}")
        assert cred.type is CredentialType.AES256_KEY
        assert cred.value == key

    def test_parse_aes128_key_format(self):
        key = "b" * 32
        cred = CredentialDetector.parse_credential_string(f"CORP/admin -aesKey {key}")
        assert cred.type is CredentialType.AES128_KEY

    def test_parse_simple_user_pass(self):
        cred = CredentialDetector.parse_credential_string("admin:password")
        assert cred.username == "admin"
        assert cred.value == "password"
        assert cred.domain == ""

    def test_parse_identity_format(self):
        cred = CredentialDetector.parse_credential_string("CORP/admin@10.10.10.5")
        assert cred.domain == "CORP"
        assert cred.username == "admin"
        assert cred.source_host == "10.10.10.5"
        assert cred.value == ""

    def test_parse_invalid_format_raises(self):
        with pytest.raises(ValueError, match="Unrecognised credential format"):
            CredentialDetector.parse_credential_string("")

    def test_detect_strips_whitespace(self):
        cred_type, components = CredentialDetector.detect("  Password123!  ")
        assert cred_type is CredentialType.PLAINTEXT
        assert components["value"] == "Password123!"


# =============================================================================
# CredentialStore Tests
# =============================================================================


class TestCredentialStore:
    """Tests for the async CredentialStore."""

    @pytest.fixture
    def store(self):
        return CredentialStore()

    async def test_add_credential(self, store):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        stored = await store.add(cred)
        assert stored.id is not None
        assert stored.id == 1

    async def test_add_assigns_sequential_ids(self, store):
        cred1 = Credential(type=CredentialType.PLAINTEXT, username="a", value="1")
        cred2 = Credential(type=CredentialType.PLAINTEXT, username="b", value="2")
        s1 = await store.add(cred1)
        s2 = await store.add(cred2)
        assert s1.id == 1
        assert s2.id == 2

    async def test_add_deduplication(self, store):
        cred1 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        cred2 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        stored1 = await store.add(cred1)
        stored2 = await store.add(cred2)
        assert stored1.id == stored2.id  # same credential returned

    async def test_add_dedup_merges_metadata(self, store):
        cred1 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin",
            value="pass", tags=["DA"],
        )
        cred2 = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin",
            value="pass", tags=["service_account"],
        )
        stored1 = await store.add(cred1)
        await store.add(cred2)
        assert "DA" in stored1.tags
        assert "service_account" in stored1.tags

    async def test_get_by_id(self, store):
        cred = Credential(type=CredentialType.PLAINTEXT, username="admin", value="pass")
        stored = await store.add(cred)
        fetched = await store.get(stored.id)
        assert fetched is stored

    async def test_get_nonexistent(self, store):
        result = await store.get(999)
        assert result is None

    async def test_search_by_domain(self, store):
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="user1", value="p1"
        ))
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, domain="OTHERDOMAIN", username="user2", value="p2"
        ))
        results = await store.search(domain="CORP")
        assert len(results) == 1
        assert results[0].domain == "CORP"

    async def test_search_by_type(self, store):
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, username="user1", value="pass"
        ))
        await store.add(Credential(
            type=CredentialType.NTLM_HASH, username="user2",
            value="aad3b435b51404eeaad3b435b51404ee:ffffffffffffffffffffffffffffffff",
        ))
        results = await store.search(cred_type=CredentialType.NTLM_HASH)
        assert len(results) == 1
        assert results[0].type is CredentialType.NTLM_HASH

    async def test_search_by_username(self, store):
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, username="admin", value="p1"
        ))
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, username="svc_admin", value="p2"
        ))
        results = await store.search(username="admin")
        assert len(results) == 2  # substring match

    async def test_search_by_verified(self, store):
        cred = Credential(type=CredentialType.PLAINTEXT, username="user", value="pass")
        stored = await store.add(cred)
        await store.mark_verified(stored.id, "SMB", admin=False)

        verified = await store.search(verified=True)
        unverified = await store.search(verified=False)
        assert len(verified) == 1
        assert len(unverified) == 0

    async def test_delete_credential(self, store):
        cred = Credential(type=CredentialType.PLAINTEXT, username="del_me", value="pass")
        stored = await store.add(cred)
        result = await store.delete(stored.id)
        assert result is True
        assert await store.get(stored.id) is None

    async def test_delete_nonexistent(self, store):
        result = await store.delete(999)
        assert result is False

    async def test_update_credential(self, store):
        cred = Credential(type=CredentialType.PLAINTEXT, username="user", value="pass")
        stored = await store.add(cred)
        updated = await store.update(stored.id, notes="important user")
        assert updated.notes == "important user"

    async def test_update_nonexistent_raises(self, store):
        with pytest.raises(KeyError):
            await store.update(999, notes="test")

    async def test_mark_verified(self, store):
        cred = Credential(type=CredentialType.PLAINTEXT, username="user", value="pass")
        stored = await store.add(cred)
        await store.mark_verified(stored.id, "SMB", admin=True, host="10.10.10.5")

        fetched = await store.get(stored.id)
        assert fetched.verified is True
        assert "SMB" in fetched.verified_protocols
        assert "10.10.10.5" in fetched.admin_on

    async def test_mark_verified_nonexistent_raises(self, store):
        with pytest.raises(KeyError):
            await store.mark_verified(999, "SMB")

    async def test_list_all(self, store):
        await store.add(Credential(type=CredentialType.PLAINTEXT, username="a", value="1"))
        await store.add(Credential(type=CredentialType.PLAINTEXT, username="b", value="2"))
        all_creds = await store.list_all()
        assert len(all_creds) == 2

    async def test_get_stats(self, store):
        await store.add(Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="user1", value="p"
        ))
        await store.add(Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="user2",
            value="aad3b435b51404eeaad3b435b51404ee:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1",
        ))
        stats = await store.get_stats()
        assert stats["total"] == 2
        assert stats["by_type"]["plaintext"] == 1
        assert stats["by_type"]["ntlm_hash"] == 1
        assert "CORP" in stats["unique_domains"]

    async def test_provenance_chain(self, store):
        parent = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        parent_stored = await store.add(parent)

        child = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin",
            value="Password123!", parent_credential_id=parent_stored.id,
        )
        child_stored = await store.add(child)

        chain = await store.get_provenance_chain(child_stored.id)
        assert len(chain) == 2
        assert chain[0].type is CredentialType.NTLM_HASH
        assert chain[1].type is CredentialType.PLAINTEXT

    async def test_provenance_chain_nonexistent(self, store):
        chain = await store.get_provenance_chain(999)
        assert chain == []

    async def test_store_with_initial_credentials(self):
        creds = [
            Credential(type=CredentialType.PLAINTEXT, username="a", value="1"),
            Credential(type=CredentialType.PLAINTEXT, username="b", value="2"),
        ]
        store = CredentialStore(credentials=creds)
        all_creds = await store.list_all()
        assert len(all_creds) == 2

    async def test_get_best_for_host(self, store):
        # Add verified admin credential
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin",
            value="pass", verified=True, admin_on=["10.10.10.5"],
            verified_protocols=["SMB"],
        )
        await store.add(cred)

        # Add unverified credential
        cred2 = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="user",
            value="aad3b435b51404eeaad3b435b51404ee:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        await store.add(cred2)

        best = await store.get_best_for_host("10.10.10.5", protocol="SMB")
        assert best is not None
        assert best.username == "admin"  # verified admin should be preferred

    async def test_get_best_for_host_empty_store(self, store):
        best = await store.get_best_for_host("10.10.10.5")
        assert best is None


# =============================================================================
# CredentialConverter Tests
# =============================================================================


class TestCredentialConverter:
    """Tests for credential format conversion."""

    def test_ntlm_to_lm_nt_standalone(self):
        result = CredentialConverter.ntlm_to_lm_nt("8846f7eaee8fb117ad06bdd830b7586c")
        assert result == "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"

    def test_ntlm_to_lm_nt_already_pair(self):
        pair = "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c"
        result = CredentialConverter.ntlm_to_lm_nt(pair)
        assert result == pair

    def test_to_impacket_args_plaintext(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        args = CredentialConverter.to_impacket_args(cred)
        assert args["username"] == "admin"
        assert args["domain"] == "CORP"
        assert args["password"] == "pass"
        assert args["lmhash"] == ""
        assert args["nthash"] == ""

    def test_to_impacket_args_ntlm(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        args = CredentialConverter.to_impacket_args(cred)
        assert args["password"] == ""
        assert args["lmhash"] == "aad3b435b51404eeaad3b435b51404ee"
        assert args["nthash"] == "8846f7eaee8fb117ad06bdd830b7586c"

    def test_to_impacket_args_aes_key(self):
        cred = Credential(
            type=CredentialType.AES256_KEY, domain="CORP", username="admin",
            value="a" * 64,
        )
        args = CredentialConverter.to_impacket_args(cred)
        assert args["aesKey"] == "a" * 64

    def test_to_impacket_args_kerberos(self):
        cred = Credential(
            type=CredentialType.KERBEROS_TGT, domain="CORP", username="admin",
            value="/tmp/admin.ccache",
        )
        args = CredentialConverter.to_impacket_args(cred)
        assert args["TGT"] == "/tmp/admin.ccache"
        assert args["TGS"] == ""

    def test_to_nxc_args_plaintext(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="CORP", username="admin", value="pass"
        )
        args = CredentialConverter.to_nxc_args(cred)
        assert "-d" in args
        assert "CORP" in args
        assert "-u" in args
        assert "admin" in args
        assert "-p" in args
        assert "pass" in args

    def test_to_nxc_args_hash(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, domain="CORP", username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        args = CredentialConverter.to_nxc_args(cred)
        assert "-H" in args
        assert "8846f7eaee8fb117ad06bdd830b7586c" in args

    def test_to_nxc_args_kerberos(self):
        cred = Credential(
            type=CredentialType.KERBEROS_TGT, domain="CORP", username="admin",
            value="/tmp/admin.ccache",
        )
        args = CredentialConverter.to_nxc_args(cred)
        assert "-k" in args
        assert "--no-pass" in args

    def test_to_evil_winrm_args_plaintext(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, username="admin", value="pass"
        )
        args = CredentialConverter.to_evil_winrm_args(cred)
        assert "-u" in args
        assert "admin" in args
        assert "-p" in args
        assert "pass" in args

    def test_to_evil_winrm_args_hash(self):
        cred = Credential(
            type=CredentialType.NTLM_HASH, username="admin",
            value="aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c",
        )
        args = CredentialConverter.to_evil_winrm_args(cred)
        assert "-H" in args

    def test_to_nxc_args_no_domain(self):
        cred = Credential(
            type=CredentialType.PLAINTEXT, domain="", username="admin", value="pass"
        )
        args = CredentialConverter.to_nxc_args(cred)
        assert "-d" not in args
