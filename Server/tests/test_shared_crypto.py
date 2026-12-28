# =============================================================================
# test_shared_crypto.py — Tests unitaires du module shared_crypto
#
# Teste les trois composants cryptographiques dans l'ordre logique :
#   1. AESHandler  — chiffrement / déchiffrement AES-256-CBC
#   2. RSAHandler  — chiffrement / déchiffrement RSA-2048-OAEP
#   3. HybridCipher — pipeline complet AES + RSA
#
# Lancement :
#   python -m pytest tests/test_shared_crypto.py -v
# =============================================================================

import pytest
from shared_crypto.aes_handler import AESHandler
from shared_crypto.rsa_handler import RSAHandler
from shared_crypto.hybrid_cipher import HybridCipher
from shared_crypto.exceptions import (
    AESError, RSAError, DecryptionError, HybridCipherError
)


# =============================================================================
# TESTS AESHandler
# =============================================================================

class TestAESHandler:
    """Tests unitaires pour AESHandler."""

    def test_generation_cle_aleatoire(self):
        """
        Vérifie que deux instances génèrent des clés différentes.
        Si les clés étaient identiques, le générateur ne serait pas aléatoire.
        """
        handler1 = AESHandler()
        handler2 = AESHandler()
        assert handler1.get_key() != handler2.get_key()

    def test_taille_cle_generee(self):
        """Vérifie que la clé générée fait bien 32 octets (256 bits)."""
        handler = AESHandler()
        assert len(handler.get_key()) == 32

    def test_chiffrement_dechiffrement(self):
        """
        Vérifie que déchiffrer un message chiffré retourne le message original.
        C'est le test fondamental de toute implémentation AES.
        """
        handler = AESHandler()
        message_original = b"Ceci est un message secret pour SecureNav"

        ciphertext, iv = handler.encrypt(message_original)
        message_recupere = handler.decrypt(ciphertext, iv)

        assert message_recupere == message_original

    def test_meme_message_donne_ciphertext_different(self):
        """
        Vérifie que chiffrer deux fois le même message donne des résultats
        différents grâce à l'IV aléatoire — propriété essentielle d'AES-CBC.
        """
        handler = AESHandler()
        message = b"message identique"

        ciphertext1, iv1 = handler.encrypt(message)
        ciphertext2, iv2 = handler.encrypt(message)

        # Les IV doivent être différents
        assert iv1 != iv2
        # Les ciphertexts doivent être différents
        assert ciphertext1 != ciphertext2

    def test_mauvaise_taille_cle(self):
        """
        Vérifie qu'une clé de mauvaise taille lève AESError.
        Une clé de 16 octets est AES-128 — pas AES-256.
        """
        with pytest.raises(AESError):
            AESHandler(key=b"cle_trop_courte!")  # 16 octets au lieu de 32

    def test_chiffrement_donnees_vides(self):
        """Vérifie que chiffrer une chaîne vide fonctionne sans erreur."""
        handler = AESHandler()
        ciphertext, iv = handler.encrypt(b"")
        result = handler.decrypt(ciphertext, iv)
        assert result == b""

    def test_chiffrement_grandes_donnees(self):
        """
        Vérifie que AES gère correctement de grandes quantités de données.
        Test avec 1 MB de données aléatoires.
        """
        import os
        handler = AESHandler()
        big_data = os.urandom(1024 * 1024)  # 1 MB

        ciphertext, iv = handler.encrypt(big_data)
        result = handler.decrypt(ciphertext, iv)

        assert result == big_data

    def test_mauvais_iv_leve_erreur(self):
        """
        Vérifie qu'utiliser un mauvais IV lève DecryptionError.
        Un IV incorrect produit des données corrompues après déchiffrement.
        """
        import os
        handler = AESHandler()
        message = b"message test"

        ciphertext, iv_correct = handler.encrypt(message)
        mauvais_iv = os.urandom(16)  # IV différent

        with pytest.raises(DecryptionError):
            handler.decrypt(ciphertext, mauvais_iv)

    def test_chiffrement_avec_cle_existante(self):
        """
        Vérifie qu'on peut initialiser AESHandler avec une clé existante
        et déchiffrer des données chiffrées par une autre instance avec la même clé.
        """
        handler1 = AESHandler()
        cle = handler1.get_key()
        message = b"partage de cle entre instances"

        ciphertext, iv = handler1.encrypt(message)

        # Deuxième instance avec la même clé
        handler2 = AESHandler(key=cle)
        result = handler2.decrypt(ciphertext, iv)

        assert result == message


# =============================================================================
# TESTS RSAHandler
# =============================================================================

class TestRSAHandler:
    """Tests unitaires pour RSAHandler."""

    def test_generation_paire_cles(self):
        """Vérifie que la génération de paire de clés ne lève pas d'erreur."""
        handler = RSAHandler()
        handler.generate_key_pair()
        pem = handler.get_public_key_pem()
        assert b'BEGIN PUBLIC KEY' in pem

    def test_deux_paires_differentes(self):
        """Vérifie que deux paires générées sont différentes."""
        handler1 = RSAHandler()
        handler1.generate_key_pair()

        handler2 = RSAHandler()
        handler2.generate_key_pair()

        assert handler1.get_public_key_pem() != handler2.get_public_key_pem()

    def test_chiffrement_dechiffrement_cle_aes(self):
        """
        Vérifie le cycle complet : chiffrer une clé AES avec RSA
        puis la déchiffrer avec la clé privée.
        """
        import os
        handler = RSAHandler()
        handler.generate_key_pair()

        cle_aes = os.urandom(32)
        cle_chiffree = handler.encrypt_key(cle_aes)
        cle_recuperee = handler.decrypt_key(cle_chiffree)

        assert cle_recuperee == cle_aes

    def test_meme_cle_donne_chiffrement_different(self):
        """
        Vérifie que RSA OAEP donne des résultats différents à chaque chiffrement
        grâce au padding aléatoire — propriété fondamentale d'OAEP.
        """
        import os
        handler = RSAHandler()
        handler.generate_key_pair()
        cle_aes = os.urandom(32)

        encrypted1 = handler.encrypt_key(cle_aes)
        encrypted2 = handler.encrypt_key(cle_aes)

        assert encrypted1 != encrypted2

    def test_serialisation_deserialisation_cle_publique(self):
        """
        Vérifie qu'on peut sérialiser une clé publique en PEM
        puis la recharger dans une nouvelle instance.
        """
        import os
        handler1 = RSAHandler()
        handler1.generate_key_pair()

        # Sérialisation
        public_pem = handler1.get_public_key_pem()

        # Rechargement dans une nouvelle instance
        handler2 = RSAHandler()
        handler2.load_public_key_pem(public_pem)

        # Test : chiffrer avec handler2, déchiffrer avec handler1
        cle_aes = os.urandom(32)
        encrypted = handler2.encrypt_key(cle_aes)
        decrypted = handler1.decrypt_key(encrypted)

        assert decrypted == cle_aes

    def test_dechiffrement_sans_cle_privee(self):
        """Vérifie que déchiffrer sans clé privée lève RSAError."""
        import os
        handler = RSAHandler()
        handler.generate_key_pair()
        encrypted = handler.encrypt_key(os.urandom(32))

        handler_sans_prive = RSAHandler()
        handler_sans_prive.load_public_key_pem(handler.get_public_key_pem())

        with pytest.raises(RSAError):
            handler_sans_prive.decrypt_key(encrypted)


# =============================================================================
# TESTS HybridCipher
# =============================================================================

class TestHybridCipher:
    """Tests unitaires pour HybridCipher."""

    @pytest.fixture
    def rsa_pair(self):
        """Fixture — génère une paire RSA réutilisable dans les tests."""
        handler = RSAHandler()
        handler.generate_key_pair()
        return {
            'public':  handler.get_public_key_pem(),
            'private': handler.get_private_key_pem()
        }

    def test_chiffrement_dechiffrement_complet(self, rsa_pair):
        """
        Test du pipeline complet hybride AES + RSA.
        C'est le test le plus important du projet.
        """
        message = b"Requete HTTP secrete - SecureNav v1.0"

        # Côté extension : chiffrement
        cipher_ext = HybridCipher()
        cipher_ext.load_public_key(rsa_pair['public'])
        packet = cipher_ext.encrypt(message)

        # Côté middleware : déchiffrement
        cipher_mid = HybridCipher()
        cipher_mid.load_private_key(rsa_pair['private'])
        result = cipher_mid.decrypt(packet)

        assert result == message

    def test_paquet_contient_trois_champs(self, rsa_pair):
        """Vérifie que le paquet chiffré contient encrypted_key, iv et ciphertext."""
        cipher = HybridCipher()
        cipher.load_public_key(rsa_pair['public'])
        packet = cipher.encrypt(b"test")

        assert 'encrypted_key' in packet
        assert 'iv' in packet
        assert 'ciphertext' in packet

    def test_deux_chiffrements_differents(self, rsa_pair):
        """Vérifie que deux chiffrements du même message donnent des paquets différents."""
        cipher = HybridCipher()
        cipher.load_public_key(rsa_pair['public'])

        message = b"meme message"
        packet1 = cipher.encrypt(message)
        packet2 = cipher.encrypt(message)

        assert packet1['ciphertext'] != packet2['ciphertext']
        assert packet1['iv'] != packet2['iv']

    def test_paquet_malforme_leve_erreur(self, rsa_pair):
        """Vérifie qu'un paquet incomplet lève HybridCipherError."""
        cipher = HybridCipher()
        cipher.load_private_key(rsa_pair['private'])

        paquet_incomplet = {'encrypted_key': b'x', 'iv': b'y'}
        # 'ciphertext' manquant

        with pytest.raises(HybridCipherError):
            cipher.decrypt(paquet_incomplet)

    def test_mauvaise_cle_privee_leve_erreur(self, rsa_pair):
        """
        Vérifie que déchiffrer avec la mauvaise clé privée lève une erreur.
        Simule un attaquant qui essaie de déchiffrer sans la bonne clé.
        """
        # Génération d'une deuxième paire RSA (attaquant)
        handler_attaquant = RSAHandler()
        handler_attaquant.generate_key_pair()

        # Chiffrement avec la clé publique légitime
        cipher_chiffrement = HybridCipher()
        cipher_chiffrement.load_public_key(rsa_pair['public'])
        packet = cipher_chiffrement.encrypt(b"donnees secretes")
        # Tentative de déchiffrement avec la clé de l'attaquant
        cipher_attaquant = HybridCipher()
        cipher_attaquant.load_private_key(handler_attaquant.get_private_key_pem())

        with pytest.raises(HybridCipherError):
            cipher_attaquant.decrypt(packet)

    def test_chiffrement_json(self, rsa_pair):
        """Vérifie que des données JSON survivent au pipeline hybride."""
        import json
        data = {"user": "alice", "action": "login", "token": "abc123"}
        data_bytes = json.dumps(data).encode('utf-8')

        cipher_enc = HybridCipher()
        cipher_enc.load_public_key(rsa_pair['public'])
        packet = cipher_enc.encrypt(data_bytes)

        cipher_dec = HybridCipher()
        cipher_dec.load_private_key(rsa_pair['private'])
        result_bytes = cipher_dec.decrypt(packet)

        result = json.loads(result_bytes.decode('utf-8'))
        assert result == data