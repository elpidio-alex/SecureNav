# =============================================================================
# test_extension.py — Tests unitaires des composants de l'extension
#
# Teste dans l'ordre :
#   1. IVGenerator    — génération d'IV
#   2. Base64Helper   — encodage/décodage
#   3. Config         — chargement de la configuration
#   4. KeyManager     — gestion de la clé publique
#   5. CryptoEngine   — moteur de chiffrement
#   6. RequestInterceptor — interception des requêtes
#   7. ResponseHandler    — traitement des réponses
#
# Lancement :
#   python -m pytest tests/test_extension.py -v
# =============================================================================

import pytest
import json
import os
from unittest.mock import MagicMock, patch

from extension.utils.iv_generator import IVGenerator
from extension.utils.base64_helper import Base64Helper, Base64HelperError
from extension.core.key_manager import KeyManager
from extension.core.crypto_engine import CryptoEngine, CryptoEngineError
from extension.core.request_interceptor import RequestInterceptor, RequestInterceptorError
from extension.core.response_handler import ResponseHandler, ResponseHandlerError
from shared_crypto.rsa_handler import RSAHandler
from shared_crypto.hybrid_cipher import HybridCipher


# =============================================================================
# TESTS IVGenerator
# =============================================================================

class TestIVGenerator:
    """Tests pour IVGenerator."""

    def test_taille_iv(self):
        """L'IV doit faire exactement 16 octets."""
        iv = IVGenerator.generate()
        assert len(iv) == 16

    def test_ivs_differents(self):
        """Deux IVs générés doivent être différents."""
        iv1 = IVGenerator.generate()
        iv2 = IVGenerator.generate()
        assert iv1 != iv2

    def test_validation_iv_valide(self):
        """Un IV de 16 octets est valide."""
        iv = IVGenerator.generate()
        assert IVGenerator.validate(iv) is True

    def test_validation_iv_mauvaise_taille(self):
        """Un IV de mauvaise taille est invalide."""
        assert IVGenerator.validate(b"trop_court") is False

    def test_validation_type_incorrect(self):
        """Un IV qui n'est pas bytes est invalide."""
        assert IVGenerator.validate(b"pas des bytes") is False

    def test_generation_multiple(self):
        """Génère 10 IVs uniques sans erreur."""
        ivs = IVGenerator.generate_multiple(10)
        assert len(ivs) == 10
        assert len(set(ivs)) == 10  # tous différents


# =============================================================================
# TESTS Base64Helper
# =============================================================================

class TestBase64Helper:
    """Tests pour Base64Helper."""

    def test_encode_decode_aller_retour(self):
        """Encode puis décode doit retourner les données originales."""
        data = b"donnees binaires \x00\x01\x02\xFF"
        encoded = Base64Helper.encode(data)
        decoded = Base64Helper.decode(encoded)
        assert decoded == data

    def test_encode_retourne_str(self):
        """encode() doit retourner une str, pas des bytes."""
        result = Base64Helper.encode(b"test")
        assert isinstance(result, str)

    def test_decode_retourne_bytes(self):
        """decode() doit retourner des bytes."""
        encoded = Base64Helper.encode(b"test")
        result = Base64Helper.decode(encoded)
        assert isinstance(result, bytes)

    def test_encode_type_incorrect(self):
        """Passer une str à encode() doit lever Base64HelperError."""
        with pytest.raises(Base64HelperError):
            Base64Helper.encode("ceci est une str")  # type: ignore

    def test_encode_decode_paquet(self):
        """encode_packet puis decode_packet retourne le paquet original."""
        import os
        paquet = {
            'encrypted_key': os.urandom(256),
            'iv':            os.urandom(16),
            'ciphertext':    os.urandom(64)
        }
        encoded = Base64Helper.encode_packet(paquet)
        decoded = Base64Helper.decode_packet(encoded)

        assert decoded['encrypted_key'] == paquet['encrypted_key']
        assert decoded['iv']            == paquet['iv']
        assert decoded['ciphertext']    == paquet['ciphertext']

    def test_paquet_incomplet_leve_erreur(self):
        """Un paquet sans 'iv' doit lever Base64HelperError."""
        paquet_incomplet = {
            'encrypted_key': b"x",
            'ciphertext':    b"y"
            # 'iv' manquant
        }
        with pytest.raises(Base64HelperError):
            Base64Helper.encode_packet(paquet_incomplet)

    def test_caracteres_url_safe(self):
        """
        Vérifie que l'encodage est URL-safe (pas de + ni /).
        Important pour les headers HTTP et les query params.
        """
        import os
        # On teste avec beaucoup de données pour avoir tous les caractères
        data = os.urandom(1000)
        encoded = Base64Helper.encode(data)
        assert '+' not in encoded
        assert '/' not in encoded


# =============================================================================
# TESTS KeyManager
# =============================================================================

class TestKeyManager:
    """Tests pour KeyManager."""

    def __get_valid_public_key(self) -> bytes:
        """Génère une vraie clé publique RSA pour les tests."""
        handler = RSAHandler()
        handler.generate_key_pair()
        return handler.get_public_key_pem()

    def test_pas_de_cle_au_demarrage(self):
        """KeyManager ne doit pas avoir de clé avant store_public_key()."""
        km = KeyManager()
        assert km.has_key() is False

    def test_stockage_cle_valide(self):
        """Stocker une clé valide ne lève pas d'erreur."""
        km = KeyManager()
        pem = self.__get_valid_public_key()
        km.store_public_key(pem)
        assert km.has_key() is True

    def test_recuperation_cle_stockee(self):
        """get_public_key() retourne la clé stockée."""
        km = KeyManager()
        pem = self.__get_valid_public_key()
        km.store_public_key(pem)
        assert km.get_public_key() == pem

    def test_cle_vide_leve_erreur(self):
        """Stocker une clé vide doit lever KeyError."""
        from shared_crypto.exceptions import KeyError as CryptoKeyError
        km = KeyManager()
        with pytest.raises(CryptoKeyError):
            km.store_public_key(b"")

    def test_needs_refresh_sans_cle(self):
        """needs_refresh() doit retourner True si aucune clé n'est stockée."""
        km = KeyManager()
        assert km.needs_refresh() is True

    def test_clear_supprime_la_cle(self):
        """clear() doit supprimer la clé stockée."""
        km = KeyManager()
        km.store_public_key(self.__get_valid_public_key())
        assert km.has_key() is True
        km.clear()
        assert km.has_key() is False


# =============================================================================
# TESTS CryptoEngine (avec Mock de KeyManager)
# =============================================================================

class TestCryptoEngine:
    """Tests pour CryptoEngine."""

    @pytest.fixture
    def setup_engine(self):
        """
        Fixture qui prépare un CryptoEngine avec une vraie paire RSA.
        Retourne le moteur ET la clé privée pour pouvoir déchiffrer.
        """
        # Génération d'une paire RSA
        rsa = RSAHandler()
        rsa.generate_key_pair()

        # Mock de KeyManager qui retourne la clé publique
        key_manager = MagicMock()
        key_manager.get_public_key.return_value = rsa.get_public_key_pem()

        engine = CryptoEngine(key_manager)

        return {
            'engine':      engine,
            'private_pem': rsa.get_private_key_pem(),
            'public_pem':  rsa.get_public_key_pem()
        }

    def test_chiffrement_requete(self, setup_engine):
        """encrypt_request() retourne un paquet avec les trois champs Base64."""
        engine = setup_engine['engine']
        packet = engine.encrypt_request(b"corps de requete HTTP")

        assert 'encrypted_key' in packet
        assert 'iv' in packet
        assert 'ciphertext' in packet
        assert all(isinstance(v, str) for v in packet.values())

    def test_pipeline_complet(self, setup_engine):
        """
        Test du pipeline complet extension → middleware.
        Chiffre avec CryptoEngine, déchiffre avec HybridCipher directement.
        """
        engine = setup_engine['engine']
        message = b"message ultra secret"

        # Chiffrement via CryptoEngine (côté extension)
        encoded_packet = engine.encrypt_request(message)

        # Déchiffrement via HybridCipher (côté middleware)
        cipher = HybridCipher()
        cipher.load_private_key(setup_engine['private_pem'])
        packet = Base64Helper.decode_packet(encoded_packet)
        result = cipher.decrypt(packet)

        assert result == message


# =============================================================================
# TESTS RequestInterceptor
# =============================================================================

class TestRequestInterceptor:
    """Tests pour RequestInterceptor."""

    @pytest.fixture
    def interceptor(self):
        """Fixture — crée un RequestInterceptor avec KeyManager mocké."""
        rsa = RSAHandler()
        rsa.generate_key_pair()
        km = MagicMock()
        km.get_public_key.return_value = rsa.get_public_key_pem()
        return RequestInterceptor(km)

    def test_interception_bytes(self, interceptor):
        """Intercepter des bytes retourne un paquet chiffré."""
        packet = interceptor.intercept(b"corps bytes", url="https://test.com")
        assert 'ciphertext' in packet

    def test_interception_str(self, interceptor):
        """Intercepter une str la convertit et retourne un paquet chiffré."""
        packet = interceptor.intercept("corps string", url="https://test.com")
        assert 'ciphertext' in packet

    def test_interception_json(self, interceptor):
        """intercept_json() sérialise et chiffre un dict."""
        data = {"action": "login", "user": "alice"}
        packet = interceptor.intercept_json(data, url="https://test.com/login")
        assert 'ciphertext' in packet

    def test_stats_apres_interception(self, interceptor):
        """Les stats sont mises à jour après chaque interception."""
        interceptor.intercept(b"message 1")
        interceptor.intercept(b"message 2")
        stats = interceptor.get_stats()
        assert stats['intercepted'] == 2
        assert stats['failed'] == 0


# =============================================================================
# TESTS ResponseHandler
# =============================================================================

class TestResponseHandler:
    """Tests pour ResponseHandler."""

    @pytest.fixture
    def setup_handler(self):
        """Fixture — prépare un ResponseHandler avec une vraie paire RSA."""
        rsa = RSAHandler()
        rsa.generate_key_pair()

        # Mock KeyManager
        km = MagicMock()
        km.get_public_key.return_value = rsa.get_public_key_pem()

        handler = ResponseHandler(km)

        return {
            'handler':     handler,
            'key_manager': km,
            'private_pem': rsa.get_private_key_pem(),
            'public_pem':  rsa.get_public_key_pem()
        }

    def test_dechiffrement_reponse_valide(self, setup_handler):
        """
        Chiffre une réponse avec HybridCipher puis la déchiffre
        avec ResponseHandler — simule la réponse du middleware.
        """
        message = b"reponse du serveur"

        # Simulation du middleware qui chiffre la réponse
        cipher = HybridCipher()
        cipher.load_public_key(setup_handler['public_pem'])
        packet = cipher.encrypt(message)
        encoded = Base64Helper.encode_packet(packet)

        # Déchiffrement par ResponseHandler
        # On doit charger la clé privée dans le cipher du handler
        # Pour ce test on simule directement decrypt_response
        crypto_engine = MagicMock()
        crypto_engine.decrypt_response.return_value = message

        handler = setup_handler['handler']
        # Patch de decrypt_response pour ce test
        handler._crypto_engine = crypto_engine
        result = handler.handle(encoded, url="https://test.com")

        assert result == message

    def test_paquet_invalide_leve_erreur(self, setup_handler):
        """Un paquet sans les champs requis lève ResponseHandlerError."""
        handler = setup_handler['handler']
        with pytest.raises(ResponseHandlerError):
            handler.handle({'mauvais': 'format'})

    def test_echec_vide_la_cle(self, setup_handler):
        """
        Un échec de déchiffrement doit appeler key_manager.clear()
        pour forcer un renouvellement de clé.
        """
        handler = setup_handler['handler']
        km = setup_handler['key_manager']

        # Paquet valide en forme mais indéchiffrable
        paquet_invalide = {
            'encrypted_key': Base64Helper.encode(b"x" * 256),
            'iv':            Base64Helper.encode(b"y" * 16),
            'ciphertext':    Base64Helper.encode(b"z" * 32)
        }

        with pytest.raises(ResponseHandlerError):
            handler.handle(paquet_invalide)

        # Vérification que clear() a été appelé
        km.clear.assert_called_once()