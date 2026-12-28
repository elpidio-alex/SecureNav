# =============================================================================
# test_middleware.py — Tests unitaires des composants du middleware
#
# Teste dans l'ordre :
#   1. Settings       — chargement de la configuration
#   2. KMSClient      — chargement des clés RSA (mode local)
#   3. KeyLoader      — cache singleton des clés
#   4. LogManager     — écriture des logs structurés
#   5. AILogSender    — analyse locale des logs (mode test)
#   6. Decryptor      — déchiffrement des requêtes
#   7. Encryptor      — rechiffrement des réponses
#   8. RequestForwarder — transmission au backend (mocké)
#
# Lancement :
#   python -m pytest tests/test_middleware.py -v
# =============================================================================

import pytest
import json
import os
import tempfile
from unittest.mock import MagicMock, patch

from middleware.config.settings import Settings
from middleware.logging.log_manager import LogManager
from middleware.logging.ai_log_sender import AILogSender
from middleware.core.decryptor import Decryptor, DecryptorError
from middleware.core.encryptor import Encryptor, EncryptorError
from middleware.core.request_forwarder import RequestForwarder, RequestForwarderError
from shared_crypto.rsa_handler import RSAHandler
from shared_crypto.hybrid_cipher import HybridCipher
from extension.utils.base64_helper import Base64Helper


# =============================================================================
# TESTS Settings
# =============================================================================

class TestSettings:
    """Tests pour Settings."""

    def test_get_valeur_defaut(self):
        """Settings.get() retourne la valeur par défaut si non définie."""
        # KMS_MODE a une valeur par défaut 'local'
        assert Settings.get("KMS_MODE") in ("local", "aws")

    def test_get_bool_true(self):
        """get_bool() retourne True pour 'true'."""
        with patch.dict(os.environ, {"TEST_BOOL": "true"}):
            assert Settings.get_bool("TEST_BOOL") is True

    def test_get_bool_false(self):
        """get_bool() retourne False pour 'false'."""
        with patch.dict(os.environ, {"TEST_BOOL": "false"}):
            assert Settings.get_bool("TEST_BOOL") is False

    def test_get_int_valide(self):
        """get_int() convertit correctement en entier."""
        with patch.dict(os.environ, {"TEST_INT": "8443"}):
            assert Settings.get_int("TEST_INT") == 8443

    def test_summary_ne_retourne_pas_secrets(self):
        """summary() ne doit pas contenir de clés sensibles."""
        summary = Settings.summary()
        assert 'ANTHROPIC_API_KEY' not in summary
        assert 'AWS_SECRET_ACCESS_KEY' not in summary


# =============================================================================
# TESTS LogManager
# =============================================================================

class TestLogManager:
    """Tests pour LogManager."""

    @pytest.fixture
    def log_manager(self, tmp_path):
        """Fixture — LogManager avec répertoire temporaire."""
        with patch.dict(os.environ, {
            "LOG_DIR":        str(tmp_path),
            "LOG_LEVEL":      "DEBUG",
            "LOG_MAX_BYTES":  "10485760",
            "LOG_BACKUP_COUNT": "5",
            "DEBUG_MODE":     "true"
        }):
            return LogManager()

    def test_ecriture_log_info(self, log_manager):
        """log_manager.info() ne lève pas d'erreur."""
        log_manager.info("TestComponent", "Message de test")

    def test_ecriture_log_avec_details(self, log_manager):
        """log_manager.info() avec details fonctionne."""
        log_manager.info(
            "TestComponent",
            "Message avec détails",
            details={"cle": "valeur", "nombre": 42}
        )

    def test_log_request(self, log_manager):
        """log_request() enregistre une requête HTTP."""
        log_manager.log_request(
            method="POST",
            url="/api/test",
            status="success",
            client_ip="192.168.1.1",
            duration_ms=12.5
        )

    def test_log_security_event(self, log_manager):
        """log_security_event() enregistre un événement de sécurité."""
        log_manager.log_security_event(
            event_type="repeated_decryption_failures",
            details={"client_ip": "10.0.0.1", "count": 5}
        )

    def test_get_recent_logs_retourne_liste(self, log_manager):
        """get_recent_logs() retourne une liste même si vide."""
        logs = log_manager.get_recent_logs(10)
        assert isinstance(logs, list)

    def test_logs_en_json(self, log_manager, tmp_path):
        """Vérifie que les logs sont écrits en JSON valide."""
        log_manager.info("Test", "message json", details={"k": "v"})
        logs = log_manager.get_recent_logs(10)

        for entry in logs:
            assert 'timestamp' in entry
            assert 'level' in entry
            assert 'component' in entry
            assert 'message' in entry


# =============================================================================
# TESTS AILogSender (mode local uniquement)
# =============================================================================

class TestAILogSender:
    """Tests pour AILogSender en mode local (AI_LOGS_ENABLED=false)."""

    @pytest.fixture
    def sender(self, tmp_path):
        """Fixture — AILogSender en mode local avec LogManager mocké."""
        log_manager = MagicMock()
        log_manager.get_recent_logs.return_value = [
            {
                "timestamp": "2026-05-19T10:00:00Z",
                "level":     "ERROR",
                "component": "Decryptor",
                "message":   "Échec du déchiffrement",
                "details":   {"client_ip": "10.0.0.1"}
            },
            {
                "timestamp": "2026-05-19T10:00:01Z",
                "level":     "INFO",
                "component": "MiddlewareApp",
                "message":   "Requête traitée avec succès"
            }
        ]

        with patch.dict(os.environ, {
            "AI_LOGS_ENABLED": "false",
            "LOG_DIR":         str(tmp_path)
        }):
            return AILogSender(log_manager)

    def test_analyse_locale_retourne_rapport(self, sender):
        """analyze() en mode local retourne un rapport structuré."""
        rapport = sender.analyze()

        assert 'mode' in rapport
        assert rapport['mode'] == 'local'
        assert 'timestamp' in rapport
        assert 'logs_analyzed' in rapport
        assert 'analysis' in rapport
        assert 'warnings' in rapport

    def test_warnings_detectes(self, sender):
        """Les logs ERROR doivent apparaître dans les warnings."""
        rapport = sender.analyze()
        # Le log ERROR doit être détecté comme suspect
        assert len(rapport['warnings']) >= 1

    def test_analyse_sans_logs(self):
        """analyze() sans logs retourne un rapport vide proprement."""
        lm = MagicMock()
        lm.get_recent_logs.return_value = []

        with patch.dict(os.environ, {"AI_LOGS_ENABLED": "false", "LOG_DIR": "/tmp"}):
            sender = AILogSender(lm)
            rapport = sender.analyze()

        assert rapport['logs_analyzed'] == 0


# =============================================================================
# TESTS Decryptor
# =============================================================================

class TestDecryptor:
    """Tests pour Decryptor."""

    @pytest.fixture
    def setup(self):
        """
        Fixture — prépare un Decryptor avec une vraie paire RSA
        et un paquet chiffré valide.
        """
        # Génération paire RSA
        rsa = RSAHandler()
        rsa.generate_key_pair()

        # Mock KeyLoader
        key_loader = MagicMock()
        key_loader.get_rsa_handler.return_value = rsa

        # Mock LogManager
        log_manager = MagicMock()

        decryptor = Decryptor(key_loader, log_manager)

        # Génération d'un paquet chiffré valide
        message = b"requete HTTP originale"
        cipher = HybridCipher()
        cipher.load_public_key(rsa.get_public_key_pem())
        packet = cipher.encrypt(message)
        encoded_packet = Base64Helper.encode_packet(packet)

        return {
            'decryptor':      decryptor,
            'encoded_packet': encoded_packet,
            'message':        message,
            'log_manager':    log_manager
        }

    def test_dechiffrement_valide(self, setup):
        """Déchiffre un paquet valide et retourne le message original."""
        result = setup['decryptor'].decrypt(
            setup['encoded_packet'],
            client_ip="192.168.1.1"
        )
        assert result == setup['message']

    def test_paquet_malforme(self, setup):
        """Un paquet sans 'ciphertext' lève DecryptorError."""
        paquet_invalide = {
            'encrypted_key': 'x',
            'iv':            'y'
        }
        with pytest.raises(DecryptorError):
            setup['decryptor'].decrypt(paquet_invalide)

    def test_stats_apres_succes(self, setup):
        """Les stats comptent correctement les succès."""
        setup['decryptor'].decrypt(setup['encoded_packet'], "127.0.0.1")
        stats = setup['decryptor'].get_stats()
        assert stats['decrypted'] == 1
        assert stats['failed'] == 0

    def test_echecs_repetees_log_securite(self, setup):
        """
        5 échecs consécutifs depuis la même IP doivent déclencher
        un log_security_event.
        """
        lm = setup['log_manager']
        decryptor = setup['decryptor']
        paquet_invalide = {'encrypted_key': 'x', 'iv': 'y', 'ciphertext': 'z'}

        for _ in range(5):
            try:
                decryptor.decrypt(paquet_invalide, client_ip="10.0.0.1")
            except DecryptorError:
                pass

        lm.log_security_event.assert_called()


# =============================================================================
# TESTS Encryptor
# =============================================================================

class TestEncryptor:
    """Tests pour Encryptor."""

    @pytest.fixture
    def encryptor(self):
        """Fixture — Encryptor avec LogManager mocké."""
        return Encryptor(MagicMock())

    @pytest.fixture
    def rsa_pair(self):
        """Fixture — paire RSA pour tests asymétriques."""
        rsa = RSAHandler()
        rsa.generate_key_pair()
        return {
            'public':  rsa.get_public_key_pem(),
            'private': rsa.get_private_key_pem()
        }

    def test_chiffrement_symetrique(self, encryptor):
        """encrypt() sans clé publique cliente fonctionne en mode symétrique."""
        packet = encryptor.encrypt(b"reponse du backend")
        assert 'ciphertext' in packet
        assert packet.get('mode') == 'symmetric'

    def test_chiffrement_asymetrique(self, encryptor, rsa_pair):
        """encrypt() avec clé publique cliente fonctionne en mode asymétrique."""
        packet = encryptor.encrypt(
            b"reponse confidentielle",
            client_public_key_pem=rsa_pair['public']
        )
        assert 'ciphertext' in packet
        assert packet.get('mode') == 'asymmetric'

    def test_pipeline_asymetrique_complet(self, encryptor, rsa_pair):
        """
        Chiffre une réponse avec Encryptor (mode asymétrique)
        et la déchiffre avec HybridCipher.
        """
        message = b"reponse confidentielle du backend"

        encoded = encryptor.encrypt(message, client_public_key_pem=rsa_pair['public'])

        # Décodage et déchiffrement
        packet = Base64Helper.decode_packet({
            k: v for k, v in encoded.items()
            if k in ('encrypted_key', 'iv', 'ciphertext')
        })

        cipher = HybridCipher()
        cipher.load_private_key(rsa_pair['private'])
        result = cipher.decrypt(packet)

        assert result == message

    def test_stats(self, encryptor):
        """Les stats sont mises à jour après chaque chiffrement."""
        encryptor.encrypt(b"reponse 1")
        encryptor.encrypt(b"reponse 2")
        stats = encryptor.get_stats()
        assert stats['encrypted'] == 2


# =============================================================================
# TEST D'INTEGRATION — Pipeline complet Extension → Middleware
# =============================================================================

class TestPipelineComplet:
    """
    Test d'intégration du pipeline complet.
    Simule une requête complète de bout en bout :
    Extension → Middleware → Backend → Middleware → Extension
    """

    def test_pipeline_bout_en_bout(self):
        """
        Test le pipeline complet sans mock pour les composants crypto.
        Seul le backend et le réseau sont mockés.
        """
        # Génération d'une paire RSA (comme le ferait KMSClient)
        rsa = RSAHandler()
        rsa.generate_key_pair()
        public_pem  = rsa.get_public_key_pem()
        private_pem = rsa.get_private_key_pem()

        # ── Côté EXTENSION ──────────────────────────────────────────────
        # Simulation de RequestInterceptor
        requete_originale = json.dumps({
            "action": "get_user_data",
            "user_id": 42
        }).encode('utf-8')

        cipher_ext = HybridCipher()
        cipher_ext.load_public_key(public_pem)
        packet = cipher_ext.encrypt(requete_originale)
        encoded_packet = Base64Helper.encode_packet(packet)

        # ── Côté MIDDLEWARE — Réception ─────────────────────────────────
        # Simulation de Decryptor
        key_loader = MagicMock()
        key_loader.get_rsa_handler.return_value = rsa
        log_manager = MagicMock()

        decryptor = Decryptor(key_loader, log_manager)
        requete_dechiffree = decryptor.decrypt(encoded_packet, "127.0.0.1")

        # Vérification : le middleware récupère la requête originale
        assert requete_dechiffree == requete_originale

        # ── Côté BACKEND ─────────────────────────────────────────────────
        # Simulation de la réponse du backend
        reponse_backend = json.dumps({
            "user_id": 42,
            "name": "Alice",
            "email": "alice@securenav.com"
        }).encode('utf-8')

        # ── Côté MIDDLEWARE — Réponse ────────────────────────────────────
        # Simulation de Encryptor
        encryptor = Encryptor(log_manager)
        reponse_chiffree = encryptor.encrypt(
            reponse_backend,
            client_public_key_pem=public_pem
        )

        # ── Côté EXTENSION — Déchiffrement réponse ───────────────────────
        # Simulation de ResponseHandler
        packet_reponse = Base64Helper.decode_packet({
            k: v for k, v in reponse_chiffree.items()
            if k in ('encrypted_key', 'iv', 'ciphertext')
        })

        cipher_final = HybridCipher()
        cipher_final.load_private_key(private_pem)
        reponse_finale = cipher_final.decrypt(packet_reponse)

        # Vérification finale
        reponse_json = json.loads(reponse_finale.decode('utf-8'))
        assert reponse_json['user_id'] == 42
        assert reponse_json['name'] == "Alice"