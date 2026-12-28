"""Exceptions du protocole SecureNav."""


class ProtocolError(Exception):
    """
    Trame refusée. `code` est le seul détail renvoyé au client : il ne doit
    jamais révéler à quelle étape le déchiffrement a échoué.
    """

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code
