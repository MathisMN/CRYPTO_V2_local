"""
keygen.py — Échange de clés Diffie-Hellman et dérivation des clés de session

Rôle : permet à deux parties de construire un secret commun sans jamais
l'envoyer sur le réseau, puis d'en dériver une clé AES et une clé HMAC.
"""

import os
import hashlib

# Nombre premier p du groupe MODP 3072 bits défini par la RFC 3526.
# Ce nombre est public et standardisé — sa taille (3072 bits) garantit
# qu'un attaquant ne peut pas retrouver la clé privée par force brute.
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16
)

# Générateur g du groupe. La valeur 2 est standard pour ce groupe RFC 3526.
DH_G = 2


def generate_dh_keypair():
    """
    Génère une paire de clés Diffie-Hellman (privée, publique).

    - Clé privée  : 256 bits aléatoires (os.urandom = source cryptographiquement sûre)
    - Clé publique: g^privée mod p  (exposé sans risque sur le réseau)

    Retourne : (private_key, public_key) sous forme d'entiers
    """
    private_key = int.from_bytes(os.urandom(32), 'big')
    public_key = pow(DH_G, private_key, DH_P)   # pow(base, exp, mod) est constant-time en Python
    return private_key, public_key


def compute_shared_secret(private_key, peer_public_key):
    """
    Calcule le secret partagé à partir de sa propre clé privée
    et de la clé publique reçue de l'autre partie.

    Principe DH :
      Alice envoie  g^a mod p   (sa clé publique)
      Bob   envoie  g^b mod p   (sa clé publique)
      Alice calcule (g^b)^a mod p = g^(ab) mod p
      Bob   calcule (g^a)^b mod p = g^(ab) mod p
      → Secret identique des deux côtés, sans jamais l'avoir transmis !

    Retourne : le secret partagé (entier de ~3072 bits)
    """
    return pow(peer_public_key, private_key, DH_P)


def derive_keys(shared_secret):
    """
    Dérive deux clés indépendantes à partir du secret DH partagé.

    On ne peut pas utiliser le secret DH directement comme clé AES :
    - il est trop grand (3072 bits vs 128 bits pour AES)
    - il n'est pas uniformément aléatoire sur tous ses bits

    On utilise SHA-256 comme fonction de dérivation (KDF simplifiée) :
    - un préfixe différent ('aes' vs 'hmac') garantit que les deux clés
      sont indépendantes même si elles viennent du même secret.

    Retourne : (aes_key, hmac_key)
      - aes_key  : 16 octets (128 bits) pour AES-128
      - hmac_key : 32 octets (256 bits) pour HMAC-SHA256
    """
    # Conversion du secret (entier) en bytes pour SHA-256
    secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')

    # Dérivation séparée avec préfixe pour éviter toute corrélation entre les deux clés
    aes_key  = hashlib.sha256(b'aes'  + secret_bytes).digest()[:16]
    hmac_key = hashlib.sha256(b'hmac' + secret_bytes).digest()

    return aes_key, hmac_key