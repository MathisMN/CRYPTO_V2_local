"""
client.py — Client TCP pour le chat chiffré

Rôle :
  - Se connecte au serveur et effectue le handshake Diffie-Hellman
  - Chiffre chaque message avec AES-128-CBC avant envoi
  - Calcule et joint un HMAC-SHA256 pour garantir l'intégrité
  - Reçoit les messages chiffrés, vérifie le HMAC, déchiffre et affiche

Architecture : deux threads parallèles
  - Thread principal : lecture du clavier et envoi des messages
  - Thread de réception : écoute continue du socket et affichage
"""

import socket
import threading
import os
import struct
from keygen import generate_dh_keypair, compute_shared_secret, derive_keys
from crypto import cbc_encrypt, cbc_decrypt, hmac_sha256

HOST = '127.0.0.1'  # adresse du serveur (localhost pour les tests)
PORT = 5000


# ---------------------------------------------------------------------------
# Fonctions réseau utilitaires (identiques côté serveur)
# ---------------------------------------------------------------------------

def recvall(sock, n):
    """Lit exactement n octets depuis le socket (gère la fragmentation TCP)."""
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data


def send_framed(sock, data):
    """Envoie un message précédé de sa longueur sur 4 octets (big-endian)."""
    sock.sendall(struct.pack('>I', len(data)) + data)


def recv_framed(sock):
    """Reçoit un message encadré : longueur puis données."""
    raw_len = recvall(sock, 4)
    if not raw_len:
        return None
    length = struct.unpack('>I', raw_len)[0]
    return recvall(sock, length)


# ---------------------------------------------------------------------------
# Thread de réception (tourne en parallèle de la saisie clavier)
# ---------------------------------------------------------------------------

def receive_loop(sock, aes_key, hmac_key):
    """
    Boucle bloquante qui attend des messages du serveur en permanence.
    S'exécute dans un thread séparé pour ne pas bloquer la saisie utilisateur.

    Pour chaque message reçu :
      1. Découpage : IV | chiffré | HMAC
      2. Vérification HMAC — rejet si invalide (données altérées)
      3. Déchiffrement AES-128-CBC
      4. Affichage du message en clair
    """
    while True:
        try:
            payload = recv_framed(sock)
            if payload is None:
                # Le serveur a fermé la connexion
                print("\n[!] Connexion fermée par le serveur.")
                os._exit(0)     # arrêt propre de tous les threads

            # Découpage du payload reçu
            iv  = payload[:16]
            mac = payload[-32:]
            ct  = payload[16:-32]

            # Vérification de l'intégrité avant déchiffrement
            # (on ne déchiffre JAMAIS un message dont le HMAC est invalide)
            expected_mac = hmac_sha256(hmac_key, iv + ct)
            if expected_mac != mac:
                print("\n[!] Message rejeté : HMAC invalide (données altérées en transit).")
                continue

            # Déchiffrement et affichage
            plaintext = cbc_decrypt(ct, aes_key, iv)
            print(f"\n{plaintext.decode('utf-8')}\nVous: ", end='', flush=True)

        except Exception as e:
            print(f"\n[!] Erreur de réception: {e}")
            break


# ---------------------------------------------------------------------------
# Point d'entrée — connexion et boucle d'envoi
# ---------------------------------------------------------------------------

def main():
    """
    Séquence de démarrage du client :
      1. Saisie du pseudo
      2. Connexion TCP au serveur
      3. Handshake Diffie-Hellman → dérivation des clés de session
      4. Lancement du thread de réception
      5. Boucle d'envoi des messages saisis par l'utilisateur
    """
    # Étape 1 : saisie du pseudo
    username = input("Votre pseudo: ").strip()
    if not username:
        print("Pseudo invalide.")
        return

    # Étape 2 : connexion TCP
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((HOST, PORT))
    except ConnectionRefusedError:
        print(f"[!] Impossible de se connecter à {HOST}:{PORT}. Le serveur est-il lancé ?")
        return

    # Envoi du pseudo (en clair, avant l'établissement du chiffrement)
    send_framed(sock, username.encode('utf-8'))

    # Étape 3 : handshake Diffie-Hellman
    # Réception de la clé publique DH du serveur
    server_pub_data = recv_framed(sock)
    server_pub = int.from_bytes(server_pub_data, 'big')

    # Génération de notre propre paire DH et envoi de la clé publique
    priv, pub = generate_dh_keypair()
    send_framed(sock, pub.to_bytes(384, 'big'))

    # Calcul du secret partagé et dérivation des clés de session
    # À ce stade, le serveur et le client ont les mêmes aes_key et hmac_key
    # sans qu'elles aient jamais transité sur le réseau.
    shared = compute_shared_secret(priv, server_pub)
    aes_key, hmac_key = derive_keys(shared)

    print(f"[*] Connecté en tant que '{username}'. Chiffrement AES-128-CBC actif.")
    print("[*] Tapez votre message et appuyez sur Entrée. '/quit' pour quitter.\n")

    # Étape 4 : lancement du thread de réception en arrière-plan
    # daemon=True : le thread s'arrête automatiquement quand le programme principal se termine
    t = threading.Thread(target=receive_loop, args=(sock, aes_key, hmac_key), daemon=True)
    t.start()

    # Étape 5 : boucle d'envoi des messages
    try:
        while True:
            print("Vous: ", end='', flush=True)
            message = input()

            if message.lower() == '/quit':
                break

            if not message.strip():
                continue    # ignorer les messages vides

            # Chiffrement du message
            iv = os.urandom(16)                         # IV aléatoire unique pour ce message
            ct = cbc_encrypt(message.encode('utf-8'), aes_key, iv)

            # Calcul du HMAC sur (IV + chiffré) — protège aussi l'IV contre la modification
            mac = hmac_sha256(hmac_key, iv + ct)

            # Envoi : [longueur][IV][chiffré][HMAC]
            send_framed(sock, iv + ct + mac)

    except (KeyboardInterrupt, EOFError):
        pass    # Ctrl+C ou fin de fichier : on sort proprement

    finally:
        sock.close()
        print("\n[*] Déconnecté.")


if __name__ == '__main__':
    main()