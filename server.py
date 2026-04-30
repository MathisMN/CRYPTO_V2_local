"""
server.py — Serveur TCP multi-clients pour le chat chiffré

Rôle :
  - Accepte les connexions des clients
  - Effectue un handshake Diffie-Hellman avec chaque client (clés de session distinctes)
  - Reçoit les messages chiffrés, vérifie leur intégrité (HMAC), les déchiffre
  - Re-chiffre chaque message avec la clé du destinataire et le retransmet

Architecture : un thread par client (threading.Thread), dictionnaire partagé
protégé par un verrou (threading.Lock) pour éviter les conditions de course.

Limitation connue : le serveur voit les messages en clair (relais de confiance).
Pour du chiffrement de bout en bout, il faudrait que les clients chiffrent
directement avec la clé publique du destinataire (architecture Signal).
"""

import socket
import threading
import os
import struct
from keygen import generate_dh_keypair, compute_shared_secret, derive_keys
from crypto import cbc_encrypt, cbc_decrypt, hmac_sha256

HOST = '0.0.0.0'    # écoute sur toutes les interfaces réseau
PORT = 5000

# Dictionnaire des clients connectés :
# { username: { 'sock': socket, 'aes_key': bytes, 'hmac_key': bytes } }
clients = {}
clients_lock = threading.Lock()     # protège l'accès concurrent au dictionnaire


# ---------------------------------------------------------------------------
# Fonctions réseau utilitaires
# ---------------------------------------------------------------------------

def recvall(sock, n):
    """
    Lit exactement n octets depuis le socket.
    Nécessaire car TCP peut fragmenter les données en plusieurs paquets.
    Retourne None si la connexion est fermée avant la réception complète.
    """
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data


def send_framed(sock, data):
    """
    Envoie un message avec son en-tête de longueur (4 octets big-endian).
    Format : [longueur sur 4 octets][données]
    Permet au destinataire de savoir exactement combien d'octets lire.
    """
    sock.sendall(struct.pack('>I', len(data)) + data)


def recv_framed(sock):
    """
    Reçoit un message encadré : lit d'abord la longueur, puis les données.
    Retourne None si la connexion est fermée.
    """
    raw_len = recvall(sock, 4)
    if not raw_len:
        return None
    length = struct.unpack('>I', raw_len)[0]
    return recvall(sock, length)


# ---------------------------------------------------------------------------
# Diffusion des messages aux autres clients
# ---------------------------------------------------------------------------

def broadcast(sender_name, plaintext_bytes):
    """
    Chiffre et envoie plaintext_bytes à tous les clients sauf l'expéditeur.

    Chaque client ayant sa propre clé de session (DH distinct), le message
    est re-chiffré individuellement pour chaque destinataire avec un IV
    aléatoire unique.

    Le serveur voit ici le clair (limitation architecturale — voir module docstring).
    """
    with clients_lock:
        targets = list(clients.items())     # copie pour éviter de tenir le verrou pendant l'envoi

    for name, info in targets:
        if name == sender_name:
            continue                        # ne pas renvoyer le message à son expéditeur
        try:
            iv = os.urandom(16)             # IV aléatoire frais pour chaque destinataire
            ct = cbc_encrypt(plaintext_bytes, info['aes_key'], iv)
            mac = hmac_sha256(info['hmac_key'], iv + ct)
            send_framed(info['sock'], iv + ct + mac)
        except Exception:
            pass                            # le client s'est peut-être déconnecté entre-temps


# ---------------------------------------------------------------------------
# Gestion d'un client (exécutée dans un thread dédié)
# ---------------------------------------------------------------------------

def handle_client(conn, addr):
    """
    Gère l'intégralité du cycle de vie d'une connexion client :
      1. Réception du pseudo
      2. Handshake Diffie-Hellman → dérivation des clés de session
      3. Boucle de réception des messages chiffrés
      4. Vérification HMAC + déchiffrement + broadcast
      5. Nettoyage à la déconnexion

    Chaque client tourne dans son propre thread (démarré dans main()).
    """
    username = None
    try:
        # Étape 1 : réception du pseudo du client
        username_data = recv_framed(conn)
        if not username_data:
            return
        username = username_data.decode('utf-8')

        # Étape 2 : handshake Diffie-Hellman
        # Le serveur génère sa propre paire DH pour ce client
        priv, pub = generate_dh_keypair()
        send_framed(conn, pub.to_bytes(384, 'big'))     # envoi de la clé publique du serveur

        # Réception de la clé publique du client
        client_pub_data = recv_framed(conn)
        if not client_pub_data:
            return
        client_pub = int.from_bytes(client_pub_data, 'big')

        # Calcul du secret partagé et dérivation des clés de session
        shared = compute_shared_secret(priv, client_pub)
        aes_key, hmac_key = derive_keys(shared)

        # Enregistrement du client dans le dictionnaire partagé
        with clients_lock:
            clients[username] = {'sock': conn, 'aes_key': aes_key, 'hmac_key': hmac_key}

        print(f"[+] {username} connecté depuis {addr} — handshake DH OK, clés dérivées")
        broadcast('__server__', f"*** {username} a rejoint le chat ***".encode('utf-8'))

        # Étape 3 : boucle de réception des messages
        while True:
            payload = recv_framed(conn)
            if payload is None:
                break   # connexion fermée proprement par le client

            # Découpage du payload : IV (16 octets) | chiffré | HMAC (32 octets)
            iv  = payload[:16]
            mac = payload[-32:]
            ct  = payload[16:-32]

            # Étape 4a : vérification de l'intégrité HMAC
            # Si le HMAC ne correspond pas, le message a été altéré → on coupe la connexion
            expected_mac = hmac_sha256(hmac_key, iv + ct)
            if expected_mac != mac:
                print(f"[!] HMAC invalide de {username} — message rejeté, connexion coupée")
                break

            # Étape 4b : déchiffrement (nécessaire pour le routage)
            plaintext = cbc_decrypt(ct, aes_key, iv)

            # On ne loggue PAS le contenu du message pour limiter l'exposition
            with clients_lock:
                n_clients = len(clients)
            print(f"[{username}] → message chiffré reçu ({len(payload)} octets), "
                  f"HMAC vérifié ✓, retransmis à {n_clients - 1} client(s)")

            # Étape 4c : retransmission aux autres clients (re-chiffrement individuel)
            broadcast(username, f"{username}: {plaintext.decode('utf-8')}".encode('utf-8'))

    except Exception as e:
        print(f"[!] Erreur ({username}): {e}")
    finally:
        # Étape 5 : nettoyage systématique à la déconnexion
        if username:
            with clients_lock:
                clients.pop(username, None)
            conn.close()
            print(f"[-] {username} déconnecté")
            broadcast('__server__', f"*** {username} a quitté le chat ***".encode('utf-8'))
        else:
            conn.close()


# ---------------------------------------------------------------------------
# Point d'entrée — démarrage du serveur
# ---------------------------------------------------------------------------

def main():
    """
    Crée le socket serveur, accepte les connexions en boucle et
    délègue chaque client à un thread indépendant (daemon=True : les threads
    s'arrêtent automatiquement quand le programme principal se termine).
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)    # réutilisation immédiate du port
    server.bind((HOST, PORT))
    server.listen(10)   # file d'attente de 10 connexions maximum

    print(f"[*] Serveur démarré sur {HOST}:{PORT}")
    print(f"[*] Note : le serveur voit les messages en clair (relais de confiance)")
    print(f"[*]        → les données réseau sont chiffrées (AES-128-CBC + HMAC)\n")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
        t.start()


if __name__ == '__main__':
    main()