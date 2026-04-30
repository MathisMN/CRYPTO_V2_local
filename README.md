# Chat chiffré en Python — Instructions

## Lancer le projet

### 1. Démarrer le serveur (dans un terminal)
```
python server.py
```

### 2. Connecter les clients (dans d'autres terminaux)
```
python client.py
```
Entrer un pseudo, puis écrire des messages. Taper `/quit` pour quitter.

## Architecture
| Fichier | Rôle |
|---------|------|
| `keygen.py` | Échange de clés Diffie-Hellman + dérivation SHA-256 |
| `crypto.py` | AES-128-CBC from scratch + HMAC-SHA256 |
| `server.py` | Serveur TCP multi-clients avec threading |
| `client.py` | Client TCP avec interface de chat |

## Format d'un message sur le réseau
```
[4 octets : longueur] [16 octets : IV] [chiffré AES-CBC] [32 octets : HMAC-SHA256]
```