"""
crypto.py — Implémentation from scratch de AES-128-CBC et HMAC-SHA256

Contient :
  - La S-Box AES et son inverse (tables FIPS-197)
  - La multiplication dans GF(2^8) pour MixColumns
  - L'expansion de clé (Key Schedule) AES-128
  - Les transformations AES : SubBytes, ShiftRows, MixColumns, AddRoundKey
  - Le chiffrement/déchiffrement AES bloc par bloc (128 bits)
  - Le mode CBC avec padding PKCS#7
  - HMAC-SHA256 (construction standard RFC 2104)

Seules les bibliothèques standard Python sont utilisées (os, hashlib).
"""

import os
import hashlib

# ---------------------------------------------------------------------------
# S-Box AES — Table de substitution (FIPS-197, Table 4)
#
# La S-Box est une permutation sur {0..255} définie mathématiquement dans
# le corps de Galois GF(2^8). Elle apporte la non-linéarité d'AES, ce qui
# rend le chiffrement résistant aux attaques algébriques.
# C'est une BIJECTION : chaque valeur apparaît exactement une fois.
# ---------------------------------------------------------------------------
S_BOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# S-Box inverse : INV_S_BOX[S_BOX[i]] == i pour tout i dans {0..255}
# Générée automatiquement depuis S_BOX pour éviter toute erreur de copie.
INV_S_BOX = [0] * 256
for _i in range(256):
    INV_S_BOX[S_BOX[_i]] = _i

# Constantes de round (Round Constants) pour le Key Schedule.
# RCON[i] = 2^(i-1) dans GF(2^8). Elles varient à chaque round pour
# briser la symétrie et éviter que des sous-clés identiques se répètent.
RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


# ---------------------------------------------------------------------------
# Arithmétique dans GF(2^8)
# ---------------------------------------------------------------------------

def gmul(a, b):
    """
    Multiplication de deux octets dans GF(2^8) avec le polynôme irréductible
    x^8 + x^4 + x^3 + x + 1 (0x11b).

    Utilisée par MixColumns pour mélanger les octets de chaque colonne.
    L'algorithme "multiplication russe" traite les facteurs bit par bit :
    - si le bit de poids faible de b est 1, on XOR a dans le résultat
    - on décale a vers la gauche (× x dans GF), en réduisant mod 0x1b si débordement
    - on décale b vers la droite jusqu'à épuisement
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a                          # addition dans GF(2^8) = XOR
        hi = a & 0x80                       # bit de poids fort avant décalage
        a = (a << 1) & 0xff                 # multiplication par x dans GF(2^8)
        if hi:
            a ^= 0x1b                       # réduction modulo le polynôme irréductible
        b >>= 1
    return p


# ---------------------------------------------------------------------------
# Key Schedule — Expansion de la clé principale en 11 sous-clés de round
# ---------------------------------------------------------------------------

def key_expansion(key):
    """
    Génère les 11 sous-clés de round à partir de la clé principale (16 octets).

    AES-128 utilise 10 rounds + 1 round initial, chacun nécessitant une
    sous-clé de 128 bits (4 mots de 32 bits). L'expansion produit 44 mots.

    À chaque groupe de 4 mots (nouveau round) :
    - le 1er mot subit une transformation (RotWord + SubWord + XOR RCON)
    - les 3 suivants sont simplement XORés avec le mot précédent

    Retourne : liste de 11 round_keys, chacune = liste de 4 colonnes de 4 octets
    """
    # Découpage de la clé initiale en 4 mots de 32 bits
    key_bytes = list(key)
    w = [key_bytes[4*i:4*i+4] for i in range(4)]

    for i in range(4, 44):
        temp = w[i-1][:]
        if i % 4 == 0:
            # RotWord : rotation circulaire du mot (décalage d'un octet)
            temp = [temp[1], temp[2], temp[3], temp[0]]
            # SubWord : application de la S-Box sur chaque octet
            temp = [S_BOX[b] for b in temp]
            # XOR avec la constante de round
            temp[0] ^= RCON[i // 4]
        w.append([w[i-4][j] ^ temp[j] for j in range(4)])

    # Regroupement en 11 sous-clés de 4 mots chacune
    return [w[r*4:(r+1)*4] for r in range(11)]


# ---------------------------------------------------------------------------
# Transformations AES sur l'état (matrice 4×4 d'octets)
# ---------------------------------------------------------------------------

def add_round_key(state, rk):
    """
    XOR de l'état avec la sous-clé du round courant.
    C'est la seule opération qui intègre la clé dans le calcul.
    Sans cette étape, AES serait une simple permutation sans secret.
    """
    for r in range(4):
        for c in range(4):
            state[r][c] ^= rk[c][r]


def sub_bytes(state):
    """
    Substitution non-linéaire : chaque octet est remplacé par S_BOX[octet].
    Apporte la confusion (relation complexe entre clé et chiffré).
    """
    for r in range(4):
        for c in range(4):
            state[r][c] = S_BOX[state[r][c]]


def inv_sub_bytes(state):
    """Substitution inverse avec INV_S_BOX pour le déchiffrement."""
    for r in range(4):
        for c in range(4):
            state[r][c] = INV_S_BOX[state[r][c]]


def shift_rows(state):
    """
    Décalage circulaire des lignes de la matrice d'état :
      - Ligne 0 : inchangée
      - Ligne 1 : décalée de 1 position à gauche
      - Ligne 2 : décalée de 2 positions à gauche
      - Ligne 3 : décalée de 3 positions à gauche

    Assure que chaque colonne du bloc suivant dépend des 4 colonnes
    du bloc courant → diffusion inter-colonnes.
    """
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]


def inv_shift_rows(state):
    """Décalage inverse (vers la droite) pour le déchiffrement."""
    state[1] = state[1][3:] + state[1][:3]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][1:] + state[3][:1]


def mix_columns(state):
    """
    Mélange les 4 octets de chaque colonne par multiplication matricielle
    dans GF(2^8). Chaque octet de sortie dépend des 4 octets d'entrée :
    c'est la diffusion maximale à l'intérieur d'une colonne.

    Matrice utilisée (standard AES) :
      [2 3 1 1]
      [1 2 3 1]
      [1 1 2 3]
      [3 1 1 2]
    """
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = gmul(2,s0) ^ gmul(3,s1) ^ s2          ^ s3
        state[1][c] = s0         ^ gmul(2,s1) ^ gmul(3,s2)  ^ s3
        state[2][c] = s0         ^ s1          ^ gmul(2,s2)  ^ gmul(3,s3)
        state[3][c] = gmul(3,s0) ^ s1          ^ s2          ^ gmul(2,s3)


def inv_mix_columns(state):
    """
    MixColumns inverse avec la matrice inverse pour le déchiffrement :
      [14 11 13  9]
      [ 9 14 11 13]
      [13  9 14 11]
      [11 13  9 14]
    """
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = gmul(0x0e,s0) ^ gmul(0x0b,s1) ^ gmul(0x0d,s2) ^ gmul(0x09,s3)
        state[1][c] = gmul(0x09,s0) ^ gmul(0x0e,s1) ^ gmul(0x0b,s2) ^ gmul(0x0d,s3)
        state[2][c] = gmul(0x0d,s0) ^ gmul(0x09,s1) ^ gmul(0x0e,s2) ^ gmul(0x0b,s3)
        state[3][c] = gmul(0x0b,s0) ^ gmul(0x0d,s1) ^ gmul(0x09,s2) ^ gmul(0x0e,s3)


# ---------------------------------------------------------------------------
# Conversion bloc ↔ matrice d'état AES
# ---------------------------------------------------------------------------

def bytes_to_state(block):
    """
    Convertit 16 octets en matrice d'état AES 4×4.
    AES remplit la matrice colonne par colonne (ordre column-major).
    state[ligne][colonne] = block[ligne + 4*colonne]
    """
    return [[block[r + 4*c] for c in range(4)] for r in range(4)]


def state_to_bytes(state):
    """Reconvertit la matrice d'état en séquence de 16 octets (column-major)."""
    return bytes([state[r][c] for c in range(4) for r in range(4)])


# ---------------------------------------------------------------------------
# Chiffrement / Déchiffrement AES d'un seul bloc de 128 bits
# ---------------------------------------------------------------------------

def aes_encrypt_block(block, round_keys):
    """
    Chiffre un bloc de 16 octets avec AES-128.

    Structure :
      1. AddRoundKey initial (round 0)
      2. 9 rounds complets : SubBytes → ShiftRows → MixColumns → AddRoundKey
      3. Round final (sans MixColumns) : SubBytes → ShiftRows → AddRoundKey

    Retourne : 16 octets chiffrés
    """
    state = bytes_to_state(block)
    add_round_key(state, round_keys[0])

    for rnd in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])

    # Round final : pas de MixColumns (garantit la symétrie chiffrement/déchiffrement)
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[10])

    return state_to_bytes(state)


def aes_decrypt_block(block, round_keys):
    """
    Déchiffre un bloc de 16 octets avec AES-128.

    Les transformations inverses sont appliquées en ordre inverse.
    Remarque : InvShiftRows avant InvSubBytes (équivalent mathématiquement
    à InvSubBytes avant InvShiftRows, car elles opèrent indépendamment).

    Retourne : 16 octets en clair
    """
    state = bytes_to_state(block)
    add_round_key(state, round_keys[10])    # on commence par la dernière sous-clé

    for rnd in range(9, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[rnd])
        inv_mix_columns(state)

    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])

    return state_to_bytes(state)


# ---------------------------------------------------------------------------
# Padding PKCS#7
# ---------------------------------------------------------------------------

def pkcs7_pad(data):
    """
    Complète les données pour qu'elles soient un multiple de 16 octets.
    La valeur ajoutée est le nombre d'octets de padding.
    Ex : "hello" (5 octets) → "hello" + 11 octets de valeur 0x0b
    Si les données font déjà un multiple de 16, on ajoute un bloc entier
    de 16 × 0x10 (indispensable pour que le dépadding soit non-ambigu).
    """
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data):
    """
    Retire le padding PKCS#7 et vérifie sa cohérence.
    Lève ValueError si le padding est invalide (données corrompues ou altérées).
    """
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Padding PKCS#7 invalide")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Padding PKCS#7 corrompu")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# Mode CBC (Cipher Block Chaining)
# ---------------------------------------------------------------------------

def cbc_encrypt(plaintext, key, iv):
    """
    Chiffre un message de longueur arbitraire en mode CBC avec AES-128.

    Principe du chaînage :
      C[0] = AES_encrypt(P[0] XOR IV)
      C[i] = AES_encrypt(P[i] XOR C[i-1])

    Avantage : même si deux blocs en clair sont identiques, leurs chiffrés
    sont différents (car chacun dépend de tous les blocs précédents).

    L'IV doit être ALÉATOIRE et UNIQUE pour chaque message (généré avec
    os.urandom(16) côté client/serveur).

    Retourne : le chiffré (sans l'IV, qui est envoyé séparément en tête)
    """
    padded = pkcs7_pad(plaintext)
    rk = key_expansion(key)
    ct = b''
    prev = iv                               # le premier "bloc précédent" est l'IV

    for i in range(0, len(padded), 16):
        # XOR du bloc en clair avec le chiffré précédent (chaînage)
        block = bytes(a ^ b for a, b in zip(padded[i:i+16], prev))
        enc = aes_encrypt_block(block, rk)
        ct += enc
        prev = enc                          # le chiffré courant devient le "précédent"

    return ct


def cbc_decrypt(ciphertext, key, iv):
    """
    Déchiffre un message chiffré en mode CBC avec AES-128.

    Principe inverse :
      P[0] = AES_decrypt(C[0]) XOR IV
      P[i] = AES_decrypt(C[i]) XOR C[i-1]

    Note : on peut déchiffrer en parallèle (chaque bloc ne dépend que du
    chiffré précédent, pas du déchiffrement précédent).

    Retourne : le texte en clair original (après retrait du padding)
    """
    rk = key_expansion(key)
    pt = b''
    prev = iv

    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        dec = aes_decrypt_block(block, rk)
        pt += bytes(a ^ b for a, b in zip(dec, prev))
        prev = block                        # le bloc chiffré devient le "précédent"

    return pkcs7_unpad(pt)


# ---------------------------------------------------------------------------
# HMAC-SHA256 — Vérification d'intégrité (RFC 2104)
# ---------------------------------------------------------------------------

def hmac_sha256(key, message):
    """
    Calcule le HMAC-SHA256 d'un message avec une clé secrète.

    Construction standard (RFC 2104) :
      HMAC(K, M) = SHA256( (K XOR opad) || SHA256( (K XOR ipad) || M ) )

    Où :
      opad = 0x5c répété 64 fois  (outer padding)
      ipad = 0x36 répété 64 fois  (inner padding)

    Garanties :
      - Intégrité : toute modification du message change le HMAC
      - Authenticité : sans la clé secrète, impossible de forger un HMAC valide
      - Résistance aux attaques par extension de longueur (contrairement à SHA256 seul)

    Retourne : 32 octets (256 bits) de MAC
    """
    block_size = 64     # taille de bloc interne de SHA-256

    # Si la clé est trop longue, on la hache d'abord
    if len(key) > block_size:
        key = hashlib.sha256(key).digest()

    # Complétion de la clé à 64 octets avec des zéros
    key = key + b'\x00' * (block_size - len(key))

    # Construction des deux clés dérivées
    o_key = bytes(b ^ 0x5c for b in key)   # outer key
    i_key = bytes(b ^ 0x36 for b in key)   # inner key

    # Double hachage
    inner = hashlib.sha256(i_key + message).digest()
    return hashlib.sha256(o_key + inner).digest()