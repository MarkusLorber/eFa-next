# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
# SPDX-License-Identifier: AGPL-3.0-or-later
"""D3: held mail encrypted at rest, with a key pair per tenant. The writer (efa-maillog) knows only the public keys; the private
keys are for root, so only efactl reads a held mail. One AES-256-GCM key per mail, wrapped for each tenant of its recipients
with X25519 and HKDF-SHA256. A file without the mark is an older plain one and is read as it is.

6.0.0.9 (post-quantum, against "store now, decrypt later"): where OpenSSL has ML-KEM-768 (3.5, EL9 and EL10) the key of a tenant
is hybrid: X25519 and ML-KEM-768, the wrap key derived from both secrets, so it stays safe while either one holds. The public key
is then the X25519 key followed by the ML-KEM key; the private key file has the ML-KEM key as a second PEM block. Mails sealed
with the X25519 key alone stay readable, as the X25519 part of the key does not change."""
import base64
import ctypes
import ctypes.util
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b'EFAQ1\n'
INFO = b'eFa-next quarantine 1'
INFO_HYBRID = b'eFa-next quarantine 2 X25519+ML-KEM-768'
KEM = b'ML-KEM-768'
KEM_PUBLIC, KEM_PRIVATE, KEM_CIPHERTEXT = 1184, 2400, 1088
KEM_BEGIN, KEM_END = b'-----BEGIN EFA ML-KEM-768 PRIVATE KEY-----', b'-----END EFA ML-KEM-768 PRIVATE KEY-----'


class _Kem:
    """ML-KEM-768 of OpenSSL 3.5 (libcrypto) through ctypes: python3-cryptography of EL9 has no ML-KEM. Not available: None."""
    def __init__(self):
        vp, sz, cp, i = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int
        self.lib = lib = ctypes.CDLL(ctypes.util.find_library('crypto') or 'libcrypto.so.3')
        for name, res, args in (('EVP_PKEY_CTX_new_from_name', vp, [vp, cp, cp]), ('EVP_PKEY_keygen_init', i, [vp]),
                                ('EVP_PKEY_generate', i, [vp, ctypes.POINTER(vp)]),
                                ('EVP_PKEY_get_raw_public_key', i, [vp, cp, ctypes.POINTER(sz)]),
                                ('EVP_PKEY_get_raw_private_key', i, [vp, cp, ctypes.POINTER(sz)]),
                                ('EVP_PKEY_new_raw_public_key_ex', vp, [vp, cp, cp, cp, sz]),
                                ('EVP_PKEY_new_raw_private_key_ex', vp, [vp, cp, cp, cp, sz]),
                                ('EVP_PKEY_CTX_new_from_pkey', vp, [vp, vp, cp]), ('EVP_PKEY_encapsulate_init', i, [vp, vp]),
                                ('EVP_PKEY_encapsulate', i, [vp, cp, ctypes.POINTER(sz), cp, ctypes.POINTER(sz)]),
                                ('EVP_PKEY_decapsulate_init', i, [vp, vp]), ('EVP_PKEY_decapsulate', i, [vp, cp, ctypes.POINTER(sz), cp, sz]),
                                ('EVP_PKEY_free', None, [vp]), ('EVP_PKEY_CTX_free', None, [vp])):
            function = getattr(lib, name)
            function.restype, function.argtypes = res, args
        self.generate()  # raises where OpenSSL has no ML-KEM-768

    def _raw(self, getter, key, size):
        buffer, length = ctypes.create_string_buffer(size), ctypes.c_size_t(size)
        if getter(key, buffer, ctypes.byref(length)) != 1 or length.value != size:
            raise ValueError('ML-KEM-768: key not readable')
        return buffer.raw

    def _with_ctx(self, key, work):
        ctx = self.lib.EVP_PKEY_CTX_new_from_pkey(None, key, None)
        try:
            if not ctx:
                raise ValueError('ML-KEM-768: no context')
            return work(ctx)
        finally:
            self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(key)

    def generate(self):
        """(public 1184 bytes, private 2400 bytes)."""
        ctx, key = self.lib.EVP_PKEY_CTX_new_from_name(None, KEM, None), ctypes.c_void_p()
        try:
            if not ctx or self.lib.EVP_PKEY_keygen_init(ctx) != 1 or self.lib.EVP_PKEY_generate(ctx, ctypes.byref(key)) != 1:
                raise ValueError('ML-KEM-768 is not available in this OpenSSL')
            return (self._raw(self.lib.EVP_PKEY_get_raw_public_key, key, KEM_PUBLIC),
                    self._raw(self.lib.EVP_PKEY_get_raw_private_key, key, KEM_PRIVATE))
        finally:
            self.lib.EVP_PKEY_free(key)
            self.lib.EVP_PKEY_CTX_free(ctx)

    def encapsulate(self, public):
        """(ciphertext, shared secret) for the public key."""
        if len(public) != KEM_PUBLIC:
            raise ValueError('ML-KEM-768: wrong public key')
        key = self.lib.EVP_PKEY_new_raw_public_key_ex(None, KEM, None, public, len(public))
        if not key:
            raise ValueError('ML-KEM-768: wrong public key')

        def work(ctx):
            out, secret = ctypes.create_string_buffer(KEM_CIPHERTEXT), ctypes.create_string_buffer(32)
            out_len, secret_len = ctypes.c_size_t(KEM_CIPHERTEXT), ctypes.c_size_t(32)
            if (self.lib.EVP_PKEY_encapsulate_init(ctx, None) != 1 or self.lib.EVP_PKEY_encapsulate(ctx, out, ctypes.byref(out_len), secret,
                                                                                                    ctypes.byref(secret_len)) != 1
                    or out_len.value != KEM_CIPHERTEXT or secret_len.value != 32):
                raise ValueError('ML-KEM-768: encapsulation failed')
            return out.raw, secret.raw
        return self._with_ctx(key, work)

    def decapsulate(self, private, ciphertext):
        if len(private) != KEM_PRIVATE or len(ciphertext) != KEM_CIPHERTEXT:
            raise ValueError('ML-KEM-768: wrong key or ciphertext')
        key = self.lib.EVP_PKEY_new_raw_private_key_ex(None, KEM, None, private, len(private))
        if not key:
            raise ValueError('ML-KEM-768: wrong private key')

        def work(ctx):
            secret, secret_len = ctypes.create_string_buffer(32), ctypes.c_size_t(32)
            if (self.lib.EVP_PKEY_decapsulate_init(ctx, None) != 1
                    or self.lib.EVP_PKEY_decapsulate(ctx, secret, ctypes.byref(secret_len), ciphertext, len(ciphertext)) != 1 or secret_len.value != 32):
                raise ValueError('ML-KEM-768: decapsulation failed')
            return secret.raw
        return self._with_ctx(key, work)


_KEM = []


def kem():
    """The ML-KEM-768 of this OpenSSL, or None (older OpenSSL, no libcrypto)."""
    if not _KEM:
        try:
            _KEM.append(_Kem())
        except (OSError, AttributeError, ValueError):
            _KEM.append(None)
    return _KEM[0]


def _split(private_pem):
    """(X25519 PEM, ML-KEM private bytes or None) of a private key file."""
    head, found, rest = private_pem.partition(KEM_BEGIN)
    if not found:
        return private_pem, None
    body = rest.partition(KEM_END)[0]
    return head, base64.b64decode(b''.join(body.split()))


def _kem_block(private):
    text = base64.b64encode(private)
    return KEM_BEGIN + b'\n' + b'\n'.join(text[i:i + 64] for i in range(0, len(text), 64)) + b'\n' + KEM_END + b'\n'


def public_of(private_pem):
    """The public key (base64) of a private key file: X25519, and ML-KEM-768 where the file has it."""
    classic, kem_private = _split(private_pem)
    key = serialization.load_pem_private_key(classic, None)
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if kem_private:
        public += kem_private[1152:1152 + KEM_PUBLIC]  # FIPS 203: dk = dk_PKE (384 * k = 1152 bytes) || ek || H(ek) || z
    return base64.b64encode(public).decode()


def is_hybrid(private_pem):
    return _split(private_pem)[1] is not None


def add_kem(private_pem):
    """The private key file with an ML-KEM-768 key added (hybrid), or as it is where it has one or OpenSSL has no ML-KEM."""
    if is_hybrid(private_pem) or kem() is None:
        return private_pem
    return private_pem.rstrip(b'\n') + b'\n' + _kem_block(kem().generate()[1])


def new_key_pair():
    """(private PEM, public as base64): hybrid where OpenSSL has ML-KEM-768, else X25519 alone."""
    key = x25519.X25519PrivateKey.generate()
    private = add_kem(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return private, public_of(private)


def _wrap_key(shared, salt, info=INFO):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)


def encrypt(data, publics):
    """data for the tenants in publics {tenant: public base64}."""
    if not publics:
        raise ValueError('no key to encrypt for')
    content_key, nonce = AESGCM.generate_key(256), os.urandom(12)
    wrapped = {}
    for tenant, public in sorted(publics.items()):
        raw = base64.b64decode(public)
        if len(raw) not in (32, 32 + KEM_PUBLIC):
            raise ValueError(f'the key of {tenant} is not an X25519 or hybrid key')
        ephemeral = x25519.X25519PrivateKey.generate()
        epk = ephemeral.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        shared = ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(raw[:32]))
        item = {'epk': base64.b64encode(epk).decode()}
        if len(raw) > 32:
            if kem() is None:
                raise ValueError('the key is hybrid, but this OpenSSL has no ML-KEM-768')
            ciphertext, kem_secret = kem().encapsulate(raw[32:])
            wrap = _wrap_key(kem_secret + shared, epk + ciphertext, INFO_HYBRID)
            item['ct'] = base64.b64encode(ciphertext).decode()
        else:
            wrap = _wrap_key(shared, epk)
        key_nonce = os.urandom(12)
        item.update(nonce=base64.b64encode(key_nonce).decode(), key=base64.b64encode(AESGCM(wrap).encrypt(key_nonce, content_key, tenant.encode())).decode())
        wrapped[tenant] = item
    head = json.dumps({'wrapped': wrapped, 'nonce': base64.b64encode(nonce).decode()}, sort_keys=True).encode()
    return MAGIC + struct.pack('>I', len(head)) + head + AESGCM(content_key).encrypt(nonce, data, head)


def is_sealed(blob):
    return blob[:len(MAGIC)] == MAGIC


def decrypt(blob, privates):
    """The mail, with one of the private keys {tenant: private PEM}; a plain file as it is. ValueError without a fitting key."""
    if not is_sealed(blob):
        return blob
    size = struct.unpack('>I', blob[len(MAGIC):len(MAGIC) + 4])[0]
    start = len(MAGIC) + 4
    head = blob[start:start + size]
    meta = json.loads(head)
    for tenant, item in meta['wrapped'].items():
        pem = privates.get(tenant)
        if not pem:
            continue
        classic, kem_private = _split(pem)
        private = serialization.load_pem_private_key(classic, None)
        epk = base64.b64decode(item['epk'])
        shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(epk))
        if 'ct' in item:
            if kem_private is None or kem() is None:
                raise ValueError('this held mail needs the ML-KEM-768 key of its tenant')
            ciphertext = base64.b64decode(item['ct'])
            wrap = _wrap_key(kem().decapsulate(kem_private, ciphertext) + shared, epk + ciphertext, INFO_HYBRID)
        else:
            wrap = _wrap_key(shared, epk)
        content_key = AESGCM(wrap).decrypt(base64.b64decode(item['nonce']), base64.b64decode(item['key']), tenant.encode())
        return AESGCM(content_key).decrypt(base64.b64decode(meta['nonce']), blob[start + size:], head)
    raise ValueError('no key of this host fits this held mail')


def self_test():
    a_private, a_public = new_key_pair()
    b_private, b_public = new_key_pair()
    blob = encrypt(b'Subject: x\r\n\r\nbody', {'3': a_public, 'global': b_public})
    assert is_sealed(blob) and b'body' not in blob
    assert decrypt(blob, {'3': a_private}) == b'Subject: x\r\n\r\nbody' == decrypt(blob, {'global': b_private})
    assert decrypt(b'plain mail', {}) == b'plain mail'
    for keys in ({}, {'4': a_private}):
        try:
            decrypt(blob, keys)
            raise AssertionError('decrypted without the key')
        except ValueError:
            pass
    broken = blob[:-1] + bytes([blob[-1] ^ 1])
    try:
        decrypt(broken, {'3': a_private})
        raise AssertionError('a changed file was read')
    except Exception as err:  # cryptography raises InvalidTag
        assert type(err).__name__ == 'InvalidTag', err
    # A classic key (before 6.0.0.9) and the mails sealed with it: still readable after the key got its ML-KEM part.
    classic = x25519.X25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    old = encrypt(b'old mail', {'5': public_of(classic)})
    assert 'ct' not in json.loads(old[len(MAGIC) + 4:len(MAGIC) + 4 + struct.unpack('>I', old[len(MAGIC):len(MAGIC) + 4])[0]])['wrapped']['5']
    upgraded = add_kem(classic)
    assert decrypt(old, {'5': upgraded}) == b'old mail' == decrypt(old, {'5': classic})
    assert base64.b64decode(public_of(upgraded))[:32] == base64.b64decode(public_of(classic)), 'the X25519 part stays'
    if kem() is None:
        print('self-test ok (no ML-KEM-768 in this OpenSSL: X25519 only)')
        return
    assert is_hybrid(a_private) and len(base64.b64decode(a_public)) == 32 + KEM_PUBLIC and add_kem(upgraded) == upgraded
    kem_public, kem_private = kem().generate()
    assert kem_private[1152:1152 + KEM_PUBLIC] == kem_public, 'the encapsulation key inside the private key'
    item = json.loads(blob[len(MAGIC) + 4:len(MAGIC) + 4 + struct.unpack('>I', blob[len(MAGIC):len(MAGIC) + 4])[0]])['wrapped']['3']
    assert len(base64.b64decode(item['ct'])) == KEM_CIPHERTEXT
    new = encrypt(b'new mail', {'5': public_of(upgraded)})
    assert decrypt(new, {'5': upgraded}) == b'new mail'
    try:  # the hybrid mail needs both parts: the X25519 key alone does not open it
        decrypt(new, {'5': classic})
        raise AssertionError('a hybrid mail was read without the ML-KEM key')
    except ValueError:
        pass
    other = add_kem(classic)  # same X25519 key, another ML-KEM key: the wrap fails
    try:
        decrypt(new, {'5': other})
        raise AssertionError('a hybrid mail was read with a wrong ML-KEM key')
    except Exception as err:
        assert type(err).__name__ == 'InvalidTag', err
    print('self-test ok (hybrid X25519+ML-KEM-768)')


if __name__ == '__main__':
    self_test()
