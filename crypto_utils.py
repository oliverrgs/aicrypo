"""
Core cryptography utilities for encryption, decryption, and hashing.
"""

import base64
import hashlib
import os
from typing import Tuple, Optional
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import bcrypt


class CryptoUtils:
    """Main cryptography utilities class."""
    
    def __init__(self):
        self.backend = default_backend()
    
    def generate_aes_key(self, key_size: int = 256) -> bytes:
        """Generate a random AES key."""
        return os.urandom(key_size // 8)
    
    def generate_iv(self) -> bytes:
        """Generate a random initialization vector."""
        return os.urandom(16)
    
    def encrypt_aes(self, plaintext: str, key: str, mode: str = 'CBC') -> str:
        """Encrypt text using AES encryption."""
        try:
            # Convert key to bytes and ensure proper length
            key_bytes = hashlib.sha256(key.encode()).digest()
            plaintext_bytes = plaintext.encode('utf-8')
            
            # Generate IV
            iv = self.generate_iv()
            
            if mode.upper() == 'CBC':
                cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv), backend=self.backend)
            elif mode.upper() == 'GCM':
                cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(iv), backend=self.backend)
            else:
                raise ValueError("Unsupported mode. Use 'CBC' or 'GCM'")
            
            encryptor = cipher.encryptor()
            
            # Pad the plaintext
            padded_data = self._pad(plaintext_bytes)
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            
            # Combine IV and ciphertext
            result = iv + ciphertext
            return base64.b64encode(result).decode('utf-8')
            
        except Exception as e:
            raise Exception(f"AES encryption failed: {str(e)}")
    
    def decrypt_aes(self, ciphertext: str, key: str, mode: str = 'CBC') -> str:
        """Decrypt text using AES decryption."""
        try:
            # Convert key to bytes and ensure proper length
            key_bytes = hashlib.sha256(key.encode()).digest()
            ciphertext_bytes = base64.b64decode(ciphertext.encode('utf-8'))
            
            # Extract IV and ciphertext
            iv = ciphertext_bytes[:16]
            encrypted_data = ciphertext_bytes[16:]
            
            if mode.upper() == 'CBC':
                cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv), backend=self.backend)
            elif mode.upper() == 'GCM':
                cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(iv), backend=self.backend)
            else:
                raise ValueError("Unsupported mode. Use 'CBC' or 'GCM'")
            
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(encrypted_data) + decryptor.finalize()
            
            # Remove padding
            plaintext = self._unpad(padded_plaintext)
            return plaintext.decode('utf-8')
            
        except Exception as e:
            raise Exception(f"AES decryption failed: {str(e)}")
    
    def generate_rsa_keys(self, key_size: int = 2048) -> Tuple[str, str]:
        """Generate RSA key pair."""
        try:
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
                backend=self.backend
            )
            public_key = private_key.public_key()
            
            # Serialize keys
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            return private_pem.decode('utf-8'), public_pem.decode('utf-8')
            
        except Exception as e:
            raise Exception(f"RSA key generation failed: {str(e)}")
    
    def encrypt_rsa(self, plaintext: str, public_key_pem: str) -> str:
        """Encrypt text using RSA public key."""
        try:
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode('utf-8'),
                backend=self.backend
            )
            
            ciphertext = public_key.encrypt(
                plaintext.encode('utf-8'),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return base64.b64encode(ciphertext).decode('utf-8')
            
        except Exception as e:
            raise Exception(f"RSA encryption failed: {str(e)}")
    
    def decrypt_rsa(self, ciphertext: str, private_key_pem: str) -> str:
        """Decrypt text using RSA private key."""
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode('utf-8'),
                password=None,
                backend=self.backend
            )
            
            ciphertext_bytes = base64.b64decode(ciphertext.encode('utf-8'))
            plaintext = private_key.decrypt(
                ciphertext_bytes,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return plaintext.decode('utf-8')
            
        except Exception as e:
            raise Exception(f"RSA decryption failed: {str(e)}")
    
    def hash_md5(self, data: str) -> str:
        """Generate MD5 hash of data."""
        return hashlib.md5(data.encode('utf-8')).hexdigest()
    
    def hash_sha1(self, data: str) -> str:
        """Generate SHA-1 hash of data."""
        return hashlib.sha1(data.encode('utf-8')).hexdigest()
    
    def hash_sha256(self, data: str) -> str:
        """Generate SHA-256 hash of data."""
        return hashlib.sha256(data.encode('utf-8')).hexdigest()
    
    def hash_sha512(self, data: str) -> str:
        """Generate SHA-512 hash of data."""
        return hashlib.sha512(data.encode('utf-8')).hexdigest()
    
    def hash_password(self, password: str, salt_rounds: int = 12) -> str:
        """Hash password using bcrypt."""
        salt = bcrypt.gensalt(rounds=salt_rounds)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    
    def verify_password(self, password: str, hashed_password: str) -> bool:
        """Verify password against bcrypt hash."""
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    
    def generate_secure_random(self, length: int = 32) -> str:
        """Generate cryptographically secure random string."""
        return base64.b64encode(os.urandom(length)).decode('utf-8')
    
    def _pad(self, data: bytes) -> bytes:
        """Add PKCS7 padding to data."""
        block_size = 16
        padding_length = block_size - (len(data) % block_size)
        padding = bytes([padding_length] * padding_length)
        return data + padding
    
    def _unpad(self, data: bytes) -> bytes:
        """Remove PKCS7 padding from data."""
        padding_length = data[-1]
        return data[:-padding_length]
