"""
Key generation utilities for various cryptographic algorithms.
"""

import os
import base64
import secrets
import string
from typing import Dict, Any
from crypto_utils import CryptoUtils


class KeyGenerator:
    """Key generation utilities for various cryptographic algorithms."""
    
    def __init__(self):
        self.crypto_utils = CryptoUtils()
    
    def generate_password(self, length: int = 16, include_symbols: bool = True, 
                         include_numbers: bool = True, include_uppercase: bool = True) -> str:
        """Generate a secure random password."""
        chars = string.ascii_lowercase
        
        if include_uppercase:
            chars += string.ascii_uppercase
        if include_numbers:
            chars += string.digits
        if include_symbols:
            chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
        
        return ''.join(secrets.choice(chars) for _ in range(length))
    
    def generate_api_key(self, length: int = 32) -> str:
        """Generate a secure API key."""
        return base64.urlsafe_b64encode(os.urandom(length)).decode('utf-8').rstrip('=')
    
    def generate_session_token(self, length: int = 64) -> str:
        """Generate a secure session token."""
        return secrets.token_urlsafe(length)
    
    def generate_ssh_key_pair(self, key_size: int = 2048) -> Dict[str, str]:
        """Generate SSH-compatible RSA key pair."""
        try:
            private_key, public_key = self.crypto_utils.generate_rsa_keys(key_size)
            
            # Format for SSH compatibility
            ssh_public_key = f"ssh-rsa {base64.b64encode(public_key.encode()).decode()}"
            
            return {
                'private_key': private_key,
                'public_key': public_key,
                'ssh_public_key': ssh_public_key
            }
        except Exception as e:
            raise Exception(f"SSH key generation failed: {str(e)}")
    
    def generate_symmetric_key(self, algorithm: str = 'AES', key_size: int = 256) -> str:
        """Generate a symmetric key for the specified algorithm."""
        if algorithm.upper() == 'AES':
            if key_size not in [128, 192, 256]:
                raise ValueError("AES key size must be 128, 192, or 256 bits")
            key_bytes = os.urandom(key_size // 8)
        elif algorithm.upper() == 'DES':
            if key_size != 64:
                raise ValueError("DES key size must be 64 bits")
            key_bytes = os.urandom(8)
        elif algorithm.upper() == '3DES':
            if key_size != 192:
                raise ValueError("3DES key size must be 192 bits")
            key_bytes = os.urandom(24)
        else:
            raise ValueError("Unsupported algorithm. Use 'AES', 'DES', or '3DES'")
        
        return base64.b64encode(key_bytes).decode('utf-8')
    
    def generate_fernet_key(self) -> str:
        """Generate a Fernet key for symmetric encryption."""
        return Fernet.generate_key().decode('utf-8')
    
    def generate_hmac_key(self, length: int = 32) -> str:
        """Generate a key for HMAC operations."""
        return base64.b64encode(os.urandom(length)).decode('utf-8')
    
    def generate_salt(self, length: int = 16) -> str:
        """Generate a cryptographic salt."""
        return base64.b64encode(os.urandom(length)).decode('utf-8')
    
    def generate_iv(self, algorithm: str = 'AES') -> str:
        """Generate an initialization vector for the specified algorithm."""
        if algorithm.upper() == 'AES':
            iv_length = 16
        elif algorithm.upper() == 'DES':
            iv_length = 8
        else:
            raise ValueError("Unsupported algorithm. Use 'AES' or 'DES'")
        
        return base64.b64encode(os.urandom(iv_length)).decode('utf-8')
    
    def generate_key_material(self, length: int = 32) -> str:
        """Generate random key material."""
        return base64.b64encode(os.urandom(length)).decode('utf-8')
    
    def generate_secure_random_string(self, length: int = 32, charset: str = None) -> str:
        """Generate a secure random string with optional custom charset."""
        if charset is None:
            charset = string.ascii_letters + string.digits
        
        return ''.join(secrets.choice(charset) for _ in range(length))
    
    def generate_uuid_v4(self) -> str:
        """Generate a UUID v4."""
        import uuid
        return str(uuid.uuid4())
    
    def generate_key_bundle(self) -> Dict[str, Any]:
        """Generate a complete key bundle for a new application."""
        try:
            # Generate various types of keys
            aes_key = self.generate_symmetric_key('AES', 256)
            rsa_keys = self.generate_ssh_key_pair(2048)
            fernet_key = self.generate_fernet_key()
            hmac_key = self.generate_hmac_key(32)
            api_key = self.generate_api_key(32)
            session_token = self.generate_session_token(64)
            password = self.generate_password(20, True, True, True)
            
            return {
                'aes_key': aes_key,
                'rsa_private_key': rsa_keys['private_key'],
                'rsa_public_key': rsa_keys['public_key'],
                'ssh_public_key': rsa_keys['ssh_public_key'],
                'fernet_key': fernet_key,
                'hmac_key': hmac_key,
                'api_key': api_key,
                'session_token': session_token,
                'password': password,
                'salt': self.generate_salt(16),
                'uuid': self.generate_uuid_v4()
            }
        except Exception as e:
            raise Exception(f"Key bundle generation failed: {str(e)}")
    
    def save_keys_to_file(self, keys: Dict[str, Any], filename: str = 'keys.json') -> bool:
        """Save generated keys to a JSON file."""
        try:
            import json
            with open(filename, 'w') as f:
                json.dump(keys, f, indent=2)
            return True
        except Exception as e:
            print(f"Failed to save keys to file: {str(e)}")
            return False
    
    def load_keys_from_file(self, filename: str = 'keys.json') -> Dict[str, Any]:
        """Load keys from a JSON file."""
        try:
            import json
            with open(filename, 'r') as f:
                return json.load(f)
        except Exception as e:
            raise Exception(f"Failed to load keys from file: {str(e)}")


# Import Fernet here to avoid circular imports
from cryptography.fernet import Fernet
