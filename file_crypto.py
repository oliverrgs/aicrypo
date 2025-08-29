"""
File encryption and decryption utilities.
"""

import os
import base64
from typing import Optional
from cryptography.fernet import Fernet
from crypto_utils import CryptoUtils


class FileCrypto:
    """File encryption and decryption utilities."""
    
    def __init__(self):
        self.crypto_utils = CryptoUtils()
    
    def encrypt_file(self, input_file: str, output_file: str, key: str, algorithm: str = 'AES') -> bool:
        """Encrypt a file using the specified algorithm."""
        try:
            if not os.path.exists(input_file):
                raise FileNotFoundError(f"Input file not found: {input_file}")
            
            # Read the input file
            with open(input_file, 'rb') as f:
                file_data = f.read()
            
            if algorithm.upper() == 'AES':
                # Convert file data to string for AES encryption
                file_str = base64.b64encode(file_data).decode('utf-8')
                encrypted_data = self.crypto_utils.encrypt_aes(file_str, key)
                
                # Write encrypted data
                with open(output_file, 'w') as f:
                    f.write(encrypted_data)
                    
            elif algorithm.upper() == 'FERNET':
                # Use Fernet for file encryption
                fernet_key = base64.urlsafe_b64encode(
                    self.crypto_utils.hash_sha256(key).encode()[:32].ljust(32, b'0')
                )
                fernet = Fernet(fernet_key)
                encrypted_data = fernet.encrypt(file_data)
                
                with open(output_file, 'wb') as f:
                    f.write(encrypted_data)
            else:
                raise ValueError("Unsupported algorithm. Use 'AES' or 'FERNET'")
            
            return True
            
        except Exception as e:
            print(f"File encryption failed: {str(e)}")
            return False
    
    def decrypt_file(self, input_file: str, output_file: str, key: str, algorithm: str = 'AES') -> bool:
        """Decrypt a file using the specified algorithm."""
        try:
            if not os.path.exists(input_file):
                raise FileNotFoundError(f"Input file not found: {input_file}")
            
            if algorithm.upper() == 'AES':
                # Read encrypted data
                with open(input_file, 'r') as f:
                    encrypted_data = f.read()
                
                # Decrypt the data
                decrypted_str = self.crypto_utils.decrypt_aes(encrypted_data, key)
                decrypted_data = base64.b64decode(decrypted_str)
                
                # Write decrypted data
                with open(output_file, 'wb') as f:
                    f.write(decrypted_data)
                    
            elif algorithm.upper() == 'FERNET':
                # Read encrypted data
                with open(input_file, 'rb') as f:
                    encrypted_data = f.read()
                
                # Use Fernet for file decryption
                fernet_key = base64.urlsafe_b64encode(
                    self.crypto_utils.hash_sha256(key).encode()[:32].ljust(32, b'0')
                )
                fernet = Fernet(fernet_key)
                decrypted_data = fernet.decrypt(encrypted_data)
                
                with open(output_file, 'wb') as f:
                    f.write(decrypted_data)
            else:
                raise ValueError("Unsupported algorithm. Use 'AES' or 'FERNET'")
            
            return True
            
        except Exception as e:
            print(f"File decryption failed: {str(e)}")
            return False
    
    def get_file_hash(self, file_path: str, algorithm: str = 'SHA256') -> Optional[str]:
        """Calculate hash of a file."""
        try:
            if not os.path.exists(file_path):
                raise FileNotFoundError(f"File not found: {file_path}")
            
            hash_func = None
            if algorithm.upper() == 'MD5':
                hash_func = self.crypto_utils.hash_md5
            elif algorithm.upper() == 'SHA1':
                hash_func = self.crypto_utils.hash_sha1
            elif algorithm.upper() == 'SHA256':
                hash_func = self.crypto_utils.hash_sha256
            elif algorithm.upper() == 'SHA512':
                hash_func = self.crypto_utils.hash_sha512
            else:
                raise ValueError("Unsupported hash algorithm")
            
            with open(file_path, 'rb') as f:
                file_data = f.read()
            
            return hash_func(file_data.decode('utf-8', errors='ignore'))
            
        except Exception as e:
            print(f"File hash calculation failed: {str(e)}")
            return None
    
    def create_secure_backup(self, file_path: str, backup_dir: str = 'backups') -> bool:
        """Create an encrypted backup of a file."""
        try:
            if not os.path.exists(file_path):
                raise FileNotFoundError(f"File not found: {file_path}")
            
            # Create backup directory if it doesn't exist
            os.makedirs(backup_dir, exist_ok=True)
            
            # Generate backup filename
            filename = os.path.basename(file_path)
            backup_path = os.path.join(backup_dir, f"{filename}.encrypted")
            
            # Generate a secure key for backup
            backup_key = self.crypto_utils.generate_secure_random(32)
            
            # Encrypt the file
            success = self.encrypt_file(file_path, backup_path, backup_key, 'FERNET')
            
            if success:
                # Save the key to a separate file
                key_file = os.path.join(backup_dir, f"{filename}.key")
                with open(key_file, 'w') as f:
                    f.write(backup_key)
                
                print(f"Secure backup created: {backup_path}")
                print(f"Backup key saved to: {key_file}")
                return True
            
            return False
            
        except Exception as e:
            print(f"Secure backup creation failed: {str(e)}")
            return False
