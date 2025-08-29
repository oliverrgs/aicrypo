"""
Hash utilities for various hashing algorithms and operations.
"""

import hashlib
import hmac
import base64
import os
from typing import Dict, List, Optional
from crypto_utils import CryptoUtils


class HashUtils:
    """Hash utilities for various hashing algorithms and operations."""
    
    def __init__(self):
        self.crypto_utils = CryptoUtils()
    
    def calculate_hash(self, data: str, algorithm: str = 'SHA256') -> str:
        """Calculate hash of data using specified algorithm."""
        algorithm = algorithm.upper()
        
        if algorithm == 'MD5':
            return self.crypto_utils.hash_md5(data)
        elif algorithm == 'SHA1':
            return self.crypto_utils.hash_sha1(data)
        elif algorithm == 'SHA256':
            return self.crypto_utils.hash_sha256(data)
        elif algorithm == 'SHA512':
            return self.crypto_utils.hash_sha512(data)
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    
    def calculate_hmac(self, data: str, key: str, algorithm: str = 'SHA256') -> str:
        """Calculate HMAC of data using specified key and algorithm."""
        algorithm = algorithm.upper()
        
        if algorithm == 'MD5':
            hash_func = hashlib.md5
        elif algorithm == 'SHA1':
            hash_func = hashlib.sha1
        elif algorithm == 'SHA256':
            hash_func = hashlib.sha256
        elif algorithm == 'SHA512':
            hash_func = hashlib.sha512
        else:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm}")
        
        hmac_obj = hmac.new(key.encode('utf-8'), data.encode('utf-8'), hash_func)
        return hmac_obj.hexdigest()
    
    def verify_hash(self, data: str, expected_hash: str, algorithm: str = 'SHA256') -> bool:
        """Verify that data produces the expected hash."""
        calculated_hash = self.calculate_hash(data, algorithm)
        return calculated_hash.lower() == expected_hash.lower()
    
    def verify_hmac(self, data: str, key: str, expected_hmac: str, algorithm: str = 'SHA256') -> bool:
        """Verify that data and key produce the expected HMAC."""
        calculated_hmac = self.calculate_hmac(data, key, algorithm)
        return calculated_hmac.lower() == expected_hmac.lower()
    
    def generate_salted_hash(self, data: str, salt: str = None, algorithm: str = 'SHA256') -> Dict[str, str]:
        """Generate a salted hash of data."""
        if salt is None:
            salt = self.crypto_utils.generate_secure_random(16)
        
        salted_data = salt + data
        hash_value = self.calculate_hash(salted_data, algorithm)
        
        return {
            'hash': hash_value,
            'salt': salt,
            'algorithm': algorithm
        }
    
    def verify_salted_hash(self, data: str, hash_value: str, salt: str, algorithm: str = 'SHA256') -> bool:
        """Verify a salted hash."""
        salted_data = salt + data
        calculated_hash = self.calculate_hash(salted_data, algorithm)
        return calculated_hash.lower() == hash_value.lower()
    
    def generate_pbkdf2_hash(self, password: str, salt: str = None, iterations: int = 100000, 
                           algorithm: str = 'SHA256') -> Dict[str, str]:
        """Generate a PBKDF2 hash of a password."""
        if salt is None:
            salt = self.crypto_utils.generate_secure_random(16)
        
        algorithm = algorithm.upper()
        if algorithm == 'SHA1':
            hash_func = hashlib.sha1
        elif algorithm == 'SHA256':
            hash_func = hashlib.sha256
        elif algorithm == 'SHA512':
            hash_func = hashlib.sha512
        else:
            raise ValueError(f"Unsupported PBKDF2 algorithm: {algorithm}")
        
        # Generate PBKDF2 hash
        key = hashlib.pbkdf2_hmac(
            hash_func().name,
            password.encode('utf-8'),
            salt.encode('utf-8'),
            iterations
        )
        
        return {
            'hash': base64.b64encode(key).decode('utf-8'),
            'salt': salt,
            'iterations': str(iterations),
            'algorithm': algorithm
        }
    
    def verify_pbkdf2_hash(self, password: str, hash_value: str, salt: str, 
                          iterations: int, algorithm: str = 'SHA256') -> bool:
        """Verify a PBKDF2 hash."""
        result = self.generate_pbkdf2_hash(password, salt, iterations, algorithm)
        return result['hash'] == hash_value
    
    def generate_file_hash(self, file_path: str, algorithm: str = 'SHA256', 
                          chunk_size: int = 8192) -> Optional[str]:
        """Calculate hash of a file using specified algorithm."""
        try:
            algorithm = algorithm.upper()
            
            if algorithm == 'MD5':
                hash_func = hashlib.md5()
            elif algorithm == 'SHA1':
                hash_func = hashlib.sha1()
            elif algorithm == 'SHA256':
                hash_func = hashlib.sha256()
            elif algorithm == 'SHA512':
                hash_func = hashlib.sha512()
            else:
                raise ValueError(f"Unsupported hash algorithm: {algorithm}")
            
            with open(file_path, 'rb') as f:
                while chunk := f.read(chunk_size):
                    hash_func.update(chunk)
            
            return hash_func.hexdigest()
            
        except Exception as e:
            print(f"File hash calculation failed: {str(e)}")
            return None
    
    def verify_file_hash(self, file_path: str, expected_hash: str, 
                        algorithm: str = 'SHA256') -> bool:
        """Verify that file produces the expected hash."""
        calculated_hash = self.generate_file_hash(file_path, algorithm)
        if calculated_hash is None:
            return False
        return calculated_hash.lower() == expected_hash.lower()
    
    def generate_directory_hash(self, directory_path: str, algorithm: str = 'SHA256') -> Dict[str, str]:
        """Generate hashes for all files in a directory."""
        file_hashes = {}
        
        try:
            for root, dirs, files in os.walk(directory_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    relative_path = os.path.relpath(file_path, directory_path)
                    file_hash = self.generate_file_hash(file_path, algorithm)
                    if file_hash:
                        file_hashes[relative_path] = file_hash
            
            return file_hashes
            
        except Exception as e:
            print(f"Directory hash calculation failed: {str(e)}")
            return {}
    
    def generate_checksum_file(self, directory_path: str, output_file: str, 
                              algorithm: str = 'SHA256') -> bool:
        """Generate a checksum file for all files in a directory."""
        try:
            file_hashes = self.generate_directory_hash(directory_path, algorithm)
            
            with open(output_file, 'w') as f:
                f.write(f"# Checksum file generated with {algorithm}\n")
                f.write(f"# Directory: {directory_path}\n\n")
                
                for file_path, file_hash in file_hashes.items():
                    f.write(f"{file_hash}  {file_path}\n")
            
            return True
            
        except Exception as e:
            print(f"Checksum file generation failed: {str(e)}")
            return False
    
    def verify_checksum_file(self, checksum_file: str, directory_path: str) -> Dict[str, bool]:
        """Verify files against a checksum file."""
        verification_results = {}
        
        try:
            with open(checksum_file, 'r') as f:
                lines = f.readlines()
            
            for line in lines:
                line = line.strip()
                if line.startswith('#') or not line:
                    continue
                
                parts = line.split('  ', 1)
                if len(parts) != 2:
                    continue
                
                expected_hash, file_path = parts
                full_file_path = os.path.join(directory_path, file_path)
                
                if os.path.exists(full_file_path):
                    # Determine algorithm from hash length
                    hash_length = len(expected_hash)
                    if hash_length == 32:
                        algorithm = 'MD5'
                    elif hash_length == 40:
                        algorithm = 'SHA1'
                    elif hash_length == 64:
                        algorithm = 'SHA256'
                    elif hash_length == 128:
                        algorithm = 'SHA512'
                    else:
                        algorithm = 'SHA256'  # Default
                    
                    verification_results[file_path] = self.verify_file_hash(
                        full_file_path, expected_hash, algorithm
                    )
                else:
                    verification_results[file_path] = False
            
            return verification_results
            
        except Exception as e:
            print(f"Checksum verification failed: {str(e)}")
            return {}
    
    def get_hash_info(self, hash_value: str) -> Dict[str, str]:
        """Get information about a hash value."""
        hash_length = len(hash_value)
        
        if hash_length == 32:
            algorithm = 'MD5'
        elif hash_length == 40:
            algorithm = 'SHA1'
        elif hash_length == 64:
            algorithm = 'SHA256'
        elif hash_length == 128:
            algorithm = 'SHA512'
        else:
            algorithm = 'Unknown'
        
        return {
            'hash': hash_value,
            'algorithm': algorithm,
            'length': str(hash_length),
            'length_bits': str(hash_length * 4)
        }
