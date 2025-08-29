#!/usr/bin/env python3
"""
Simple test script for the Cryptography Toolkit.
"""

import unittest
from crypto_utils import CryptoUtils
from hash_utils import HashUtils
from key_generator import KeyGenerator


class TestCryptoToolkit(unittest.TestCase):
    """Test cases for the cryptography toolkit."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.hash_utils = HashUtils()
        self.key_gen = KeyGenerator()
    
    def test_aes_encryption_decryption(self):
        """Test AES encryption and decryption."""
        original_text = "Hello, World!"
        key = "test-key-123"
        
        # Encrypt
        encrypted = self.crypto.encrypt_aes(original_text, key)
        self.assertIsNotNone(encrypted)
        self.assertNotEqual(encrypted, original_text)
        
        # Decrypt
        decrypted = self.crypto.decrypt_aes(encrypted, key)
        self.assertEqual(decrypted, original_text)
    
    def test_hash_functions(self):
        """Test hash functions."""
        data = "test data"
        
        # Test different hash algorithms
        md5_hash = self.hash_utils.calculate_hash(data, "MD5")
        sha256_hash = self.hash_utils.calculate_hash(data, "SHA256")
        
        self.assertIsNotNone(md5_hash)
        self.assertIsNotNone(sha256_hash)
        self.assertNotEqual(md5_hash, sha256_hash)
        
        # Test hash verification
        self.assertTrue(self.hash_utils.verify_hash(data, md5_hash, "MD5"))
        self.assertTrue(self.hash_utils.verify_hash(data, sha256_hash, "SHA256"))
    
    def test_password_generation(self):
        """Test password generation."""
        password = self.key_gen.generate_password(16, True, True, True)
        
        self.assertEqual(len(password), 16)
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password))
    
    def test_password_hashing(self):
        """Test password hashing and verification."""
        password = "test-password-123"
        
        # Hash password
        hashed = self.crypto.hash_password(password)
        self.assertIsNotNone(hashed)
        self.assertNotEqual(hashed, password)
        
        # Verify password
        self.assertTrue(self.crypto.verify_password(password, hashed))
        self.assertFalse(self.crypto.verify_password("wrong-password", hashed))
    
    def test_hmac(self):
        """Test HMAC generation and verification."""
        data = "test message"
        key = "test-hmac-key"
        
        # Generate HMAC
        hmac_value = self.hash_utils.calculate_hmac(data, key, "SHA256")
        self.assertIsNotNone(hmac_value)
        
        # Verify HMAC
        self.assertTrue(self.hash_utils.verify_hmac(data, key, hmac_value, "SHA256"))
        self.assertFalse(self.hash_utils.verify_hmac(data, "wrong-key", hmac_value, "SHA256"))
    
    def test_secure_random(self):
        """Test secure random generation."""
        random_data = self.crypto.generate_secure_random(32)
        self.assertEqual(len(random_data), 44)  # Base64 encoded 32 bytes
        
        # Generate another one to ensure randomness
        random_data2 = self.crypto.generate_secure_random(32)
        self.assertNotEqual(random_data, random_data2)
    
    def test_api_key_generation(self):
        """Test API key generation."""
        api_key = self.key_gen.generate_api_key(32)
        self.assertIsNotNone(api_key)
        self.assertGreater(len(api_key), 20)  # Should be reasonably long
    
    def test_session_token_generation(self):
        """Test session token generation."""
        token = self.key_gen.generate_session_token(64)
        self.assertIsNotNone(token)
        self.assertGreater(len(token), 50)  # Should be reasonably long


def run_quick_test():
    """Run a quick functionality test."""
    print("🔐 Running Quick Cryptography Toolkit Test")
    print("=" * 50)
    
    try:
        # Initialize utilities
        crypto = CryptoUtils()
        hash_utils = HashUtils()
        key_gen = KeyGenerator()
        
        # Test 1: AES Encryption/Decryption
        print("1. Testing AES Encryption/Decryption...")
        original = "Hello, Cryptography!"
        key = "test-key-123"
        encrypted = crypto.encrypt_aes(original, key)
        decrypted = crypto.decrypt_aes(encrypted, key)
        assert decrypted == original
        print("   ✓ AES Encryption/Decryption: PASS")
        
        # Test 2: Hash Functions
        print("2. Testing Hash Functions...")
        data = "test data"
        hash_value = hash_utils.calculate_hash(data, "SHA256")
        assert hash_utils.verify_hash(data, hash_value, "SHA256")
        print("   ✓ Hash Functions: PASS")
        
        # Test 3: Password Generation
        print("3. Testing Password Generation...")
        password = key_gen.generate_password(16, True, True, True)
        assert len(password) == 16
        print("   ✓ Password Generation: PASS")
        
        # Test 4: Password Hashing
        print("4. Testing Password Hashing...")
        test_password = "test-password"
        hashed = crypto.hash_password(test_password)
        assert crypto.verify_password(test_password, hashed)
        print("   ✓ Password Hashing: PASS")
        
        # Test 5: HMAC
        print("5. Testing HMAC...")
        message = "test message"
        hmac_key = "test-key"
        hmac_value = hash_utils.calculate_hmac(message, hmac_key, "SHA256")
        assert hash_utils.verify_hmac(message, hmac_key, hmac_value, "SHA256")
        print("   ✓ HMAC: PASS")
        
        print("\n✅ All tests passed! Cryptography Toolkit is working correctly.")
        return True
        
    except Exception as e:
        print(f"\n❌ Test failed: {str(e)}")
        return False


if __name__ == "__main__":
    # Run quick test
    success = run_quick_test()
    
    if success:
        print("\nTo run full unit tests:")
        print("  python -m unittest test_crypto.py")
        
        print("\nTo run the interactive toolkit:")
        print("  python crypto_toolkit.py")
        
        print("\nTo run the example demo:")
        print("  python example.py")
    else:
        print("\nPlease check your installation and dependencies.")
        print("Make sure you have installed all requirements:")
        print("  pip install -r requirements.txt")
