#!/usr/bin/env python3
"""
Example script demonstrating the Cryptography Toolkit capabilities.
"""

from crypto_utils import CryptoUtils
from file_crypto import FileCrypto
from key_generator import KeyGenerator
from hash_utils import HashUtils
import os


def main():
    """Demonstrate the cryptography toolkit features."""
    print("🔐 Cryptography Toolkit - Example Demo")
    print("=" * 50)
    
    # Initialize all utilities
    crypto = CryptoUtils()
    file_crypto = FileCrypto()
    key_gen = KeyGenerator()
    hash_utils = HashUtils()
    
    # Example 1: Text Encryption/Decryption
    print("\n1. Text Encryption/Decryption")
    print("-" * 30)
    
    original_text = "Hello, this is a secret message!"
    secret_key = "my-super-secret-key-123"
    
    print(f"Original text: {original_text}")
    
    # AES Encryption
    encrypted = crypto.encrypt_aes(original_text, secret_key)
    print(f"AES Encrypted: {encrypted[:50]}...")
    
    # AES Decryption
    decrypted = crypto.decrypt_aes(encrypted, secret_key)
    print(f"AES Decrypted: {decrypted}")
    
    # Example 2: Hash Functions
    print("\n2. Hash Functions")
    print("-" * 30)
    
    data = "Hello, World!"
    print(f"Data: {data}")
    
    md5_hash = hash_utils.calculate_hash(data, "MD5")
    sha256_hash = hash_utils.calculate_hash(data, "SHA256")
    
    print(f"MD5 Hash: {md5_hash}")
    print(f"SHA256 Hash: {sha256_hash}")
    
    # Example 3: Key Generation
    print("\n3. Key Generation")
    print("-" * 30)
    
    password = key_gen.generate_password(16, True, True, True)
    api_key = key_gen.generate_api_key(32)
    session_token = key_gen.generate_session_token(64)
    
    print(f"Generated Password: {password}")
    print(f"Generated API Key: {api_key}")
    print(f"Generated Session Token: {session_token[:32]}...")
    
    # Example 4: RSA Key Generation
    print("\n4. RSA Key Generation")
    print("-" * 30)
    
    try:
        private_key, public_key = crypto.generate_rsa_keys(2048)
        print("RSA Key Pair Generated Successfully!")
        print(f"Private Key Length: {len(private_key)} characters")
        print(f"Public Key Length: {len(public_key)} characters")
        
        # Save keys to files for demonstration
        with open("demo_private_key.pem", "w") as f:
            f.write(private_key)
        with open("demo_public_key.pem", "w") as f:
            f.write(public_key)
        print("Keys saved to demo_private_key.pem and demo_public_key.pem")
        
    except Exception as e:
        print(f"RSA key generation failed: {e}")
    
    # Example 5: Password Hashing
    print("\n5. Password Hashing")
    print("-" * 30)
    
    user_password = "mySecurePassword123!"
    hashed_password = crypto.hash_password(user_password)
    
    print(f"Original Password: {user_password}")
    print(f"Hashed Password: {hashed_password}")
    
    # Verify password
    is_valid = crypto.verify_password(user_password, hashed_password)
    print(f"Password Verification: {'✓ Valid' if is_valid else '✗ Invalid'}")
    
    # Example 6: File Operations
    print("\n6. File Operations")
    print("-" * 30)
    
    # Create a test file
    test_file = "test_file.txt"
    with open(test_file, "w") as f:
        f.write("This is a test file for encryption demonstration.")
    
    print(f"Created test file: {test_file}")
    
    # Calculate file hash
    file_hash = hash_utils.generate_file_hash(test_file, "SHA256")
    print(f"File SHA256 Hash: {file_hash}")
    
    # Encrypt the file
    encrypted_file = "test_file.encrypted"
    success = file_crypto.encrypt_file(test_file, encrypted_file, secret_key, "FERNET")
    
    if success:
        print(f"File encrypted successfully: {encrypted_file}")
        
        # Decrypt the file
        decrypted_file = "test_file_decrypted.txt"
        success = file_crypto.decrypt_file(encrypted_file, decrypted_file, secret_key, "FERNET")
        
        if success:
            print(f"File decrypted successfully: {decrypted_file}")
            
            # Verify the decrypted content
            with open(decrypted_file, "r") as f:
                decrypted_content = f.read()
            print(f"Decrypted content: {decrypted_content}")
    
    # Example 7: HMAC
    print("\n7. HMAC (Hash-based Message Authentication Code)")
    print("-" * 30)
    
    message = "Important message"
    hmac_key = "secret-hmac-key"
    
    hmac_value = hash_utils.calculate_hmac(message, hmac_key, "SHA256")
    print(f"Message: {message}")
    print(f"HMAC Key: {hmac_key}")
    print(f"HMAC-SHA256: {hmac_value}")
    
    # Verify HMAC
    is_valid_hmac = hash_utils.verify_hmac(message, hmac_key, hmac_value, "SHA256")
    print(f"HMAC Verification: {'✓ Valid' if is_valid_hmac else '✗ Invalid'}")
    
    # Example 8: Salted Hash
    print("\n8. Salted Hash")
    print("-" * 30)
    
    salted_result = hash_utils.generate_salted_hash("sensitive_data", None, "SHA256")
    print(f"Data: sensitive_data")
    print(f"Salt: {salted_result['salt']}")
    print(f"Salted Hash: {salted_result['hash']}")
    
    # Verify salted hash
    is_valid_salted = hash_utils.verify_salted_hash(
        "sensitive_data", 
        salted_result['hash'], 
        salted_result['salt'], 
        "SHA256"
    )
    print(f"Salted Hash Verification: {'✓ Valid' if is_valid_salted else '✗ Invalid'}")
    
    # Example 9: Key Bundle Generation
    print("\n9. Complete Key Bundle")
    print("-" * 30)
    
    try:
        key_bundle = key_gen.generate_key_bundle()
        print("Complete key bundle generated with:")
        for key_type in key_bundle.keys():
            print(f"  - {key_type}")
        
        # Save bundle to file
        key_gen.save_keys_to_file(key_bundle, "demo_key_bundle.json")
        print("Key bundle saved to demo_key_bundle.json")
        
    except Exception as e:
        print(f"Key bundle generation failed: {e}")
    
    # Example 10: Security Analysis
    print("\n10. Security Analysis")
    print("-" * 30)
    
    # Generate secure random data
    secure_random = crypto.generate_secure_random(32)
    print(f"Secure Random Data (32 bytes): {secure_random}")
    
    # Analyze hash
    hash_info = hash_utils.get_hash_info(sha256_hash)
    print(f"Hash Analysis:")
    for property_name, value in hash_info.items():
        print(f"  {property_name}: {value}")
    
    # Cleanup demo files
    print("\n11. Cleanup")
    print("-" * 30)
    
    demo_files = [
        "test_file.txt", "test_file.encrypted", "test_file_decrypted.txt",
        "demo_private_key.pem", "demo_public_key.pem", "demo_key_bundle.json"
    ]
    
    for file in demo_files:
        if os.path.exists(file):
            os.remove(file)
            print(f"Removed: {file}")
    
    print("\n✅ Demo completed successfully!")
    print("\nTo run the interactive toolkit:")
    print("  python crypto_toolkit.py")
    print("\nTo run with command line options:")
    print("  python crypto_toolkit.py --demo")
    print("  python crypto_toolkit.py --encrypt 'Hello World' --key 'mykey'")
    print("  python crypto_toolkit.py --hash 'Hello World' --algorithm SHA256")


if __name__ == "__main__":
    main()
