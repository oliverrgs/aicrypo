# Quick Start Guide

## 🚀 Get Started in 3 Steps

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Installation Script
```bash
python install.py
```

### 3. Start Using the Toolkit

#### Interactive Mode (Recommended for beginners)
```bash
python crypto_toolkit.py
```

#### Command Line Mode
```bash
# Encrypt text
python crypto_toolkit.py --encrypt "Hello World" --key "my-secret-key"

# Decrypt text
python crypto_toolkit.py --decrypt "encrypted_text_here" --key "my-secret-key"

# Calculate hash
python crypto_toolkit.py --hash "Hello World" --algorithm SHA256
```

#### Run Examples
```bash
# See all features in action
python example.py

# Run tests
python test_crypto.py
```

## 🔐 Key Features

### Text Encryption/Decryption
- **AES** (CBC/GCM modes)
- **RSA** (asymmetric encryption)
- **Fernet** (symmetric encryption)

### Hash Functions
- **MD5**, **SHA1**, **SHA256**, **SHA512**
- **HMAC** (Hash-based Message Authentication)
- **Salted hashes** and **PBKDF2**

### Key Generation
- **Passwords** (customizable complexity)
- **API Keys** and **Session Tokens**
- **RSA Key Pairs** (SSH compatible)
- **Symmetric Keys** (AES, DES, 3DES)

### File Operations
- **File encryption/decryption**
- **File hashing** and **checksums**
- **Secure backups**
- **Directory integrity verification**

### Security Tools
- **Password strength analysis**
- **Key strength evaluation**
- **Secure random generation**
- **Security recommendations**

## 📁 Project Structure

```
crypto-toolkit/
├── crypto_toolkit.py      # Main CLI application
├── crypto_utils.py        # Core cryptography functions
├── file_crypto.py         # File encryption/decryption
├── key_generator.py       # Key generation utilities
├── hash_utils.py          # Hash function utilities
├── example.py             # Example demonstrations
├── test_crypto.py         # Test suite
├── install.py             # Installation script
├── requirements.txt       # Python dependencies
├── README.md             # Detailed documentation
└── QUICK_START.md        # This file
```

## 🎯 Common Use Cases

### 1. Encrypt Sensitive Data
```python
from crypto_utils import CryptoUtils

crypto = CryptoUtils()
encrypted = crypto.encrypt_aes("secret data", "my-key")
decrypted = crypto.decrypt_aes(encrypted, "my-key")
```

### 2. Generate Secure Passwords
```python
from key_generator import KeyGenerator

key_gen = KeyGenerator()
password = key_gen.generate_password(16, True, True, True)
```

### 3. Hash Files
```python
from hash_utils import HashUtils

hash_utils = HashUtils()
file_hash = hash_utils.generate_file_hash("document.pdf", "SHA256")
```

### 4. Create Secure Backups
```python
from file_crypto import FileCrypto

file_crypto = FileCrypto()
file_crypto.create_secure_backup("important_file.txt")
```

## 🔧 Advanced Usage

### Programmatic API
```python
# Initialize all utilities
from crypto_utils import CryptoUtils
from file_crypto import FileCrypto
from key_generator import KeyGenerator
from hash_utils import HashUtils

crypto = CryptoUtils()
file_crypto = FileCrypto()
key_gen = KeyGenerator()
hash_utils = HashUtils()

# Use any combination of features
encrypted = crypto.encrypt_aes("data", "key")
hash_value = hash_utils.calculate_hash("data", "SHA256")
api_key = key_gen.generate_api_key(32)
```

### Custom Key Generation
```python
# Generate complete key bundle
key_bundle = key_gen.generate_key_bundle()

# Save to file
key_gen.save_keys_to_file(key_bundle, "my_keys.json")
```

### File Integrity Verification
```python
# Generate checksum file
hash_utils.generate_checksum_file("my_directory", "checksums.txt")

# Verify integrity
results = hash_utils.verify_checksum_file("checksums.txt", "my_directory")
```

## 🛡️ Security Best Practices

1. **Use strong, randomly generated keys**
2. **Keep private keys secure and never share them**
3. **Use appropriate key sizes (AES-256, RSA-2048+)**
4. **Regularly rotate keys and passwords**
5. **Verify file integrity with checksums**
6. **Use secure random number generation**
7. **Implement proper error handling**

## 🆘 Troubleshooting

### Common Issues

**Import Error**: Make sure all dependencies are installed
```bash
pip install -r requirements.txt
```

**Permission Error**: Run with appropriate permissions
```bash
# On Windows
python crypto_toolkit.py

# On Linux/Mac
python3 crypto_toolkit.py
```

**Key Error**: Ensure you're using the same key for encryption/decryption

**File Not Found**: Check file paths and permissions

### Getting Help

1. Run the test suite: `python test_crypto.py`
2. Check the example script: `python example.py`
3. Review the full documentation: `README.md`
4. Use the interactive help in the CLI

## 🎉 You're Ready!

Start with the interactive mode to explore all features:
```bash
python crypto_toolkit.py
```

Happy encrypting! 🔐✨
