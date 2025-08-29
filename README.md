# Cryptography Toolkit

A comprehensive Python-based cryptography toolkit that provides various encryption, decryption, and hashing capabilities.

## Features

- **Symmetric Encryption**: AES, DES, 3DES
- **Asymmetric Encryption**: RSA
- **Hash Functions**: MD5, SHA-1, SHA-256, SHA-512
- **Password Hashing**: bcrypt, scrypt
- **Key Generation**: Random key generation for various algorithms
- **File Encryption/Decryption**: Encrypt and decrypt files
- **Interactive CLI**: User-friendly command-line interface

## Installation

1. Clone or download this project
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Command Line Interface

Run the main application:
```bash
python crypto_toolkit.py
```

### Programmatic Usage

```python
from crypto_utils import CryptoUtils

# Initialize the toolkit
crypto = CryptoUtils()

# Encrypt text
encrypted = crypto.encrypt_aes("Hello World", "my-secret-key")
decrypted = crypto.decrypt_aes(encrypted, "my-secret-key")

# Hash data
hash_value = crypto.hash_sha256("Hello World")

# Generate keys
rsa_keys = crypto.generate_rsa_keys()
```

## Security Notes

- This toolkit is for educational and development purposes
- Always use strong, randomly generated keys in production
- Keep private keys secure and never share them
- Consider using established cryptographic libraries for production systems

## Project Structure

```
├── crypto_toolkit.py      # Main CLI application
├── crypto_utils.py        # Core cryptography utilities
├── file_crypto.py         # File encryption/decryption
├── key_generator.py       # Key generation utilities
├── hash_utils.py          # Hash function utilities
├── requirements.txt       # Python dependencies
└── README.md             # This file
```

## License

This project is open source and available under the MIT License.
