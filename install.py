#!/usr/bin/env python3
"""
Installation script for the Cryptography Toolkit.
"""

import subprocess
import sys
import os


def check_python_version():
    """Check if Python version is compatible."""
    if sys.version_info < (3, 7):
        print("❌ Error: Python 3.7 or higher is required.")
        print(f"Current version: {sys.version}")
        return False
    print(f"✅ Python version: {sys.version.split()[0]}")
    return True


def install_requirements():
    """Install required packages."""
    print("\n📦 Installing required packages...")
    
    try:
        # Upgrade pip first
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
        
        # Install requirements
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✅ All packages installed successfully!")
        return True
        
    except subprocess.CalledProcessError as e:
        print(f"❌ Error installing packages: {e}")
        return False


def run_tests():
    """Run basic tests to verify installation."""
    print("\n🧪 Running installation tests...")
    
    try:
        # Import all modules
        from crypto_utils import CryptoUtils
        from file_crypto import FileCrypto
        from key_generator import KeyGenerator
        from hash_utils import HashUtils
        
        print("✅ All modules imported successfully!")
        
        # Run quick test
        from test_crypto import run_quick_test
        if run_quick_test():
            print("✅ All functionality tests passed!")
            return True
        else:
            print("❌ Some functionality tests failed!")
            return False
            
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    except Exception as e:
        print(f"❌ Test error: {e}")
        return False


def create_directories():
    """Create necessary directories."""
    directories = ["backups", "keys", "logs"]
    
    for directory in directories:
        if not os.path.exists(directory):
            os.makedirs(directory)
            print(f"✅ Created directory: {directory}")
        else:
            print(f"ℹ️  Directory already exists: {directory}")


def main():
    """Main installation function."""
    print("🔐 Cryptography Toolkit - Installation")
    print("=" * 50)
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Install requirements
    if not install_requirements():
        print("\n❌ Installation failed. Please check the error messages above.")
        sys.exit(1)
    
    # Create directories
    print("\n📁 Creating directories...")
    create_directories()
    
    # Run tests
    if not run_tests():
        print("\n❌ Installation verification failed.")
        print("Please check the error messages and try again.")
        sys.exit(1)
    
    print("\n🎉 Installation completed successfully!")
    print("\n📚 Usage:")
    print("  Interactive mode: python crypto_toolkit.py")
    print("  Demo mode:        python crypto_toolkit.py --demo")
    print("  Example script:   python example.py")
    print("  Quick test:       python test_crypto.py")
    
    print("\n🔧 Command line options:")
    print("  python crypto_toolkit.py --encrypt 'text' --key 'password'")
    print("  python crypto_toolkit.py --decrypt 'encrypted_text' --key 'password'")
    print("  python crypto_toolkit.py --hash 'text' --algorithm SHA256")
    
    print("\n📖 For more information, see README.md")
    print("\n🚀 Happy encrypting!")


if __name__ == "__main__":
    main()
