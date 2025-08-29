#!/usr/bin/env python3
"""
Cryptography Toolkit - Main CLI Application
A comprehensive command-line interface for cryptographic operations.
"""

import os
import sys
import json
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.text import Text
from rich.layout import Layout
from rich.align import Align
from rich import box
import click

from crypto_utils import CryptoUtils
from file_crypto import FileCrypto
from key_generator import KeyGenerator
from hash_utils import HashUtils


class CryptoToolkit:
    """Main cryptography toolkit application."""
    
    def __init__(self):
        self.console = Console()
        self.crypto_utils = CryptoUtils()
        self.file_crypto = FileCrypto()
        self.key_generator = KeyGenerator()
        self.hash_utils = HashUtils()
    
    def show_banner(self):
        """Display the application banner."""
        banner_text = Text("🔐 Cryptography Toolkit", style="bold blue")
        subtitle = Text("Secure encryption, decryption, and hashing utilities", style="italic")
        
        panel = Panel(
            Align.center(banner_text + "\n" + subtitle),
            border_style="blue",
            box=box.DOUBLE
        )
        self.console.print(panel)
    
    def show_main_menu(self):
        """Display the main menu."""
        menu_table = Table(title="Main Menu", box=box.ROUNDED)
        menu_table.add_column("Option", style="cyan", no_wrap=True)
        menu_table.add_column("Description", style="white")
        
        menu_items = [
            ("1", "🔒 Text Encryption/Decryption"),
            ("2", "🗝️  Key Generation"),
            ("3", "📁 File Operations"),
            ("4", "🔍 Hash Functions"),
            ("5", "🔐 Password Management"),
            ("6", "📊 Security Analysis"),
            ("7", "⚙️  Settings & Configuration"),
            ("0", "🚪 Exit")
        ]
        
        for option, description in menu_items:
            menu_table.add_row(option, description)
        
        self.console.print(menu_table)
    
    def text_encryption_menu(self):
        """Handle text encryption/decryption operations."""
        while True:
            self.console.print("\n[bold cyan]Text Encryption/Decryption[/bold cyan]")
            
            options = [
                "1. AES Encryption",
                "2. AES Decryption", 
                "3. RSA Encryption",
                "4. RSA Decryption",
                "5. Generate RSA Keys",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.aes_encrypt()
            elif choice == "2":
                self.aes_decrypt()
            elif choice == "3":
                self.rsa_encrypt()
            elif choice == "4":
                self.rsa_decrypt()
            elif choice == "5":
                self.generate_rsa_keys()
    
    def aes_encrypt(self):
        """Handle AES encryption."""
        try:
            text = Prompt.ask("Enter text to encrypt")
            key = Prompt.ask("Enter encryption key")
            mode = Prompt.ask("Select mode", choices=["CBC", "GCM"], default="CBC")
            
            encrypted = self.crypto_utils.encrypt_aes(text, key, mode)
            
            self.console.print(f"\n[green]✓ Encryption successful![/green]")
            self.console.print(f"[bold]Encrypted text:[/bold] {encrypted}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Encryption failed: {str(e)}[/red]")
    
    def aes_decrypt(self):
        """Handle AES decryption."""
        try:
            encrypted_text = Prompt.ask("Enter encrypted text")
            key = Prompt.ask("Enter decryption key")
            mode = Prompt.ask("Select mode", choices=["CBC", "GCM"], default="CBC")
            
            decrypted = self.crypto_utils.decrypt_aes(encrypted_text, key, mode)
            
            self.console.print(f"\n[green]✓ Decryption successful![/green]")
            self.console.print(f"[bold]Decrypted text:[/bold] {decrypted}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Decryption failed: {str(e)}[/red]")
    
    def rsa_encrypt(self):
        """Handle RSA encryption."""
        try:
            text = Prompt.ask("Enter text to encrypt")
            public_key_file = Prompt.ask("Enter path to public key file")
            
            with open(public_key_file, 'r') as f:
                public_key = f.read()
            
            encrypted = self.crypto_utils.encrypt_rsa(text, public_key)
            
            self.console.print(f"\n[green]✓ RSA encryption successful![/green]")
            self.console.print(f"[bold]Encrypted text:[/bold] {encrypted}")
            
        except Exception as e:
            self.console.print(f"[red]✗ RSA encryption failed: {str(e)}[/red]")
    
    def rsa_decrypt(self):
        """Handle RSA decryption."""
        try:
            encrypted_text = Prompt.ask("Enter encrypted text")
            private_key_file = Prompt.ask("Enter path to private key file")
            
            with open(private_key_file, 'r') as f:
                private_key = f.read()
            
            decrypted = self.crypto_utils.decrypt_rsa(encrypted_text, private_key)
            
            self.console.print(f"\n[green]✓ RSA decryption successful![/green]")
            self.console.print(f"[bold]Decrypted text:[/bold] {decrypted}")
            
        except Exception as e:
            self.console.print(f"[red]✗ RSA decryption failed: {str(e)}[/red]")
    
    def generate_rsa_keys(self):
        """Generate RSA key pair."""
        try:
            key_size = int(Prompt.ask("Enter key size", default="2048"))
            
            private_key, public_key = self.crypto_utils.generate_rsa_keys(key_size)
            
            # Save keys to files
            with open("private_key.pem", "w") as f:
                f.write(private_key)
            
            with open("public_key.pem", "w") as f:
                f.write(public_key)
            
            self.console.print(f"\n[green]✓ RSA keys generated successfully![/green]")
            self.console.print(f"[bold]Private key saved to:[/bold] private_key.pem")
            self.console.print(f"[bold]Public key saved to:[/bold] public_key.pem")
            
        except Exception as e:
            self.console.print(f"[red]✗ RSA key generation failed: {str(e)}[/red]")
    
    def key_generation_menu(self):
        """Handle key generation operations."""
        while True:
            self.console.print("\n[bold cyan]Key Generation[/bold cyan]")
            
            options = [
                "1. Generate Password",
                "2. Generate API Key",
                "3. Generate Session Token",
                "4. Generate Symmetric Key",
                "5. Generate SSH Key Pair",
                "6. Generate Complete Key Bundle",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "6", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.generate_password()
            elif choice == "2":
                self.generate_api_key()
            elif choice == "3":
                self.generate_session_token()
            elif choice == "4":
                self.generate_symmetric_key()
            elif choice == "5":
                self.generate_ssh_keys()
            elif choice == "6":
                self.generate_key_bundle()
    
    def generate_password(self):
        """Generate a secure password."""
        try:
            length = int(Prompt.ask("Enter password length", default="16"))
            include_symbols = Confirm.ask("Include symbols?", default=True)
            include_numbers = Confirm.ask("Include numbers?", default=True)
            include_uppercase = Confirm.ask("Include uppercase letters?", default=True)
            
            password = self.key_generator.generate_password(
                length, include_symbols, include_numbers, include_uppercase
            )
            
            self.console.print(f"\n[green]✓ Password generated![/green]")
            self.console.print(f"[bold]Password:[/bold] {password}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Password generation failed: {str(e)}[/red]")
    
    def generate_api_key(self):
        """Generate an API key."""
        try:
            length = int(Prompt.ask("Enter API key length", default="32"))
            api_key = self.key_generator.generate_api_key(length)
            
            self.console.print(f"\n[green]✓ API key generated![/green]")
            self.console.print(f"[bold]API Key:[/bold] {api_key}")
            
        except Exception as e:
            self.console.print(f"[red]✗ API key generation failed: {str(e)}[/red]")
    
    def generate_session_token(self):
        """Generate a session token."""
        try:
            length = int(Prompt.ask("Enter token length", default="64"))
            token = self.key_generator.generate_session_token(length)
            
            self.console.print(f"\n[green]✓ Session token generated![/green]")
            self.console.print(f"[bold]Token:[/bold] {token}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Token generation failed: {str(e)}[/red]")
    
    def generate_symmetric_key(self):
        """Generate a symmetric key."""
        try:
            algorithm = Prompt.ask("Select algorithm", choices=["AES", "DES", "3DES"], default="AES")
            key_size = int(Prompt.ask("Enter key size (bits)", default="256"))
            
            key = self.key_generator.generate_symmetric_key(algorithm, key_size)
            
            self.console.print(f"\n[green]✓ Symmetric key generated![/green]")
            self.console.print(f"[bold]Algorithm:[/bold] {algorithm}")
            self.console.print(f"[bold]Key Size:[/bold] {key_size} bits")
            self.console.print(f"[bold]Key:[/bold] {key}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Key generation failed: {str(e)}[/red]")
    
    def generate_ssh_keys(self):
        """Generate SSH key pair."""
        try:
            key_size = int(Prompt.ask("Enter key size", default="2048"))
            
            ssh_keys = self.key_generator.generate_ssh_key_pair(key_size)
            
            # Save keys to files
            with open("id_rsa", "w") as f:
                f.write(ssh_keys['private_key'])
            
            with open("id_rsa.pub", "w") as f:
                f.write(ssh_keys['ssh_public_key'])
            
            self.console.print(f"\n[green]✓ SSH keys generated successfully![/green]")
            self.console.print(f"[bold]Private key saved to:[/bold] id_rsa")
            self.console.print(f"[bold]Public key saved to:[/bold] id_rsa.pub")
            
        except Exception as e:
            self.console.print(f"[red]✗ SSH key generation failed: {str(e)}[/red]")
    
    def generate_key_bundle(self):
        """Generate a complete key bundle."""
        try:
            self.console.print("[yellow]Generating complete key bundle...[/yellow]")
            
            key_bundle = self.key_generator.generate_key_bundle()
            
            # Save to file
            filename = "key_bundle.json"
            self.key_generator.save_keys_to_file(key_bundle, filename)
            
            self.console.print(f"\n[green]✓ Key bundle generated successfully![/green]")
            self.console.print(f"[bold]Bundle saved to:[/bold] {filename}")
            
            # Display summary
            summary_table = Table(title="Key Bundle Summary")
            summary_table.add_column("Key Type", style="cyan")
            summary_table.add_column("Value", style="white")
            
            for key_type, value in key_bundle.items():
                if len(str(value)) > 50:
                    display_value = str(value)[:47] + "..."
                else:
                    display_value = str(value)
                summary_table.add_row(key_type, display_value)
            
            self.console.print(summary_table)
            
        except Exception as e:
            self.console.print(f"[red]✗ Key bundle generation failed: {str(e)}[/red]")
    
    def file_operations_menu(self):
        """Handle file operations."""
        while True:
            self.console.print("\n[bold cyan]File Operations[/bold cyan]")
            
            options = [
                "1. Encrypt File",
                "2. Decrypt File",
                "3. Calculate File Hash",
                "4. Create Secure Backup",
                "5. Generate Checksum File",
                "6. Verify Checksum File",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "6", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.encrypt_file()
            elif choice == "2":
                self.decrypt_file()
            elif choice == "3":
                self.calculate_file_hash()
            elif choice == "4":
                self.create_secure_backup()
            elif choice == "5":
                self.generate_checksum_file()
            elif choice == "6":
                self.verify_checksum_file()
    
    def encrypt_file(self):
        """Encrypt a file."""
        try:
            input_file = Prompt.ask("Enter input file path")
            output_file = Prompt.ask("Enter output file path")
            key = Prompt.ask("Enter encryption key")
            algorithm = Prompt.ask("Select algorithm", choices=["AES", "FERNET"], default="AES")
            
            success = self.file_crypto.encrypt_file(input_file, output_file, key, algorithm)
            
            if success:
                self.console.print(f"\n[green]✓ File encrypted successfully![/green]")
                self.console.print(f"[bold]Output file:[/bold] {output_file}")
            else:
                self.console.print(f"[red]✗ File encryption failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ File encryption failed: {str(e)}[/red]")
    
    def decrypt_file(self):
        """Decrypt a file."""
        try:
            input_file = Prompt.ask("Enter input file path")
            output_file = Prompt.ask("Enter output file path")
            key = Prompt.ask("Enter decryption key")
            algorithm = Prompt.ask("Select algorithm", choices=["AES", "FERNET"], default="AES")
            
            success = self.file_crypto.decrypt_file(input_file, output_file, key, algorithm)
            
            if success:
                self.console.print(f"\n[green]✓ File decrypted successfully![/green]")
                self.console.print(f"[bold]Output file:[/bold] {output_file}")
            else:
                self.console.print(f"[red]✗ File decryption failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ File decryption failed: {str(e)}[/red]")
    
    def calculate_file_hash(self):
        """Calculate file hash."""
        try:
            file_path = Prompt.ask("Enter file path")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            file_hash = self.hash_utils.generate_file_hash(file_path, algorithm)
            
            if file_hash:
                self.console.print(f"\n[green]✓ File hash calculated![/green]")
                self.console.print(f"[bold]Algorithm:[/bold] {algorithm}")
                self.console.print(f"[bold]Hash:[/bold] {file_hash}")
            else:
                self.console.print(f"[red]✗ File hash calculation failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ File hash calculation failed: {str(e)}[/red]")
    
    def create_secure_backup(self):
        """Create a secure backup."""
        try:
            file_path = Prompt.ask("Enter file path to backup")
            backup_dir = Prompt.ask("Enter backup directory", default="backups")
            
            success = self.file_crypto.create_secure_backup(file_path, backup_dir)
            
            if success:
                self.console.print(f"\n[green]✓ Secure backup created successfully![/green]")
            else:
                self.console.print(f"[red]✗ Secure backup creation failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ Secure backup creation failed: {str(e)}[/red]")
    
    def generate_checksum_file(self):
        """Generate checksum file."""
        try:
            directory_path = Prompt.ask("Enter directory path")
            output_file = Prompt.ask("Enter output checksum file path")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            success = self.hash_utils.generate_checksum_file(directory_path, output_file, algorithm)
            
            if success:
                self.console.print(f"\n[green]✓ Checksum file generated successfully![/green]")
                self.console.print(f"[bold]Output file:[/bold] {output_file}")
            else:
                self.console.print(f"[red]✗ Checksum file generation failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ Checksum file generation failed: {str(e)}[/red]")
    
    def verify_checksum_file(self):
        """Verify checksum file."""
        try:
            checksum_file = Prompt.ask("Enter checksum file path")
            directory_path = Prompt.ask("Enter directory path to verify")
            
            results = self.hash_utils.verify_checksum_file(checksum_file, directory_path)
            
            if results:
                self.console.print(f"\n[green]✓ Checksum verification completed![/green]")
                
                verification_table = Table(title="Verification Results")
                verification_table.add_column("File", style="cyan")
                verification_table.add_column("Status", style="white")
                
                for file_path, is_valid in results.items():
                    status = "[green]✓ Valid[/green]" if is_valid else "[red]✗ Invalid[/red]"
                    verification_table.add_row(file_path, status)
                
                self.console.print(verification_table)
            else:
                self.console.print(f"[red]✗ Checksum verification failed![/red]")
                
        except Exception as e:
            self.console.print(f"[red]✗ Checksum verification failed: {str(e)}[/red]")
    
    def hash_functions_menu(self):
        """Handle hash function operations."""
        while True:
            self.console.print("\n[bold cyan]Hash Functions[/bold cyan]")
            
            options = [
                "1. Calculate Hash",
                "2. Calculate HMAC",
                "3. Generate Salted Hash",
                "4. Generate PBKDF2 Hash",
                "5. Verify Hash",
                "6. Hash Information",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "6", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.calculate_hash()
            elif choice == "2":
                self.calculate_hmac()
            elif choice == "3":
                self.generate_salted_hash()
            elif choice == "4":
                self.generate_pbkdf2_hash()
            elif choice == "5":
                self.verify_hash()
            elif choice == "6":
                self.hash_information()
    
    def calculate_hash(self):
        """Calculate hash of data."""
        try:
            data = Prompt.ask("Enter data to hash")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            hash_value = self.hash_utils.calculate_hash(data, algorithm)
            
            self.console.print(f"\n[green]✓ Hash calculated![/green]")
            self.console.print(f"[bold]Algorithm:[/bold] {algorithm}")
            self.console.print(f"[bold]Hash:[/bold] {hash_value}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Hash calculation failed: {str(e)}[/red]")
    
    def calculate_hmac(self):
        """Calculate HMAC of data."""
        try:
            data = Prompt.ask("Enter data to hash")
            key = Prompt.ask("Enter HMAC key")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            hmac_value = self.hash_utils.calculate_hmac(data, key, algorithm)
            
            self.console.print(f"\n[green]✓ HMAC calculated![/green]")
            self.console.print(f"[bold]Algorithm:[/bold] {algorithm}")
            self.console.print(f"[bold]HMAC:[/bold] {hmac_value}")
            
        except Exception as e:
            self.console.print(f"[red]✗ HMAC calculation failed: {str(e)}[/red]")
    
    def generate_salted_hash(self):
        """Generate salted hash."""
        try:
            data = Prompt.ask("Enter data to hash")
            salt = Prompt.ask("Enter salt (leave empty for auto-generation)")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            if not salt:
                salt = None
            
            result = self.hash_utils.generate_salted_hash(data, salt, algorithm)
            
            self.console.print(f"\n[green]✓ Salted hash generated![/green]")
            self.console.print(f"[bold]Algorithm:[/bold] {result['algorithm']}")
            self.console.print(f"[bold]Salt:[/bold] {result['salt']}")
            self.console.print(f"[bold]Hash:[/bold] {result['hash']}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Salted hash generation failed: {str(e)}[/red]")
    
    def generate_pbkdf2_hash(self):
        """Generate PBKDF2 hash."""
        try:
            password = Prompt.ask("Enter password")
            salt = Prompt.ask("Enter salt (leave empty for auto-generation)")
            iterations = int(Prompt.ask("Enter iterations", default="100000"))
            algorithm = Prompt.ask("Select algorithm", choices=["SHA1", "SHA256", "SHA512"], default="SHA256")
            
            if not salt:
                salt = None
            
            result = self.hash_utils.generate_pbkdf2_hash(password, salt, iterations, algorithm)
            
            self.console.print(f"\n[green]✓ PBKDF2 hash generated![/green]")
            self.console.print(f"[bold]Algorithm:[/bold] {result['algorithm']}")
            self.console.print(f"[bold]Salt:[/bold] {result['salt']}")
            self.console.print(f"[bold]Iterations:[/bold] {result['iterations']}")
            self.console.print(f"[bold]Hash:[/bold] {result['hash']}")
            
        except Exception as e:
            self.console.print(f"[red]✗ PBKDF2 hash generation failed: {str(e)}[/red]")
    
    def verify_hash(self):
        """Verify hash."""
        try:
            data = Prompt.ask("Enter original data")
            expected_hash = Prompt.ask("Enter expected hash")
            algorithm = Prompt.ask("Select algorithm", choices=["MD5", "SHA1", "SHA256", "SHA512"], default="SHA256")
            
            is_valid = self.hash_utils.verify_hash(data, expected_hash, algorithm)
            
            if is_valid:
                self.console.print(f"\n[green]✓ Hash verification successful![/green]")
            else:
                self.console.print(f"\n[red]✗ Hash verification failed![/red]")
            
        except Exception as e:
            self.console.print(f"[red]✗ Hash verification failed: {str(e)}[/red]")
    
    def hash_information(self):
        """Get hash information."""
        try:
            hash_value = Prompt.ask("Enter hash value")
            
            info = self.hash_utils.get_hash_info(hash_value)
            
            self.console.print(f"\n[green]✓ Hash information retrieved![/green]")
            
            info_table = Table(title="Hash Information")
            info_table.add_column("Property", style="cyan")
            info_table.add_column("Value", style="white")
            
            for property_name, value in info.items():
                info_table.add_row(property_name, value)
            
            self.console.print(info_table)
            
        except Exception as e:
            self.console.print(f"[red]✗ Hash information retrieval failed: {str(e)}[/red]")
    
    def password_management_menu(self):
        """Handle password management operations."""
        while True:
            self.console.print("\n[bold cyan]Password Management[/bold cyan]")
            
            options = [
                "1. Hash Password",
                "2. Verify Password",
                "3. Generate Strong Password",
                "4. Password Strength Check",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.hash_password()
            elif choice == "2":
                self.verify_password()
            elif choice == "3":
                self.generate_strong_password()
            elif choice == "4":
                self.check_password_strength()
    
    def hash_password(self):
        """Hash a password."""
        try:
            password = Prompt.ask("Enter password to hash", password=True)
            salt_rounds = int(Prompt.ask("Enter salt rounds", default="12"))
            
            hashed_password = self.crypto_utils.hash_password(password, salt_rounds)
            
            self.console.print(f"\n[green]✓ Password hashed successfully![/green]")
            self.console.print(f"[bold]Hashed password:[/bold] {hashed_password}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Password hashing failed: {str(e)}[/red]")
    
    def verify_password(self):
        """Verify a password."""
        try:
            password = Prompt.ask("Enter password to verify", password=True)
            hashed_password = Prompt.ask("Enter hashed password")
            
            is_valid = self.crypto_utils.verify_password(password, hashed_password)
            
            if is_valid:
                self.console.print(f"\n[green]✓ Password verification successful![/green]")
            else:
                self.console.print(f"\n[red]✗ Password verification failed![/red]")
            
        except Exception as e:
            self.console.print(f"[red]✗ Password verification failed: {str(e)}[/red]")
    
    def generate_strong_password(self):
        """Generate a strong password."""
        try:
            length = int(Prompt.ask("Enter password length", default="20"))
            include_symbols = Confirm.ask("Include symbols?", default=True)
            include_numbers = Confirm.ask("Include numbers?", default=True)
            include_uppercase = Confirm.ask("Include uppercase letters?", default=True)
            
            password = self.key_generator.generate_password(
                length, include_symbols, include_numbers, include_uppercase
            )
            
            self.console.print(f"\n[green]✓ Strong password generated![/green]")
            self.console.print(f"[bold]Password:[/bold] {password}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Password generation failed: {str(e)}[/red]")
    
    def check_password_strength(self):
        """Check password strength."""
        try:
            password = Prompt.ask("Enter password to check", password=True)
            
            # Simple password strength check
            score = 0
            feedback = []
            
            if len(password) >= 8:
                score += 1
            else:
                feedback.append("Password should be at least 8 characters long")
            
            if any(c.isupper() for c in password):
                score += 1
            else:
                feedback.append("Password should contain uppercase letters")
            
            if any(c.islower() for c in password):
                score += 1
            else:
                feedback.append("Password should contain lowercase letters")
            
            if any(c.isdigit() for c in password):
                score += 1
            else:
                feedback.append("Password should contain numbers")
            
            if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
                score += 1
            else:
                feedback.append("Password should contain special characters")
            
            # Display results
            if score == 5:
                strength = "[green]Very Strong[/green]"
            elif score >= 4:
                strength = "[yellow]Strong[/yellow]"
            elif score >= 3:
                strength = "[orange]Moderate[/orange]"
            elif score >= 2:
                strength = "[red]Weak[/red]"
            else:
                strength = "[red]Very Weak[/red]"
            
            self.console.print(f"\n[bold]Password Strength:[/bold] {strength}")
            self.console.print(f"[bold]Score:[/bold] {score}/5")
            
            if feedback:
                self.console.print(f"\n[bold]Suggestions:[/bold]")
                for suggestion in feedback:
                    self.console.print(f"  • {suggestion}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Password strength check failed: {str(e)}[/red]")
    
    def security_analysis_menu(self):
        """Handle security analysis operations."""
        while True:
            self.console.print("\n[bold cyan]Security Analysis[/bold cyan]")
            
            options = [
                "1. Generate Secure Random Data",
                "2. Analyze Hash",
                "3. Key Strength Analysis",
                "4. Security Recommendations",
                "0. Back to Main Menu"
            ]
            
            for option in options:
                self.console.print(f"  {option}")
            
            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "0"])
            
            if choice == "0":
                break
            elif choice == "1":
                self.generate_secure_random()
            elif choice == "2":
                self.analyze_hash()
            elif choice == "3":
                self.analyze_key_strength()
            elif choice == "4":
                self.security_recommendations()
    
    def generate_secure_random(self):
        """Generate secure random data."""
        try:
            length = int(Prompt.ask("Enter length in bytes", default="32"))
            
            random_data = self.crypto_utils.generate_secure_random(length)
            
            self.console.print(f"\n[green]✓ Secure random data generated![/green]")
            self.console.print(f"[bold]Length:[/bold] {length} bytes")
            self.console.print(f"[bold]Data:[/bold] {random_data}")
            
        except Exception as e:
            self.console.print(f"[red]✗ Random data generation failed: {str(e)}[/red]")
    
    def analyze_hash(self):
        """Analyze a hash value."""
        try:
            hash_value = Prompt.ask("Enter hash value to analyze")
            
            info = self.hash_utils.get_hash_info(hash_value)
            
            self.console.print(f"\n[green]✓ Hash analysis completed![/green]")
            
            analysis_table = Table(title="Hash Analysis")
            analysis_table.add_column("Property", style="cyan")
            analysis_table.add_column("Value", style="white")
            
            for property_name, value in info.items():
                analysis_table.add_row(property_name, value)
            
            self.console.print(analysis_table)
            
        except Exception as e:
            self.console.print(f"[red]✗ Hash analysis failed: {str(e)}[/red]")
    
    def analyze_key_strength(self):
        """Analyze key strength."""
        try:
            key = Prompt.ask("Enter key to analyze")
            
            # Simple key strength analysis
            length = len(key)
            entropy = len(set(key)) / len(key) if key else 0
            
            self.console.print(f"\n[green]✓ Key strength analysis completed![/green]")
            
            analysis_table = Table(title="Key Strength Analysis")
            analysis_table.add_column("Property", style="cyan")
            analysis_table.add_column("Value", style="white")
            
            analysis_table.add_row("Length", str(length))
            analysis_table.add_row("Entropy", f"{entropy:.3f}")
            
            if length >= 32:
                strength = "[green]Strong[/green]"
            elif length >= 16:
                strength = "[yellow]Moderate[/yellow]"
            else:
                strength = "[red]Weak[/red]"
            
            analysis_table.add_row("Strength", strength)
            
            self.console.print(analysis_table)
            
        except Exception as e:
            self.console.print(f"[red]✗ Key strength analysis failed: {str(e)}[/red]")
    
    def security_recommendations(self):
        """Provide security recommendations."""
        recommendations = [
            "Use strong, randomly generated passwords",
            "Enable two-factor authentication where possible",
            "Keep software and systems updated",
            "Use HTTPS for all web communications",
            "Regularly backup important data",
            "Use encryption for sensitive data",
            "Implement proper access controls",
            "Monitor for suspicious activities",
            "Use secure key management practices",
            "Regularly rotate keys and passwords"
        ]
        
        self.console.print(f"\n[bold cyan]Security Recommendations[/bold cyan]")
        
        for i, recommendation in enumerate(recommendations, 1):
            self.console.print(f"{i}. {recommendation}")
    
    def settings_menu(self):
        """Handle settings and configuration."""
        self.console.print("\n[bold cyan]Settings & Configuration[/bold cyan]")
        self.console.print("Settings functionality coming soon!")
    
    def run(self):
        """Run the main application loop."""
        try:
            while True:
                self.show_banner()
                self.show_main_menu()
                
                choice = Prompt.ask("\nSelect an option", choices=["1", "2", "3", "4", "5", "6", "7", "0"])
                
                if choice == "0":
                    self.console.print("\n[green]Thank you for using Cryptography Toolkit![/green]")
                    break
                elif choice == "1":
                    self.text_encryption_menu()
                elif choice == "2":
                    self.key_generation_menu()
                elif choice == "3":
                    self.file_operations_menu()
                elif choice == "4":
                    self.hash_functions_menu()
                elif choice == "5":
                    self.password_management_menu()
                elif choice == "6":
                    self.security_analysis_menu()
                elif choice == "7":
                    self.settings_menu()
                
                if choice != "0":
                    input("\nPress Enter to continue...")
                    os.system('cls' if os.name == 'nt' else 'clear')
        
        except KeyboardInterrupt:
            self.console.print("\n\n[yellow]Application interrupted by user.[/yellow]")
        except Exception as e:
            self.console.print(f"\n[red]An error occurred: {str(e)}[/red]")


@click.command()
@click.option('--demo', is_flag=True, help='Run demo mode')
@click.option('--encrypt', help='Encrypt text using AES')
@click.option('--decrypt', help='Decrypt text using AES')
@click.option('--key', help='Encryption/decryption key')
@click.option('--hash', help='Calculate hash of text')
@click.option('--algorithm', default='SHA256', help='Hash algorithm to use')
def main(demo, encrypt, decrypt, key, hash, algorithm):
    """Cryptography Toolkit - Command Line Interface"""
    toolkit = CryptoToolkit()
    
    if demo:
        # Run demo mode
        toolkit.console.print("[bold green]Running in demo mode...[/bold green]")
        toolkit.run()
    elif encrypt:
        if not key:
            toolkit.console.print("[red]Error: Key is required for encryption[/red]")
            return
        try:
            encrypted = toolkit.crypto_utils.encrypt_aes(encrypt, key)
            toolkit.console.print(f"[green]Encrypted:[/green] {encrypted}")
        except Exception as e:
            toolkit.console.print(f"[red]Encryption failed: {str(e)}[/red]")
    elif decrypt:
        if not key:
            toolkit.console.print("[red]Error: Key is required for decryption[/red]")
            return
        try:
            decrypted = toolkit.crypto_utils.decrypt_aes(decrypt, key)
            toolkit.console.print(f"[green]Decrypted:[/green] {decrypted}")
        except Exception as e:
            toolkit.console.print(f"[red]Decryption failed: {str(e)}[/red]")
    elif hash:
        try:
            hash_value = toolkit.hash_utils.calculate_hash(hash, algorithm)
            toolkit.console.print(f"[green]{algorithm} Hash:[/green] {hash_value}")
        except Exception as e:
            toolkit.console.print(f"[red]Hash calculation failed: {str(e)}[/red]")
    else:
        # Run interactive mode
        toolkit.run()


if __name__ == "__main__":
    main()
