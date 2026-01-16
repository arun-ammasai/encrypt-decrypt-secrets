"""
Master Key Derivation System

A secure encryption system where a master key serves as the root of trust,
and all encryption keys are derived from it using HKDF (HMAC-based Key Derivation Function).

Security Model:
- Master key is the root of all derived keys
- Each context (e.g., "api_keys", "user_tokens") gets a unique derived key
- AES-256-GCM provides authenticated encryption
- Without the master key, decryption is cryptographically impossible
"""

import os
import base64
from typing import Optional
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


class MasterKeyManager:
    """
    Manages the master key and derives purpose-specific keys.
    
    The master key is the root of trust for the entire system.
    All encryption keys are derived from it using HKDF.
    """
    
    def __init__(self, master_key: Optional[bytes] = None):
        """
        Initialize the MasterKeyManager.
        
        Args:
            master_key: Optional 32-byte master key. If not provided,
                       load from environment or generate a new one.
        """
        if master_key is None:
            # Try to load from environment
            env_key = os.getenv('MASTER_KEY')
            if env_key:
                self.master_key = base64.b64decode(env_key)
            else:
                raise ValueError(
                    "No master key provided. Either pass master_key parameter "
                    "or set MASTER_KEY environment variable."
                )
        else:
            self.master_key = master_key
        
        # Validate master key length
        if len(self.master_key) != 32:
            raise ValueError("Master key must be exactly 32 bytes (256 bits)")
    
    @staticmethod
    def generate_master_key() -> bytes:
        """
        Generate a new cryptographically secure master key.
        
        Returns:
            32-byte master key
        """
        return os.urandom(32)
    
    @staticmethod
    def save_master_key_to_file(master_key: bytes, filepath: str) -> None:
        """
        Save master key to a file (base64 encoded).
        
        WARNING: Ensure this file has proper permissions (0600) and is
        never committed to version control.
        
        Args:
            master_key: The master key to save
            filepath: Path to save the key
        """
        encoded_key = base64.b64encode(master_key).decode('utf-8')
        with open(filepath, 'w') as f:
            f.write(encoded_key)
        
        # Set restrictive permissions (owner read/write only)
        os.chmod(filepath, 0o600)
    
    @staticmethod
    def load_master_key_from_file(filepath: str) -> bytes:
        """
        Load master key from a file.
        
        Args:
            filepath: Path to the key file
            
        Returns:
            The master key bytes
        """
        with open(filepath, 'r') as f:
            encoded_key = f.read().strip()
        return base64.b64decode(encoded_key)
    
    def derive_key(self, context: str, key_length: int = 32) -> bytes:
        """
        Derive a purpose-specific key from the master key using HKDF.
        
        The context string ensures that different purposes get different keys.
        For example: "api_keys", "user_tokens", "database_encryption"
        
        Args:
            context: A string identifying the purpose of this derived key
            key_length: Length of the derived key in bytes (default: 32)
            
        Returns:
            Derived key bytes
        """
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=None,  # HKDF can work without salt
            info=context.encode('utf-8'),  # Context as additional info
            backend=default_backend()
        )
        return hkdf.derive(self.master_key)
    
    def get_master_key_b64(self) -> str:
        """
        Get the master key as a base64-encoded string.
        
        Useful for storing in environment variables.
        
        Returns:
            Base64-encoded master key
        """
        return base64.b64encode(self.master_key).decode('utf-8')


class SecretEncryptor:
    """
    Encrypts and decrypts secrets using keys derived from a master key.
    
    Uses AES-256-GCM for authenticated encryption, which provides both
    confidentiality and integrity protection.
    """
    
    def __init__(self, master_key_manager: MasterKeyManager):
        """
        Initialize the SecretEncryptor.
        
        Args:
            master_key_manager: MasterKeyManager instance
        """
        self.master_key_manager = master_key_manager
    
    def encrypt(self, plaintext: str, context: str) -> str:
        """
        Encrypt a secret using a derived key for the given context.
        
        Args:
            plaintext: The secret to encrypt (e.g., API key)
            context: Context for key derivation (e.g., "api_keys")
            
        Returns:
            Base64-encoded encrypted data (nonce + ciphertext + tag)
        """
        # Derive a key for this specific context
        derived_key = self.master_key_manager.derive_key(context)
        
        # Create AES-GCM cipher
        aesgcm = AESGCM(derived_key)
        
        # Generate a random nonce (12 bytes is standard for GCM)
        nonce = os.urandom(12)
        
        # Encrypt the plaintext
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        
        # Combine nonce + ciphertext and encode as base64
        encrypted_data = nonce + ciphertext
        return base64.b64encode(encrypted_data).decode('utf-8')
    
    def decrypt(self, encrypted_b64: str, context: str) -> str:
        """
        Decrypt a secret using a derived key for the given context.
        
        Args:
            encrypted_b64: Base64-encoded encrypted data
            context: Context for key derivation (must match encryption context)
            
        Returns:
            Decrypted plaintext
            
        Raises:
            cryptography.exceptions.InvalidTag: If decryption fails (wrong key or tampered data)
        """
        # Derive the same key used for encryption
        derived_key = self.master_key_manager.derive_key(context)
        
        # Create AES-GCM cipher
        aesgcm = AESGCM(derived_key)
        
        # Decode the base64 data
        encrypted_data = base64.b64decode(encrypted_b64)
        
        # Extract nonce (first 12 bytes) and ciphertext (remaining bytes)
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        
        # Decrypt and return
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext_bytes.decode('utf-8')
    
    def encrypt_multiple(self, secrets: dict, context: str) -> dict:
        """
        Encrypt multiple secrets with the same context.
        
        Args:
            secrets: Dictionary of {identifier: secret_value}
            context: Context for key derivation
            
        Returns:
            Dictionary of {identifier: encrypted_value}
        """
        return {
            identifier: self.encrypt(secret, context)
            for identifier, secret in secrets.items()
        }
    
    def decrypt_multiple(self, encrypted_secrets: dict, context: str) -> dict:
        """
        Decrypt multiple secrets with the same context.
        
        Args:
            encrypted_secrets: Dictionary of {identifier: encrypted_value}
            context: Context for key derivation
            
        Returns:
            Dictionary of {identifier: decrypted_value}
        """
        return {
            identifier: self.decrypt(encrypted_value, context)
            for identifier, encrypted_value in encrypted_secrets.items()
        }


# Convenience functions for common use cases

def create_new_system(save_to_file: Optional[str] = None) -> tuple[MasterKeyManager, SecretEncryptor]:
    """
    Create a new master key system with a freshly generated master key.
    
    Args:
        save_to_file: Optional filepath to save the master key
        
    Returns:
        Tuple of (MasterKeyManager, SecretEncryptor)
    """
    master_key = MasterKeyManager.generate_master_key()
    
    if save_to_file:
        MasterKeyManager.save_master_key_to_file(master_key, save_to_file)
    
    manager = MasterKeyManager(master_key)
    encryptor = SecretEncryptor(manager)
    
    return manager, encryptor


def load_existing_system(master_key_file: str) -> tuple[MasterKeyManager, SecretEncryptor]:
    """
    Load an existing master key system from a file.
    
    Args:
        master_key_file: Path to the master key file
        
    Returns:
        Tuple of (MasterKeyManager, SecretEncryptor)
    """
    master_key = MasterKeyManager.load_master_key_from_file(master_key_file)
    manager = MasterKeyManager(master_key)
    encryptor = SecretEncryptor(manager)
    
    return manager, encryptor


def main():
    """
    Interactive CLI for the Master Key Derivation System.
    
    Usage: python3 master_key_system.py
    """
    import sys
    
    print("\n" + "="*60)
    print("Master Key Derivation System - CLI")
    print("="*60 + "\n")
    
    print("Choose an option:")
    print("1. Generate a new master key")
    print("2. Encrypt a secret")
    print("3. Decrypt a secret")
    print("4. Exit")
    
    choice = input("\nEnter your choice (1-4): ").strip()
    
    if choice == "1":
        # Generate new master key
        master_key = MasterKeyManager.generate_master_key()
        master_key_b64 = base64.b64encode(master_key).decode('utf-8')
        
        print("\n✓ Generated new master key (256-bit):")
        print(f"\nBase64 encoded (for environment variables):")
        print(f"{master_key_b64}\n")
        
        save = input("Save to file? (y/n): ").strip().lower()
        if save == 'y':
            filename = input("Enter filename (default: master_key.txt): ").strip() or "master_key.txt"
            MasterKeyManager.save_master_key_to_file(master_key, filename)
            print(f"✓ Saved to {filename} with permissions 0600")
        
        print("\n⚠️  Keep this key safe! Add to .env file:")
        print(f"MASTER_KEY={master_key_b64}\n")
    
    elif choice == "2":
        # Encrypt a secret
        print("\nEncrypt a secret")
        print("-" * 60)
        
        # Get master key
        key_source = input("Load master key from (1) file or (2) environment? (1/2): ").strip()
        
        if key_source == "1":
            filename = input("Enter master key filename: ").strip()
            try:
                manager, encryptor = load_existing_system(filename)
            except Exception as e:
                print(f"✗ Error loading master key: {e}")
                sys.exit(1)
        elif key_source == "2":
            try:
                manager = MasterKeyManager()
                encryptor = SecretEncryptor(manager)
            except Exception as e:
                print(f"✗ Error: {e}")
                print("Make sure MASTER_KEY environment variable is set")
                sys.exit(1)
        else:
            print("✗ Invalid choice")
            sys.exit(1)
        
        # Get secret and context
        secret = input("\nEnter the secret to encrypt: ").strip()
        context = input("Enter context (e.g., 'api_keys', 'database'): ").strip()
        
        # Encrypt
        encrypted = encryptor.encrypt(secret, context)
        
        print(f"\n✓ Encrypted successfully!")
        print(f"\nEncrypted value:")
        print(f"{encrypted}\n")
        print(f"Context: {context}")
        print(f"\n⚠️  Save both the encrypted value AND the context to decrypt later.\n")
    
    elif choice == "3":
        # Decrypt a secret
        print("\nDecrypt a secret")
        print("-" * 60)
        
        # Get master key
        key_source = input("Load master key from (1) file or (2) environment? (1/2): ").strip()
        
        if key_source == "1":
            filename = input("Enter master key filename: ").strip()
            try:
                manager, encryptor = load_existing_system(filename)
            except Exception as e:
                print(f"✗ Error loading master key: {e}")
                sys.exit(1)
        elif key_source == "2":
            try:
                manager = MasterKeyManager()
                encryptor = SecretEncryptor(manager)
            except Exception as e:
                print(f"✗ Error: {e}")
                print("Make sure MASTER_KEY environment variable is set")
                sys.exit(1)
        else:
            print("✗ Invalid choice")
            sys.exit(1)
        
        # Get encrypted data and context
        encrypted = input("\nEnter the encrypted value: ").strip()
        context = input("Enter the context used during encryption: ").strip()
        
        # Decrypt
        try:
            decrypted = encryptor.decrypt(encrypted, context)
            print(f"\n✓ Decrypted successfully!")
            print(f"\nDecrypted value:")
            print(f"{decrypted}\n")
        except Exception as e:
            print(f"\n✗ Decryption failed: {e}")
            print("Make sure you're using the correct master key and context.\n")
            sys.exit(1)
    
    elif choice == "4":
        print("\nGoodbye!\n")
        sys.exit(0)
    
    else:
        print("\n✗ Invalid choice\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
