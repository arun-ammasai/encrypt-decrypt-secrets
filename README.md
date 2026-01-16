# Master Key Derivation System

A secure encryption system where a **master key** serves as the root of trust, and all encryption keys are derived from it using industry-standard cryptographic techniques.

## 🔐 Security Model

- **Master Key**: A 256-bit key that is the root of all derived keys
- **Key Derivation**: HKDF (HMAC-based Key Derivation Function) with SHA-256
- **Encryption**: AES-256-GCM (authenticated encryption)
- **Guarantee**: Without the master key, decryption is cryptographically impossible

## 🎯 Key Features

✅ **Single Root of Trust**: One master key derives all encryption keys  
✅ **Context-Specific Keys**: Different purposes get different derived keys  
✅ **Authenticated Encryption**: AES-GCM provides both confidentiality and integrity  
✅ **No Key Storage**: Derived keys are computed on-demand, never stored  
✅ **Industry Standard**: Uses `cryptography` library with proven algorithms

## 📦 Installation

```bash
pip install -r requirements.txt
```

## 🚀 Quick Start

### Basic Usage

```python
from master_key_system import MasterKeyManager, SecretEncryptor

# Generate a new master key
master_key = MasterKeyManager.generate_master_key()
manager = MasterKeyManager(master_key)
encryptor = SecretEncryptor(manager)

# Encrypt an API key
api_key = "sk_live_abc123xyz789"
encrypted = encryptor.encrypt(api_key, context="api_keys")
print(f"Encrypted: {encrypted}")

# Decrypt it back
decrypted = encryptor.decrypt(encrypted, context="api_keys")
print(f"Decrypted: {decrypted}")
```

### Using Convenience Functions

```python
from master_key_system import create_new_system

# Create a new system and save the master key
manager, encryptor = create_new_system(save_to_file="master_key.txt")

# Encrypt multiple secrets
api_keys = {
    "stripe": "sk_live_stripe_key",
    "openai": "sk-openai-key",
    "aws": "AKIA_aws_key"
}

encrypted_keys = encryptor.encrypt_multiple(api_keys, context="third_party_apis")
decrypted_keys = encryptor.decrypt_multiple(encrypted_keys, context="third_party_apis")
```

### Loading Existing System

```python
from master_key_system import load_existing_system

# Load from file
manager, encryptor = load_existing_system("master_key.txt")

# Or load from environment variable
import os
os.environ['MASTER_KEY'] = 'your_base64_encoded_key'
manager = MasterKeyManager()  # Automatically loads from MASTER_KEY env var
```

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                       Master Key                             │
│                    (256-bit secret)                          │
└────────────────────────┬────────────────────────────────────┘
                         │
                         │ HKDF (SHA-256)
                         │
         ┌───────────────┼───────────────┬──────────────────┐
         │               │               │                  │
         ▼               ▼               ▼                  ▼
    ┌─────────┐    ┌─────────┐    ┌─────────┐       ┌─────────┐
    │ API Keys│    │Database │    │  User   │  ...  │ Custom  │
    │ Context │    │ Context │    │ Tokens  │       │ Context │
    └────┬────┘    └────┬────┘    └────┬────┘       └────┬────┘
         │              │              │                  │
         │ AES-256-GCM  │ AES-256-GCM  │ AES-256-GCM     │
         │              │              │                  │
         ▼              ▼              ▼                  ▼
    Encrypted      Encrypted      Encrypted         Encrypted
    API Keys       Passwords      Tokens            Data
```

### How It Works

1. **Master Key Generation**: A cryptographically secure 256-bit key is generated
2. **Key Derivation**: For each context (e.g., "api_keys"), HKDF derives a unique key from the master key
3. **Encryption**: Secrets are encrypted using AES-256-GCM with the derived key
4. **Decryption**: The same context is used to derive the same key and decrypt the data

### Why Context Matters

The **context** parameter ensures that different types of secrets get different encryption keys, even from the same master key:

```python
# Same secret, different contexts = different encrypted values
secret = "my_value"
encrypted_api = encryptor.encrypt(secret, context="api_keys")
encrypted_db = encryptor.encrypt(secret, context="database")

# These will be completely different encrypted values
# Each can ONLY be decrypted with the correct context
```

## 📚 Examples

Run the comprehensive examples:

```bash
python example_usage.py
```

This demonstrates:
- Basic encryption/decryption
- Context-specific encryption
- Saving/loading master keys
- Batch operations
- Environment variable usage
- Real-world API key management scenario

## 🔒 Security Best Practices

### ⚠️ CRITICAL: Protect Your Master Key

> [!CAUTION]
> The master key is the root of trust. If compromised, ALL encrypted data is at risk.

**DO:**
- ✅ Store master key in environment variables (`.env` file, not committed)
- ✅ Use secure key management systems in production (AWS KMS, HashiCorp Vault, Azure Key Vault)
- ✅ Set restrictive file permissions (`chmod 600`) if storing in files
- ✅ Rotate master keys periodically
- ✅ Use different master keys for different environments (dev/staging/prod)

**DON'T:**
- ❌ Commit master keys to version control
- ❌ Hard-code master keys in source code
- ❌ Share master keys via email or chat
- ❌ Store master keys in application databases
- ❌ Log or print master keys

### Key Rotation Strategy

When rotating keys:

1. Generate a new master key
2. Decrypt all secrets with the old master key
3. Re-encrypt all secrets with the new master key
4. Securely delete the old master key

```python
# Example key rotation
old_manager, old_encryptor = load_existing_system("old_master_key.txt")
new_manager, new_encryptor = create_new_system(save_to_file="new_master_key.txt")

# Decrypt with old, re-encrypt with new
encrypted_old = old_encryptor.encrypt(secret, context="api_keys")
decrypted = old_encryptor.decrypt(encrypted_old, context="api_keys")
encrypted_new = new_encryptor.encrypt(decrypted, context="api_keys")
```

## 🏢 Production Deployment

### Using Environment Variables

1. Generate a master key:
   ```bash
   python -c "from master_key_system import MasterKeyManager; import base64; print(base64.b64encode(MasterKeyManager.generate_master_key()).decode())"
   ```

2. Add to `.env` file:
   ```bash
   MASTER_KEY=your_base64_encoded_key_here
   ```

3. Load in your application:
   ```python
   from master_key_system import MasterKeyManager, SecretEncryptor
   
   manager = MasterKeyManager()  # Loads from MASTER_KEY env var
   encryptor = SecretEncryptor(manager)
   ```

### Using AWS KMS (Recommended for Production)

```python
import boto3
import base64
from master_key_system import MasterKeyManager, SecretEncryptor

# Decrypt master key from KMS
kms = boto3.client('kms')
response = kms.decrypt(CiphertextBlob=encrypted_master_key)
master_key = response['Plaintext']

manager = MasterKeyManager(master_key)
encryptor = SecretEncryptor(manager)
```

## 🧪 Testing

```python
# Test encryption/decryption
from master_key_system import create_new_system

manager, encryptor = create_new_system()

# Test basic round-trip
secret = "test_secret"
encrypted = encryptor.encrypt(secret, context="test")
decrypted = encryptor.decrypt(encrypted, context="test")
assert secret == decrypted

# Test context isolation
encrypted_api = encryptor.encrypt(secret, context="api")
encrypted_db = encryptor.encrypt(secret, context="db")
assert encrypted_api != encrypted_db  # Different contexts = different ciphertext

# Test wrong context fails
try:
    encryptor.decrypt(encrypted_api, context="db")
    assert False, "Should have raised exception"
except:
    pass  # Expected
```

## 📖 API Reference

### `MasterKeyManager`

**Methods:**
- `generate_master_key() -> bytes`: Generate a new 256-bit master key
- `derive_key(context: str, key_length: int = 32) -> bytes`: Derive a key for a specific context
- `get_master_key_b64() -> str`: Get master key as base64 string
- `save_master_key_to_file(master_key: bytes, filepath: str)`: Save master key to file
- `load_master_key_from_file(filepath: str) -> bytes`: Load master key from file

### `SecretEncryptor`

**Methods:**
- `encrypt(plaintext: str, context: str) -> str`: Encrypt a secret
- `decrypt(encrypted_b64: str, context: str) -> str`: Decrypt a secret
- `encrypt_multiple(secrets: dict, context: str) -> dict`: Encrypt multiple secrets
- `decrypt_multiple(encrypted_secrets: dict, context: str) -> dict`: Decrypt multiple secrets

### Convenience Functions

- `create_new_system(save_to_file: Optional[str] = None) -> tuple[MasterKeyManager, SecretEncryptor]`
- `load_existing_system(master_key_file: str) -> tuple[MasterKeyManager, SecretEncryptor]`

## 🤔 FAQ

**Q: Can I use the same master key for multiple applications?**  
A: Not recommended. Use separate master keys for each application to limit blast radius.

**Q: What happens if I lose the master key?**  
A: All encrypted data becomes permanently unrecoverable. Always backup your master key securely.

**Q: Can I change the context after encryption?**  
A: No. The context must match between encryption and decryption.

**Q: Is this quantum-resistant?**  
A: No. AES-256 and SHA-256 are not quantum-resistant. Consider post-quantum algorithms for long-term security.

**Q: How do I migrate to a new master key?**  
A: Decrypt all data with the old key, re-encrypt with the new key. See Key Rotation Strategy above.

## 📄 License

This is a reference implementation for educational purposes. Use at your own risk in production.

## 🙏 Credits

Built with:
- [cryptography](https://cryptography.io/) - Industry-standard cryptographic library
- HKDF (RFC 5869) - Key derivation function
- AES-GCM (NIST SP 800-38D) - Authenticated encryption

---

**Remember**: Security is only as strong as your weakest link. Protect your master key! 🔐
