"""
Example Usage of Master Key Derivation System

This script demonstrates how to:
1. Generate a new master key
2. Encrypt API keys and secrets
3. Decrypt them back
4. Use different contexts for different types of secrets
"""

from master_key_system import (
    MasterKeyManager,
    SecretEncryptor,
    create_new_system,
    load_existing_system
)


def example_1_basic_usage():
    """Example 1: Basic encryption and decryption"""
    print("=" * 60)
    print("Example 1: Basic Usage")
    print("=" * 60)
    
    # Generate a new master key
    master_key = MasterKeyManager.generate_master_key()
    print(f"✓ Generated master key (32 bytes)")
    
    # Create the system
    manager = MasterKeyManager(master_key)
    encryptor = SecretEncryptor(manager)
    
    # Encrypt an API key
    api_key = "sk_live_abc123xyz789_super_secret_key"
    encrypted = encryptor.encrypt(api_key, context="api_keys")
    print(f"\n✓ Original API key: {api_key}")
    print(f"✓ Encrypted: {encrypted}")
    
    # Decrypt it back
    decrypted = encryptor.decrypt(encrypted, context="api_keys")
    print(f"✓ Decrypted: {decrypted}")
    print(f"✓ Match: {api_key == decrypted}")
    print()


def example_2_multiple_contexts():
    """Example 2: Different contexts produce different encrypted values"""
    print("=" * 60)
    print("Example 2: Context-Specific Encryption")
    print("=" * 60)
    
    master_key = MasterKeyManager.generate_master_key()
    manager = MasterKeyManager(master_key)
    encryptor = SecretEncryptor(manager)
    
    secret = "my_secret_value"
    
    # Encrypt the same secret with different contexts
    encrypted_api = encryptor.encrypt(secret, context="api_keys")
    encrypted_db = encryptor.encrypt(secret, context="database_passwords")
    encrypted_tokens = encryptor.encrypt(secret, context="user_tokens")
    
    print(f"✓ Original secret: {secret}\n")
    print(f"✓ Encrypted with 'api_keys' context:")
    print(f"  {encrypted_api}\n")
    print(f"✓ Encrypted with 'database_passwords' context:")
    print(f"  {encrypted_db}\n")
    print(f"✓ Encrypted with 'user_tokens' context:")
    print(f"  {encrypted_tokens}\n")
    
    print("✓ Notice: Same secret, different contexts = different encrypted values")
    print(f"✓ All different: {len({encrypted_api, encrypted_db, encrypted_tokens}) == 3}")
    
    # Each can only be decrypted with the correct context
    print(f"\n✓ Decrypted with correct context: {encryptor.decrypt(encrypted_api, 'api_keys')}")
    
    try:
        # This will fail - wrong context
        encryptor.decrypt(encrypted_api, 'database_passwords')
    except Exception as e:
        print(f"✓ Decryption with wrong context fails (as expected)")
    print()


def example_3_persistence():
    """Example 3: Saving and loading master keys"""
    print("=" * 60)
    print("Example 3: Saving and Loading Master Keys")
    print("=" * 60)
    
    # Create a new system and save the master key
    manager, encryptor = create_new_system(save_to_file="master_key.txt")
    print("✓ Created new system and saved master key to 'master_key.txt'")
    
    # Encrypt some data
    api_key = "sk_prod_xyz_important_key"
    encrypted = encryptor.encrypt(api_key, context="production_api_keys")
    print(f"✓ Encrypted API key: {encrypted[:50]}...")
    
    # Simulate restarting the application - load the master key from file
    print("\n✓ Simulating application restart...")
    manager2, encryptor2 = load_existing_system("master_key.txt")
    print("✓ Loaded master key from file")
    
    # Decrypt using the loaded system
    decrypted = encryptor2.decrypt(encrypted, context="production_api_keys")
    print(f"✓ Decrypted API key: {decrypted}")
    print(f"✓ Match: {api_key == decrypted}")
    print()


def example_4_batch_operations():
    """Example 4: Encrypting multiple secrets at once"""
    print("=" * 60)
    print("Example 4: Batch Operations")
    print("=" * 60)
    
    manager, encryptor = create_new_system()
    
    # Multiple API keys to encrypt
    api_keys = {
        "stripe": "sk_live_stripe_key_123",
        "openai": "sk-openai-key-456",
        "aws": "AKIA_aws_key_789",
        "github": "ghp_github_token_abc"
    }
    
    print("✓ Original API keys:")
    for service, key in api_keys.items():
        print(f"  {service}: {key}")
    
    # Encrypt all at once
    encrypted_keys = encryptor.encrypt_multiple(api_keys, context="third_party_apis")
    print("\n✓ Encrypted API keys:")
    for service, encrypted in encrypted_keys.items():
        print(f"  {service}: {encrypted[:40]}...")
    
    # Decrypt all at once
    decrypted_keys = encryptor.decrypt_multiple(encrypted_keys, context="third_party_apis")
    print("\n✓ Decrypted API keys:")
    for service, key in decrypted_keys.items():
        print(f"  {service}: {key}")
    
    print(f"\n✓ All keys match: {api_keys == decrypted_keys}")
    print()


def example_5_environment_variable():
    """Example 5: Using environment variables for master key"""
    print("=" * 60)
    print("Example 5: Environment Variable Storage")
    print("=" * 60)
    
    import os
    
    # Generate and save to environment
    master_key = MasterKeyManager.generate_master_key()
    manager = MasterKeyManager(master_key)
    
    # Get base64-encoded key for environment variable
    master_key_b64 = manager.get_master_key_b64()
    print(f"✓ Master key (base64): {master_key_b64}")
    
    # Set environment variable
    os.environ['MASTER_KEY'] = master_key_b64
    print("✓ Set MASTER_KEY environment variable")
    
    # Load from environment
    manager2 = MasterKeyManager()  # Will automatically load from env
    encryptor = SecretEncryptor(manager2)
    
    # Test it works
    secret = "test_secret"
    encrypted = encryptor.encrypt(secret, context="test")
    decrypted = encryptor.decrypt(encrypted, context="test")
    
    print(f"✓ Encrypted and decrypted successfully")
    print(f"✓ Match: {secret == decrypted}")
    print("\n✓ In production, add this to your .env file:")
    print(f"  MASTER_KEY={master_key_b64}")
    print()


def example_6_real_world_scenario():
    """Example 6: Real-world API key management scenario"""
    print("=" * 60)
    print("Example 6: Real-World Scenario - API Key Management")
    print("=" * 60)
    
    # Setup: Create system with saved master key
    manager, encryptor = create_new_system(save_to_file="master_key.txt")
    print("✓ System initialized with master key\n")
    
    # Scenario: User generates an API key for a customer
    customer_id = "customer_12345"
    generated_api_key = "sk_live_cust12345_abc123xyz789"
    
    print(f"Scenario: Customer '{customer_id}' requests an API key")
    print(f"✓ Generated API key: {generated_api_key}")
    
    # Encrypt it before storing in database
    encrypted_for_storage = encryptor.encrypt(
        generated_api_key,
        context="customer_api_keys"
    )
    print(f"✓ Encrypted for storage: {encrypted_for_storage[:50]}...")
    
    # Store in database (simulated)
    database = {
        customer_id: {
            "encrypted_api_key": encrypted_for_storage,
            "created_at": "2026-01-16"
        }
    }
    print(f"✓ Stored in database\n")
    
    # Later: Customer makes a request with their API key
    print(f"Customer makes API request with key: {generated_api_key}")
    
    # Retrieve from database and decrypt to verify
    stored_data = database[customer_id]
    decrypted_key = encryptor.decrypt(
        stored_data["encrypted_api_key"],
        context="customer_api_keys"
    )
    
    # Verify the key matches
    if decrypted_key == generated_api_key:
        print("✓ API key verified - Request authorized!")
    else:
        print("✗ API key mismatch - Request denied!")
    
    print(f"\n✓ Security: Without the master key, the encrypted value")
    print(f"  '{encrypted_for_storage[:40]}...'")
    print(f"  cannot be decrypted by anyone!")
    print()


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("MASTER KEY DERIVATION SYSTEM - EXAMPLES")
    print("=" * 60 + "\n")
    
    example_1_basic_usage()
    example_2_multiple_contexts()
    example_3_persistence()
    example_4_batch_operations()
    example_5_environment_variable()
    example_6_real_world_scenario()
    
    print("=" * 60)
    print("All examples completed successfully!")
    print("=" * 60)
    print("\n⚠️  SECURITY REMINDER:")
    print("  - Keep your master key safe and never commit it to version control")
    print("  - Use environment variables or secure key management systems")
    print("  - The master_key.txt file has been created for demo purposes")
    print("  - In production, use AWS KMS, HashiCorp Vault, or similar")
    print("=" * 60 + "\n")
