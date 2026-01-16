"""
Test Suite for Master Key Derivation System

Run with: python3 test_master_key_system.py
"""

from master_key_system import (
    MasterKeyManager,
    SecretEncryptor,
    create_new_system,
    load_existing_system
)
import os
import tempfile


def test_master_key_generation():
    """Test that master keys are generated correctly"""
    print("Testing master key generation...", end=" ")
    
    key1 = MasterKeyManager.generate_master_key()
    key2 = MasterKeyManager.generate_master_key()
    
    assert len(key1) == 32, "Master key should be 32 bytes"
    assert len(key2) == 32, "Master key should be 32 bytes"
    assert key1 != key2, "Each generated key should be unique"
    
    print("✓ PASSED")


def test_encryption_decryption():
    """Test basic encryption and decryption"""
    print("Testing encryption/decryption...", end=" ")
    
    manager, encryptor = create_new_system()
    
    secret = "my_secret_api_key_12345"
    encrypted = encryptor.encrypt(secret, context="test")
    decrypted = encryptor.decrypt(encrypted, context="test")
    
    assert decrypted == secret, "Decrypted value should match original"
    assert encrypted != secret, "Encrypted value should differ from original"
    
    print("✓ PASSED")


def test_context_isolation():
    """Test that different contexts produce different encrypted values"""
    print("Testing context isolation...", end=" ")
    
    manager, encryptor = create_new_system()
    
    secret = "same_secret"
    encrypted1 = encryptor.encrypt(secret, context="context1")
    encrypted2 = encryptor.encrypt(secret, context="context2")
    
    assert encrypted1 != encrypted2, "Different contexts should produce different ciphertext"
    
    # Verify each can only be decrypted with correct context
    decrypted1 = encryptor.decrypt(encrypted1, context="context1")
    decrypted2 = encryptor.decrypt(encrypted2, context="context2")
    
    assert decrypted1 == secret
    assert decrypted2 == secret
    
    # Wrong context should fail
    try:
        encryptor.decrypt(encrypted1, context="context2")
        assert False, "Should have raised exception for wrong context"
    except Exception:
        pass  # Expected
    
    print("✓ PASSED")


def test_key_derivation_consistency():
    """Test that key derivation is deterministic"""
    print("Testing key derivation consistency...", end=" ")
    
    master_key = MasterKeyManager.generate_master_key()
    manager1 = MasterKeyManager(master_key)
    manager2 = MasterKeyManager(master_key)
    
    # Same master key + same context = same derived key
    derived1 = manager1.derive_key("test_context")
    derived2 = manager2.derive_key("test_context")
    
    assert derived1 == derived2, "Same master key and context should produce same derived key"
    
    # Different contexts = different derived keys
    derived3 = manager1.derive_key("different_context")
    assert derived1 != derived3, "Different contexts should produce different derived keys"
    
    print("✓ PASSED")


def test_file_persistence():
    """Test saving and loading master keys from files"""
    print("Testing file persistence...", end=" ")
    
    with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.key') as f:
        temp_file = f.name
    
    try:
        # Create and save
        manager1, encryptor1 = create_new_system(save_to_file=temp_file)
        
        secret = "persistent_secret"
        encrypted = encryptor1.encrypt(secret, context="test")
        
        # Load from file
        manager2, encryptor2 = load_existing_system(temp_file)
        decrypted = encryptor2.decrypt(encrypted, context="test")
        
        assert decrypted == secret, "Should decrypt correctly after loading from file"
        
        # Verify file permissions (should be 0600)
        file_mode = os.stat(temp_file).st_mode & 0o777
        assert file_mode == 0o600, f"File should have 0600 permissions, got {oct(file_mode)}"
        
    finally:
        if os.path.exists(temp_file):
            os.remove(temp_file)
    
    print("✓ PASSED")


def test_batch_operations():
    """Test encrypting and decrypting multiple secrets"""
    print("Testing batch operations...", end=" ")
    
    manager, encryptor = create_new_system()
    
    secrets = {
        "api_key_1": "secret_1",
        "api_key_2": "secret_2",
        "api_key_3": "secret_3"
    }
    
    encrypted = encryptor.encrypt_multiple(secrets, context="batch_test")
    decrypted = encryptor.decrypt_multiple(encrypted, context="batch_test")
    
    assert decrypted == secrets, "Batch decryption should match original secrets"
    
    # Verify all encrypted values are different
    encrypted_values = list(encrypted.values())
    assert len(set(encrypted_values)) == len(encrypted_values), "All encrypted values should be unique"
    
    print("✓ PASSED")


def test_environment_variable():
    """Test loading master key from environment variable"""
    print("Testing environment variable loading...", end=" ")
    
    # Generate and set in environment
    master_key = MasterKeyManager.generate_master_key()
    manager1 = MasterKeyManager(master_key)
    master_key_b64 = manager1.get_master_key_b64()
    
    os.environ['MASTER_KEY'] = master_key_b64
    
    try:
        # Load from environment
        manager2 = MasterKeyManager()
        encryptor = SecretEncryptor(manager2)
        
        secret = "env_test_secret"
        encrypted = encryptor.encrypt(secret, context="test")
        decrypted = encryptor.decrypt(encrypted, context="test")
        
        assert decrypted == secret, "Should work with env var master key"
        
    finally:
        del os.environ['MASTER_KEY']
    
    print("✓ PASSED")


def test_invalid_master_key():
    """Test that invalid master keys are rejected"""
    print("Testing invalid master key rejection...", end=" ")
    
    # Wrong length
    try:
        MasterKeyManager(b"too_short")
        assert False, "Should reject short master key"
    except ValueError:
        pass  # Expected
    
    # No master key and no env var
    if 'MASTER_KEY' in os.environ:
        del os.environ['MASTER_KEY']
    
    try:
        MasterKeyManager()
        assert False, "Should reject when no master key provided"
    except ValueError:
        pass  # Expected
    
    print("✓ PASSED")


def run_all_tests():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("MASTER KEY DERIVATION SYSTEM - TEST SUITE")
    print("=" * 60 + "\n")
    
    tests = [
        test_master_key_generation,
        test_encryption_decryption,
        test_context_isolation,
        test_key_derivation_consistency,
        test_file_persistence,
        test_batch_operations,
        test_environment_variable,
        test_invalid_master_key
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            test()
            passed += 1
        except AssertionError as e:
            print(f"✗ FAILED: {e}")
            failed += 1
        except Exception as e:
            print(f"✗ ERROR: {e}")
            failed += 1
    
    print("\n" + "=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60 + "\n")
    
    return failed == 0


if __name__ == "__main__":
    success = run_all_tests()
    exit(0 if success else 1)
