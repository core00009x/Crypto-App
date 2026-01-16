#!/usr/bin/env python3
"""
Advanced Cryptography Terminal Application
Supports symmetric, asymmetric, and hashing algorithms
"""

import os
import sys
import json
import base64
import hashlib
import secrets
import getpass
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, asdict
import pickle
import zlib

# Cryptography imports
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag, InvalidSignature

# Optional imports with fallbacks
try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

try:
    from Crypto.Cipher import AES as PyCryptoAES, DES3, Blowfish, ARC4
    from Crypto.Protocol.KDF import scrypt
    from Crypto.Random import get_random_bytes
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# Custom exceptions
class CryptoAppError(Exception):
    """Base exception for crypto app errors"""
    pass

class KeyManagementError(CryptoAppError):
    """Key management related errors"""
    pass

class EncryptionError(CryptoAppError):
    """Encryption/decryption errors"""
    pass

# Data classes for structured data
@dataclass
class KeyPair:
    """Represents an asymmetric key pair"""
    private_key: bytes
    public_key: bytes
    algorithm: str
    created: datetime
    key_id: str

@dataclass
class EncryptedData:
    """Container for encrypted data"""
    ciphertext: bytes
    iv: Optional[bytes] = None
    tag: Optional[bytes] = None
    salt: Optional[bytes] = None
    algorithm: str = "AES-GCM"
    version: str = "1.0"

class KeyManager:
    """Manages cryptographic keys with secure storage"""
    
    def __init__(self, key_store_path: str = ".crypto_keys"):
        self.key_store_path = key_store_path
        self.keys: Dict[str, KeyPair] = {}
        self._load_keys()
    
    def _load_keys(self):
        """Load keys from secure storage"""
        if os.path.exists(self.key_store_path):
            try:
                with open(self.key_store_path, 'rb') as f:
                    encrypted_data = f.read()
                # In production, decrypt with master password
                self.keys = pickle.loads(encrypted_data)
            except:
                self.keys = {}
    
    def _save_keys(self):
        """Save keys to secure storage"""
        # In production, encrypt with master password
        with open(self.key_store_path, 'wb') as f:
            pickle.dump(self.keys, f)
    
    def generate_rsa_keypair(self, key_size: int = 2048, name: str = None) -> KeyPair:
        """Generate RSA key pair"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        
        # Serialize keys
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        pub_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        key_id = secrets.token_hex(8)
        key_pair = KeyPair(
            private_key=priv_pem,
            public_key=pub_pem,
            algorithm="RSA",
            created=datetime.now(),
            key_id=key_id
        )
        
        if name:
            self.keys[name] = key_pair
        else:
            self.keys[key_id] = key_pair
        
        self._save_keys()
        return key_pair
    
    def list_keys(self) -> List[Tuple[str, KeyPair]]:
        """List all stored keys"""
        return list(self.keys.items())

class AdvancedCryptoApp:
    """Main cryptography application class"""
    
    def __init__(self):
        self.key_manager = KeyManager()
        self.history: List[Dict] = []
        self.supported_algorithms = {
            'symmetric': ['AES-256-GCM', 'AES-256-CBC', 'ChaCha20', 'Blowfish', '3DES'],
            'asymmetric': ['RSA-OAEP', 'RSA-PKCS1'],
            'hashing': ['SHA-256', 'SHA-512', 'SHA3-256', 'SHA3-512', 'BLAKE2b', 'BLAKE2s'],
            'key_derivation': ['PBKDF2', 'Scrypt', 'Argon2']
        }
        
        # Colors for terminal output
        self.colors = {
            'HEADER': '\033[95m',
            'OKBLUE': '\033[94m',
            'OKGREEN': '\033[92m',
            'WARNING': '\033[93m',
            'FAIL': '\033[91m',
            'ENDC': '\033[0m',
            'BOLD': '\033[1m',
            'UNDERLINE': '\033[4m'
        }
    
    def print_color(self, text: str, color: str):
        """Print colored text to terminal"""
        color_code = self.colors.get(color, '')
        print(f"{color_code}{text}{self.colors['ENDC']}")
    
    def clear_screen(self):
        """Clear terminal screen"""
        os.system('cls' if os.name == 'nt' else 'clear')
    
    def print_banner(self):
        """Print application banner"""
        banner = r"""
        ╔══════════════════════════════════════════════════════════╗
        ║                                                          ║
        ║     ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗   ║
        ║    ██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗  ║
        ║    ██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║  ║
        ║    ██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║  ║
        ║    ╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝  ║
        ║     ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝   ║
        ║                                                          ║
        ║                 Advanced Crypto Terminal App             ║
        ║                     v2.1.0 - Secure                      ║
        ╚══════════════════════════════════════════════════════════╝
        """
        self.print_color(banner, 'OKBLUE')
    
    def derive_key(self, password: str, salt: bytes = None, 
                   algorithm: str = 'PBKDF2') -> Tuple[bytes, bytes]:
        """Derive cryptographic key from password"""
        if salt is None:
            salt = secrets.token_bytes(16)
        
        password_bytes = password.encode()
        
        if algorithm == 'PBKDF2':
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            key = kdf.derive(password_bytes)
        elif algorithm == 'Scrypt' and CRYPTO_AVAILABLE:
            key = scrypt(password_bytes, salt, 32, N=2**14, r=8, p=1)
        else:
            raise ValueError(f"Unsupported KDF algorithm: {algorithm}")
        
        return key, salt
    
    def aes_encrypt(self, data: bytes, key: bytes, mode: str = 'GCM') -> EncryptedData:
        """Encrypt data using AES"""
        if mode.upper() == 'GCM':
            iv = secrets.token_bytes(12)
            cipher = Cipher(
                algorithms.AES(key),
                modes.GCM(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(data) + encryptor.finalize()
            return EncryptedData(
                ciphertext=ciphertext,
                iv=iv,
                tag=encryptor.tag,
                algorithm="AES-256-GCM"
            )
        elif mode.upper() == 'CBC':
            iv = secrets.token_bytes(16)
            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(data) + padder.finalize()
            
            cipher = Cipher(
                algorithms.AES(key),
                modes.CBC(iv),
                backend=default_backend()
            )
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            return EncryptedData(
                ciphertext=ciphertext,
                iv=iv,
                algorithm="AES-256-CBC"
            )
        else:
            raise ValueError(f"Unsupported AES mode: {mode}")
    
    def aes_decrypt(self, encrypted_data: EncryptedData, key: bytes) -> bytes:
        """Decrypt AES encrypted data"""
        if encrypted_data.algorithm == "AES-256-GCM":
            cipher = Cipher(
                algorithms.AES(key),
                modes.GCM(encrypted_data.iv, encrypted_data.tag),
                backend=default_backend()
            )
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(encrypted_data.ciphertext) + decryptor.finalize()
            return plaintext
        elif encrypted_data.algorithm == "AES-256-CBC":
            cipher = Cipher(
                algorithms.AES(key),
                modes.CBC(encrypted_data.iv),
                backend=default_backend()
            )
            decryptor = cipher.decryptor()
            padded_plaintext = decryptor.update(encrypted_data.ciphertext) + decryptor.finalize()
            
            unpadder = padding.PKCS7(128).unpadder()
            plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
            return plaintext
        else:
            raise ValueError(f"Unsupported algorithm: {encrypted_data.algorithm}")
    
    def rsa_encrypt(self, data: bytes, public_key_pem: bytes) -> bytes:
        """Encrypt data using RSA"""
        public_key = serialization.load_pem_public_key(
            public_key_pem,
            backend=default_backend()
        )
        
        # RSA can only encrypt small amounts of data
        # For larger data, use hybrid encryption
        if len(data) > 190:  # Limit for 2048-bit RSA
            # Use hybrid encryption
            symmetric_key = secrets.token_bytes(32)
            encrypted_data = self.aes_encrypt(data, symmetric_key)
            
            # Encrypt symmetric key with RSA
            encrypted_key = public_key.encrypt(
                symmetric_key,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # Return combined result
            hybrid_result = {
                'encrypted_key': base64.b64encode(encrypted_key).decode(),
                'encrypted_data': base64.b64encode(
                    pickle.dumps(encrypted_data)
                ).decode()
            }
            return json.dumps(hybrid_result).encode()
        else:
            # Direct RSA encryption for small data
            return public_key.encrypt(
                data,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
    
    def rsa_decrypt(self, encrypted_data: bytes, private_key_pem: bytes) -> bytes:
        """Decrypt RSA encrypted data"""
        private_key = serialization.load_pem_private_key(
            private_key_pem,
            password=None,
            backend=default_backend()
        )
        
        try:
            # Try direct decryption first
            return private_key.decrypt(
                encrypted_data,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except:
            # Try hybrid decryption
            try:
                hybrid_result = json.loads(encrypted_data.decode())
                encrypted_key = base64.b64decode(hybrid_result['encrypted_key'])
                encrypted_data_obj = pickle.loads(
                    base64.b64decode(hybrid_result['encrypted_data'])
                )
                
                # Decrypt symmetric key
                symmetric_key = private_key.decrypt(
                    encrypted_key,
                    asym_padding.OAEP(
                        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
                
                # Decrypt data with symmetric key
                return self.aes_decrypt(encrypted_data_obj, symmetric_key)
            except:
                raise EncryptionError("Failed to decrypt RSA data")
    
    def generate_hash(self, data: bytes, algorithm: str = 'SHA-256') -> str:
        """Generate hash of data"""
        algo_map = {
            'SHA-256': hashes.SHA256,
            'SHA-512': hashes.SHA512,
            'SHA3-256': hashes.SHA3_256,
            'SHA3-512': hashes.SHA3_512,
            'BLAKE2b': hashes.BLAKE2b,
            'BLAKE2s': hashes.BLAKE2s
        }
        
        if algorithm in algo_map:
            digest = hashes.Hash(algo_map[algorithm](), backend=default_backend())
            digest.update(data)
            return digest.finalize().hex()
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    
    def generate_hmac(self, data: bytes, key: bytes, algorithm: str = 'SHA-256') -> str:
        """Generate HMAC for data"""
        from cryptography.hazmat.primitives.hmac import HMAC
        
        algo_map = {
            'SHA-256': hashes.SHA256,
            'SHA-512': hashes.SHA512
        }
        
        if algorithm in algo_map:
            h = HMAC(key, algo_map[algorithm](), backend=default_backend())
            h.update(data)
            return h.finalize().hex()
        else:
            raise ValueError(f"Unsupported HMAC algorithm: {algorithm}")
    
    def password_strength_check(self, password: str) -> Dict[str, Any]:
        """Check password strength"""
        score = 0
        feedback = []
        
        # Length check
        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
            feedback.append("Consider using at least 12 characters")
        else:
            feedback.append("Password is too short (minimum 8 characters)")
        
        # Complexity checks
        if any(c.isupper() for c in password):
            score += 1
        else:
            feedback.append("Add uppercase letters")
        
        if any(c.islower() for c in password):
            score += 1
        else:
            feedback.append("Add lowercase letters")
        
        if any(c.isdigit() for c in password):
            score += 1
        else:
            feedback.append("Add numbers")
        
        if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
            score += 1
        else:
            feedback.append("Add special characters")
        
        # Entropy estimation
        import math
        charset_size = 0
        if any(c.islower() for c in password):
            charset_size += 26
        if any(c.isupper() for c in password):
            charset_size += 26
        if any(c.isdigit() for c in password):
            charset_size += 10
        if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
            charset_size += 32
        
        if charset_size > 0:
            entropy = len(password) * math.log2(charset_size)
            if entropy < 30:
                feedback.append(f"Low entropy ({entropy:.1f} bits)")
            elif entropy < 60:
                feedback.append(f"Moderate entropy ({entropy:.1f} bits)")
            else:
                feedback.append(f"High entropy ({entropy:.1f} bits)")
        
        # Determine strength
        if score >= 5:
            strength = "Strong"
            color = "OKGREEN"
        elif score >= 3:
            strength = "Moderate"
            color = "WARNING"
        else:
            strength = "Weak"
            color = "FAIL"
        
        return {
            'score': score,
            'strength': strength,
            'color': color,
            'feedback': feedback,
            'length': len(password)
        }
    
    def steganography_hide(self, data: bytes, carrier_file: str, output_file: str):
        """Hide data in an image using LSB steganography"""
        try:
            from PIL import Image
        except ImportError:
            raise ImportError("PIL/Pillow required for steganography")
        
        img = Image.open(carrier_file)
        if img.mode not in ('RGB', 'RGBA'):
            img = img.convert('RGB')
        
        # Convert data to binary
        binary_data = ''.join(format(byte, '08b') for byte in data)
        binary_data += '1111111111111110'  # End marker
        
        pixels = list(img.getdata())
        if len(binary_data) > len(pixels) * 3:
            raise ValueError("Carrier image too small for data")
        
        new_pixels = []
        data_index = 0
        
        for pixel in pixels:
            new_pixel = list(pixel)
            for i in range(3):  # R, G, B
                if data_index < len(binary_data):
                    # Clear LSB and set to data bit
                    new_pixel[i] = (new_pixel[i] & ~1) | int(binary_data[data_index])
                    data_index += 1
            new_pixels.append(tuple(new_pixel))
        
        new_img = Image.new(img.mode, img.size)
        new_img.putdata(new_pixels)
        new_img.save(output_file)
        
        return f"Data hidden in {output_file}"
    
    def steganography_extract(self, stego_file: str) -> bytes:
        """Extract hidden data from image"""
        try:
            from PIL import Image
        except ImportError:
            raise ImportError("PIL/Pillow required for steganography")
        
        img = Image.open(stego_file)
        pixels = list(img.getdata())
        
        binary_data = ''
        for pixel in pixels:
            for color in pixel[:3]:  # R, G, B
                binary_data += str(color & 1)
        
        # Find end marker
        end_marker = '1111111111111110'
        if end_marker in binary_data:
            binary_data = binary_data[:binary_data.index(end_marker)]
        
        # Convert binary to bytes
        bytes_data = bytearray()
        for i in range(0, len(binary_data), 8):
            byte = binary_data[i:i+8]
            if len(byte) == 8:
                bytes_data.append(int(byte, 2))
        
        return bytes(bytes_data)
    
    def menu_symmetric_encryption(self):
        """Symmetric encryption menu"""
        while True:
            self.clear_screen()
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║     Symmetric Encryption Menu          ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Encrypt file                        ║", "OKBLUE")
            self.print_color("║ 2. Decrypt file                        ║", "OKBLUE")
            self.print_color("║ 3. Encrypt text                        ║", "OKBLUE")
            self.print_color("║ 4. Decrypt text                        ║", "OKBLUE")
            self.print_color("║ 5. Generate random key                 ║", "OKBLUE")
            self.print_color("║ 6. Back to main menu                   ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ")
            
            if choice == '1':
                self.encrypt_file()
            elif choice == '2':
                self.decrypt_file()
            elif choice == '3':
                self.encrypt_text()
            elif choice == '4':
                self.decrypt_text()
            elif choice == '5':
                key = secrets.token_bytes(32)
                self.print_color(f"\nGenerated key (hex): {key.hex()}", "OKGREEN")
                if CLIPBOARD_AVAILABLE:
                    pyperclip.copy(key.hex())
                    self.print_color("Key copied to clipboard!", "OKGREEN")
                input("\nPress Enter to continue...")
            elif choice == '6':
                break
    
    def encrypt_file(self):
        """Encrypt a file"""
        try:
            file_path = input("Enter file path to encrypt: ").strip()
            if not os.path.exists(file_path):
                self.print_color("File not found!", "FAIL")
                return
            
            password = getpass.getpass("Enter encryption password: ")
            confirm = getpass.getpass("Confirm password: ")
            
            if password != confirm:
                self.print_color("Passwords don't match!", "FAIL")
                return
            
            # Read file
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Derive key and encrypt
            key, salt = self.derive_key(password)
            encrypted_data = self.aes_encrypt(data, key)
            
            # Save encrypted file
            output_path = file_path + '.enc'
            with open(output_path, 'wb') as f:
                # Save metadata and encrypted data
                metadata = {
                    'algorithm': encrypted_data.algorithm,
                    'salt': base64.b64encode(salt).decode(),
                    'iv': base64.b64encode(encrypted_data.iv).decode() if encrypted_data.iv else None,
                    'tag': base64.b64encode(encrypted_data.tag).decode() if encrypted_data.tag else None
                }
                f.write(json.dumps(metadata).encode() + b'\n')
                f.write(encrypted_data.ciphertext)
            
            self.print_color(f"\nFile encrypted successfully: {output_path}", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def decrypt_file(self):
        """Decrypt a file"""
        try:
            file_path = input("Enter file path to decrypt: ").strip()
            if not os.path.exists(file_path):
                self.print_color("File not found!", "FAIL")
                return
            
            password = getpass.getpass("Enter decryption password: ")
            
            # Read encrypted file
            with open(file_path, 'rb') as f:
                metadata_line = f.readline().strip()
                ciphertext = f.read()
            
            # Parse metadata
            metadata = json.loads(metadata_line.decode())
            
            # Reconstruct EncryptedData object
            salt = base64.b64decode(metadata['salt'])
            iv = base64.b64decode(metadata['iv']) if metadata['iv'] else None
            tag = base64.b64decode(metadata['tag']) if metadata['tag'] else None
            
            encrypted_data = EncryptedData(
                ciphertext=ciphertext,
                iv=iv,
                tag=tag,
                algorithm=metadata['algorithm']
            )
            
            # Derive key and decrypt
            key, _ = self.derive_key(password, salt)
            decrypted_data = self.aes_decrypt(encrypted_data, key)
            
            # Save decrypted file
            if file_path.endswith('.enc'):
                output_path = file_path[:-4]
            else:
                output_path = file_path + '.dec'
            
            with open(output_path, 'wb') as f:
                f.write(decrypted_data)
            
            self.print_color(f"\nFile decrypted successfully: {output_path}", "OKGREEN")
            
        except InvalidTag:
            self.print_color("Decryption failed: Invalid password or corrupted file", "FAIL")
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def encrypt_text(self):
        """Encrypt text input"""
        try:
            text = input("Enter text to encrypt: ").strip()
            password = getpass.getpass("Enter encryption password: ")
            
            # Derive key and encrypt
            key, salt = self.derive_key(password)
            encrypted_data = self.aes_encrypt(text.encode(), key)
            
            # Create result string
            result = {
                'ciphertext': base64.b64encode(encrypted_data.ciphertext).decode(),
                'salt': base64.b64encode(salt).decode(),
                'iv': base64.b64encode(encrypted_data.iv).decode() if encrypted_data.iv else None,
                'tag': base64.b64encode(encrypted_data.tag).decode() if encrypted_data.tag else None,
                'algorithm': encrypted_data.algorithm
            }
            
            result_str = json.dumps(result, indent=2)
            
            self.print_color("\nEncrypted result:", "OKGREEN")
            print(result_str)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(result_str)
                self.print_color("\nResult copied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def decrypt_text(self):
        """Decrypt text input"""
        try:
            encrypted_json = input("Enter encrypted JSON: ").strip()
            result = json.loads(encrypted_json)
            
            password = getpass.getpass("Enter decryption password: ")
            
            # Parse encrypted data
            ciphertext = base64.b64decode(result['ciphertext'])
            salt = base64.b64decode(result['salt'])
            iv = base64.b64decode(result['iv']) if result['iv'] else None
            tag = base64.b64decode(result['tag']) if result['tag'] else None
            
            encrypted_data = EncryptedData(
                ciphertext=ciphertext,
                iv=iv,
                tag=tag,
                algorithm=result['algorithm']
            )
            
            # Derive key and decrypt
            key, _ = self.derive_key(password, salt)
            decrypted_text = self.aes_decrypt(encrypted_data, key).decode()
            
            self.print_color("\nDecrypted text:", "OKGREEN")
            print(decrypted_text)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(decrypted_text)
                self.print_color("\nText copied to clipboard!", "OKGREEN")
            
        except InvalidTag:
            self.print_color("Decryption failed: Invalid password", "FAIL")
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def menu_asymmetric_encryption(self):
        """Asymmetric encryption menu"""
        while True:
            self.clear_screen()
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║     Asymmetric Encryption Menu        ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Generate RSA key pair               ║", "OKBLUE")
            self.print_color("║ 2. List stored keys                    ║", "OKBLUE")
            self.print_color("║ 3. Encrypt with public key             ║", "OKBLUE")
            self.print_color("║ 4. Decrypt with private key            ║", "OKBLUE")
            self.print_color("║ 5. Export public key                   ║", "OKBLUE")
            self.print_color("║ 6. Import public key                   ║", "OKBLUE")
            self.print_color("║ 7. Sign data                           ║", "OKBLUE")
            self.print_color("║ 8. Verify signature                    ║", "OKBLUE")
            self.print_color("║ 9. Back to main menu                   ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ")
            
            if choice == '1':
                name = input("Enter key name (optional): ").strip() or None
                key_size = int(input("Key size (2048, 3072, 4096) [2048]: ") or "2048")
                
                key_pair = self.key_manager.generate_rsa_keypair(key_size, name)
                self.print_color(f"\nKey pair generated successfully!", "OKGREEN")
                self.print_color(f"Key ID: {key_pair.key_id}", "OKGREEN")
                self.print_color(f"Public key:\n{key_pair.public_key.decode()}", "OKGREEN")
                
                save = input("\nSave public key to file? (y/n): ").lower()
                if save == 'y':
                    filename = input("Filename: ").strip() or "public_key.pem"
                    with open(filename, 'wb') as f:
                        f.write(key_pair.public_key)
                    self.print_color(f"Public key saved to {filename}", "OKGREEN")
                
                input("\nPress Enter to continue...")
                
            elif choice == '2':
                keys = self.key_manager.list_keys()
                if not keys:
                    self.print_color("No keys stored", "WARNING")
                else:
                    for name, key_pair in keys:
                        self.print_color(f"\nName: {name}", "OKGREEN")
                        self.print_color(f"Algorithm: {key_pair.algorithm}", "OKGREEN")
                        self.print_color(f"Created: {key_pair.created}", "OKGREEN")
                        self.print_color(f"Key ID: {key_pair.key_id}", "OKGREEN")
                input("\nPress Enter to continue...")
                
            elif choice == '3':
                self.rsa_encrypt_menu()
            elif choice == '4':
                self.rsa_decrypt_menu()
            elif choice == '5':
                self.export_public_key()
            elif choice == '6':
                self.import_public_key()
            elif choice == '7':
                self.sign_data()
            elif choice == '8':
                self.verify_signature()
            elif choice == '9':
                break
    
    def rsa_encrypt_menu(self):
        """RSA encryption menu"""
        try:
            data = input("Enter data to encrypt: ").strip()
            key_source = input("Use (1) stored key or (2) paste public key? ")
            
            if key_source == '1':
                keys = self.key_manager.list_keys()
                if not keys:
                    self.print_color("No keys stored", "WARNING")
                    return
                
                for i, (name, _) in enumerate(keys, 1):
                    print(f"{i}. {name}")
                
                key_idx = int(input("Select key: ")) - 1
                if 0 <= key_idx < len(keys):
                    public_key = keys[key_idx][1].public_key
                else:
                    self.print_color("Invalid selection", "FAIL")
                    return
            else:
                pem_key = input("Paste public key PEM: ").strip()
                public_key = pem_key.encode()
            
            encrypted = self.rsa_encrypt(data.encode(), public_key)
            
            if encrypted.startswith(b'{'):  # Hybrid encryption result
                result = encrypted.decode()
            else:
                result = base64.b64encode(encrypted).decode()
            
            self.print_color("\nEncrypted result:", "OKGREEN")
            print(result)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(result)
                self.print_color("\nCopied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def rsa_decrypt_menu(self):
        """RSA decryption menu"""
        try:
            encrypted_input = input("Enter encrypted data: ").strip()
            
            keys = self.key_manager.list_keys()
            if not keys:
                self.print_color("No keys stored", "WARNING")
                return
            
            for i, (name, _) in enumerate(keys, 1):
                print(f"{i}. {name}")
            
            key_idx = int(input("Select key to use for decryption: ")) - 1
            if 0 <= key_idx < len(keys):
                private_key = keys[key_idx][1].private_key
            else:
                self.print_color("Invalid selection", "FAIL")
                return
            
            # Try to parse as JSON first (hybrid encryption)
            try:
                encrypted_data = encrypted_input.encode()
            except:
                # Assume it's base64 encoded
                encrypted_data = base64.b64decode(encrypted_input)
            
            decrypted = self.rsa_decrypt(encrypted_data, private_key)
            
            self.print_color("\nDecrypted result:", "OKGREEN")
            try:
                print(decrypted.decode())
            except:
                print(decrypted)
            
            if CLIPBOARD_AVAILABLE:
                try:
                    pyperclip.copy(decrypted.decode())
                except:
                    pyperclip.copy(str(decrypted))
                self.print_color("\nCopied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def export_public_key(self):
        """Export public key to file"""
        try:
            keys = self.key_manager.list_keys()
            if not keys:
                self.print_color("No keys stored", "WARNING")
                return
            
            for i, (name, _) in enumerate(keys, 1):
                print(f"{i}. {name}")
            
            key_idx = int(input("Select key to export: ")) - 1
            if 0 <= key_idx < len(keys):
                public_key = keys[key_idx][1].public_key
            else:
                self.print_color("Invalid selection", "FAIL")
                return
            
            filename = input("Enter filename: ").strip() or "public_key.pem"
            with open(filename, 'wb') as f:
                f.write(public_key)
            
            self.print_color(f"Public key exported to {filename}", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def import_public_key(self):
        """Import public key from file"""
        try:
            filename = input("Enter filename: ").strip()
            with open(filename, 'rb') as f:
                public_key = f.read()
            
            # Verify it's a valid public key
            try:
                serialization.load_pem_public_key(public_key, backend=default_backend())
            except:
                self.print_color("Invalid public key format", "FAIL")
                return
            
            name = input("Enter name for this key: ").strip()
            
            key_pair = KeyPair(
                private_key=b'',
                public_key=public_key,
                algorithm="RSA",
                created=datetime.now(),
                key_id=secrets.token_hex(8)
            )
            
            self.key_manager.keys[name] = key_pair
            self.key_manager._save_keys()
            
            self.print_color("Public key imported successfully", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def sign_data(self):
        """Sign data with private key"""
        try:
            data = input("Enter data to sign: ").strip().encode()
            
            keys = self.key_manager.list_keys()
            if not keys:
                self.print_color("No keys stored", "WARNING")
                return
            
            for i, (name, key_pair) in enumerate(keys, 1):
                if key_pair.private_key:  # Only show keys with private key
                    print(f"{i}. {name}")
            
            valid_indices = [i for i, (_, kp) in enumerate(keys) if kp.private_key]
            if not valid_indices:
                self.print_color("No keys with private key available", "WARNING")
                return
            
            key_idx = int(input("Select key to sign with: ")) - 1
            if key_idx not in valid_indices:
                self.print_color("Invalid selection", "FAIL")
                return
            
            private_key_pem = keys[key_idx][1].private_key
            private_key = serialization.load_pem_private_key(
                private_key_pem,
                password=None,
                backend=default_backend()
            )
            
            signature = private_key.sign(
                data,
                asym_padding.PSS(
                    mgf=asym_padding.MGF1(hashes.SHA256()),
                    salt_length=asym_padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            result = {
                'data': data.decode(),
                'signature': base64.b64encode(signature).decode(),
                'algorithm': 'RSA-PSS-SHA256'
            }
            
            self.print_color("\nSignature:", "OKGREEN")
            print(json.dumps(result, indent=2))
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def verify_signature(self):
        """Verify signature with public key"""
        try:
            signature_json = input("Enter signature JSON: ").strip()
            result = json.loads(signature_json)
            
            data = result['data'].encode()
            signature = base64.b64decode(result['signature'])
            
            keys = self.key_manager.list_keys()
            if not keys:
                self.print_color("No keys stored", "WARNING")
                return
            
            for i, (name, _) in enumerate(keys, 1):
                print(f"{i}. {name}")
            
            key_idx = int(input("Select key to verify with: ")) - 1
            if 0 <= key_idx < len(keys):
                public_key_pem = keys[key_idx][1].public_key
            else:
                self.print_color("Invalid selection", "FAIL")
                return
            
            public_key = serialization.load_pem_public_key(
                public_key_pem,
                backend=default_backend()
            )
            
            try:
                public_key.verify(
                    signature,
                    data,
                    asym_padding.PSS(
                        mgf=asym_padding.MGF1(hashes.SHA256()),
                        salt_length=asym_padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                self.print_color("\n✓ Signature is VALID", "OKGREEN")
            except InvalidSignature:
                self.print_color("\n✗ Signature is INVALID", "FAIL")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def menu_hashing(self):
        """Hashing menu"""
        while True:
            self.clear_screen()
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║           Hashing Menu                ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Hash text                          ║", "OKBLUE")
            self.print_color("║ 2. Hash file                          ║", "OKBLUE")
            self.print_color("║ 3. Generate HMAC                      ║", "OKBLUE")
            self.print_color("║ 4. Password strength checker          ║", "OKBLUE")
            self.print_color("║ 5. Back to main menu                  ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ")
            
            if choice == '1':
                self.hash_text()
            elif choice == '2':
                self.hash_file()
            elif choice == '3':
                self.generate_hmac_menu()
            elif choice == '4':
                self.check_password_strength()
            elif choice == '5':
                break
    
    def hash_text(self):
        """Hash text input"""
        try:
            text = input("Enter text to hash: ").strip()
            
            self.print_color("\nAvailable algorithms:", "OKBLUE")
            for i, algo in enumerate(self.supported_algorithms['hashing'], 1):
                print(f"{i}. {algo}")
            
            algo_idx = int(input("Select algorithm: ")) - 1
            if 0 <= algo_idx < len(self.supported_algorithms['hashing']):
                algorithm = self.supported_algorithms['hashing'][algo_idx]
            else:
                algorithm = 'SHA-256'
            
            hash_value = self.generate_hash(text.encode(), algorithm)
            
            self.print_color(f"\n{algorithm} hash:", "OKGREEN")
            print(hash_value)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(hash_value)
                self.print_color("\nHash copied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def hash_file(self):
        """Hash file content"""
        try:
            file_path = input("Enter file path: ").strip()
            if not os.path.exists(file_path):
                self.print_color("File not found!", "FAIL")
                return
            
            self.print_color("\nAvailable algorithms:", "OKBLUE")
            for i, algo in enumerate(self.supported_algorithms['hashing'], 1):
                print(f"{i}. {algo}")
            
            algo_idx = int(input("Select algorithm: ")) - 1
            if 0 <= algo_idx < len(self.supported_algorithms['hashing']):
                algorithm = self.supported_algorithms['hashing'][algo_idx]
            else:
                algorithm = 'SHA-256'
            
            with open(file_path, 'rb') as f:
                # Read in chunks for large files
                hash_obj = hashlib.new(algorithm.lower().replace('-', ''))
                chunk_size = 65536
                while chunk := f.read(chunk_size):
                    hash_obj.update(chunk)
                
                hash_value = hash_obj.hexdigest()
            
            self.print_color(f"\nFile: {file_path}", "OKGREEN")
            self.print_color(f"{algorithm}: {hash_value}", "OKGREEN")
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(hash_value)
                self.print_color("\nHash copied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def generate_hmac_menu(self):
        """Generate HMAC for data"""
        try:
            data = input("Enter data: ").strip()
            key = getpass.getpass("Enter HMAC key: ")
            
            self.print_color("\nAvailable algorithms:", "OKBLUE")
            print("1. SHA-256")
            print("2. SHA-512")
            
            algo_choice = input("Select algorithm [1]: ").strip() or "1"
            algorithm = 'SHA-256' if algo_choice == '1' else 'SHA-512'
            
            hmac_value = self.generate_hmac(data.encode(), key.encode(), algorithm)
            
            self.print_color(f"\nHMAC-{algorithm}:", "OKGREEN")
            print(hmac_value)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(hmac_value)
                self.print_color("\nHMAC copied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def check_password_strength(self):
        """Check password strength"""
        try:
            password = getpass.getpass("Enter password to check: ")
            
            result = self.password_strength_check(password)
            
            self.print_color(f"\nPassword Strength: {result['strength']}", result['color'])
            self.print_color(f"Score: {result['score']}/6", result['color'])
            self.print_color(f"Length: {result['length']} characters", result['color'])
            
            if result['feedback']:
                self.print_color("\nSuggestions:", "WARNING")
                for feedback in result['feedback']:
                    print(f"  - {feedback}")
            
            # Estimate cracking time
            import math
            charset = 0
            if any(c.islower() for c in password):
                charset += 26
            if any(c.isupper() for c in password):
                charset += 26
            if any(c.isdigit() for c in password):
                charset += 10
            if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
                charset += 32
            
            if charset > 0:
                combinations = charset ** len(password)
                # Assuming 1 billion guesses per second
                seconds = combinations / 1e9
                
                if seconds < 1:
                    time_str = "instantly"
                elif seconds < 60:
                    time_str = f"{seconds:.1f} seconds"
                elif seconds < 3600:
                    time_str = f"{seconds/60:.1f} minutes"
                elif seconds < 86400:
                    time_str = f"{seconds/3600:.1f} hours"
                elif seconds < 31536000:
                    time_str = f"{seconds/86400:.1f} days"
                else:
                    time_str = f"{seconds/31536000:.1f} years"
                
                self.print_color(f"\nEstimated time to crack: {time_str}", "OKBLUE")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def menu_steganography(self):
        """Steganography menu"""
        try:
            from PIL import Image
        except ImportError:
            self.print_color("PIL/Pillow not installed. Install with: pip install Pillow", "FAIL")
            input("Press Enter to continue...")
            return
        
        while True:
            self.clear_screen()
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║         Steganography Menu           ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Hide data in image               ║", "OKBLUE")
            self.print_color("║ 2. Extract data from image          ║", "OKBLUE")
            self.print_color("║ 3. Back to main menu                ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ")
            
            if choice == '1':
                carrier = input("Enter carrier image path: ").strip()
                data = input("Enter data to hide: ").strip()
                output = input("Enter output image name: ").strip() or "stego.png"
                
                result = self.steganography_hide(data.encode(), carrier, output)
                self.print_color(result, "OKGREEN")
                input("\nPress Enter to continue...")
                
            elif choice == '2':
                stego_file = input("Enter stego image path: ").strip()
                extracted = self.steganography_extract(stego_file)
                
                try:
                    self.print_color("\nExtracted data:", "OKGREEN")
                    print(extracted.decode())
                except:
                    self.print_color("\nExtracted data (raw):", "OKGREEN")
                    print(extracted)
                
                input("\nPress Enter to continue...")
                
            elif choice == '3':
                break
    
    def menu_advanced(self):
        """Advanced features menu"""
        while True:
            self.clear_screen()
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║         Advanced Features            ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Generate secure password          ║", "OKBLUE")
            self.print_color("║ 2. Password audit                    ║", "OKBLUE")
            self.print_color("║ 3. Entropy calculator                ║", "OKBLUE")
            self.print_color("║ 4. Base64 encode/decode              ║", "OKBLUE")
            self.print_color("║ 5. Compress data                     ║", "OKBLUE")
            self.print_color("║ 6. Decompress data                   ║", "OKBLUE")
            self.print_color("║ 7. Back to main menu                 ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ")
            
            if choice == '1':
                self.generate_secure_password()
            elif choice == '2':
                self.password_audit()
            elif choice == '3':
                self.entropy_calculator()
            elif choice == '4':
                self.base64_tool()
            elif choice == '5':
                self.compress_data()
            elif choice == '6':
                self.decompress_data()
            elif choice == '7':
                break
    
    def generate_secure_password(self):
        """Generate secure random password"""
        try:
            length = int(input("Password length [16]: ").strip() or "16")
            use_upper = input("Include uppercase? (y/n) [y]: ").lower() != 'n'
            use_lower = input("Include lowercase? (y/n) [y]: ").lower() != 'n'
            use_digits = input("Include digits? (y/n) [y]: ").lower() != 'n'
            use_special = input("Include special characters? (y/n) [y]: ").lower() != 'n'
            
            chars = ''
            if use_lower:
                chars += 'abcdefghijklmnopqrstuvwxyz'
            if use_upper:
                chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
            if use_digits:
                chars += '0123456789'
            if use_special:
                chars += '!@#$%^&*()-_=+[]{}|;:,.<>?/'
            
            if not chars:
                self.print_color("No character sets selected!", "FAIL")
                return
            
            password = ''.join(secrets.choice(chars) for _ in range(length))
            
            self.print_color("\nGenerated password:", "OKGREEN")
            print(password)
            
            # Check strength
            result = self.password_strength_check(password)
            self.print_color(f"\nStrength: {result['strength']}", result['color'])
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(password)
                self.print_color("\nPassword copied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def password_audit(self):
        """Audit password against common patterns"""
        try:
            password = getpass.getpass("Enter password to audit: ")
            
            # Common weak passwords
            weak_passwords = {
                'password', '123456', 'qwerty', 'admin', 'welcome',
                'monkey', 'dragon', 'letmein', 'password1', '12345678'
            }
            
            if password.lower() in weak_passwords:
                self.print_color("⚠️  Password is in common weak passwords list!", "FAIL")
            
            # Check for patterns
            import re
            
            # Sequential characters
            sequences = [
                'abcdefghijklmnopqrstuvwxyz',
                'qwertyuiop',
                'asdfghjkl',
                'zxcvbnm',
                '1234567890'
            ]
            
            for seq in sequences:
                for i in range(len(seq) - 3):
                    if seq[i:i+4].lower() in password.lower():
                        self.print_color(f"⚠️  Contains sequential pattern: {seq[i:i+4]}", "WARNING")
                        break
            
            # Repeated characters
            if re.search(r'(.)\1{2,}', password):
                self.print_color("⚠️  Contains repeated characters", "WARNING")
            
            # Common substitutions
            substitutions = {
                'a': '@',
                's': '$',
                'i': '1',
                'o': '0',
                'e': '3'
            }
            
            # Dictionary words
            try:
                import nltk
                from nltk.corpus import words
                nltk.download('words', quiet=True)
                word_list = set(words.words())
                
                # Check for dictionary words
                words_in_password = []
                for word in word_list:
                    if len(word) > 3 and word.lower() in password.lower():
                        words_in_password.append(word)
                
                if words_in_password:
                    self.print_color(f"⚠️  Contains dictionary words: {', '.join(words_in_password[:3])}", "WARNING")
            except:
                pass
            
            self.print_color("\nAudit completed", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def entropy_calculator(self):
        """Calculate entropy of data"""
        try:
            data = input("Enter data to calculate entropy: ").strip()
            
            # Calculate Shannon entropy
            import math
            entropy = 0
            if data:
                for x in range(256):
                    p_x = data.count(chr(x)) / len(data)
                    if p_x > 0:
                        entropy += -p_x * math.log2(p_x)
            
            self.print_color(f"\nData length: {len(data)} characters", "OKGREEN")
            self.print_color(f"Shannon entropy: {entropy:.2f} bits", "OKGREEN")
            self.print_color(f"Estimated entropy per character: {entropy/len(data):.2f} bits", "OKGREEN")
            
            # Quality assessment
            if entropy < 2:
                quality = "Very Low"
                color = "FAIL"
            elif entropy < 3:
                quality = "Low"
                color = "WARNING"
            elif entropy < 4:
                quality = "Moderate"
                color = "OKBLUE"
            elif entropy < 5:
                quality = "Good"
                color = "OKGREEN"
            else:
                quality = "Excellent"
                color = "OKGREEN"
            
            self.print_color(f"Quality: {quality}", color)
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def base64_tool(self):
        """Base64 encode/decode tool"""
        try:
            print("1. Encode to Base64")
            print("2. Decode from Base64")
            choice = input("Select option: ")
            
            if choice == '1':
                data = input("Enter data to encode: ").strip()
                encoded = base64.b64encode(data.encode()).decode()
                self.print_color("\nBase64 encoded:", "OKGREEN")
                print(encoded)
                
                if CLIPBOARD_AVAILABLE:
                    pyperclip.copy(encoded)
                    self.print_color("\nCopied to clipboard!", "OKGREEN")
                    
            elif choice == '2':
                data = input("Enter Base64 to decode: ").strip()
                decoded = base64.b64decode(data).decode()
                self.print_color("\nDecoded:", "OKGREEN")
                print(decoded)
                
                if CLIPBOARD_AVAILABLE:
                    pyperclip.copy(decoded)
                    self.print_color("\nCopied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def compress_data(self):
        """Compress data using zlib"""
        try:
            data = input("Enter data to compress: ").strip()
            compressed = zlib.compress(data.encode(), level=zlib.Z_BEST_COMPRESSION)
            
            original_size = len(data.encode())
            compressed_size = len(compressed)
            ratio = compressed_size / original_size * 100
            
            self.print_color(f"\nOriginal size: {original_size} bytes", "OKGREEN")
            self.print_color(f"Compressed size: {compressed_size} bytes", "OKGREEN")
            self.print_color(f"Compression ratio: {ratio:.1f}%", "OKGREEN")
            
            encoded = base64.b64encode(compressed).decode()
            self.print_color("\nCompressed data (Base64):", "OKGREEN")
            print(encoded)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(encoded)
                self.print_color("\nCopied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def decompress_data(self):
        """Decompress zlib compressed data"""
        try:
            data = input("Enter Base64 compressed data: ").strip()
            compressed = base64.b64decode(data)
            decompressed = zlib.decompress(compressed).decode()
            
            self.print_color("\nDecompressed data:", "OKGREEN")
            print(decompressed)
            
            if CLIPBOARD_AVAILABLE:
                pyperclip.copy(decompressed)
                self.print_color("\nCopied to clipboard!", "OKGREEN")
            
        except Exception as e:
            self.print_color(f"Error: {str(e)}", "FAIL")
        finally:
            input("\nPress Enter to continue...")
    
    def print_help(self):
        """Print help information"""
        self.clear_screen()
        self.print_color("\n╔══════════════════════════════════════════════════════════╗", "OKBLUE")
        self.print_color("║                      HELP & DOCUMENTATION               ║", "OKBLUE")
        self.print_color("╠══════════════════════════════════════════════════════════╣", "OKBLUE")
        self.print_color("║                                                          ║", "OKBLUE")
        self.print_color("║  This is an advanced cryptography application with:      ║", "OKBLUE")
        self.print_color("║                                                          ║", "OKBLUE")
        self.print_color("║  • Symmetric Encryption (AES-256)                        ║", "OKBLUE")
        self.print_color("║  • Asymmetric Encryption (RSA)                           ║", "OKBLUE")
        self.print_color("║  • Hashing Algorithms (SHA-256, SHA-512, etc.)           ║", "OKBLUE")
        self.print_color("║  • HMAC Generation                                       ║", "OKBLUE")
        self.print_color("║  • Digital Signatures                                    ║", "OKBLUE")
        self.print_color("║  • Steganography (Hide data in images)                   ║", "OKBLUE")
        self.print_color("║  • Password Tools (Generator, Strength Checker)          ║", "OKBLUE")
        self.print_color("║  • Key Management System                                 ║", "OKBLUE")
        self.print_color("║  • Advanced Tools (Entropy, Compression, etc.)           ║", "OKBLUE")
        self.print_color("║                                                          ║", "OKBLUE")
        self.print_color("║  SECURITY NOTES:                                         ║", "OKBLUE")
        self.print_color("║  • Use strong passwords (12+ characters)                 ║", "OKBLUE")
        self.print_color("║  • Keep your private keys secure                         ║", "OKBLUE")
        self.print_color("║  • Always verify signatures                              ║", "OKBLUE")
        self.print_color("║  • Use different keys for different purposes             ║", "OKBLUE")
        self.print_color("║  • This tool is for educational and legitimate use only  ║", "OKBLUE")
        self.print_color("║                                                          ║", "OKBLUE")
        self.print_color("╚══════════════════════════════════════════════════════════╝", "OKBLUE")
        
        input("\nPress Enter to continue...")
    
    def main_menu(self):
        """Main application menu"""
        while True:
            self.clear_screen()
            self.print_banner()
            
            self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
            self.print_color("║           MAIN MENU                   ║", "OKBLUE")
            self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
            self.print_color("║ 1. Symmetric Encryption               ║", "OKBLUE")
            self.print_color("║ 2. Asymmetric Encryption              ║", "OKBLUE")
            self.print_color("║ 3. Hashing & Integrity               ║", "OKBLUE")
            self.print_color("║ 4. Steganography                     ║", "OKBLUE")
            self.print_color("║ 5. Advanced Tools                    ║", "OKBLUE")
            self.print_color("║ 6. Help & Documentation              ║", "OKBLUE")
            self.print_color("║ 7. System Information                ║", "OKBLUE")
            self.print_color("║ 8. Exit                              ║", "OKBLUE")
            self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
            
            choice = input("\nSelect option: ").strip()
            
            if choice == '1':
                self.menu_symmetric_encryption()
            elif choice == '2':
                self.menu_asymmetric_encryption()
            elif choice == '3':
                self.menu_hashing()
            elif choice == '4':
                self.menu_steganography()
            elif choice == '5':
                self.menu_advanced()
            elif choice == '6':
                self.print_help()
            elif choice == '7':
                self.system_info()
            elif choice == '8':
                self.print_color("\nThank you for using Advanced Crypto App!", "OKGREEN")
                print("Stay secure! 🔐")
                break
    
    def system_info(self):
        """Display system information"""
        self.clear_screen()
        self.print_color("\n╔════════════════════════════════════════╗", "OKBLUE")
        self.print_color("║         SYSTEM INFORMATION            ║", "OKBLUE")
        self.print_color("╠════════════════════════════════════════╣", "OKBLUE")
        
        import platform
        import psutil
        
        info = {
            "System": platform.system(),
            "Node Name": platform.node(),
            "Release": platform.release(),
            "Version": platform.version(),
            "Machine": platform.machine(),
            "Processor": platform.processor(),
            "Python Version": platform.python_version(),
            "Cryptography Backend": default_backend().name,
            "CPU Cores": psutil.cpu_count(),
            "Total RAM": f"{psutil.virtual_memory().total / (1024**3):.1f} GB",
            "Available RAM": f"{psutil.virtual_memory().available / (1024**3):.1f} GB",
            "Clipboard Support": "Yes" if CLIPBOARD_AVAILABLE else "No",
            "Crypto Library": "Available" if CRYPTO_AVAILABLE else "Not available"
        }
        
        for key, value in info.items():
            self.print_color(f"║ {key:<20} : {value:<25} ║", "OKGREEN")
        
        self.print_color("╚════════════════════════════════════════╝", "OKBLUE")
        
        input("\nPress Enter to continue...")

def check_dependencies():
    """Check and install required dependencies"""
    required = ['cryptography']
    optional = ['Pillow', 'pyperclip', 'pycryptodome', 'nltk', 'psutil']
    
    missing_required = []
    missing_optional = []
    
    for package in required:
        try:
            __import__(package.replace('-', '_'))
        except ImportError:
            missing_required.append(package)
    
    for package in optional:
        try:
            __import__(package.replace('-', '_'))
        except ImportError:
            missing_optional.append(package)
    
    if missing_required:
        print("Missing required packages:")
        for package in missing_required:
            print(f"  - {package}")
        print("\nInstall with: pip install " + " ".join(missing_required))
        return False
    
    if missing_optional:
        print("Optional packages not installed (some features disabled):")
        for package in missing_optional:
            print(f"  - {package}")
        print("\nInstall with: pip install " + " ".join(missing_optional))
        input("\nPress Enter to continue with limited features...")
    
    return True

def main():
    """Main entry point"""
    if not check_dependencies():
        return
    
    # Security warning
    print("\n" + "="*60)
    print("SECURITY WARNING: Use this tool responsibly!")
    print("• For educational and legitimate purposes only")
    print("• Keep backups of your keys and data")
    print("• Use strong, unique passwords")
    print("="*60 + "\n")
    
    input("Press Enter to acknowledge and continue...")
    
    # Create app instance
    app = AdvancedCryptoApp()
    
    try:
        app.main_menu()
    except KeyboardInterrupt:
        print("\n\nInterrupted. Exiting gracefully...")
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()