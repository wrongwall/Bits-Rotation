from PIL import Image
import numpy as np
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import time
from evaluator import evaluate_efficiency
import base64

# ---------- KeyGen Functions ----------
def convertRGB(image):
    """Convert the image to RGB mode"""
    return image.convert("RGB")

def getPixels(image):
    """Get the pixel data as a numpy array"""
    pixels = np.array(image)
    return pixels

def keyGen(pixels):
    """Generate a key from image pixel frequencies"""
    # Flatten the array to get the R, G, B values as individual lists
    red_channel = pixels[:, :, 0].flatten()
    green_channel = pixels[:, :, 1].flatten()
    blue_channel = pixels[:, :, 2].flatten()

    # Compute the frequency of each color (R-fre, G-fre, B-fre)
    R_fre = np.bincount(red_channel, minlength=256)
    G_fre = np.bincount(green_channel, minlength=256)
    B_fre = np.bincount(blue_channel, minlength=256)

    # Compute the maximum frequency of colors (MAX-R, MAX-G, MAX-B)
    MAX_R = np.max(R_fre)
    MAX_G = np.max(G_fre)
    MAX_B = np.max(B_fre)

    # Multiply the maximum frequency with the number of frequencies for each color
    R_product = MAX_R * np.sum(R_fre)
    G_product = MAX_G * np.sum(G_fre)
    B_product = MAX_B * np.sum(B_fre)

    # Compute the generated key using the formula
    generated_key = R_product + G_product + B_product
    return generated_key

# ---------- AES Functions ----------
def generate_aes_key(key_size=32):  # 32 bytes = 256 bits
    """Generate a random AES key"""
    return os.urandom(key_size)

def binary_to_bytes(binary_str):
    """Convert a binary string to bytes"""
    # Remove '0b' prefix if present
    if binary_str.startswith('0b'):
        binary_str = binary_str[2:]
    return int(binary_str, 2).to_bytes((len(binary_str) + 7) // 8, byteorder='big')

def bytes_to_binary(byte_data):
    """Convert bytes to a binary string without '0b' prefix"""
    return bin(int.from_bytes(byte_data, byteorder='big'))[2:]

def aes_encrypt(data_bytes, key):
    """Encrypt data using AES"""
    # Generate a random 16-byte IV (Initialization Vector)
    iv = os.urandom(16)

    # Create a cipher object with AES algorithm in CBC mode
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    # Padding the data
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data_bytes) + padder.finalize()

    # Encrypt the padded data
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Return both IV and ciphertext for decryption
    return iv + ciphertext

def aes_decrypt(encrypted_data, key):
    """Decrypt data using AES"""
    # Extract IV (first 16 bytes) and ciphertext
    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]

    # Create cipher for decryption
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()

    # Decrypt the ciphertext
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    # Unpad the decrypted data
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()

    return data

# ---------- Text Encryption Functions ----------
def text_to_binary(text):
    """Convert text to binary string (without '0b' prefix)"""
    binary = ''
    for char in text:
        # Convert to 8-bit binary
        binary += format(ord(char), '08b')
    return binary

def binary_to_text(binary):
    """Convert binary string back to text"""
    text = ''
    # Process 8 bits at a time
    for i in range(0, len(binary), 8):
        if i + 8 <= len(binary):  # Ensure we have a full byte
            byte = binary[i:i+8]
            text += chr(int(byte, 2))
    return text

def reshape_column_to_row(binary_blocks):
    """
    Reshape binary blocks column-wise to one row
    For example: ['01000001', '01000010'] becomes '0011000000000110'
    """
    if not binary_blocks:
        return ''
    
    # Create a result string by reading column-wise
    result = ''
    block_length = len(binary_blocks[0])
    
    for col in range(block_length):
        for block in binary_blocks:
            if col < len(block):
                result += block[col]
    
    return result

def reshape_row_to_column(binary_row, num_blocks, block_length=8):
    """
    Reshape a binary row back to columns (blocks)
    For example: '0011000000000110' with 2 blocks becomes ['01000001', '01000010']
    """
    if not binary_row:
        return []
    
    # Create empty blocks
    blocks = [''] * num_blocks
    
    # Fill the blocks column-wise
    for i in range(0, min(len(binary_row), num_blocks * block_length), num_blocks):
        col_idx = i // num_blocks
        if col_idx < block_length:
            for j in range(num_blocks):
                if i + j < len(binary_row):
                    blocks[j] += binary_row[i + j]
    
    return blocks

def rotate_left(binary, shift_amount):
    """Rotate the binary string to the left by shift_amount"""
    if not binary:
        return binary
    shift_amount = shift_amount % len(binary)
    return binary[shift_amount:] + binary[:shift_amount]

def rotate_right(binary, shift_amount):
    """Rotate the binary string to the right by shift_amount"""
    if not binary:
        return binary
    shift_amount = shift_amount % len(binary)
    return binary[-shift_amount:] + binary[:-shift_amount]

def calculate_rotation_value(encrypted_key_binary, block_length=2, constant=5):
    """
    Calculate rotation value based on encrypted key length.
    The actual rotation amount will be derived from the encrypted key.
    """
    # Use a simple approach: sum the bits in the encrypted key
    bit_sum = sum(int(bit) for bit in encrypted_key_binary)
    
    # Add a constant (from your diagram it seems to be 5)
    rotation_value = (bit_sum % 16) + constant  # Keeping it reasonable
    
    return rotation_value

def encrypt_message_enhanced(message, encrypted_key_binary, rotation_side='left', block_length=2):
    """
    Enhanced encryption that follows the diagram flow.
    
    Args:
        message (str): Message to encrypt
        encrypted_key_binary (str): Binary string of encrypted key
        rotation_side (str): Direction of rotation ('left' or 'right')
        block_length (int): Size of each message block
    
    Returns:
        list: List of decimal values representing the encrypted message
    """
    # Split message into blocks of specified length
    message_blocks = [message[i:i+block_length] for i in range(0, len(message), block_length)]
    
    # Calculate rotation value from encrypted key
    rotation_value = calculate_rotation_value(encrypted_key_binary, block_length)
    print(f"Using rotation value: {rotation_value} derived from encrypted key")
    
    result = []
    for block in message_blocks:
        print(f"\nEncrypting block: '{block}'")
        
        # Step 1: Convert to ASCII decimal
        decimal_values = [ord(char) for char in block]
        print(f"ASCII values: {decimal_values}")
        
        # Step 2: Convert to binary
        binary_blocks = [format(val, '08b') for val in decimal_values]
        print(f"Binary blocks: {binary_blocks}")
        
        # Step 3: Reshape column-wise to one row
        binary_row = reshape_column_to_row(binary_blocks)
        print(f"Reshaped to row: {binary_row}")
        
        # Step 4: Rotate based on calculated rotation value
        if rotation_side == 'left':
            rotated_binary = rotate_left(binary_row, rotation_value)
        else:
            rotated_binary = rotate_right(binary_row, rotation_value)
        print(f"Rotated ({rotation_side} by {rotation_value}): {rotated_binary}")
        
        # Step 5: Reshape back to column blocks
        reshaped_blocks = reshape_row_to_column(rotated_binary, len(block))
        print(f"Reshaped back to blocks: {reshaped_blocks}")
        
        # Step 6: Convert to decimal
        encrypted_decimal = [int(bin_block, 2) for bin_block in reshaped_blocks]
        print(f"Encrypted decimal values: {encrypted_decimal}")
        
        result.extend(encrypted_decimal)
    
    return result, rotation_value

def decrypt_message_enhanced(encrypted_values, rotation_value, rotation_side='left', block_length=2):
    """
    Enhanced decryption that follows the diagram flow.
    
    Args:
        encrypted_values (list): List of decimal values to decrypt
        rotation_value (int): Rotation value used during encryption
        rotation_side (str): Direction of rotation used in encryption ('left' or 'right')
        block_length (int): Size of each message block
    
    Returns:
        str: Decrypted message
    """
    # Process in blocks
    decrypted_message = ''
    
    # Process the encrypted values in blocks of block_length
    for i in range(0, len(encrypted_values), block_length):
        block_values = encrypted_values[i:i+block_length]
        print(f"\nDecrypting block values: {block_values}")
        
        # Step 1: Convert to binary
        binary_blocks = [format(val, '08b') for val in block_values]
        print(f"Binary blocks: {binary_blocks}")
        
        # Step 2: Reshape column-wise to one row
        binary_row = reshape_column_to_row(binary_blocks)
        print(f"Reshaped to row: {binary_row}")
        
        # Step 3: Apply inverse rotation
        if rotation_side == 'left':
            # For left encryption, use right rotation to decrypt
            rotated_binary = rotate_right(binary_row, rotation_value)
        else:
            # For right encryption, use left rotation to decrypt
            rotated_binary = rotate_left(binary_row, rotation_value)
            
        print(f"Rotated (opposite of {rotation_side} by {rotation_value}): {rotated_binary}")
        
        # Step 4: Reshape back to column blocks
        number_of_chars = len(block_values)
        reshaped_blocks = reshape_row_to_column(rotated_binary, number_of_chars)
        print(f"Reshaped back to blocks: {reshaped_blocks}")
        
        # Step 5: Convert to ASCII and then to characters
        for bin_block in reshaped_blocks:
            if len(bin_block) == 8:  # Ensure we have a full byte
                char_value = int(bin_block, 2)
                decrypted_message += chr(char_value)
        
    return decrypted_message

# ---------- Combined Process Functions ----------
def process_image_for_encryption(image_path):
    """
    Processes an image to generate both a binary key and an AES key.
    
    Args:
        image_path (str): Path to the image file.
    
    Returns:
        tuple: (binary_key, aes_key, encrypted_binary_key)
    """
    # Load and process the image
    image = Image.open(image_path)
    image_rgb = convertRGB(image)
    pixels = getPixels(image_rgb)
    
    # Generate the binary key
    key_value = keyGen(pixels)
    binary_key = bin(key_value)
    
    # Convert to bytes for AES encryption
    data_bytes = binary_to_bytes(binary_key)
    
    # Generate AES key
    aes_key = generate_aes_key()
    
    # Encrypt the binary key
    encrypted_key = aes_encrypt(data_bytes, aes_key)
    
    return binary_key, aes_key, encrypted_key

def encrypt_text_with_image_key(image_path, message, rotation_side='left', block_length=2):
    """
    Complete process: Encrypts a message using image-based encryption scheme.
    
    Args:
        image_path (str): Path to the image file.
        message (str): Message to encrypt.
        rotation_side (str): Direction of rotation ('left' or 'right').
        block_length (int): Block length for text encryption.
    
    Returns:
        tuple: (encrypted_values, rotation_value, aes_key, encrypted_binary_key)
    """
    # Process image to get keys
    binary_key, aes_key, encrypted_binary_key = process_image_for_encryption(image_path)
    
    # Get the binary representation of the encrypted key
    encrypted_key_binary = bytes_to_binary(encrypted_binary_key)
    
    print(f"Generated Image Key: {binary_key}")
    print(f"Encrypted Key Length: {len(encrypted_key_binary)} bits")
    
    # Encrypt the message using the enhanced method
    encrypted_values, rotation_value = encrypt_message_enhanced(
        message, encrypted_key_binary, rotation_side, block_length
    )
    
    return encrypted_values, rotation_value, aes_key, encrypted_binary_key

def decrypt_text_with_image_key(encrypted_values, rotation_value, aes_key, image_path, rotation_side='left', block_length=2):
    """
    Complete process: Decrypts a message using the image-based encryption scheme.
    
    Args:
        encrypted_values (list): The encrypted decimal values.
        rotation_value (int): Rotation value used during encryption.
        aes_key (bytes): AES key used for encryption.
        image_path (str): Path to the image file used for encryption.
        rotation_side (str): Direction of rotation used in encryption ('left' or 'right').
        block_length (int): Block length used for text encryption.
    
    Returns:
        str: The decrypted message.
    """
    # Decrypt the message using the enhanced method with the saved rotation value
    decrypted_message = decrypt_message_enhanced(
        encrypted_values, rotation_value, rotation_side, block_length
    )
    
    return decrypted_message

# ---------- User Interface Functions ----------
#def get_image_path():
    #"""Get image path from user"""
    #image_path = input("Enter the path to your image file: ")
    #return image_path

def get_message():
    """Get message to encrypt from user"""
    message = input("Enter the message to encrypt: ")
    return message

def get_rotation_side():
    """Get rotation direction from user"""
    while True:
        side = input("Choose rotation direction (left/right): ").lower()
        if side in ['left', 'right']:
            return side
        print("Invalid choice. Please enter 'left' or 'right'.")

def get_block_length():
    """Get block length from user"""
    while True:
        try:
            length = int(input("Enter block length (default is 2): ") or "2")
            if length > 0:
                return length
            print("Block length must be positive.")
        except ValueError:
            print("Please enter a valid number.")

# ---------- Main Function ----------
if __name__ == "__main__":
    print("===== Image-Based Text Encryption System =====")
    
    # Get inputs from user
    image_path = "C:\\Users\\sures\\Desktop\\Major Project\\draftOne\\flower.jpeg"
    message = get_message()
    rotation_side = get_rotation_side()
    block_length = get_block_length()
    
    print("\nOriginal Message:", message)
    print("-" * 50)
    
    # Encrypt the message
    # Measure time
    start_enc = time.time()
    print("\nEncrypting message with image-based encryption...")
    encrypted_values, rotation_value, aes_key, encrypted_binary_key = encrypt_text_with_image_key(
        image_path, message, rotation_side, block_length
    )
    end_enc = time.time()
    
    print("\nEncryption completed!")
    print(f"Encrypted Values: {encrypted_values}")
    print(f"Rotation Value Used: {rotation_value}")
    print(f"AES Key (hex): {aes_key.hex()}")
    print(f"Encrypted Binary Key (hex): {encrypted_binary_key.hex()}")
    
    print("-" * 50)
    
    # Decrypt the message
    print("\nDecrypting message...")
    start_dec = time.time()
    decrypted_message = decrypt_text_with_image_key(
        encrypted_values, rotation_value, aes_key, image_path, rotation_side, block_length
    )
    end_dec = time.time()
    
    print("\nDecryption completed!")
    print(f"Decrypted Message: {decrypted_message}")
    
    # Verify the result
    print("\nVerification:", "SUCCESSFUL" if decrypted_message == message else "FAILED")

    # Run evaluator
    evaluate_efficiency(message, decrypted_message, end_enc - start_enc, end_dec - start_dec)