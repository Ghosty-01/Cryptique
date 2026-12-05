
from PIL import Image
def bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):      # most significant bit first
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)




HEADER_SIZE = 4   # 4 bytes to store the message length


def embed(image_path: str, data: bytes, output_path: str) -> None:
    img = Image.open(image_path).convert("RGB")

    # Put the length in front so the extractor knows where to stop
    payload = len(data).to_bytes(HEADER_SIZE, "big") + data
    bits = bytes_to_bits(payload)

    capacity = img.width * img.height * 3
    if len(bits) > capacity:
        raise ValueError("Image is too small to hide this much data.")

    # Flat list of colour values: r, g, b, r, g, b, ...
    flat = bytearray(img.tobytes())

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit      # swap the last switch for our bit

    out = Image.frombytes("RGB", img.size, bytes(flat))
    out.save(output_path, format="PNG")


def extract(image_path: str) -> bytes:
    img = Image.open(image_path).convert("RGB")
    flat = img.tobytes()
    if len(flat) < HEADER_SIZE * 8:
        raise ValueError("No valid hidden data found in this image.")


    # 1. Read the label: the last switch of the first 32 values
    header_bits = [flat[i] & 1 for i in range(HEADER_SIZE * 8)]
    length = int.from_bytes(bits_to_bytes(header_bits), "big")

    # 2. Make sure the label makes sense for this image
    total_bits = (HEADER_SIZE + length) * 8
    if total_bits > len(flat):
        raise ValueError("No valid hidden data found in this image.")

    # 3. Read exactly that many bits after the label
    bits = [flat[i] & 1 for i in range(HEADER_SIZE * 8, total_bits)]
    return bits_to_bytes(bits)




def image_capacity(image_path: str) -> int:
    """Bytes of data an image can hold, after the 4-byte length header."""
    img = Image.open(image_path)
    return max(0, (img.width * img.height * 3) // 8 - HEADER_SIZE)
