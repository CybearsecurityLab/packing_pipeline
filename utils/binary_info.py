import hashlib
import os
import struct
import sys


def get_sha256(filepath):
    """Calculates SHA256 hash of the file efficiently."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        # Large chunks: with small ones the packer threads of one process spend their time waiting for the GIL.
        for byte_block in iter(lambda: f.read(1 << 20), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def get_file_size(filepath):
    """Returns human-readable file size."""
    size_bytes = os.path.getsize(filepath)
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:3.2f} {unit} ({os.path.getsize(filepath)} bytes)"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} TB"


def get_pe_architecture(filepath):
    """
    Parses Windows PE headers to determine if x86 or x64.
    Returns 'Unknown' if not a valid PE file.
    """
    try:
        with open(filepath, 'rb') as f:
            # 1. Check for DOS Header 'MZ'
            if f.read(2) != b'MZ':
                return "Not a PE file (No MZ header)"

            # 2. Read value at offset 0x3C to find the PE Header signature
            f.seek(0x3C)
            pe_offset = struct.unpack('<I', f.read(4))[0]

            # 3. Seek to PE Header and check signature 'PE\0\0'
            f.seek(pe_offset)
            if f.read(4) != b'PE\0\0':
                return "Corrupt PE header"

            # 4. Read Machine Type (next 2 bytes)
            machine_type = struct.unpack('<H', f.read(2))[0]

            # Map Machine Type hex to architecture
            # 0x014c = I386 (x86), 0x8664 = AMD64 (x64)
            if machine_type == 0x014c:
                return "x86 (32-bit)"
            elif machine_type == 0x8664:
                return "x64 (64-bit)"
            elif machine_type == 0x01c0:
                return "ARM"
            elif machine_type == 0xaa64:
                return "ARM64"
            else:
                return f"Unknown Arch (Hex: {hex(machine_type)})"

    except Exception as e:
        return f"Error reading headers: {str(e)}"


def get_pe_machine(filepath):
    """COFF machine type of a PE file, or None if it is not one."""
    try:
        return read_pe_machine(filepath)
    except OSError:
        return None


def read_pe_machine(filepath):
    """Like get_pe_machine(), but an unreadable file raises OSError."""
    with open(filepath, "rb") as f:
        header = f.read(0x40)
        if len(header) < 0x40 or header[:2] != b"MZ":
            return None
        f.seek(struct.unpack_from("<I", header, 0x3C)[0])
        pe = f.read(24)
        if len(pe) < 24 or pe[:4] != b"PE\0\0":
            return None
        sections, optional = struct.unpack_from("<H", pe, 6)[0], struct.unpack_from("<H", pe, 20)[0]
        if not sections or len(f.read(optional + 40 * sections)) < optional + 40 * sections:
            return None  # the file ends inside its own headers
    return struct.unpack_from("<H", pe, 4)[0]


def is_pe_file(filepath):
    """True if the file has an MZ header that points at a PE signature."""
    return get_pe_machine(filepath) is not None


def analyze_binary(path):
    if not os.path.exists(path):
        print(f"Error: File not found at {path}")
        return

    print(f"--- Analysis for: {os.path.basename(path)} ---")

    # 1. File Size
    print(f"File Size:    {get_file_size(path)}")

    # 2. Architecture
    print(f"Architecture: {get_pe_architecture(path)}")

    # 3. SHA256
    print(f"SHA256:       {get_sha256(path)}")
    print("-" * 40)


if __name__ == "__main__":
    # Check if path is provided via command line, otherwise use default
    if len(sys.argv) > 1:
        target_path = sys.argv[1]

    analyze_binary(target_path)