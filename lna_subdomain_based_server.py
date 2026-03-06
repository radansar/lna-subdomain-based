import socket
import struct
import threading

import argparse
import time

def extract_sni(data: bytes):
    # TLS record header
    if data[0] != 0x16:  # Handshake
        return None

    # Skip record header (5 bytes)
    pos = 5

    # Handshake type
    if data[pos] != 0x01:  # ClientHello
        return None
    pos += 4  # type + length (3)

    pos += 2  # client_version
    pos += 32  # random

    session_id_len = data[pos]
    pos += 1 + session_id_len

    cipher_len = struct.unpack(">H", data[pos:pos+2])[0]
    pos += 2 + cipher_len

    comp_len = data[pos]
    pos += 1 + comp_len

    ext_len = struct.unpack(">H", data[pos:pos+2])[0]
    pos += 2
    end = pos + ext_len

    while pos + 4 <= end:
        ext_type, ext_size = struct.unpack(">HH", data[pos:pos+4])
        pos += 4

        if ext_type == 0x00:  # SNI
            list_len = struct.unpack(">H", data[pos:pos+2])[0]
            pos += 2
            name_type = data[pos]
            pos += 1
            name_len = struct.unpack(">H", data[pos:pos+2])[0]
            pos += 2
            return data[pos:pos+name_len].decode()

        pos += ext_size

    return None

def accept_loop(sock):
    print("Started listening")
    while True:
        conn, _ = sock.accept()
        data = conn.recv(4096)
        sni = extract_sni(data)
        print("SNI:", sni)
        conn.close()


def main():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 8080))
    sock.listen()

    t = threading.Thread(target=accept_loop, args=(sock,), daemon=True)
    t.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        sock.close()

if __name__ == "__main__":

    main()
