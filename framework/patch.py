import struct
import subprocess
from os import chmod
from string import ascii_letters, digits
from random import randbytes, choices, randint, choice
from enum import IntEnum

DEBUG_PORTAL_BIN = "./build/debug/portal"
DEBUG_PORTAL_OUT = "./build/debug/portal.patched"
CLIENT_CERTIFICATE = "./framework/certs/out/client.crt.der"
CLIENT_PRIVATE_KEY = "./framework/certs/out/client.key.der"
CLIENT_SPKI_HASH = "./framework/certs/out/server.spki.sha256"


class PortalMode(IntEnum): 
    MODE_CALLBACK = 0, 
    MODE_LISTEN = 1, 

def main() -> None: 
    with open(DEBUG_PORTAL_BIN, "rb") as infile: 
        bin_data = infile.read()

    offset = bin_data.find(b"A" * 2048)
    if offset == -1:
        print("unable to find pattern within binary")
        return 

    xor_key = randbytes(1)[0]
    print(f"XOR Key: {xor_key}")

    portal_mode = choice(list(PortalMode))
    print(f"Portal Mode: {portal_mode}")

    init_sleep = randbytes(1)[0]
    print(f"Initial Sleep: {init_sleep}")

    port = randint(1, 65535)
    print(f"Port: {port}")

    addr_len = int.from_bytes(randbytes(1))
    address = ''.join(choices(ascii_letters + digits, k=addr_len)).encode()
    print(f"Address Length: {addr_len}")
    print(f"Address: {address}")

    with open(CLIENT_SPKI_HASH, "rb") as f:
        spki = f.read()
    print(f"SPKI Hash: {spki.hex()}")

    with open(CLIENT_CERTIFICATE, "rb") as f:
        cert = f.read()
    print(f"Client Cert Length: {len(cert)}")

    with open(CLIENT_PRIVATE_KEY, "rb") as f:
        privkey = f.read()
    print(f"Private Key Length: {len(privkey)}")

    interval = randint(1, 28800)
    print(f"Interval: {interval}")

    max_cb = randint(1, 5)
    print(f"max_cb: {max_cb}")

    sni_len = int.from_bytes(randbytes(1))
    sni = ''.join(choices(ascii_letters + digits, k=sni_len)).encode()
    print(f"SNI Length: {sni_len}")
    print(f"SNI: {sni}")

    patch = struct.pack(f"!BBBHB{addr_len}s{len(spki)}sHH{len(cert)}s{len(privkey)}sHBB{sni_len}s",
                        xor_key,
                        portal_mode,
                        init_sleep,
                        port,
                        addr_len,
                        address,
                        spki,
                        len(cert),
                        len(privkey),
                        cert,
                        privkey,
                        interval,
                        max_cb,
                        sni_len,
                        sni )

    print(f"Length of patch -- {len(patch)}")

    before_data = bin_data[:offset]
    patch = patch.ljust(2048, b'\x00')
    post_data = bin_data[offset + 2048:]

    with open(DEBUG_PORTAL_OUT, "wb+") as outfile: 
        outfile.write(before_data + patch + post_data)

    chmod(DEBUG_PORTAL_OUT, 0o755)

    print("\n--- Running patched binary ---")
    result = subprocess.run(DEBUG_PORTAL_OUT, capture_output=True, text=True)
    print(result.stderr, end="")
    print(f"Exit code: {result.returncode}")

if __name__ == "__main__":
    main()

