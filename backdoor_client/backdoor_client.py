import hashlib
import hmac
import os
import socket

# Configure the client.
SERVER_HOST = "10.0.2.2"  # VirtualBox NAT address for the Windows host.
SERVER_PORT = 12345
PSK_ENV_VAR = "BACKDOOR_PSK"
NONCE_SIZE = 32
AUTH_TIMEOUT_SECONDS = 10


def load_psk() -> bytes:
    """Load the pre-shared key without storing it in source control."""
    psk = os.environ.get(PSK_ENV_VAR)
    if not psk:
        raise RuntimeError(f"Set the {PSK_ENV_VAR} environment variable before starting the client.")
    if len(psk) < 16:
        raise RuntimeError(f"{PSK_ENV_VAR} must contain at least 16 characters.")
    return psk.encode("utf-8")


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Receive exactly size bytes or fail if the server disconnects."""
    received = bytearray()
    while len(received) < size:
        chunk = sock.recv(size - len(received))
        if not chunk:
            raise ConnectionError("Server disconnected during authentication.")
        received.extend(chunk)
    return bytes(received)


def main() -> None:
    try:
        psk = load_psk()
    except RuntimeError as error:
        raise SystemExit(error) from error

    message = "Hello hello, server! This is the client."

    try:
        with socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=AUTH_TIMEOUT_SECONDS) as client_socket:
            print(f"Connected to server: {SERVER_HOST}:{SERVER_PORT}")

            nonce = recv_exact(client_socket, NONCE_SIZE)
            auth_tag = hmac.new(psk, nonce, hashlib.sha256).digest()
            client_socket.sendall(auth_tag)

            if recv_exact(client_socket, 2) != b"OK":
                print("Server rejected the pre-shared key.")
                return

            client_socket.sendall(message.encode("utf-8"))
            print(f"Authenticated and sent message: {message}")
    except (ConnectionError, OSError) as error:
        print(f"Failed to connect or authenticate: {error}")


if __name__ == "__main__":
    main()
