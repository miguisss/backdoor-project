import socket

# Configure the client
SERVER_HOST = '10.0.2.2'  # IP address of the server (host machine)
SERVER_PORT = 12345       # Port number used by the server

# Create a socket object
client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    # Connect to the server
    client_socket.connect((SERVER_HOST, SERVER_PORT))
    print(f"Connected to server: {SERVER_HOST}:{SERVER_PORT}")

    # Send a simple message to the server
    message = "Hello hello, server! This is the client."
    client_socket.send(message.encode())
    print(f"Sent message to server: {message}")

except ConnectionRefusedError:
    print("Failed to connect to the server. Make sure the server is running and the IP address and port are correct.")

finally:
    # Close the client socket
    client_socket.close()
    print("Client socket closed.")