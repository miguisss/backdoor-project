import socket

# Configure the server
HOST = '0.0.0.0'  # Listen on all available network interfaces
PORT = 12345     # Choose a port number

# Create a socket object
server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# Bind the socket to a specific address and port
server_socket.bind((HOST, PORT))

# Start listening for incoming connections
server_socket.listen(1)

print(f"Server listening on {HOST}:{PORT}...")

while True:
    # Wait for a client connection
    client_socket, address = server_socket.accept()
    print(f"Connected to annoying client: {address}")

    # Receive data from the client
    data = client_socket.recv(1024).decode()
    print(f"Received data from client: {data}")

    # Close the client socket
    client_socket.close()