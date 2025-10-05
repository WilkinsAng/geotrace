import socket
import ssl
import sys
import re

HOST = "varlabs.comp.nus.edu.sg"
PORT = 443

IPV4_RE = re.compile(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}")

#Only way it works in MacOS
context = ssl._create_unverified_context()



REQUEST = ("GET /tools/yourip.php HTTP/1.1\r\n"
           "Host: varlabs.comp.nus.edu.sg\r\n"
           "Connection: Close\r\n"
           "\r\n").encode("ASCII")


sock = socket.create_connection((HOST, PORT))
ssock = context.wrap_socket(sock, server_hostname= HOST)

ssock.sendall(REQUEST)

#Collect request
data = b""
while True:
    received = ssock.recv(1024)

    if not received:
        break

    data += received

#split headers and body
sep = data.find(b"\r\n\r\n")
if sep == -1:
    raise RuntimeError("No header/body seperator found")

headers = data[:sep]

#checks if 200 OK
if b"200 OK" not in headers:
    print("Unable to retrieve resource...", file=sys.stderr)
    sys.exit(1)

body = data[sep + 4:] #+4 for \r\n

#Finds ip address using regex
ip = re.search(IPV4_RE, body.decode())

#prints
print(f"My public IP address is {ip.group()}")

ssock.close()