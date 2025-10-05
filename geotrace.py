import socket
import struct
import sys
import time


# checksum functions needed for calculation checksum, taken from https://gist.github.com/anuflo/03318d9204bedc349f840175e46823f4
def checksum(msg):
    s = 0

    # If message length is odd, pad it with a 0 byte


    # loop taking 2 characters at a time
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + (msg[i + 1])
        s = s + w
    if len(msg) % 2 == 1:
        s = s + (msg[-1] << 8)

    s = (s >> 16) + (s & 0xffff)
    s = s + (s >> 16)
    # complement and mask to 4 byte short
    s = ~s & 0xffff

    return s

# function to create a TCP SYN packet, taken from https://gist.github.com/anuflo/03318d9204bedc349f840175e46823f4
def create_tcp_syn_packet(source_ip, dest_ip, source_port, dest_port, ttl):
    # IP Header fields
    ip_ihl = 5
    ip_ver = 4
    ip_tos = 0
    ip_tot_len = 20 + 20
    ip_id = 54321
    ip_frag_off = 0
    ip_ttl = ttl
    ip_proto = socket.IPPROTO_TCP
    ip_check = 10
    ip_saddr = socket.inet_aton(source_ip)
    ip_daddr = socket.inet_aton(dest_ip)
    ip_ihl_ver = (ip_ver << 4) + ip_ihl
    # Pack the IP header
    ip_header = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off, ip_ttl,
                            ip_proto, ip_check, ip_saddr, ip_daddr)
    # TCP Header fields
    tcp_seq = 0
    tcp_ack_seq = 0
    tcp_doff = 5
    tcp_flags = 0b000010
    tcp_window = socket.htons(5840)
    tcp_check = 0
    tcp_urg_ptr = 0
    offset_res = (tcp_doff << 4) + 0
    tcp_header = struct.pack('!HHLLBBHHH' , source_port, dest_port, tcp_seq, tcp_ack_seq, offset_res,
                             tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)
    pseudo_header = struct.pack('!4s4sBBH', ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP,
                                len(tcp_header))
    psh = pseudo_header + tcp_header
    tcp_check = checksum(psh)
    tcp_header = struct.pack('!HHLLBBH', source_port, dest_port, tcp_seq, tcp_ack_seq, tcp_doff << 4,
                             tcp_flags, tcp_window) + struct.pack('H', tcp_check) + struct.pack('!H', tcp_urg_ptr)
    return ip_header + tcp_header

# function to find my ip address
def get_outbound_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()

def parse_ip_header(pkt):
    vihl, tos, tot, ident, frag, ttl, proto, ck, src, dst = struct.unpack_from('!BBHHHBBH4s4s', pkt)
    return {
        'ver': vihl >> 4, 'ihl': (vihl & 0xF) * 4, 'tos': tos, 'len': tot, 'id': ident,
        'frag': frag, 'ttl': ttl, 'proto': proto, 'ck': ck,
        'src': socket.inet_ntoa(src), 'dst': socket.inet_ntoa(dst)
    }

def parse_icmp_header(pkt):
    icmp_type, icmp_code, icmp_ck, icmp_rest = struct.unpack_from('!BBHI', pkt)

    return {
        'type': icmp_type,
        'code': icmp_code,
        'checksum': icmp_ck,
        'others': icmp_rest
    }

def parse_tcp_header(pkt):
    src_port, dst_port, seq_no, ack_no = struct.unpack_from('!HHLL', pkt)

    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'seq_no': seq_no,
        'ack_no': ack_no
    }

def print_info(ip, rtt_stats):
    valid_rtts = [r for r in rtt_stats if r is not None]
    if valid_rtts:
        min_rtt = min(valid_rtts)
        avg_rtt = sum(valid_rtts) / len(valid_rtts)
        max_rtt = max(valid_rtts)
        print(f"Hop {i}: {ip} – min/avg/max RTT = "
              f"{min_rtt:.1f} / {avg_rtt:.1f} / {max_rtt:.1f} ms")
    else:
        print()

# socket set up
send_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
send_tcp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
recv_icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
recv_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
recv_icmp_sock.settimeout(2.0)

hostname = sys.argv[1]

src_ip = get_outbound_ip()
src_port = 40001
des_ip = socket.gethostbyname(hostname)
des_port = 80

print("[Destination -", des_ip, "]", sep="")

for i in range(1, 31) :
    syn_pkt = create_tcp_syn_packet(src_ip, des_ip, src_port, des_port, i)

    rttOS = []
    router_ip = None

    for j in range(3):
        send_tcp_sock.sendto(syn_pkt, (des_ip, des_port))
        t0 = time.time()
        try:
            icmp_msg, icmp_addr = recv_icmp_sock.recvfrom(1024)
            t1 = time.time()

            #Parse all information to be used later
            outer_ip = parse_ip_header(icmp_msg)
            icmp_header = parse_icmp_header(icmp_msg[20:])
            inner_ip = parse_ip_header(icmp_msg[28:])
            tcp_header = parse_tcp_header(icmp_msg[48:])

            #Calculate RTT
            rtt = (t1 - t0) * 1000

            #Adding for later use
            rttOS.append(rtt)
            router_ip = outer_ip['src']

        except socket.timeout:
            print(" * ", end=" ")
            sys.stdout.flush() # to avoid the buffering

        print_info(router_ip, rttOS)
