import socket
import struct
import sys
import time
import select

import requests
import ipaddress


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
    tcp_header = struct.pack('!HHLLBBHHH', source_port, dest_port, tcp_seq, tcp_ack_seq, tcp_doff << 4,
                             tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)
    return ip_header + tcp_header

# function to find my ip address
def get_outbound_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()

# function to get random port number
def get_ephemeral_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('', 0))
    port = s.getsockname()[1]
    s.close()
    return port

# function to parse my ip headers, reverse of Prof's ver
def parse_ip_header(pkt):
    vihl, tos, tot, ident, frag, ttl, proto, ck, src, dst = struct.unpack_from('!BBHHHBBH4s4s', pkt)
    return {
        'ver': vihl >> 4, 'ihl': (vihl & 0xF) * 4, 'tos': tos, 'len': tot, 'id': ident,
        'frag': frag, 'ttl': ttl, 'proto': proto, 'ck': ck,
        'src': socket.inet_ntoa(src), 'dst': socket.inet_ntoa(dst)
    }

# function to parse icmp headers
def parse_icmp_header(pkt):
    icmp_type, icmp_code, icmp_ck, icmp_rest = struct.unpack_from('!BBHI', pkt)

    return {
        'type': icmp_type,
        'code': icmp_code,
        'checksum': icmp_ck,
        'others': icmp_rest
    }

# function to parse first 8 bytes of tcp headers
def parse_tcp_header(pkt): # 8 bytes only
    src_port, dst_port, seq_no = struct.unpack_from('!HHL', pkt)

    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'seq_no': seq_no,
    }

# function to parse full tcp headers
def parse_full_tcp_header(pkt):
    sport, dport, seq, ack, doff_res, flags, win, chk, urg = struct.unpack_from('!HHLLBBHHH', pkt)
    hdrlen = (doff_res >> 4) * 4
    return {'src_port': sport, 'dst_port': dport, 'seq': seq, 'ack': ack,
            'flags': flags, 'window': win, 'checksum': chk, 'urg_ptr': urg,
            'header_len': hdrlen}

# function to check if ip and ports are matching
def is_matching_pkt(rcv_src_ip, sent_src_ip, rcv_dest_ip, sent_dest_ip,
                           rcv_src_port, sent_src_port, rec_dest_port, sent_dest_port):
    return (rcv_src_ip == sent_src_ip and rcv_dest_ip == sent_dest_ip
            and rcv_src_port == sent_src_port and rec_dest_port == sent_dest_port)

# function to receive a reply from either sock
def recv_one_reply(recv_icmp_sock, recv_tcp_sock, deadline):
    # wait until either socket is readable, or timeout
    timeout = max(0.0, deadline - time.monotonic())
    rlist, _, _ = select.select([recv_icmp_sock, recv_tcp_sock], [], [], timeout)
    if not rlist:
        return 'timeout', None

    sock = rlist[0]
    pkt, addr = sock.recvfrom(65535)
    return ('icmp', pkt) if sock is recv_icmp_sock else ('tcp', pkt)

# functions to print the "Hop x: ip addr (Geolocation) – min/avg/max RTT"
def print_info(ip, rtt_stats):
    valid_rtts = [r for r in rtt_stats if r is not None]
    if valid_rtts:
        geoloc = get_geoloc(ip)
        min_rtt = min(valid_rtts)
        avg_rtt = sum(valid_rtts) / len(valid_rtts)
        max_rtt = max(valid_rtts)
        print(f"Hop {i}: {ip} ({geoloc}) – min/avg/max RTT = "
              f"{min_rtt:.1f} / {avg_rtt:.1f} / {max_rtt:.1f} ms")
    else:
        print()

# function to get the geolocation from the internet
def get_geoloc(ip):
    if ipaddress.ip_address(ip).is_private:
        pub_ip = requests.get("https://api.ipify.org").text
        url = f"http://ip-api.com/json/{pub_ip}?fields=country"
        res = requests.get(url, timeout=3).json()
        country = res.get("country", "Unknown")
        return country + ", Local Router"

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,org,as"
        res = requests.get(url, timeout=3)
        data = res.json()
        if data["status"] == "success":
            country = data.get("country", "Unknown")
            org = data.get("org", "Unknown ISP")
            asn = data.get("as", "")
            return f"{country} ISP, {asn} {org}"
        else:
            return "Unknown, Unknown"
    except Exception:
        return "Failed to lookup geolocation"

if len(sys.argv) < 2:
    print("Please provide a website to trace")
    sys.exit(1)

hostname = sys.argv[1]

src_ip = get_outbound_ip()
des_ip = socket.gethostbyname(hostname)
des_port = 80

# socket set up
send_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
send_tcp_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
recv_icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
recv_tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)

print("[Destination - ", des_ip, "]", sep="")
total_hops = 0
reached = False

# start sending tcp pkts
for i in range(1, 31) :
    rttOS = []
    router_ip = None

    for j in range(3):

        #pkt setup
        src_port = get_ephemeral_port()
        syn_pkt = create_tcp_syn_packet(src_ip, des_ip, src_port, des_port, i)
        send_tcp_sock.sendto(syn_pkt, (des_ip, 0))

        t0 = time.monotonic()
        deadline = t0 + 3.0  # 3s per probe

        rtt = None
        hop_ip = None

        while time.monotonic() < deadline:
            kind, pkt = recv_one_reply(recv_icmp_sock, recv_tcp_sock, deadline)

            rtt = None
            hop_ip = None
            if kind == 'timeout':
                print(" * ", end=" ", flush=True)
                break

            if kind == 'icmp':
                # Parse all information
                outer_ip = parse_ip_header(pkt)
                icmp_header = parse_icmp_header(pkt[outer_ip['ihl']:])
                inner_ip = parse_ip_header(pkt[outer_ip['ihl'] + 8:])
                tcp_header = parse_tcp_header(pkt[outer_ip['ihl'] + 8 + inner_ip['ihl']:])

                if is_matching_pkt(inner_ip['src'], src_ip,
                                          inner_ip['dst'], des_ip,
                                          tcp_header['src_port'] , src_port,
                                          tcp_header['dst_port'], des_port):
                    #Calculate rtt
                    rtt = (time.monotonic() - t0) * 1000
                    hop_ip = outer_ip['src']
                    if icmp_header['type'] == 11:
                        reached = False
                        break

            if kind == 'tcp':
                # Parse all information
                outer_ip = parse_ip_header(pkt)
                full_tcp_header = parse_full_tcp_header(pkt[outer_ip['ihl']:])

                if (is_matching_pkt(outer_ip['src'], des_ip,
                                       outer_ip['dst'], src_ip,
                                       full_tcp_header['src_port'], des_port,
                                       full_tcp_header['dst_port'], src_port)):
                    flags = full_tcp_header['flags']
                    if (flags & 0x04) or (flags & 0x12):  # RST or SYN+ACK,
                        # Calculate rtt
                        rtt = (time.monotonic() - t0) * 1000.0
                        hop_ip = outer_ip['src']
                        reached = True
                        break

        # Adding to print later
        rttOS.append(rtt)
        if router_ip is None:
            router_ip = hop_ip

    total_hops += 1
    print_info(router_ip, rttOS)
    if reached:
        break

print("-" * 75)
print("Total hops: ", total_hops)

#Done
send_tcp_sock.close()
recv_tcp_sock.close()
recv_icmp_sock.close()