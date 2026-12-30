from scapy.all import rdpcap
from pathlib import Path

csv_file_path=Path.home()  / "Downloads" / "NASHUA" /"NASHUA.pcap"

packets= rdpcap(str(csv_file_path))

for i,packet in enumerate(packets[20:30]):
    print(f"Packet {i}: {packet.summary()}")

