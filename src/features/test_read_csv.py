import pandas as pd

file_path = r"pcaps/packets.csv"

data = pd.read_csv(file_path, sep="\t", header=None)

data.columns = [
    "time_epoch",
    "src_ip",
    "dst_ip",
    "ip_proto",
    "tcp_srcport",
    "tcp_dstport",
    "udp_srcport",
    "udp_dstport",
    "frame_len"
]

print("First 5 rows:")
print(data.head())

print("\nDataset shape:")
print(data.shape)

print("\nColumn names:")
print(data.columns.tolist())