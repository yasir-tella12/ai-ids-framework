
#build_features.py
import pandas as pd
from pathlib import Path


def main():
    # File paths
    input_file = Path("pcaps/packets.csv")
    output_dir = Path("data/processed")
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "features.csv"

    # Read tshark output (tab-separated, no header)
    df = pd.read_csv(input_file, sep="\t", header=None)

    # Assign column names
    df.columns = [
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

    # Convert numeric columns
    numeric_cols = [
        "time_epoch",
        "ip_proto",
        "tcp_srcport",
        "tcp_dstport",
        "udp_srcport",
        "udp_dstport",
        "frame_len"
    ]

    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # Merge TCP/UDP ports into generic source/destination port columns
    df["src_port"] = df["tcp_srcport"].fillna(df["udp_srcport"])
    df["dst_port"] = df["tcp_dstport"].fillna(df["udp_dstport"])

    # Fill missing values for ports and protocol
    df["src_port"] = df["src_port"].fillna(0).astype(int)
    df["dst_port"] = df["dst_port"].fillna(0).astype(int)
    df["ip_proto"] = df["ip_proto"].fillna(0).astype(int)
    df["frame_len"] = df["frame_len"].fillna(0).astype(int)

    # Add simple derived features
    df["is_tcp"] = (df["ip_proto"] == 6).astype(int)
    df["is_udp"] = (df["ip_proto"] == 17).astype(int)
    df["is_dns"] = (df["src_port"] == 53).astype(int) | (df["dst_port"] == 53).astype(int)
    df["is_http"] = (df["src_port"] == 80).astype(int) | (df["dst_port"] == 80).astype(int)
    df["is_https"] = (df["src_port"] == 443).astype(int) | (df["dst_port"] == 443).astype(int)

    # Time-based feature
    df["packet_time_delta"] = df["time_epoch"].diff().fillna(0)

    # Keep useful columns for ML / analysis
    final_df = df[
        [
            "time_epoch",
            "src_ip",
            "dst_ip",
            "ip_proto",
            "src_port",
            "dst_port",
            "frame_len",
            "is_tcp",
            "is_udp",
            "is_dns",
            "is_http",
            "is_https",
            "packet_time_delta",
        ]
    ]

    # Save processed features
    final_df.to_csv(output_file, index=False)

    # Print summary
    print("Feature extraction completed successfully.")
    print(f"Input file: {input_file}")
    print(f"Output file: {output_file}")
    print("\nFirst 5 processed rows:")
    print(final_df.head())
    print("\nProcessed dataset shape:")
    print(final_df.shape)


if __name__ == "__main__":
    main()