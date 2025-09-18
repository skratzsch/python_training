import pandas as pd

def find_macs_with_multiple_ips(logfile='./data/dhcp.log'):
    columns = [
        'timestamp', 'client_id', 'client_ip', 'client_port', 'server_ip', 'server_port',
        'mac', 'assigned_ip', 'lease_time', 'transaction_id'
    ]
    df = pd.read_csv(logfile, sep='\t', header=None, names=columns)

    # Example: Find MAC addresses with multiple different IPs
    mac_ip_counts = df.groupby('mac')['assigned_ip'].nunique()
    suspicious = mac_ip_counts[mac_ip_counts > 1]
    print('MACs with multiple IPs:', suspicious)

if __name__ == '__main__':
    find_macs_with_multiple_ips()
