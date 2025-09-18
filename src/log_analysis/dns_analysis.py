import pandas as pd
import re
import os
from collections import Counter

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BASE_DIR, 'data', 'dns.log')

columns = [
    "ts", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "trans_id",
    "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
    "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected"
]

def analysis_dns():
    data_quality_report(logfile=LOG_PATH)
    find_unique_cnames(logfile=LOG_PATH)
    analyse_dns_log(logfile=LOG_PATH)
    find_suspicious_dns_request(logfile=LOG_PATH)

def data_quality_report(logfile=LOG_PATH):
    df = pd.read_csv(logfile, sep='\t', names=columns, comment='#', low_memory=False)
    data_types = pd.DataFrame(df.dtypes, columns=['Data Type'])
    data_count = pd.DataFrame(df.count(), columns=['Count'])
    unique_value_counts = pd.DataFrame(df.nunique(), columns=['Unique Values'])
    missing_data_counts = pd.DataFrame(df.isnull().sum(), columns=['Missing Values'])
    report = data_types.join(data_count).join(unique_value_counts).join(missing_data_counts)
    print('Data Quality Report')
    print(report)

def analyse_dns_log(logfile=LOG_PATH):
    df = pd.read_csv(logfile, sep='\t', names=columns, comment='#', low_memory=False)
    unique_domains = df['query'].nunique()
    print(f'Anzahl eindeutiger Domains: {unique_domains}')

    top_domains = Counter(df['query']).most_common(5)
    print('Top 5 Domains:')
    for domain, count in top_domains:
        print(f'  {domain}: {count} Anfragen')

    nxdomain_count = (df['rcode_name'] == 'NXDOMAIN').sum()
    total = df['rcode_name'].notna().sum()
    print(f'Anteil NXDOMAIN: {nxdomain_count / total * 100:.2f}%')

    top_ips = Counter(df['src_ip']).most_common(3)
    print('Top 3 Quell-IPs:')
    for ip, count in top_ips:
        print(f'  {ip}: {count} Anfragen')

def find_unique_cnames(logfile=LOG_PATH):
    df = pd.read_csv(logfile, sep='\t', names=columns, comment='#', low_memory=False)
    cname_df = df[df['qtype_name'] == 'CNAME']
    unique_domains = set()
    for answer in cname_df['answers']:
        if pd.notna(answer):
            domains = answer.split(',')
            for domain in domains:
                domain = domain.strip()
                if domain:
                    unique_domains.add(domain)
    print("Alle eindeutigen CNAME-Domains:", unique_domains)

def find_suspicious_dns_request(logfile=LOG_PATH):
    df = pd.read_csv(logfile, sep='\t', names=columns, comment='#', low_memory=False)
    cname_df = df[df['qtype_name'] == 'CNAME']
    suspicious_domains = []
    for answer in cname_df['answers']:
        if pd.notna(answer):
            domains = answer.split(',')
            for domain in domains:
                domain = domain.strip()
                if re.search(r'\.(xyz|top|club|info)$', domain):
                    suspicious_domains.append(domain)
    print("Verdächtige CNAME-Domains:", suspicious_domains)

if __name__ == '__main__':
    analysis_dns()