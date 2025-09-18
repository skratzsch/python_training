import pandas as pd
import re

columns = [
    "ts", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "trans_id",
    "query", "qclass", "qclass_name", "qtype", "qtype_name", "rcode", "rcode_name",
    "AA", "TC", "RD", "RA", "Z", "answers", "TTLs", "rejected"
]

def analysis_dns():
    data_quality_report(logfile='./data/dns.log')
    find_unique_cnames(logfile='./data/dns.log')
    find_suspicious_dns_request(logfile='./data/dns.log')

def data_quality_report(logfile='./data/dns.log'):
    df = pd.read_csv(logfile, sep='\t', names=columns, comment='#', low_memory=False)
    data_types = pd.DataFrame(df.dtypes, columns=['Data Type'])
    data_count = pd.DataFrame(df.count(), columns=['Count'])
    unique_value_counts = pd.DataFrame(df.nunique(), columns=['Unique Values'])
    missing_data_counts = pd.DataFrame(df.isnull().sum(), columns=['Missing Values'])
    report = data_types.join(data_count).join(unique_value_counts).join(missing_data_counts)
    print('Data Quality Report')ls
    print(report)

def find_unique_cnames(logfile='./data/dns.log'):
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

def find_suspicious_dns_request(logfile='./data/dns.log'):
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