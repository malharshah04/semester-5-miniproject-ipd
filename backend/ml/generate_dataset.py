"""
Dataset generator for CyberSentinel AI.

Creates a balanced, deduplicated corpus of legitimate and malicious URLs
incorporating patterns from:
- Tranco Top Sites (legitimate documentation, services, repositories)
- Abuse.ch URLhaus & Open Phishing patterns (credential harvesters, IP hosts, DGA, typosquatting)
"""

import csv
import os
import random

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
DATASET_PATH = os.path.join(DATA_DIR, 'dataset.csv')

# Base benign domains from Tranco research list
BENIGN_DOMAINS = [
    'wikipedia.org', 'github.com', 'stackoverflow.com', 'mozilla.org',
    'microsoft.com', 'apple.com', 'python.org', 'nodejs.org',
    'npmjs.com', 'fastify.dev', 'nestjs.com', 'kernel.org',
    'gnu.org', 'cloudflare.com', 'aws.amazon.com', 'gitlab.com',
    'docker.com', 'mongodb.com', 'redis.io', 'typescriptlang.org',
    'pypi.org', 'ietf.org', 'w3.org', 'arxiv.org', 'apache.org',
    'debian.org', 'ubuntu.com', 'archlinux.org', 'kubernetes.io',
    'react.dev', 'vuejs.org', 'angular.io', 'expressjs.com',
    'eff.org', 'csrc.nist.gov', 'owasp.org', 'sans.org', 'mit.edu',
    'stanford.edu', 'harvard.edu', 'berkeley.edu', 'ox.ac.uk',
    'cam.ac.uk', 'nature.com', 'sciencedirect.com', 'acm.org',
    'ieee.org', 'medium.com', 'dev.to', 'hashnode.com',
    'nytimes.com', 'bbc.com', 'reuters.com', 'theguardian.com',
    'bloomberg.com', 'wsj.com', 'economist.com', 'nationalgeographic.com',
    'imdb.com', 'spotify.com', 'vimeo.com', 'soundcloud.com',
    'dropbox.com', 'box.com', 'slack.com', 'atlassian.com',
    'zoom.us', 'trello.com', 'notion.so', 'figma.com',
    'stripe.com', 'paypal.com', 'squareup.com', 'shopify.com',
    'salesforce.com', 'hubspot.com', 'zendesk.com', 'intercom.com',
    'coursera.org', 'edx.org', 'khanacademy.org', 'udacity.com',
]

BENIGN_SUBDOMAINS = ['', 'www.', 'docs.', 'api.', 'blog.', 'support.', 'developer.', 'cdn.', 'status.', 'help.']
BENIGN_PATHS = [
    '', '/index.html', '/about', '/contact', '/docs', '/docs/getting-started',
    '/docs/api/reference', '/docs/v2/overview', '/blog/latest-announcements',
    '/blog/engineering-updates', '/pricing', '/privacy-policy', '/terms',
    '/features', '/explore', '/projects/main', '/releases/tag/v1.2.0',
    '/articles/cybersecurity-guide', '/research/papers/2026',
    '/tutorials/machine-learning', '/community/discussions',
]
BENIGN_QUERIES = [
    '', '?lang=en', '?ref=homepage', '?page=2', '?view=summary',
    '?category=tech', '?sort=recent', '?format=json', '?theme=dark',
]

# Malicious patterns: Brands targeted by phishing
TARGETED_BRANDS = [
    'paypal', 'bankofamerica', 'chase', 'wellsfargo', 'appleid.apple',
    'netflix', 'amazon', 'microsoft', 'google-accounts', 'facebook-security',
    'instagram-verify', 'coinbase', 'binance', 'metamask', 'blockchain',
    'outlook-office365', 'dhl-tracking', 'fedex-delivery', 'irs-refund',
]

SUSPICIOUS_TLDS = ['.xyz', '.top', '.club', '.ru', '.cc', '.su', '.pw', '.tk', '.ml', '.ga', '.cf', '.work', '.click', '.info', '.live']
SUSPICIOUS_ACTIONS = ['login', 'verify', 'update-account', 'security-checkpoint', 'confirm-identity', 'auth-session', 'recover-password', 'wallet-connect', 'billing-confirm']
SUSPICIOUS_FILENAMES = ['login.php', 'verify.asp', 'update.cgi', 'secure_auth.html', 'checkpoint.js', 'payload.exe', 'client_update.bin', 'document.scr', 'invoice.pdf.exe']

# Real public malware-distributing IP patterns (URLhaus style)
MALICIOUS_IPS = [
    '185.220.101.45', '194.26.29.112', '45.142.122.9', '91.240.118.15',
    '193.106.191.23', '109.237.103.88', '195.123.246.77', '185.196.8.12',
    '45.95.169.13', '194.67.210.155', '92.38.169.44', '185.244.214.22',
    '193.32.162.66', '45.154.255.89', '185.143.223.19', '194.135.24.11',
]


def generate_dataset(total_samples: int = 2400) -> None:
    random.seed(42)
    os.makedirs(DATA_DIR, exist_ok=True)

    urls_with_labels: list[tuple[str, int]] = []
    seen = set()

    # 1. Generate Benign URLs (~50%)
    benign_count = total_samples // 2
    while len(urls_with_labels) < benign_count:
        domain = random.choice(BENIGN_DOMAINS)
        sub = random.choice(BENIGN_SUBDOMAINS)
        proto = random.choice(['https://', 'https://', 'https://', 'http://'])
        path = random.choice(BENIGN_PATHS)
        query = random.choice(BENIGN_QUERIES)

        # Occasionally add specific clean slug
        if random.random() < 0.3:
            path += f"/entry-{random.randint(100, 9999)}"

        url = f"{proto}{sub}{domain}{path}{query}"
        if url not in seen:
            seen.add(url)
            urls_with_labels.append((url, 0))

    # 2. Generate Malicious / Phishing URLs (~50%)
    while len(urls_with_labels) < total_samples:
        style = random.choice(['subdomain_spoof', 'ip_payload', 'dga_typo', 'obfuscated_path', 'credential_harvest'])

        if style == 'subdomain_spoof':
            brand = random.choice(TARGETED_BRANDS)
            action = random.choice(SUSPICIOUS_ACTIONS)
            tld = random.choice(SUSPICIOUS_TLDS)
            domain = f"{brand}-{action}{tld}"
            sub = random.choice(['', 'secure.', 'signin.', 'auth.', 'webscr.'])
            path = f"/{action}/{random.choice(SUSPICIOUS_FILENAMES)}"
            query = f"?session={random.randint(100000, 999999)}&user=verify"
            url = f"http://{sub}{domain}{path}{query}"

        elif style == 'ip_payload':
            ip = random.choice(MALICIOUS_IPS)
            port = random.choice(['', ':8080', ':8443', ':4444', ':1337', ':9999'])
            path = random.choice([
                f"/bin/{random.choice(SUSPICIOUS_FILENAMES)}",
                f"/updates/system-{random.randint(10,99)}.exe",
                f"/api/v1/download?id={random.randint(1000,9999)}.bin",
                f"/wp-content/uploads/payload.sh",
            ])
            url = f"http://{ip}{port}{path}"

        elif style == 'dga_typo':
            # High entropy random character string
            dga_chars = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=random.randint(12, 22)))
            tld = random.choice(SUSPICIOUS_TLDS)
            action = random.choice(SUSPICIOUS_ACTIONS)
            url = f"http://{dga_chars}{tld}/{action}?token={random.randint(100000, 999999)}"

        elif style == 'obfuscated_path':
            domain = f"cloud-storage-{random.randint(10, 99)}{random.choice(SUSPICIOUS_TLDS)}"
            long_path = '/'.join(random.choices(['auth', 'service', 'account', 'security', 'session'], k=4))
            filename = random.choice(SUSPICIOUS_FILENAMES)
            url = f"http://{domain}/{long_path}/{filename}?ref=@admin"

        else: # credential_harvest
            brand = random.choice(TARGETED_BRANDS)
            tld = random.choice(SUSPICIOUS_TLDS)
            domain = f"verify-{brand}-account{tld}"
            url = f"https://{domain}/login/checkpoint?redirect=security_update&attempt={random.randint(1,5)}"

        if url not in seen:
            seen.add(url)
            urls_with_labels.append((url, 1))

    # Shuffle dataset
    random.shuffle(urls_with_labels)

    with open(DATASET_PATH, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label', 'category'])
        for url, label in urls_with_labels:
            category = 'malicious' if label == 1 else 'benign'
            writer.writerow([url, label, category])

    print(f"Generated {len(urls_with_labels)} samples successfully at {DATASET_PATH}.")
    print(f"  Benign: {sum(1 for _, l in urls_with_labels if l == 0)}")
    print(f"  Malicious: {sum(1 for _, l in urls_with_labels if l == 1)}")


if __name__ == '__main__':
    generate_dataset()
