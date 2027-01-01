"""
URL Lexical & Statistical Feature Extractor for CyberSentinel AI.

This module extracts 18 numerical and statistical features from a given URL.
Identical feature definitions are mirrored in the TypeScript backend service
to guarantee zero feature skew between training and inference.
"""

import math
import re
from typing import Dict, List, Union
from urllib.parse import urlparse

# Suspicious keyword vocabulary commonly observed in phishing/credential harvesting URLs
SUSPICIOUS_KEYWORDS = {
    'login', 'verify', 'account', 'update', 'banking', 'secure', 'security',
    'signin', 'confirm', 'password', 'ebayisapi', 'webscr', 'wallet', 'crypto',
    'authenticate', 'admin', 'service', 'portal', 'validation', 'recover',
}

FEATURE_NAMES: List[str] = [
    'url_length',
    'hostname_length',
    'path_length',
    'query_length',
    'num_dots',
    'num_hyphens',
    'num_underscores',
    'num_slashes',
    'num_question_marks',
    'num_equal_signs',
    'num_at_symbols',
    'num_percent_signs',
    'num_digits',
    'digit_ratio',
    'num_subdomains',
    'domain_entropy',
    'has_ip_hostname',
    'suspicious_token_count',
]


def calculate_entropy(text: str) -> float:
    """Calculates the Shannon entropy of a given string (e.g. hostname)."""
    if not text:
        return 0.0
    text_len = len(text)
    freq: Dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def is_ipv4_hostname(hostname: str) -> bool:
    """Detects whether hostname is a raw IPv4 address."""
    parts = hostname.split('.')
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        num = int(part)
        if num < 0 or num > 255:
            return False
    return True


def count_subdomains(hostname: str) -> int:
    """Counts subdomains excluding TLD and main domain name."""
    parts = [p for p in hostname.split('.') if p]
    if len(parts) <= 2:
        return 0
    return len(parts) - 2


def extract_features_dict(raw_url: str) -> Dict[str, Union[int, float]]:
    """Extracts the 18 lexical features as a named dictionary."""
    url = (raw_url or '').strip()
    parsed = urlparse(url if '://' in url else f'http://{url}')
    hostname = (parsed.hostname or '').lower()
    path = parsed.path or ''
    query = parsed.query or ''

    # Basic length metrics
    url_length = len(url)
    hostname_length = len(hostname)
    path_length = len(path)
    query_length = len(query)

    # Character counts
    num_dots = url.count('.')
    num_hyphens = url.count('-')
    num_underscores = url.count('_')
    num_slashes = url.count('/')
    num_question_marks = url.count('?')
    num_equal_signs = url.count('=')
    num_at_symbols = url.count('@')
    num_percent_signs = url.count('%')

    # Digit counts & ratio
    num_digits = sum(1 for c in url if c.isdigit())
    digit_ratio = round(num_digits / url_length, 4) if url_length > 0 else 0.0

    # Subdomains & entropy
    num_subdomains = count_subdomains(hostname)
    domain_entropy = calculate_entropy(hostname)

    # IP address hostname check
    has_ip = 1 if is_ipv4_hostname(hostname) else 0

    # Suspicious keywords in the whole URL (lowercased)
    url_lower = url.lower()
    suspicious_count = 0
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in url_lower:
            suspicious_count += 1

    return {
        'url_length': url_length,
        'hostname_length': hostname_length,
        'path_length': path_length,
        'query_length': query_length,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_underscores': num_underscores,
        'num_slashes': num_slashes,
        'num_question_marks': num_question_marks,
        'num_equal_signs': num_equal_signs,
        'num_at_symbols': num_at_symbols,
        'num_percent_signs': num_percent_signs,
        'num_digits': num_digits,
        'digit_ratio': digit_ratio,
        'num_subdomains': num_subdomains,
        'domain_entropy': domain_entropy,
        'has_ip_hostname': has_ip,
        'suspicious_token_count': suspicious_count,
    }


def extract_feature_vector(raw_url: str) -> List[Union[int, float]]:
    """Extracts features in standard FEATURE_NAMES order for scikit-learn."""
    feat_dict = extract_features_dict(raw_url)
    return [feat_dict[name] for name in FEATURE_NAMES]
