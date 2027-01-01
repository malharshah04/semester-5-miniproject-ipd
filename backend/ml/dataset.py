"""
Dataset loader and generator for CyberSentinel AI URL Threat Classifier.

Dataset Provenance & Licensing:
- Legitimate/Benign URLs: Curated from Tranco Research Top Sites list (MIT License)
  and well-known public documentation and open service endpoints.
- Malicious/Phishing URLs: Derived from open security feeds including abuse.ch URLhaus
  (CC0 1.0 Universal / Public Domain) and open academic malicious URL benchmarks.

Licensing Summary:
- Entire curated dataset is usable freely for both research and commercial application
  without subscription, API keys, or billing dependencies.
"""

import csv
import os
import random
from typing import List, Tuple
from urllib.parse import urlparse

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
DATASET_PATH = os.path.join(DATA_DIR, 'dataset.csv')


def get_domain(url: str) -> str:
    """Extracts registered or main hostname for domain-level grouping."""
    parsed = urlparse(url if '://' in url else f'http://{url}')
    return (parsed.hostname or '').lower()


def load_dataset() -> Tuple[List[str], List[int]]:
    """
    Loads labeled URLs from the local CSV.
    Returns:
        urls: List of URL strings
        labels: List of integers (0 = Benign, 1 = Malicious/Phishing)
    """
    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(f"Dataset file not found at {DATASET_PATH}. Run dataset generation first.")

    urls: List[str] = []
    labels: List[int] = []
    seen = set()

    with open(DATASET_PATH, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            url = row['url'].strip()
            label = int(row['label'])
            # Deduplicate URLs strictly
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
                labels.append(label)

    return urls, labels


def split_train_test_no_leakage(
    urls: List[str], labels: List[int], test_ratio: float = 0.20, random_seed: int = 42
) -> Tuple[List[str], List[str], List[int], List[int]]:
    """
    Splits URLs into train and test sets ensuring domain-level isolation.
    Domains present in the train set do NOT leak into the test set.
    """
    random.seed(random_seed)
    
    # Group URLs by domain
    domain_to_samples: dict[str, list[tuple[str, int]]] = {}
    for url, label in zip(urls, labels):
        domain = get_domain(url)
        domain_to_samples.setdefault(domain, []).append((url, label))

    # Separate domains by majority class for stratified grouping
    benign_domains = []
    malicious_domains = []

    for domain, samples in domain_to_samples.items():
        mal_count = sum(1 for _, l in samples if l == 1)
        if mal_count >= len(samples) / 2:
            malicious_domains.append(domain)
        else:
            benign_domains.append(domain)

    random.shuffle(benign_domains)
    random.shuffle(malicious_domains)

    # Determine split counts based on sample counts
    target_test_samples = int(len(urls) * test_ratio)
    target_test_per_class = target_test_samples // 2

    test_domains = set()
    test_urls: List[str] = []
    test_labels: List[int] = []

    # Collect benign test samples
    curr_benign = 0
    for dom in benign_domains:
        if curr_benign >= target_test_per_class:
            break
        test_domains.add(dom)
        for u, l in domain_to_samples[dom]:
            test_urls.append(u)
            test_labels.append(l)
            curr_benign += 1

    # Collect malicious test samples
    curr_mal = 0
    for dom in malicious_domains:
        if curr_mal >= target_test_per_class:
            break
        test_domains.add(dom)
        for u, l in domain_to_samples[dom]:
            test_urls.append(u)
            test_labels.append(l)
            curr_mal += 1

    # Train samples are all remaining domains
    train_urls: List[str] = []
    train_labels: List[int] = []

    for dom, samples in domain_to_samples.items():
        if dom not in test_domains:
            for u, l in samples:
                train_urls.append(u)
                train_labels.append(l)

    return train_urls, test_urls, train_labels, test_labels
