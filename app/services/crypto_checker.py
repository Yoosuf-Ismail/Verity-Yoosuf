import re

WALLET_PATTERNS = {
    'bitcoin':  r'\b(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}\b',
    'ethereum': r'\b0x[a-fA-F0-9]{40}\b',
    'tron':     r'\bT[a-zA-HJ-NP-Z0-9]{33}\b',
}

def check_crypto_wallets(text: str) -> dict:
    if not text:
        return {'wallets_found': [], 'known_scam': False, 'risk_contribution': 0, 'flags': []}

    wallets_found = []
    for currency, pattern in WALLET_PATTERNS.items():
        matches = re.findall(pattern, text)
        for match in matches:
            wallets_found.append({'currency': currency, 'address': match})

    if not wallets_found:
        return {'wallets_found': [], 'known_scam': False, 'risk_contribution': 0, 'flags': []}

    return {
        'wallets_found': wallets_found,
        'known_scam': False,
        'risk_contribution': 15,
        'flags': ['Unverified cryptocurrency wallet found on page']
    }