# Service to validate URLs before scanning
# Checks format, protocol, and basic security

import re

def validate_url(url: str) -> bool:
    """
    Validate if the provided string is a properly formatted URL.
    Returns True if valid, False otherwise.
    """
    pattern = re.compile(
        r'^(https?:\/\/)?'  # http:// or https:// (optional)
        r'([\da-z\.-]+)\.([a-z\.]{2,6})'  # domain
        r'([\/\w \.-]*)*\/?$'  # path
    )
    return bool(pattern.match(url))