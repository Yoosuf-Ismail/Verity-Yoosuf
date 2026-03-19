# app/routes/scan_routes.py — THE SCAN ENDPOINT
# Orchestrates all analysis services and returns a full risk report

from flask import Blueprint, request, jsonify
from datetime import datetime, timezone
from ..services.url_validator import validate_url
from ..services.web_scanner import scrape_webpage
from ..services.ssl_checker import check_ssl
from ..services.domain_checker import check_domain
from ..services.crypto_checker import check_crypto_wallets
from ..services.urgency_analyzer import analyze_urgency
from ..services.risk_scoring import calculate_risk_score
from ..services.database_service import save_scan_result

scan_bp = Blueprint('scan', __name__)

@scan_bp.route('/scan', methods=['POST'])
def scan_url():
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'URL is required'}), 400

    url = data['url']

    # STEP 1: Validate URL format AND check for suspicious URL patterns
    validation = validate_url(url)
    if not validation['valid']:
        return jsonify({'error': validation['error']}), 422

    domain = validation['domain']
    url = validation['url']

    # STEP 2: Scrape the webpage content
    scrape_result = scrape_webpage(url)
    page_text = scrape_result.get('text', '')

    # STEP 3: Run all analysis modules
    ssl_result     = check_ssl(domain)
    domain_result  = check_domain(domain)
    crypto_result  = check_crypto_wallets(page_text)
    urgency_result = analyze_urgency(page_text)

    # STEP 4: Calculate final risk score
    # Now passing url validation result so URL patterns affect the score
    risk = calculate_risk_score(
        ssl_result,
        domain_result,
        crypto_result,
        urgency_result,
        url=validation
    )

    # STEP 5: Build the full result
    scan_document = {
        'url': url,
        'domain': domain,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'user_id': data.get('user_id', 'guest'),
        'score': risk['score'],
        'verdict': risk['verdict'],
        'verdict_message': risk['verdict_message'],
        'confidence': risk['confidence'],
        'flags': risk['flags'],
        'breakdown': risk['breakdown'],
        'details': {
            'ssl': ssl_result,
            'domain': domain_result,
            'crypto': crypto_result,
            'urgency': urgency_result,
            'url': validation,
        },
        'page_title': scrape_result.get('title', ''),
    }

    # STEP 6: Save to Firestore
    try:
        scan_id = save_scan_result(scan_document)
        scan_document['scan_id'] = scan_id
    except Exception as e:
        scan_document['scan_id'] = None
        scan_document['db_error'] = str(e)

    return jsonify(scan_document), 200