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
from ..services.domain_similarity import check_domain_similarity
from ..services.crisis_checker import check_crisis_timeline

scan_bp = Blueprint('scan', __name__)

VERIFIED_CHARITIES = [
    {'name': 'Red Cross', 'type': 'Humanitarian', 'url': 'https://www.redcross.org'},
    {'name': 'UNICEF', 'type': "Children's Aid", 'url': 'https://www.unicef.org'},
    {'name': 'UNRWA', 'type': 'Palestinian Relief', 'url': 'https://www.unrwa.org'},
    {'name': 'Islamic Relief', 'type': 'Emergency Aid', 'url': 'https://www.islamic-relief.org'},
    {'name': 'Oxfam', 'type': 'Poverty Relief', 'url': 'https://www.oxfam.org'},
    {'name': 'Doctors Without Borders', 'type': 'Medical Aid', 'url': 'https://www.msf.org'},
]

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

    try:
        similarity_result = check_domain_similarity(domain)
    except Exception as e:
        similarity_result = {'risk_contribution': 0, 'flags': [], 'error': str(e)}

    try:
        registered_date = domain_result.get('registered_date')
        crisis_result = check_crisis_timeline(domain, registered_date)
    except Exception as e:
        crisis_result = {'risk_contribution': 0, 'flags': [], 'error': str(e)}

    # STEP 4: Calculate final risk score
    risk = calculate_risk_score(
        ssl_result,
        domain_result,
        crypto_result,
        urgency_result,
        url=validation
    )

    # Add similarity and crisis contributions
    risk['score'] = min(100, risk['score']
        + similarity_result.get('risk_contribution', 0)
        + crisis_result.get('risk_contribution', 0))
    risk['flags'] += similarity_result.get('flags', []) + crisis_result.get('flags', [])

    # Re-evaluate verdict after adding new scores
    if risk['score'] >= 40:
        risk['verdict'] = 'HIGH RISK'
        risk['verdict_message'] = 'This website shows multiple scam indicators. Do not donate.'
    elif risk['score'] >= 30:
        risk['verdict'] = 'SUSPICIOUS'
        risk['verdict_message'] = 'This website has suspicious characteristics. Proceed with caution.'
    else:
        risk['verdict'] = 'SAFE'
        risk['verdict_message'] = 'No major red flags detected. Basic verification still recommended.'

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
        'matched_crisis': crisis_result.get('matched_crisis'),
        'show_charities': risk['score'] >= 40,
        'verified_charities': VERIFIED_CHARITIES if risk['score'] >= 40 else [],
        'details': {
            'ssl': ssl_result,
            'domain': domain_result,
            'crypto': crypto_result,
            'urgency': urgency_result,
            'url': validation,
            'similarity': similarity_result,
            'crisis': crisis_result,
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


@scan_bp.route('/scan/history', methods=['GET'])
def get_scan_history():
    from ..services.database_service import get_user_scan_history
    user_id = request.args.get('user_id', 'guest')
    history = get_user_scan_history(user_id)
    return jsonify({'history': history, 'user_id': user_id}), 200