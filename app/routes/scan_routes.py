from flask import Blueprint, request, jsonify

scan_bp = Blueprint("scan", __name__)

@scan_bp.route("/scan", methods=["POST"])
def scan_url():
    data = request.get_json()
    url = data.get("url")

    return jsonify({
        "ok": True,
        "url": url,
        "message": "scan endpoint working"
    })