from flask import Flask, jsonify
from app.utils.logger import get_logger

logger = get_logger(__name__)


def register_error_handlers(app: Flask) -> None:
    # Attaches all global HTTP error handlers to the Flask app.

    @app.errorhandler(400)
    def bad_request(error):
        logger.warning("400 Bad Request: %s", error)
        return jsonify({
            "error":   "We could not understand your request. Please check what you sent and try again.",
            "hint":    "Make sure your request body is valid JSON and all required fields are included.",
            "status":  400,
        }), 400

    @app.errorhandler(401)
    def unauthorised(error):
        logger.warning("401 Unauthorised: %s", error)
        return jsonify({
            "error":  "You need to be logged in to do that.",
            "hint":   "Please log in and try again.",
            "status": 401,
        }), 401

    @app.errorhandler(403)
    def forbidden(error):
        logger.warning("403 Forbidden: %s", error)
        return jsonify({
            "error":  "You do not have permission to access this.",
            "hint":   "If you think this is a mistake, please contact support.",
            "status": 403,
        }), 403

    @app.errorhandler(404)
    def not_found(error):
        logger.warning("404 Not Found: %s", error)
        return jsonify({
            "error":  "That page or endpoint does not exist.",
            "hint":   "Check the URL is correct and try again.",
            "status": 404,
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        logger.warning("405 Method Not Allowed: %s", error)
        return jsonify({
            "error":  "That action is not allowed on this endpoint.",
            "hint":   "Check you are using the correct HTTP method (GET, POST, PUT etc).",
            "status": 405,
        }), 405

    @app.errorhandler(422)
    def unprocessable(error):
        logger.warning("422 Unprocessable: %s", error)
        return jsonify({
            "error":  "The data you submitted could not be processed.",
            "hint":   "Check that your URL is valid and all required fields are filled in correctly.",
            "status": 422,
        }), 422

    @app.errorhandler(429)
    def rate_limited(error):
        logger.warning("429 Rate Limited: %s", error)
        return jsonify({
            "error":  "You have sent too many requests. Please wait before trying again.",
            "hint":   "You can scan up to 60 URLs per hour. Please wait a few minutes and try again.",
            "status": 429,
        }), 429

    @app.errorhandler(500)
    def internal_error(error):
        # Log the full technical detail server-side only
        logger.error("500 Internal Server Error: %s", error, exc_info=True)
        return jsonify({
            "error":  "Something went wrong on our end. Please try again in a moment.",
            "hint":   "If this keeps happening, try scanning a different URL or contact support.",
            "status": 500,
        }), 500

    @app.errorhandler(503)
    def service_unavailable(error):
        logger.error("503 Service Unavailable: %s", error)
        return jsonify({
            "error":  "The service is temporarily unavailable.",
            "hint":   "Please wait a moment and try again. This is usually resolved quickly.",
            "status": 503,
        }), 503

    @app.errorhandler(Exception)
    def unhandled_exception(error):
        #Catches any exception not caught by the above handlers.
        #This is the safety net that prevents any stack trace from ever reaching the user.
    
        logger.error(
            "Unhandled exception: %s", error, exc_info=True
        )
        return jsonify({
            "error":  "An unexpected error occurred. Please try again.",
            "hint":   "If this keeps happening, please report it using the feedback button.",
            "status": 500,
        }), 500