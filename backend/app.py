"""
Web Vulnerability Scanner - Flask backend entrypoint.

IMPORTANT: This tool must only be used against web applications you own
or have explicit written authorization to test. See README.md.
"""
from flask import Flask, jsonify
from flask_cors import CORS

from database.db import init_db
from routes.auth_routes import auth_bp
from routes.scan_routes import scan_bp
from routes.report_routes import report_bp


def create_app():
    app = Flask(__name__)
    CORS(app)  # dev-friendly; restrict origins in production

    init_db()

    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(report_bp)

    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok"})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, port=5000)
