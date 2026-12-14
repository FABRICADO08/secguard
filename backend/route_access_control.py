"""Paused role-management API; roles are not currently used for authorization.

The endpoint remains registered so older clients receive a clear, safe response
instead of accidentally persisting assignments that are no longer enforced.
"""

from flask import jsonify


def register_routes(app):
    @app.route("/api/admin/access-control", methods=["GET", "PUT"])
    def access_control_paused():
        return jsonify({
            "success": False,
            "error": "User-role management is currently paused. All signed-in users share application access.",
        }), 404
