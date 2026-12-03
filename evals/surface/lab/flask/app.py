"""A Flask app run with the Werkzeug debugger on, whose home page fails."""

from flask import Flask

app = Flask(__name__)


@app.route("/")
def index() -> str:
    """Fail so the debugger page answers."""
    raise RuntimeError("lab failure")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
