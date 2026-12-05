"""Minimal Flask app used only as an intentionally outdated scan target inside the isolated lab."""
from flask import Flask

app = Flask(__name__)


@app.route("/")
def index():
    return "IVMP lab application - authorised testing only"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
