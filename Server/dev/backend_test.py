"""Backend et page de démonstration, pour le développement : python dev/backend_test.py"""

from pathlib import Path

from flask import Flask, jsonify, make_response, redirect, request, send_file

app = Flask(__name__)


@app.get("/")
def page():
    return send_file(Path(__file__).with_name("test.html"))


@app.route("/test", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def test():
    response = make_response(jsonify({
        "status": "ok",
        "method": request.method,
        "query": request.args.to_dict(),
        "authorization": request.headers.get("Authorization"),
        "cookie": request.headers.get("Cookie"),
        "content_type": request.content_type,
        "body": request.get_data(as_text=True),
    }))
    response.set_cookie("demo", "1", httponly=True, samesite="Lax")
    return response


@app.post("/login")
def login():
    response = make_response("", 204)
    response.set_cookie("session", "SESSION-SECRETE", httponly=True, path="/account")
    return response


@app.get("/account")
def account():
    return jsonify({"session": request.cookies.get("session")})


@app.post("/account/logout")
def logout():
    response = make_response("", 204)
    response.delete_cookie("session", path="/account")
    return response


@app.post("/echo")
def echo():
    return request.get_data(), 200, {"Content-Type": "application/octet-stream"}


@app.get("/empty")
def empty():
    return "", 204


@app.route("/redirect", methods=["GET", "POST"])
def redirection():
    return redirect("/test?redirected=1", 303)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3000)
