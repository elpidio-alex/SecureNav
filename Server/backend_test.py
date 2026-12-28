from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/test', methods=['GET', 'POST'])
def test():
    return jsonify({'status': 'ok', 'message': 'Backend repond'})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=3000)