import os
import base64
import hmac
import hashlib
import json
import uuid
import sqlite3
import datetime
from flask import Flask, request, jsonify, render_template_string

APP_SECRET = os.environ.get("APP_SECRET")  # ОБЯЗАТЕЛЬНО установить в Railway
DATABASE_PATH = os.environ.get("DATABASE_PATH", "data.db")

app = Flask(__name__)

# --- Инициализация БД (sqlite для простоты). На production рекомендую PostgreSQL.
def init_db():
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute('''
      CREATE TABLE IF NOT EXISTS deletion_requests (
        confirmation_code TEXT PRIMARY KEY,
        user_id TEXT,
        status TEXT,
        created_at TEXT
      )
    ''')
    # Пример таблицы users — замените/удалите в зависимости от вашей схемы
    c.execute('''
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        data TEXT
      )
    ''')
    conn.commit()
    conn.close()

init_db()

# --- Утилиты для signed_request
def base64_url_decode(input_str):
    input_str += '=' * (-len(input_str) % 4)
    return base64.urlsafe_b64decode(input_str.encode())

def parse_signed_request(signed_request):
    if not signed_request:
        raise ValueError("No signed_request provided")
    try:
        encoded_sig, payload = signed_request.split('.', 1)
    except ValueError:
        raise ValueError("Invalid signed_request format")
    sig = base64_url_decode(encoded_sig)
    data = json.loads(base64_url_decode(payload))
    if not APP_SECRET:
        raise ValueError("APP_SECRET is not set on server")
    expected_sig = hmac.new(APP_SECRET.encode(), msg=payload.encode(), digestmod=hashlib.sha256).digest()
    # timing-safe compare
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Bad signed JSON signature!")
    return data

# --- Реальная логика удаления (пример)
def delete_user_data(user_id):
    # TODO: Замените на вашу логику удаления: удаление из БД, S3, удаление файлов и т.д.
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    # В production можно отправлять задачу в воркер и помечать статус 'processing'

# --- Эндпоинт для Facebook Data Deletion Callback
@app.route("/facebook-data-deletion", methods=["POST"])
def facebook_data_deletion():
    # Facebook обычно шлёт signed_request как form field
    signed_request = request.form.get("signed_request")
    if not signed_request:
        # иногда payload приходит как raw body — пробуем это тоже
        signed_request = request.get_data(as_text=True).strip() or None

    try:
        data = parse_signed_request(signed_request)
    except Exception as e:
        # Возвращаем 400 при некорректной подписи
        return jsonify({"error": "bad_signed_request", "message": str(e)}), 400

    user_id = data.get("user_id")
    if not user_id:
        return jsonify({"error": "no_user_id"}), 400

    # Выполняем удаление — здесь синхронно. Можно сделать асинхронно/очередь для долгих операций.
    try:
        delete_user_data(user_id)
        status_text = "deleted"
    except Exception as ex:
        # Логируем ошибку — но возвращаем успешный ответ с кодом/URL, статус можно пометить 'error' или 'pending'
        status_text = "error"
        # В реальном приложении залогируйте ex

    confirmation_code = str(uuid.uuid4())
    status_url = f"{request.url_root.rstrip('/')}/deletion-status?code={confirmation_code}"

    # Сохраняем запись о запросе (для статуса)
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO deletion_requests (confirmation_code, user_id, status, created_at) VALUES (?,?,?,?)",
        (confirmation_code, user_id, status_text, datetime.datetime.utcnow().isoformat())
    )
    conn.commit()
    conn.close()

    # Возвращаем JSON в формате, который ожидает Facebook
    return jsonify({"url": status_url, "confirmation_code": confirmation_code})

# --- Страница статуса (человекочитаемая)
@app.route("/deletion-status")
def deletion_status():
    code = request.args.get("code")
    if not code:
        return "Missing confirmation code", 400
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute("SELECT user_id, status, created_at FROM deletion_requests WHERE confirmation_code = ?", (code,))
    row = c.fetchone()
    conn.close()
    if not row:
        return render_template_string("<h3>Request not found</h3><p>Invalid or expired code.</p>"), 404
    user_id, status, created_at = row
    html = """
    <h2>Data Deletion Request Status</h2>
    <p><b>Confirmation code:</b> {{code}}</p>
    <p><b>User ID:</b> {{user_id}}</p>
    <p><b>Status:</b> {{status}}</p>
    <p><b>Created at (UTC):</b> {{created_at}}</p>
    """
    return render_template_string(html, code=code, user_id=user_id, status=status, created_at=created_at)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
