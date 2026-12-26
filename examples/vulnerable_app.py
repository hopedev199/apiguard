from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)

API_KEY = "live-secret-key-123456789"

@app.get("/users/{user_id}")
def get_user(user_id: int, cursor=None):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()

@app.delete("/users/{user_id}")
def delete_user(user_id: int):
    return {"deleted": user_id}
