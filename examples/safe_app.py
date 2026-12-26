import os

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(debug=os.getenv("DEBUG", "false").lower() == "true")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
)

API_KEY = os.getenv("API_KEY")

def get_current_user():
    ...

@app.get("/users/{user_id}")
def get_user(user_id: int, user=Depends(get_current_user), cursor=None):
    if user_id != user.id:
        return {"error": "forbidden"}
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
