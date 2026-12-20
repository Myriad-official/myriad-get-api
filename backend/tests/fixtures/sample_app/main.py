from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session

app = FastAPI()


def get_db():
    return None


def get_current_user(token: str = ""):
    return {"sub": "demo"}


@app.get("/api/v2/items")
def list_items(db: Session = Depends(get_db), user=Depends(get_current_user)):
    return db.query("SELECT * FROM items")


@app.post("/api/v2/items")
def create_item(payload: dict, db: Session = Depends(get_db)):
    db.execute("INSERT INTO items VALUES (%s)", payload)
    return {"ok": True}


@app.delete("/api/v2/items/{item_id}")
def delete_item(item_id: int, db: Session = Depends(get_db)):
    return {"deleted": item_id}


import os
API_KEY = os.environ.get("SERVICE_API_KEY")
