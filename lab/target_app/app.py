from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="SENTRIX Lab Target App")


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    return (
        "<html><body><h1>SENTRIX Lab Target</h1>"
        '<a href="/login">Login</a> <a href="/search?q=hello">Search</a>'
        '<form action="/login"></form></body></html>'
    )


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "sentrix-target"}


@app.api_route("/login", methods=["GET", "POST"])
async def login(request: Request) -> JSONResponse:
    if request.method == "POST":
        return JSONResponse({"detail": "Invalid credentials"}, status_code=401)
    return JSONResponse({"message": "Login endpoint"}, status_code=200)


@app.get("/admin")
async def admin() -> JSONResponse:
    return JSONResponse({"detail": "Admin area"}, status_code=200)


@app.get("/search", response_class=HTMLResponse)
async def search(q: str = Query(default="")) -> str:
    return f"<html><body>Search results for: {q}</body></html>"
