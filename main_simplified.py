from fastapi import Body, FastAPI, File, Form, HTTPException, Request, UploadFile, Depends
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from jose import JWTError, jwt
import bcrypt
from datetime import datetime, timedelta
from dotenv import load_dotenv
import io
import json
import logging
import magic  # python-magic for MIME sniffing
import os
import uuid
import zipfile

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("evidence_protector")

_SECRET_KEY = os.getenv("SECRET_KEY", "")
_INSECURE_DEFAULTS = {
    "",
    "fallback-secret-change-me",
    "fallback-secret-change-me-in-production",
    "change-this-to-a-long-random-secret-in-production",
    "REPLACE_WITH_A_STRONG_RANDOM_SECRET",
}
if _SECRET_KEY in _INSECURE_DEFAULTS:
    print(
        "\n[FATAL] SECRET_KEY is not set or is using an insecure default value.\n"
        "        Generate a secure key with:\n"
        "            python -c \"import secrets; print(secrets.token_hex(32))\"\n"
        "        Then add it to your .env file.\n"
        "        Never commit .env to version control.\n",
        file=sys.stderr,
    )
    sys.exit(1)

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".xml", ".syslog", ".evtx"}
ALLOWED_MIME_TYPES = {
    "text/plain",
    "text/csv",
    "application/json",
    "application/xml",
    "text/xml",
    "text/x-log",
    "application/octet-stream",
}
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024
SECRET_KEY = _SECRET_KEY
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 60))
USERS_FILE = "users.json"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
HTML_DIR = os.path.join(BASE_DIR, "html")

limiter = Limiter(key_func=get_remote_address)

try:
    from logic import analyze_logs
except ImportError:
    logger.warning("logic.py not found. Ensure it is in the same directory.")

app = FastAPI(title="Evidence Protector Pro")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

os.makedirs(UPLOAD_DIR, exist_ok=True)


def load_html_template(name: str) -> str:
    path = os.path.join(HTML_DIR, name)
    with open(path, "r", encoding="utf-8") as file:
        return file.read()


def html_error_response(status_code: int, fallback: str) -> HTMLResponse:
    try:
        return HTMLResponse(load_html_template("404.html"), status_code=status_code)
    except OSError:
        return HTMLResponse(content=fallback, status_code=status_code)


def read_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, ValueError):
        return default


def write_json(path: str, data):
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


def load_users() -> dict:
    users = read_json(USERS_FILE, default={}) or {}
    if users:
        return users

    default_user = "admin"
    default_password = bcrypt.hashpw("admin123".encode(), bcrypt.gensalt()).decode()
    users = {default_user: default_password}
    write_json(USERS_FILE, users)
    return users


def save_user(username: str, hashed_password: str):
    users = load_users()
    users[username] = hashed_password
    write_json(USERS_FILE, users)


def create_access_token(data: dict) -> str:
    payload = data.copy()
    payload["exp"] = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(HTTPBearer()),
) -> str:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token payload")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")


def validate_upload(file: UploadFile, contents: bytes) -> str:
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided.")

    filename = os.path.basename(file.filename)
    extension = os.path.splitext(filename.lower())[1]
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"File type '{extension}' is not allowed. Accepted types: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )

    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    if len(contents) > MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB."
        )

    try:
        detected_mime = magic.from_buffer(contents, mime=True)
    except Exception:
        detected_mime = "unknown"

    if detected_mime not in ALLOWED_MIME_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"File content type '{detected_mime}' is not permitted. Only log/text files are accepted."
        )

    safe_name = filename.replace("..", "").replace("/", "").replace("\\", "")
    return f"{uuid.uuid4().hex}_{safe_name}"


def save_temp_file(contents: bytes, filename: str) -> str:
    path = os.path.join(UPLOAD_DIR, filename)
    with open(path, "wb") as buffer:
        buffer.write(contents)
    return path


@app.exception_handler(404)
async def custom_404_handler(request: Request, __):
    return html_error_response(404, "<h1>404 | Data Void Detected</h1>")


@app.exception_handler(Exception)
async def custom_exception_handler(request: Request, exc: Exception):
    logger.error("CRITICAL SYSTEM ERROR: %s", exc)
    return html_error_response(500, "<h1>500 | System Breach Detected</h1>")


@app.get("/")
async def root():
    return {"status": "online", "system": "Evidence Protector Pro"}


@app.post("/login")
@limiter.limit("10/minute")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    users = load_users()
    hashed = users.get(username)
    if not hashed or not bcrypt.checkpw(password.encode(), hashed.encode()):
        logger.warning("Failed login attempt for user: %s from %s", username, request.client.host)
        raise HTTPException(status_code=401, detail="Invalid Credentials")

    token = create_access_token({"sub": username})
    logger.info("Successful login: %s from %s", username, request.client.host)
    return {"access_token": token, "token_type": "bearer"}


@app.post("/register")
@limiter.limit("5/minute")
async def register(request: Request, username: str = Form(...), password: str = Form(...)):
    users = load_users()
    if username in users:
        raise HTTPException(status_code=400, detail="Operator ID already registered in the system.")

    save_user(username, bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode())
    token = create_access_token({"sub": username})
    logger.info("New operator registered: %s from %s", username, request.client.host)
    return {
        "message": "Forensic Uplink Established. Operator Registered.",
        "access_token": token,
        "token_type": "bearer",
    }


@app.post("/analyze")
@limiter.limit("30/minute")
async def upload_log(
    request: Request,
    file: UploadFile = File(...),
    threshold: str = Form("60"),
    current_user: str = Depends(get_current_user),
):
    logger.info("Analyze request from user '%s' | file: %s | ip: %s",
                current_user, file.filename, request.client.host)

    contents = await file.read()
    temp_name = validate_upload(file, contents)
    temp_path = save_temp_file(contents, temp_name)

    try:
        numeric_threshold = int(threshold)
        results = analyze_logs(temp_path, numeric_threshold)
        logger.info("Analysis complete for user '%s' | gaps: %s | score: %s",
                    current_user, results.get("total_gaps"), results.get("integrity_score"))
        return results
    except Exception as exc:
        logger.error("Analysis error for user '%s': %s", current_user, exc)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(exc)}")
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@app.get("/analyze-process")
async def analyze_process(
    file_path: str,
    threshold: int = 60,
    current_user: str = Depends(get_current_user),
):
    queue: asyncio.Queue = asyncio.Queue()

    def progress_callback(percent: int, message: str):
        queue.put_nowait({"percent": percent, "message": message})

    async def event_generator():
        loop = asyncio.get_event_loop()
        analysis_task = loop.run_in_executor(
            None,
            lambda: analyze_logs(
                file_path,
                threshold_seconds=threshold,
                progress_callback=progress_callback,
            ),
        )

        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=0.5)
                yield f"data: {json.dumps(event)}\n\n"
                if event.get("percent") == 100:
                    break
            except asyncio.TimeoutError:
                if analysis_task.done():
                    break

        try:
            result = await analysis_task
            yield f"data: {json.dumps({'percent': 100, 'message': 'Analysis completed.', 'result': result})}\n\n"
        except Exception as exc:
            logger.error("SSE analysis error: %s", exc)
            yield f"data: {json.dumps({'percent': 100, 'message': f'Error: {str(exc)}'})}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/verify-chain")
async def verify_chain_manifest(
    request: Request,
    manifest: list = Body(...),
    current_user: str = Depends(get_current_user),
):
    try:
        from chain_of_custody import verify_chain_manifest as verify_manifest
    except ImportError:
        raise HTTPException(
            status_code=501,
            detail="Chain of custody module not available. Ensure chain_of_custody.py exists."
        )

    if not isinstance(manifest, list):
        raise HTTPException(status_code=400, detail="Manifest must be a non-empty list of session entries.")

    if len(manifest) == 0:
        return {
            "is_intact": True,
            "broken_index": None,
            "verified_entries": 0,
            "verification_details": [],
            "message": "Empty manifest — no entries to verify."
        }

    try:
        is_intact, broken_index = verify_manifest(manifest)
        broken_index = None if is_intact else broken_index

        verification_details = []
        for i, entry in enumerate(manifest):
            valid = broken_index is None or i < broken_index
            if i == 0:
                notes = "Genesis entry (first session)"
            elif broken_index is not None and i == broken_index:
                notes = "❌ Chain broken at this entry — previous link failed"
            elif broken_index is not None and i > broken_index:
                notes = "❌ Invalid (downstream of broken link)"
            else:
                notes = "✓ Valid — linked to previous session"

            verification_details.append(
                {
                    "entry_index": i,
                    "session_id": entry.get("session_id", "unknown"),
                    "timestamp": entry.get("timestamp", "unknown"),
                    "valid": valid,
                    "notes": notes,
                }
            )

        logger.info(
            "Chain verification for user '%s': is_intact=%s, broken_index=%s",
            current_user,
            is_intact,
            broken_index,
        )

        return {
            "is_intact": is_intact,
            "broken_index": broken_index,
            "verified_entries": len(manifest),
            "verification_details": verification_details,
            "message": ("✓ Chain integrity verified" if is_intact else f"❌ Chain broken at entry #{broken_index}"),
        }
    except Exception as exc:
        logger.error("Chain verification error for user '%s': %s", current_user, exc)
        raise HTTPException(status_code=500, detail=f"Verification failed: {str(exc)}")


@app.get("/chain-status")
@limiter.limit("30/minute")
async def get_chain_status(
    request: Request,
    current_user: str = Depends(get_current_user),
):
    return {
        "storage_location": "Browser localStorage['analysis_chain_manifest']",
        "chain_type": "SHA-256 hash chaining",
        "features": [
            "File integrity (SHA-256 of uploaded log)",
            "Findings integrity (SHA-256 of analysis output)",
            "Session linking (cryptographic chain)",
            "Tampering detection (broken chain indicates modification)",
            "Export integration (PDF/JSON include manifest)",
        ],
        "endpoints": {"verify": "POST /verify-chain", "info": "GET /chain-status"},
        "documentation": "See CHAIN_OF_CUSTODY.md for full details",
    }


@app.post("/export/zip")
async def export_zip(
    request: Request,
    pdf_file: UploadFile = File(...),
    csv_file: UploadFile = File(...),
    json_file: UploadFile = File(...),
    current_user: str = Depends(get_current_user),
):
    try:
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("report.pdf", await pdf_file.read())
            archive.writestr("registry.csv", await csv_file.read())
            archive.writestr("report.json", await json_file.read())

        zip_buffer.seek(0)
        return StreamingResponse(
            iter([zip_buffer.getvalue()]),
            media_type="application/zip",
            headers={"Content-Disposition": "attachment; filename=Evidence_Package.zip"},
        )
    except Exception as exc:
        logger.error("ZIP export failed for user '%s': %s", current_user, str(exc))
        raise HTTPException(status_code=500, detail="Failed to generate ZIP archive.")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
''')"