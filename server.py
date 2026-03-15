#!/usr/bin/env python3
import os,json,mimetypes,socket,time,re,asyncio,psutil
from pathlib import Path
from datetime import datetime
from collections import deque,Counter
from typing import AsyncGenerator

def load_env():
    p=Path(__file__).parent/".env"
    if not p.exists():return
    for line in p.read_text(encoding="utf-8").splitlines():
        line=line.strip()
        if line and not line.startswith("#") and "=" in line:
            k,v=line.split("=",1);os.environ.setdefault(k.strip(),v.strip())
load_env()

# Register HEIC/HEIF support in Pillow if pillow-heif installed
try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass  # Falls back to ffmpeg for HEIC

from fastapi import FastAPI,Request,UploadFile,File,HTTPException
from fastapi.responses import HTMLResponse,JSONResponse,FileResponse,StreamingResponse,Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
import uvicorn,aiofiles

UPLOAD_DIR  =Path(os.getenv("UPLOAD_DIR","./uploads"))
DOWNLOAD_DIR=Path(os.getenv("DOWNLOAD_DIR","./downloads"))
CONFIG_FILE =Path(__file__).parent/"config.json"
PORT        =int(os.getenv("PORT","8000"))
MAX_FILE_SIZE=int(os.getenv("MAX_FILE_SIZE","0"))
MAX_LOG_LINES=int(os.getenv("MAX_LOG_LINES","1000"))
SERVER_NAME =os.getenv("SERVER_NAME","LAN Vault")
LOGO_PATH   =os.getenv("LOGO_PATH","").strip()
CHUNK_SIZE  =1024*1024
LOCALHOST   ={"127.0.0.1","::1","::ffff:127.0.0.1"}
BLOCKED_EXT ={'.exe','.bat','.cmd','.sh','.ps1','.msi','.dll','.so','.dylib','.vbs','.ts','.py','.php','.rb','.pl','.jar','.class','.com','.scr','.pif','.hta','.wsf','.reg','.inf','.sys','.bin','.run','.appimage','.deb','.rpm','.apk','.ipa','.bash','.zsh','.fish','.app','.dmg','.gadget','.msp','.mst','.cpl','.drv','.ocx','.js'}

log_buf=deque(maxlen=MAX_LOG_LINES)
blocked_ips=Counter()

def log(level,msg,ip="-",extra=""):
    log_buf.appendleft({"ts":datetime.now().strftime("%d/%m %H:%M:%S"),"level":level,"ip":ip,"msg":msg,"extra":extra})

def load_cfg():
    try:
        if CONFIG_FILE.exists():return json.loads(CONFIG_FILE.read_text())
    except:pass
    return {"allowed_ips":[]}

def save_cfg(cfg):CONFIG_FILE.write_text(json.dumps(cfg,indent=2))

def is_allowed(ip):
    if ip in LOCALHOST:return True
    wl=load_cfg().get("allowed_ips",[])
    return bool(wl) and ip in wl

def get_local_ip():
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.connect(("8.8.8.8",80));ip=s.getsockname()[0];s.close();return ip
    except:return "127.0.0.1"

def human_size(n):
    for u in ["B","KB","MB","GB","TB"]:
        if n<1024:return f"{n:.1f} {u}"
        n/=1024
    return f"{n:.1f} PB"

def file_type(name):
    ext = Path(name).suffix.lower()
    # Force correct types for extensions mimetypes may miss
    VIDEO_EXT = {'.mov','.mp4','.mkv','.avi','.wmv','.flv','.webm','.m4v','.3gp','.ts','.mts','.m2ts'}
    IMAGE_EXT = {'.jpg','.jpeg','.png','.gif','.webp','.bmp','.tiff','.tif','.heic','.heif','.avif','.svg'}
    AUDIO_EXT = {'.mp3','.aac','.flac','.wav','.ogg','.m4a','.opus','.wma'}
    if ext in VIDEO_EXT: return "video"
    if ext in IMAGE_EXT: return "image"
    if ext in AUDIO_EXT: return "audio"
    mime,_=mimetypes.guess_type(name)
    if mime:
        if mime.startswith("image"):return "image"
        if mime.startswith("video"):return "video"
        if mime.startswith("audio"):return "audio"
    return "file"

def scan_dir(directory:Path):
    if not directory.exists():return []
    files=[]
    try:
        for f in sorted(directory.iterdir(),key=lambda x:x.stat().st_mtime,reverse=True):
            if f.is_file():
                st=f.stat()
                files.append({"name":f.name,"size":st.st_size,"size_h":human_size(st.st_size),"type":file_type(f.name),"modified":datetime.fromtimestamp(st.st_mtime).strftime("%d/%m/%Y %H:%M"),"ext":f.suffix.lower()})
    except Exception as e:log("ERROR",f"scan: {e}")
    return files

app=FastAPI(title="LAN Vault v7")
app.add_middleware(CORSMiddleware,allow_origins=["*"],allow_methods=["*"],allow_headers=["*"])
UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
DOWNLOAD_DIR.mkdir(parents=True,exist_ok=True)
app.mount("/static",StaticFiles(directory=Path(__file__).parent/"static"),name="static")
log("INFO",f"Start | upload={UPLOAD_DIR} | library={DOWNLOAD_DIR} | port={PORT}")

@app.get("/logo")
async def serve_logo():
    if LOGO_PATH and Path(LOGO_PATH).exists():
        mime,_=mimetypes.guess_type(LOGO_PATH)
        return FileResponse(LOGO_PATH,media_type=mime or "image/png")
    return Response(status_code=404)

@app.middleware("http")
async def ip_guard(request:Request,call_next):
    ip=request.client.host
    if ip in LOCALHOST:return await call_next(request)
    if not is_allowed(ip):
        blocked_ips[ip]+=1
        log("BLOCK",f"Blocked {request.url.path}",ip=ip,extra=f"#{blocked_ips[ip]}")
        return JSONResponse({"error":"IP không được phép","ip":ip},status_code=403)
    return await call_next(request)

def tpl(name):return(Path(__file__).parent/"templates"/name).read_text(encoding="utf-8")

@app.get("/",response_class=HTMLResponse)
async def pg_upload():return HTMLResponse(tpl("upload.html"))

@app.get("/library",response_class=HTMLResponse)
async def pg_library():return HTMLResponse(tpl("library.html"))

@app.get("/security",response_class=HTMLResponse)
async def pg_security():return HTMLResponse(tpl("security.html"))

@app.get("/logs",response_class=HTMLResponse)
async def pg_logs():return HTMLResponse(tpl("logs.html"))

@app.get("/monitor",response_class=HTMLResponse)
async def pg_monitor():return HTMLResponse(tpl("monitor.html"))

@app.get("/api/info")
async def api_info(request:Request):
    up=scan_dir(UPLOAD_DIR);dn=scan_dir(DOWNLOAD_DIR);cfg=load_cfg()
    return {"server_name":SERVER_NAME,"logo":bool(LOGO_PATH and Path(LOGO_PATH).exists()),
        "ip":get_local_ip(),"port":PORT,"url":f"http://{get_local_ip()}:{PORT}",
        "your_ip":request.client.host,"upload_dir":str(UPLOAD_DIR.resolve()),
        "download_dir":str(DOWNLOAD_DIR.resolve()),
        "upload_count":len(up),"upload_size":human_size(sum(f["size"] for f in up)),
        "download_count":len(dn),"download_size":human_size(sum(f["size"] for f in dn)),
        "allowed_ips":cfg.get("allowed_ips",[]),"blocked_count":len(blocked_ips)}

@app.get("/api/upload/files")
async def upload_files():return{"files":scan_dir(UPLOAD_DIR)}

@app.get("/api/download/files")
async def download_files():return{"files":scan_dir(DOWNLOAD_DIR)}

async def async_stream(filepath: Path, request: Request):
    """
    Optimized HTTP streaming with:
    - Proper Range request support (video seek/scrub)
    - ETag + If-None-Match (304 Not Modified saves bandwidth)
    - Larger chunks for video (2MB) vs small files (256KB)
    - Correct MIME for .MOV, .HEIC etc that mimetypes may miss
    - Content-Disposition: inline so browser renders, not downloads
    """
    st = filepath.stat()
    size = st.st_size
    mtime = int(st.st_mtime)

    # Determine MIME — override mimetypes for known-bad guesses
    ext = filepath.suffix.lower()
    MIME_OVERRIDE = {
        '.mov': 'video/quicktime',
        '.mp4': 'video/mp4',
        '.mkv': 'video/x-matroska',
        '.webm': 'video/webm',
        '.m4v': 'video/mp4',
        '.avi': 'video/x-msvideo',
        '.heic': 'image/heic',
        '.heif': 'image/heif',
        '.avif': 'image/avif',
    }
    mime = MIME_OVERRIDE.get(ext) or mimetypes.guess_type(filepath.name)[0] or 'application/octet-stream'

    # ETag based on size + mtime (cheap, no hashing)
    etag = f'"{size}-{mtime}"'
    if request.headers.get('if-none-match') == etag:
        return Response(status_code=304, headers={'ETag': etag})

    # Adaptive chunk size: larger for video/big files → fewer syscalls
    chunk = 2 * 1024 * 1024 if size > 10 * 1024 * 1024 else 256 * 1024

    common_headers = {
        'ETag': etag,
        'Accept-Ranges': 'bytes',
        'Content-Disposition': 'inline',
    }

    rh = request.headers.get('range', '')
    if rh:
        # Parse Range: bytes=START-[END]
        try:
            rng = rh.replace('bytes=', '')
            s, e = rng.split('-')
            start = int(s)
            end = int(e) if e.strip() else min(start + 4 * 1024 * 1024 - 1, size - 1)
        except Exception:
            start, end = 0, min(4 * 1024 * 1024 - 1, size - 1)
        start = max(0, min(start, size - 1))
        end = max(start, min(end, size - 1))
        length = end - start + 1

        async def gen_range() -> AsyncGenerator[bytes, None]:
            async with aiofiles.open(filepath, 'rb') as f:
                await f.seek(start)
                rem = length
                while rem > 0:
                    data = await f.read(min(chunk, rem))
                    if not data: break
                    rem -= len(data)
                    yield data

        return StreamingResponse(gen_range(), status_code=206, media_type=mime, headers={
            **common_headers,
            'Content-Range': f'bytes {start}-{end}/{size}',
            'Content-Length': str(length),
            'Cache-Control': 'no-cache',  # range requests must revalidate
        })

    # Full file
    async def gen_full() -> AsyncGenerator[bytes, None]:
        async with aiofiles.open(filepath, 'rb') as f:
            while True:
                data = await f.read(chunk)
                if not data: break
                yield data

    return StreamingResponse(gen_full(), media_type=mime, headers={
        **common_headers,
        'Content-Length': str(size),
        # Images/static: cache 1 day. Videos: no-cache (supports seeking)
        'Cache-Control': 'no-cache' if mime.startswith('video') else 'public, max-age=86400',
    })


@app.post("/api/upload")
async def do_upload(request:Request,file:UploadFile=File(...)):
    ip=request.client.host;ext=Path(file.filename).suffix.lower()
    if ext in BLOCKED_EXT:log("WARN",f"Blocked: {file.filename}",ip=ip);raise HTTPException(400,f"'{ext}' not allowed")
    safe=re.sub(r'[^\w.\-() \[\]]','_',file.filename).strip() or f"file_{int(time.time())}"
    dest=UPLOAD_DIR/safe
    if dest.exists():log("WARN",f"Dup: {safe}",ip=ip);raise HTTPException(409,f"File '{safe}' đã tồn tại")
    total=0
    try:
        async with aiofiles.open(dest,"wb") as out:
            while True:
                chunk=await file.read(CHUNK_SIZE)
                if not chunk:break
                total+=len(chunk)
                if MAX_FILE_SIZE>0 and total>MAX_FILE_SIZE:dest.unlink(missing_ok=True);raise HTTPException(413,"Vượt giới hạn")
                await out.write(chunk)
    except HTTPException:raise
    except Exception as e:dest.unlink(missing_ok=True);log("ERROR",f"Upload fail: {e}",ip=ip);raise HTTPException(500,str(e))
    log("UPLOAD",f"OK: {safe}",ip=ip,extra=human_size(total))
    return{"ok":True,"filename":safe,"size":human_size(total)}

@app.get("/api/upload/view/{filename}")
async def upload_view(filename:str,request:Request):
    fp=(UPLOAD_DIR/filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(UPLOAD_DIR.resolve())):raise HTTPException(404)
    return await async_stream(fp,request)

@app.get("/api/upload/download/{filename}")
async def upload_dl(filename:str,request:Request):
    fp=(UPLOAD_DIR/filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(UPLOAD_DIR.resolve())):raise HTTPException(404)
    log("INFO",f"DL upload: {filename}",ip=request.client.host)
    return FileResponse(fp,filename=filename,media_type="application/octet-stream")

@app.delete("/api/upload/files/{filename}")
async def upload_del(filename:str,request:Request):
    fp=(UPLOAD_DIR/filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(UPLOAD_DIR.resolve())):raise HTTPException(404)
    fp.unlink();log("DELETE",f"Del: {filename}",ip=request.client.host)
    return{"ok":True}

@app.get("/api/download/view/{filename}")
async def dl_view(filename:str,request:Request):
    fp=(DOWNLOAD_DIR/filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(DOWNLOAD_DIR.resolve())):raise HTTPException(404)
    # HEIC: browsers cannot natively decode → convert to JPEG
    if Path(filename).suffix.lower() in {'.heic','.heif'}:
        return await serve_heic_fullres(fp)
    return await async_stream(fp,request)

@app.get("/api/download/dl/{filename}")
async def dl_dl(filename:str,request:Request):
    fp=(DOWNLOAD_DIR/filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(DOWNLOAD_DIR.resolve())):raise HTTPException(404)
    log("INFO",f"DL library: {filename}",ip=request.client.host)
    return FileResponse(fp,filename=filename,media_type="application/octet-stream")

@app.get("/api/ips")
async def get_ips():
    cfg=load_cfg()
    return{"allowed_ips":cfg.get("allowed_ips",[]),"blocked_ips":[{"ip":ip,"attempts":c} for ip,c in blocked_ips.most_common()]}

@app.post("/api/ips")
async def add_ip(request:Request):
    data=await request.json();ip=data.get("ip","").strip()
    if not ip:raise HTTPException(400,"IP required")
    cfg=load_cfg()
    if ip not in cfg["allowed_ips"]:cfg["allowed_ips"].append(ip);save_cfg(cfg);log("IP-ADD",f"Added: {ip}",ip=request.client.host)
    return{"ok":True,"allowed_ips":cfg["allowed_ips"]}

@app.delete("/api/ips/{ip_enc}")
async def del_ip(ip_enc:str,request:Request):
    ip=ip_enc.replace("_",".");cfg=load_cfg()
    if ip in cfg["allowed_ips"]:cfg["allowed_ips"].remove(ip);save_cfg(cfg);log("IP-DEL",f"Removed: {ip}",ip=request.client.host)
    return{"ok":True,"allowed_ips":cfg["allowed_ips"]}

@app.delete("/api/blocked/{ip_enc}")
async def clear_blocked_one(ip_enc:str):
    ip=ip_enc.replace("_",".")
    if ip in blocked_ips:del blocked_ips[ip]
    return{"ok":True}

@app.delete("/api/blocked")
async def clear_blocked_all():
    blocked_ips.clear();log("INFO","Cleared blocked IPs")
    return{"ok":True}

@app.get("/api/logs")
async def get_logs():return{"logs":list(log_buf)}

@app.delete("/api/logs")
async def clear_logs_api():
    log_buf.clear();log("INFO","Logs cleared")
    return{"ok":True}

_net_prev=None;_net_time=None

@app.get("/api/monitor")
async def monitor_api():
    global _net_prev,_net_time
    cpu=psutil.cpu_percent(interval=0.1)
    mem=psutil.virtual_memory()
    try:disk_up=psutil.disk_usage(str(UPLOAD_DIR.resolve()))
    except:disk_up=psutil.disk_usage("/")
    try:disk_dn=psutil.disk_usage(str(DOWNLOAD_DIR.resolve()))
    except:disk_dn=disk_up
    net_now=psutil.net_io_counters();net_time=time.time()
    up_spd=dn_spd=0
    if _net_prev and _net_time:
        dt=net_time-_net_time
        if dt>0:up_spd=(net_now.bytes_sent-_net_prev.bytes_sent)/dt;dn_spd=(net_now.bytes_recv-_net_prev.bytes_recv)/dt
    _net_prev=net_now;_net_time=net_time
    return{"cpu_pct":round(cpu,1),"mem_total":mem.total,"mem_used":mem.used,"mem_pct":round(mem.percent,1),
        "mem_avail":human_size(mem.available),"mem_total_h":human_size(mem.total),
        "disk_up_total":human_size(disk_up.total),"disk_up_used":human_size(disk_up.used),
        "disk_up_free":human_size(disk_up.free),"disk_up_pct":round(disk_up.percent,1),
        "disk_dn_total":human_size(disk_dn.total),"disk_dn_used":human_size(disk_dn.used),
        "disk_dn_free":human_size(disk_dn.free),"disk_dn_pct":round(disk_dn.percent,1),
        "net_up":human_size(max(0,up_spd))+"/s","net_dn":human_size(max(0,dn_spd))+"/s",
        "net_sent":human_size(net_now.bytes_sent),"net_recv":human_size(net_now.bytes_recv),
        "uptime":int(time.time()-psutil.boot_time()),"ts":datetime.now().strftime("%H:%M:%S")}

if __name__=="__main__":
    lip=get_local_ip()
    print(f"\n{'='*50}\n  {SERVER_NAME}\n  Local  : http://localhost:{PORT}\n  Network: http://{lip}:{PORT}\n{'='*50}\n")
    uvicorn.run("server:app",host="0.0.0.0",port=PORT,workers=1,loop="asyncio",timeout_keep_alive=60,log_level="warning")

# ═══════════════════════════════════════════════════════════════════
#  v7 THUMBNAIL & PREVIEW ENGINE
#  ─────────────────────────────────────────────────────────────────
#  Two separate caches on disk:
#    .thumb_cache/  — video frames (ffmpeg JPEG) + image previews 320px
#    Both keyed by md5(filepath+mtime) so stale cache auto-invalidates
#    when file changes.
#
#  Priority order for images:
#    1. Pillow (fast, low RAM)  — HEIC needs pillow-heif installed
#    2. ffmpeg fallback          — works for HEIC, RAW, any format
#    3. HTTPException(404)      — client shows icon fallback
#
#  Priority order for videos:
#    1. ffmpeg seek 2s → 0.5s → 0s (some clips very short)
#    2. HTTPException(404)      — client shows 🎬 icon fallback
#
#  Browser cache: Cache-Control: public, max-age=86400 (1 day)
#  Disk cache: keyed by hash(path+mtime) → auto-invalidates on change
# ═══════════════════════════════════════════════════════════════════
import subprocess, hashlib, io as _io

THUMB_CACHE = Path(__file__).parent / ".thumb_cache"
THUMB_CACHE.mkdir(exist_ok=True)

HEIC_EXTS = {'.heic', '.heif'}

def _cache_key(fp: Path) -> str:
    """Hash based on path + mtime — cache auto-invalidates if file changes."""
    try: mtime = str(int(fp.stat().st_mtime))
    except: mtime = "0"
    return hashlib.md5(f"{fp}{mtime}".encode()).hexdigest()[:16]

# ── VIDEO THUMBNAIL ────────────────────────────────────────────────
def get_video_thumb(fp: Path) -> Path | None:
    """ffmpeg: extract 1 frame → 320px JPEG, cached to disk.
    Tries 3 seek positions for robustness with short/problematic clips."""
    key = _cache_key(fp)
    cached = THUMB_CACHE / f"v_{key}.jpg"
    if cached.exists() and cached.stat().st_size > 200:
        return cached

    for seek in ["00:00:02", "00:00:00.500", "00:00:00"]:
        try:
            subprocess.run([
                "ffmpeg", "-y", "-ss", seek, "-i", str(fp),
                "-vframes", "1",
                "-vf", "scale=320:-2:flags=lanczos",
                "-q:v", "5", "-update", "1",
                str(cached)
            ], capture_output=True, timeout=20)
            if cached.exists() and cached.stat().st_size > 200:
                return cached
            cached.unlink(missing_ok=True)
        except Exception:
            pass
    return None

# ── IMAGE PREVIEW (resize to 320px JPEG) ──────────────────────────
def _make_img_preview_pillow(fp: Path) -> bytes | None:
    """Pillow: resize any image (incl HEIC with pillow-heif) → 320px JPEG."""
    try:
        from PIL import Image
        with Image.open(fp) as img:
            img = img.convert("RGB")
            img.thumbnail((320, 320), Image.LANCZOS)
            buf = _io.BytesIO()
            img.save(buf, format="JPEG", quality=78, optimize=True)
            return buf.getvalue()
    except Exception:
        return None

def _make_img_preview_ffmpeg(fp: Path) -> bytes | None:
    """ffmpeg fallback for formats Pillow can't open (HEIC without pillow-heif, etc.)"""
    import tempfile
    try:
        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
            tpath = tmp.name
        subprocess.run([
            "ffmpeg", "-y", "-i", str(fp),
            "-vframes", "1", "-vf", "scale=320:-2:flags=lanczos",
            "-q:v", "5", "-update", "1", tpath
        ], capture_output=True, timeout=20)
        tp = Path(tpath)
        if tp.exists() and tp.stat().st_size > 100:
            data = tp.read_bytes(); tp.unlink(missing_ok=True); return data
        tp.unlink(missing_ok=True)
    except Exception:
        pass
    return None

def get_img_preview(fp: Path) -> bytes | None:
    """Get image preview bytes. Tries Pillow first, ffmpeg as fallback.
    Result is NOT cached to disk (browser Cache-Control handles it)."""
    data = _make_img_preview_pillow(fp)
    if not data:
        data = _make_img_preview_ffmpeg(fp)
    return data

def get_img_preview_cached(fp: Path) -> Path | None:
    """Disk-cached version of get_img_preview. Returns Path to cached file."""
    key = _cache_key(fp)
    cached = THUMB_CACHE / f"i_{key}.jpg"
    if cached.exists() and cached.stat().st_size > 100:
        return cached
    data = get_img_preview(fp)
    if data:
        cached.write_bytes(data)
        return cached
    return None

# ── SERVE HELPERS ─────────────────────────────────────────────────
async def serve_img_preview(fp: Path) -> Response:
    """Serve 320px JPEG preview for any image. Uses disk cache."""
    loop = asyncio.get_event_loop()
    cached = await loop.run_in_executor(None, get_img_preview_cached, fp)
    if cached and cached.exists():
        return FileResponse(cached, media_type="image/jpeg",
            headers={"Cache-Control": "public, max-age=86400"})
    raise HTTPException(404)

async def serve_video_thumb(fp: Path) -> Response:
    """Serve 320px JPEG frame for video. Uses disk cache."""
    loop = asyncio.get_event_loop()
    thumb = await loop.run_in_executor(None, get_video_thumb, fp)
    if thumb and thumb.exists():
        return FileResponse(thumb, media_type="image/jpeg",
            headers={"Cache-Control": "public, max-age=86400"})
    raise HTTPException(404)

async def serve_heic_fullres(fp: Path) -> Response:
    """Convert HEIC to JPEG full-res for browser display (browsers can't decode HEIC)."""
    loop = asyncio.get_event_loop()
    def _convert():
        # Try Pillow first (high quality)
        try:
            from PIL import Image
            with Image.open(fp) as img:
                img = img.convert("RGB")
                # Keep full resolution for lightbox
                buf = _io.BytesIO()
                img.save(buf, format="JPEG", quality=90, optimize=True)
                return buf.getvalue()
        except Exception:
            pass
        # Fallback: ffmpeg full-res
        import tempfile
        try:
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                tpath = tmp.name
            subprocess.run([
                "ffmpeg", "-y", "-i", str(fp),
                "-vframes", "1", "-q:v", "2", "-update", "1", tpath
            ], capture_output=True, timeout=30)
            tp = Path(tpath)
            if tp.exists() and tp.stat().st_size > 1000:
                data = tp.read_bytes(); tp.unlink(missing_ok=True); return data
            tp.unlink(missing_ok=True)
        except Exception:
            pass
        return None
    data = await loop.run_in_executor(None, _convert)
    if data:
        return Response(content=data, media_type="image/jpeg",
            headers={"Cache-Control": "public, max-age=3600",
                     "Content-Length": str(len(data))})
    raise HTTPException(404)

# ── API ROUTES ────────────────────────────────────────────────────

@app.get("/api/upload/thumb/{filename}")
async def upload_thumb(filename: str, request: Request):
    fp = (UPLOAD_DIR / filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(UPLOAD_DIR.resolve())):
        raise HTTPException(404)
    ft = file_type(filename)
    if ft == "image":  return await serve_img_preview(fp)
    if ft == "video":  return await serve_video_thumb(fp)
    raise HTTPException(404)

@app.get("/api/download/thumb/{filename}")
async def dl_thumb(filename: str, request: Request):
    fp = (DOWNLOAD_DIR / filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(DOWNLOAD_DIR.resolve())):
        raise HTTPException(404)
    ft = file_type(filename)
    if ft == "image":  return await serve_img_preview(fp)
    if ft == "video":  return await serve_video_thumb(fp)
    raise HTTPException(404)

@app.get("/api/download/preview/{filename}")
async def dl_preview(filename: str, request: Request):
    fp = (DOWNLOAD_DIR / filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(DOWNLOAD_DIR.resolve())):
        raise HTTPException(404)
    return await serve_img_preview(fp)

@app.get("/api/upload/preview/{filename}")
async def upload_preview(filename: str, request: Request):
    fp = (UPLOAD_DIR / filename).resolve()
    if not fp.is_file() or not str(fp).startswith(str(UPLOAD_DIR.resolve())):
        raise HTTPException(404)
    return await serve_img_preview(fp)

# ── STATS SUMMARY ──────────────────────────────────────────────
@app.get("/api/stats")
async def api_stats():
    up = scan_dir(UPLOAD_DIR); dn = scan_dir(DOWNLOAD_DIR)
    def by_type(files):
        r = {"image":0,"video":0,"audio":0,"file":0}
        for f in files: r[f["type"]] = r.get(f["type"],0)+1
        return r
    return {
        "upload": {"count": len(up), "size": sum(f["size"] for f in up), "by_type": by_type(up)},
        "download": {"count": len(dn), "size": sum(f["size"] for f in dn), "by_type": by_type(dn)},
        "logs": len(log_buf),
        "blocked_ips": len(blocked_ips),
    }
