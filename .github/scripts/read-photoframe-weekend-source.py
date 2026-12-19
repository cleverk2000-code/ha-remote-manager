"""Read just the six existing PhotoFrame source files; encrypt before any artifact upload."""
import base64, hashlib, io, json, os, re, sys, tarfile, time, urllib.request, urllib.error, subprocess
from urllib.parse import urlsplit
import websocket
TARGET="0.1.24"
ALLOWED=("0.1.23",)
SLUG="local_photoframe"
FILES=("config.yaml","src/control.py","src/main.py","src/web/app.js","src/web/index.html","src/web/style.css")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def main():
    uri=urlsplit(os.environ["HA_URL"].strip())
    token=os.environ["HA_TOKEN"].strip()
    assert token and uri.scheme=="https" and uri.hostname and not (uri.username or uri.password or uri.query or uri.fragment) and uri.path in ("","/"), "Invalid HA origin"
    origin="https://"+uri.netloc
    wsorigin="wss://"+uri.netloc
    sock=websocket.create_connection(wsorigin+"/api/websocket",timeout=20,redirect_limit=0)
    term=None
    try:
        assert json.loads(sock.recv()).get("type")=="auth_required"
        sock.send(json.dumps({"type":"auth","access_token":token}))
        assert json.loads(sock.recv()).get("type")=="auth_ok","HA authentication denied"
        serial=0
        def call(typ,**params):
            nonlocal serial
            serial+=1
            sock.send(json.dumps({"id":serial,"type":typ,**params}))
            answer=json.loads(sock.recv())
            if answer.get("id")!=serial or not answer.get("success"):
                raise RuntimeError("HA request failed: "+str(answer.get("error",{}).get("code","unexpected_response")))
            return answer["result"]
        def supervisor(endpoint,method="get",timeout=30):
            sock.settimeout(timeout+15)
            result=call("supervisor/api",endpoint=endpoint,method=method,timeout=timeout)
            return result.get("data",result)
        op=urllib.request.build_opener(NoRedirect())
        def connect_ingress(slug,info):
            path=info.get("ingress_entry","").rstrip("/")+"/"
            assert re.fullmatch(r"/api/hassio_ingress/[A-Za-z0-9_-]+/",path),"Unexpected ingress path"
            try: sess=call("hassio/ingress/session",slug=slug)["session"]
            except RuntimeError: sess=supervisor("/ingress/session","post",30)["session"]
            assert re.fullmatch(r"[A-Za-z0-9_.~-]+",sess)
            return path,"ingress_session="+sess
        def admin(path,cookie,suffix,payload=None,csrf=None):
            headers={"Cookie":cookie}
            if payload is not None:
                headers.update({"Content-Type":"application/json","X-PhotoFrame-Request":csrf})
            req=urllib.request.Request(origin+path+suffix,data=payload,headers=headers)
            with op.open(req,timeout=30) as response:
                assert response.status==200
                return response.read(1500000)
        before=supervisor("/addons/"+SLUG+"/info")
        version=before.get("version")
        print("BEFORE_VERSION",version if version in ALLOWED+(TARGET,) else "unexpected","STATE",before.get("state"),flush=True)
        assert version in ALLOWED and before.get("state")=="started","Unexpected production version/state; no changes"
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        def send(line):
            assert len(line)<=900 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("ascii")+b"\r")
        def wait(mark,timeout=35):
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if not raw: break
                if raw[:1]==b"0":
                    buf=(buf+raw[1:])[-8192:]
                    if b"PFERROR_PATCH" in buf: raise RuntimeError("Local source differs from verified baseline; no source update made")
                    if mark.encode() in buf: return
            raise RuntimeError("Terminal did not return expected result")
        send("stty -echo; printf '\\nPF%s\\n' ECHO_OFF")
        wait("PFECHO_OFF")
        send("printf '\\nPF%s\\n' SOURCE_BEGIN; tar -czf - -C /local_apps/photoframe_app "+" ".join(FILES)+" | base64 | tr -d '\\r\\n'; printf '\\nPF%s\\n' SOURCE_END")
        deadline=time.monotonic()+90;buf=b""
        while time.monotonic()<deadline:
            term.settimeout(min(5,max(.2,deadline-time.monotonic())))
            try:raw=term.recv()
            except websocket.WebSocketTimeoutException:
                term.ping();continue
            if isinstance(raw,str):raw=raw.encode()
            if raw[:1]==b"0":buf+=raw[1:]
            assert len(buf)<500000,"Source payload exceeded limit"
            if b"PFSOURCE_END" in buf: break
        assert b"PFSOURCE_BEGIN" in buf and b"PFSOURCE_END" in buf
        data=buf.split(b"PFSOURCE_BEGIN",1)[1].split(b"PFSOURCE_END",1)[0]
        raw=base64.b64decode(re.sub(rb"\s+",b"",data),validate=True)
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tar:
            members=tar.getmembers()
            assert {x.name for x in members}==set(FILES)
            assert all(x.isfile() and 0<x.size<200000 for x in members)
        dest=os.path.join(os.environ["RUNNER_TEMP"],"photoframe-weekend-source.der")
        subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-out",dest,".github/scripts/pf-weekend-source-cert.pem"],input=raw,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        print("SOURCE_FILES_ENCRYPTED",len(FILES),flush=True)
    finally:
        if term: term.close()
        sock.close()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,str(exc) if isinstance(exc,(AssertionError,RuntimeError)) else "",flush=True)
        sys.exit(1)
