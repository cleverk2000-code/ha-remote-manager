"""Install the verified notice layout using the existing PhotoFrame add-on only."""
import base64, hashlib, io, json, os, re, sys, tarfile, time, urllib.request, urllib.error
from urllib.parse import urlsplit
from pathlib import Path
import websocket
from PIL import Image

TARGET = "0.1.26"
ALLOWED = ("0.1.25",)
SLUG = "local_photoframe"
FILES = ("config.yaml", "src/render.py")

def package():
    base = Path("base-photoframe/photoframe_app")
    target = Path("verified-photoframe/photoframe_app")
    old = {name: (base/name).read_bytes() for name in FILES}
    files = {name: (target/name).read_bytes() for name in FILES}
    assert old["config.yaml"].replace(b'version: "0.1.25"', b'version: "0.1.26"', 1) == files["config.yaml"]
    def checksums(mapping):
        return "".join(hashlib.sha256(raw).hexdigest()+"  "+name+"\n" for name, raw in mapping.items()).encode()
    files["base.sha256"] = checksums(old)
    files["target.sha256"] = checksums({name: files[name] for name in FILES})
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as tar:
        for name,raw in files.items():
            entry=tarfile.TarInfo(name)
            entry.size=len(raw)
            entry.mode=0o644
            tar.addfile(entry,io.BytesIO(raw))
    return f.getvalue()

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
        oldpath,oldcookie=connect_ingress(SLUG,before)
        old=json.loads(admin(oldpath,oldcookie,"api/state"))
        oldenabled=old.get("seeed",{}).get("enabled") is True
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        tag="X"+os.environ["GITHUB_RUN_ID"]+"X"
        def send(line):
            line=line.replace(r"\nPF%s\n",r"\nPF"+tag+r"%s\n")
            assert len(line)<=900 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("ascii")+b"\r")
        def wait(mark,timeout=35):
            needle=("PF"+tag+mark[2:]).encode()
            error=("PF"+tag+"ERROR_PATCH").encode()
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(max(.2,deadline-time.monotonic()))
                raw=term.recv()
                if isinstance(raw,str): raw=raw.encode()
                if not raw: break
                if raw[:1]==b"0":
                    buf=(buf+raw[1:])[-8192:]
                    if error in buf:
                        raise RuntimeError("Installed source did not match the tested 0.1.25 baseline; no source update made")
                    if needle in buf: return
            raise RuntimeError("Terminal did not return expected result")
        send("dst=/local_apps/photoframe_app; test -d \"$dst\" && test ! -L \"$dst\" && grep -q '^version: \""+version+"\"$' \"$dst/config.yaml\" && test -z \"$(find \"$dst\" -type l -print -quit)\" && stage=$(mktemp -d /local_apps/.pf-layout26.XXXXXXXX) && printf '\\nPF%s\\n' READY")
        wait("PFREADY")
        pkg=package(); encoded=base64.b64encode(pkg).decode()
        for offset in range(0,len(encoded),640):
            block=encoded[offset:offset+640]
            marker="PFCHUNK"+str(offset)
            send("test -n \"$stage\" && printf '%s' '"+block+"' >> \"$stage/patch.b64\" && printf '\\nPF%s\\n' "+marker[2:])
            wait(marker)
        send("test -n \"$stage\" && base64 -d \"$stage/patch.b64\" > \"$stage/patch.tgz\" && printf '%s  %s\\n' '"+hashlib.sha256(pkg).hexdigest()+"' \"$stage/patch.tgz\" | sha256sum -c >/dev/null && tar -xzf \"$stage/patch.tgz\" -C \"$stage\" && mkdir \"$stage/new\" && cp -a \"$dst/.\" \"$stage/new/\" && printf '\\nPF%s\\n' COPIED")
        wait("PFCOPIED",60)
        send("if test -n \"$stage\" && (cd \"$stage/new\" && sha256sum -c \"$stage/base.sha256\" >/dev/null && cp \"$stage/config.yaml\" config.yaml && cp \"$stage/src/render.py\" src/render.py && sha256sum -c \"$stage/target.sha256\" >/dev/null); then printf '\\nPF%s\\n' PATCHED; else printf '\\nPF%s\\n' ERROR_PATCH; fi")
        wait("PFPATCHED")
        backup="/config/.photoframe-layout-before-0126-"+os.environ["GITHUB_RUN_ID"]+".tgz"
        send("test -n \"$stage\" && (cd \"$dst\" && sha256sum -c \"$stage/base.sha256\" >/dev/null) && test ! -e '"+backup+"' && (umask 077; set -C; tar -czf - -C \"$dst\" config.yaml src/render.py > '"+backup+"') && chmod 755 \"$stage/new\" && mv \"$dst\" \"$stage/old\" && (mv \"$stage/new\" \"$dst\" || { mv \"$stage/old\" \"$dst\"; false; }) && printf '\\nPF%s\\n' STAGED")
        wait("PFSTAGED",120)
        print("TWO_CHANGED_FILES_BACKED_UP_AND_HASH_VERIFIED",flush=True)
        send("test -n \"$stage\" && case \"$stage\" in /local_apps/.pf-layout26.*) rm -rf -- \"$stage\" && printf '\\nPF%s\\n' CLEAN;; esac")
        wait("PFCLEAN",90)
        term.close(); term=None
        supervisor("/store/reload","post",100)
        store=supervisor("/store/addons/"+SLUG)
        assert store.get("version_latest")==TARGET or store.get("version")==TARGET,"New version not detected"
        supervisor("/store/addons/"+SLUG+"/update","post",600)
        after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("version")==TARGET,"Update not installed"
        assert after.get("network")==before.get("network") and after.get("boot")==before.get("boot"),"Unexpected app settings change"
        if after.get("state")!="started":
            supervisor("/addons/"+SLUG+"/start","post",90)
            after=supervisor("/addons/"+SLUG+"/info")
        assert after.get("state")=="started"
        print("HA_APP_VERSION",TARGET,"RUNNING",flush=True)
        apppath,appcookie=connect_ingress(SLUG,after)
        state=None
        for _ in range(50):
            try:
                state=json.loads(admin(apppath,appcookie,"api/state"))
                if state.get("session"): break
            except (OSError,ValueError): pass
            time.sleep(3)
        assert state and state.get("session"),"Updated admin endpoint unavailable"
        assert (state.get("seeed",{}).get("enabled") is True)==oldenabled,"Existing delivery setting changed"
        assert state["settings"]["schedule"]==old["settings"]["schedule"],"Saved schedule unexpectedly changed"
        for key in ("child_map","archive","sync_enabled","sync_time","sync_button","sync_sensor","words_provider","art_provider","kids_summary_provider"):
            assert state["settings"].get(key)==old["settings"].get(key), "Existing application setting changed"
        assert state["seeed"].get("device_id")==old["seeed"].get("device_id"), "Existing display assignment changed"
        print("SCHEDULE_AND_DISPLAY_SETTINGS_UNCHANGED",flush=True)
        for _ in range(45):
            state=json.loads(admin(apppath,appcookie,"api/state"))
            mode=state.get("published_mode")
            if mode in ("info","art") and mode==state.get("mode"):
                try:
                    png=admin(apppath,appcookie,"api/preview.png")
                    with Image.open(io.BytesIO(png)) as im:
                        assert im.format=="PNG" and im.size==(800,480)
                        if mode == "info":
                            assert im.convert("RGB").getpixel((499,44)) == (255,0,0), "Expected calendar header above"
                            assert im.convert("RGB").getpixel((499,219)) == (255,255,0), "Expected weather header below"
                    break
                except (OSError,ValueError): pass
            time.sleep(3)
        else: raise RuntimeError("Scheduled image not verified")
        print("CURRENT_PNG_VERIFIED",mode,"800x480","SLOTS",len(state.get("slot_times",[])),"ARTWORKS",len(state.get("artwork",[])),flush=True)
        print("SENSECRAFT_ENABLED_UNCHANGED",oldenabled,flush=True)
        print("UPDATE_COMPLETE_NO_MANUAL_PUBLISH",flush=True)
    finally:
        if term: term.close()
        sock.close()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,str(exc) if isinstance(exc,(AssertionError,RuntimeError)) else "",flush=True)
        sys.exit(1)
