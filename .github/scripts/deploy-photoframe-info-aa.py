"""One-time in-place information-only rasterizer update. No private data leaves HA."""
import base64, hashlib, io, json, os, re, sys, tarfile, time, urllib.request, urllib.error
from urllib.parse import urlsplit
import websocket
from PIL import Image

GLYPH = "def _info_glyph_mask(text, size, bold, anchor):\n    \"\"\"Rasterize information glyphs at 4x and return a binary coverage mask.\n    \n    A quarter-pixel outline reinforces small regular strokes; bold glyphs\n    need only the tuned coverage threshold. No dithering or grey is emitted.\n    The mask is aligned to the native pixel grid and retains the original\n    anchor and nominal text size.\n    \"\"\"\n    scale = 4\n    font = _font(size * scale, bold)\n    stroke = 1 if not bold and size <= 18 else 0\n    left, top, right, bottom = font.getbbox(text, anchor=anchor, stroke_width=stroke)\n    l, t = left // scale - 2, top // scale - 2\n    r, b = (right + scale - 1) // scale + 2, (bottom + scale - 1) // scale + 2\n    mask = Image.new(\"L\", ((r-l)*scale, (b-t)*scale))\n    ImageDraw.Draw(mask).text((-l*scale, -t*scale), text, font=font, fill=255,\n                              anchor=anchor, stroke_width=stroke, stroke_fill=255)\n    mask = mask.resize((r-l, b-t), Image.Resampling.BOX)\n    threshold = 112 if bold else 118\n    return mask.point(lambda v: 255 if v >= threshold else 0), l, t\n\n\n"
AWK = "$0 == \"def _label(draw, x, y, text, size, *, bold=False, color=BLACK, anchor=\\\"lt\\\", maxw=None):\" {\n  while ((getline line < helper) > 0) print line\n  close(helper)\n  print \"def _label(draw, x, y, text, size, *, bold=False, color=BLACK, anchor=\\\"lt\\\", maxw=None, native_info=False):\"\n  labels++; inlabel=1; next\n}\ninlabel && $0 == \"        draw.text((x, y), text, font=font, fill=color, anchor=anchor)\" {\n  print \"        if native_info:\"\n  print \"            mask, left, top = _info_glyph_mask(text, size, bold, anchor)\"\n  print \"            draw.bitmap((round(x)+left, round(y)+top), mask, fill=color)\"\n  print \"        else:\"\n  print \"            draw.text((x, y), text, font=font, fill=color, anchor=anchor)\"\n  bodies++; inlabel=0; next\n}\n$0 == \"        _label(d, x, y, value, size, color=color, **kw)\" { print \"        _label(d, x, y, value, size, color=color, native_info=True, **kw)\"; calls++; next }\n{ print }\nEND {if (labels!=1 || bodies!=1 || calls!=1) exit 42}\n"
TARGET = "0.1.22"
ALLOWED = ("0.1.20", "0.1.21")
SLUG = "local_photoframe"

def package():
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:gz") as tar:
        for name, content in (("glyph.txt",GLYPH),("patch.awk",AWK)):
            raw=content.encode()
            entry=tarfile.TarInfo(name); entry.size=len(raw); entry.mode=0o600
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
        oldpng=admin(oldpath,oldcookie,"api/preview.png")
        oldsent=old.get("seeed",{}).get("last_sent")
        oldenabled=old.get("seeed",{}).get("enabled") is True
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
                    if mark.encode() in buf: return
            raise RuntimeError("Terminal did not return expected result")
        send("dst=/local_apps/photoframe_app; test -d \"$dst\" && test ! -L \"$dst\" && grep -q '^version: \""+version+"\"$' \"$dst/config.yaml\" && test -z \"$(find \"$dst\" -type l -print -quit)\" && stage=$(mktemp -d /local_apps/.pf-info-aa.XXXXXXXX) && printf '\\nPF%s\\n' READY")
        wait("PFREADY")
        pkg=package(); encoded=base64.b64encode(pkg).decode()
        for offset in range(0,len(encoded),640):
            block=encoded[offset:offset+640]
            marker="PFCHUNK"+str(offset)
            send("test -n \"$stage\" && printf '%s' '"+block+"' >> \"$stage/patch.b64\" && printf '\\nPF%s\\n' "+marker[2:])
            wait(marker)
        send("test -n \"$stage\" && base64 -d \"$stage/patch.b64\" > \"$stage/patch.tgz\" && printf '%s  %s\\n' '"+hashlib.sha256(pkg).hexdigest()+"' \"$stage/patch.tgz\" | sha256sum -c >/dev/null && tar -xzf \"$stage/patch.tgz\" -C \"$stage\" && mkdir \"$stage/new\" && cp -a \"$dst/.\" \"$stage/new/\" && printf '\\nPF%s\\n' COPIED")
        wait("PFCOPIED",60)
        send("test -n \"$stage\" && awk -v helper=\"$stage/glyph.txt\" -f \"$stage/patch.awk\" \"$dst/src/render.py\" > \"$stage/new/src/render.py\" && test -s \"$stage/new/src/render.py\" && grep -q 'def _info_glyph_mask' \"$stage/new/src/render.py\" && grep -q 'native_info=True' \"$stage/new/src/render.py\" && sed 's/^version: \""+version+"\"$/version: \""+TARGET+"\"/' \"$dst/config.yaml\" > \"$stage/new/config.yaml\" && grep -q '^version: \""+TARGET+"\"$' \"$stage/new/config.yaml\" && printf '\\nPF%s\\n' PATCHED")
        wait("PFPATCHED")
        backup="/config/.photoframe-source-before-info-aa-"+os.environ["GITHUB_RUN_ID"]+".tgz"
        send("test -n \"$stage\" && test ! -e '"+backup+"' && (umask 077; set -C; tar -czf - -C /local_apps photoframe_app > '"+backup+"') && chmod 755 \"$stage/new\" && mv \"$dst\" \"$stage/old\" && (mv \"$stage/new\" \"$dst\" || { mv \"$stage/old\" \"$dst\"; false; }) && printf '\\nPF%s\\n' STAGED")
        wait("PFSTAGED",120)
        print("SOURCE_BACKED_UP_AND_PATCHED",flush=True)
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
        if state.get("mode")!="info":
            admin(apppath,appcookie,"api/mode",b'{"mode":"info"}',state["session"])
        for _ in range(45):
            state=json.loads(admin(apppath,appcookie,"api/state"))
            png=admin(apppath,appcookie,"api/preview.png")
            if state.get("published_mode")=="info" and png!=oldpng:
                with Image.open(io.BytesIO(png)) as im:
                    assert im.format=="PNG" and im.size==(800,480)
                    colors=im.convert("RGB").getcolors(8)
                    assert colors and {c for _,c in colors} <= {(0,0,0),(255,255,255),(255,0,0),(255,255,0),(0,0,255),(0,255,0)}
                break
            time.sleep(3)
        else: raise RuntimeError("New information image not verified")
        print("NEW_INFO_PNG_VERIFIED", "800x480", "native_six_colors",flush=True)
        # Do not alter the existing Seeed device, key, playlist, schedule or enrollment.
        if oldenabled:
            for _ in range(54):
                state=json.loads(admin(apppath,appcookie,"api/state"))
                seeed=state.get("seeed",{})
                if seeed.get("mode")=="info" and seeed.get("last_sent") and seeed["last_sent"]!=oldsent:
                    print("SENSECRAFT_SEND_ACCEPTED",flush=True)
                    break
                time.sleep(10)
            else: raise RuntimeError("SenseCraft new image acceptance not verified")
            try:
                check=json.loads(admin(apppath,appcookie,"api/seeed-playlist-check",b"{}",state["session"]))
                print("SENSECRAFT_ACTIVE_LATEST",check.get("active_latest") is True,flush=True)
            except (OSError,ValueError): print("SENSECRAFT_PLAYLIST_READBACK_UNAVAILABLE",flush=True)
        else: print("SENSECRAFT_DELIVERY_WAS_DISABLED",flush=True)
        # Source backup remains available. Remove transient copied old source.
        send("test -n \"$stage\" && case \"$stage\" in /local_apps/.pf-info-aa.*) rm -rf -- \"$stage\" && printf '\\nPF%s\\n' CLEAN;; esac")
        wait("PFCLEAN",90)
        print("UPDATE_COMPLETE",flush=True)
    finally:
        if term: term.close()
        sock.close()

if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,str(exc) if isinstance(exc,(AssertionError,RuntimeError)) else "",flush=True)
        sys.exit(1)
