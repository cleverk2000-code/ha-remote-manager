import base64, json, os, re, sys, time, uuid, shlex, urllib.request, urllib.error, xml.etree.ElementTree as ET
from urllib.parse import urlsplit
import websocket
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
        req=urllib.request.Request(origin+"/api/services/y700adb/status?return_response", data=b"{}", headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
        with op.open(req,timeout=35) as response: status=json.load(response)["service_response"]
        transport=status["serial"]; hardware=status["hardware_serial"]; model=status["model"]
        assert re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,200}",transport) and re.fullmatch(r"[A-Za-z0-9_.-]{1,200}",hardware),"Unexpected tablet identity"
        print("HA_TABLET_STATUS_OK",flush=True)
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
        info=supervisor("/addons/core_ssh/info")
        assert info.get("state")=="started" and info.get("ingress"),"Existing Terminal ingress unavailable"
        path,cookie=connect_ingress("core_ssh",info)
        assert b"ttyd" in admin(path,cookie,"").lower(),"Unknown terminal client"
        auth=json.loads(admin(path,cookie,"token")).get("token","")
        assert isinstance(auth,str) and len(auth)<1024
        term=websocket.create_connection(wsorigin+path+"ws",timeout=20,redirect_limit=0,cookie=cookie,origin=origin,subprotocols=["tty"])
        term.send_binary(json.dumps({"AuthToken":auth,"columns":180,"rows":24}).encode())
        def send(line):
            assert len(line)<=2500 and "\r" not in line and "\n" not in line
            term.send_binary(b"0"+line.encode("utf-8")+b"\r")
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

        def capture(cmd,timeout=40):
            marker=uuid.uuid4().hex[:12]
            start="Y7BEGIN"+marker; end="Y7END"+marker
            line="printf '\\nY7BEGIN%s\\n' "+marker+"; { "+cmd+"; } 2>&1; printf '\\nY7END%s\\n' "+marker
            send(line)
            deadline=time.monotonic()+timeout; buf=b""
            while time.monotonic()<deadline:
                term.settimeout(min(4,max(.2,deadline-time.monotonic())))
                try:raw=term.recv()
                except websocket.WebSocketTimeoutException:
                    term.ping();continue
                if isinstance(raw,str): raw=raw.encode()
                if raw[:1]==b"0": buf+=raw[1:]
                if len(buf)>1500000: raise RuntimeError("Terminal response exceeded limit")
                if end.encode() in buf:
                    data=buf.split(start.encode(),1)[1].split(end.encode(),1)[0]
                    data=re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]",b"",data)
                    return data.decode(errors="replace").replace("\r","").strip()
            raise RuntimeError("Terminal capture timed out")
        send("stty -echo; printf '\\nY7%s\\n' ECHO_OFF")
        wait("Y7ECHO_OFF")
        print("TERMINAL_READY",flush=True)
        view=capture("awk '/^y700adb:/{f=1;print;next} f&&/^[^[:space:]#]/{exit} f&&/^[[:space:]]+(adb_host|adb_port):/{print}' /config/configuration.yaml")
        m=re.search(r"^y700adb:\s*!include\s+([A-Za-z0-9_./-]+)",view,re.M)
        if m:
            inc=m.group(1)
            assert not inc.startswith("/") and ".." not in inc.split("/"),"Unsafe configuration include"
            view=capture("awk '/^[[:space:]]*(adb_host|adb_port):/{print}' /config/"+shlex.quote(inc))
        elif not re.search(r"^y700adb:",view,re.M):
            raise RuntimeError("ADB integration YAML location not found")
        def val(key,default):
            m=re.search(r"^\s*"+key+r":\s*(.+?)\s*$",view,re.M)
            if not m:return default
            v=m.group(1).strip().split(" #",1)[0].strip("'\"")
            if v.startswith("!secret "):
                sk=v.split(None,1)[1]
                assert re.fullmatch(r"[A-Za-z0-9_]+",sk)
                x=capture("awk '$1==\""+sk+":\" {sub(/^[^:]+:[[:space:]]*/,\"\"); print; exit}' /config/secrets.yaml")
                v=x.strip().strip("'\"")
            return v
        host=val("adb_host","127.0.0.1"); port=val("adb_port","5037")
        assert re.fullmatch(r"[A-Za-z0-9_.-]+",host) and port.isdigit() and 1<=int(port)<=65535,"Unexpected ADB server configuration"
        print("ADB_CONFIG_PARSED","custom_host",host!="127.0.0.1","custom_port",port!="5037",flush=True)
        atlas=supervisor("/addons/e22a62a5_adb_server/info")
        assert atlas.get("state")=="started","Atlas ADB addon not running"
        atlas_ip=atlas.get("ip_address") or atlas.get("hostname")
        gateway=capture("ip route | awk '/^default via / {print $3;exit}'").strip()
        candidates=[host] if host!="127.0.0.1" else []
        candidates += [atlas_ip,gateway]
        candidates=list(dict.fromkeys(x for x in candidates if isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_.-]+",x)))
        helper='exec 8<>/dev/tcp/"$1"/"$2" || exit 12; req(){ printf "%04x%s" "${#1}" "$1" >&8; IFS= read -r -N 4 ack <&8; [[ "$ack" = OKAY ]] || { echo "ADB_HANDSHAKE_FAILED"; exit 13; }; }; req "host:transport:$3"; req "shell:$4"; cat <&8'
        def adb(cmd,timeout=45):
            return capture("adbshell "+shlex.quote(cmd),timeout)
        found=False
        for index,server in enumerate(candidates):
            shellfn="adbshell(){ LC_ALL=C timeout 35 bash -c "+shlex.quote(helper)+" _ "+shlex.quote(server)+" "+shlex.quote(port)+" "+shlex.quote(transport)+' "$1"; }'
            send(shellfn+"; printf '\\nY7%s\\n' ADB_READY");wait("Y7ADB_READY")
            ident=adb("getprop ro.serialno; getprop ro.boot.serialno; getprop ro.product.model")
            identities=[v.strip().casefold() for v in ident.splitlines()]
            serial_match=hardware.casefold() in identities
            model_match=model.casefold() in identities
            print("ADB_CANDIDATE",index+1,"serial_match",serial_match,"model_match",model_match,"error",next((k for k in ("Connection refused","No route to host","not found","No such file","Permission denied","timed out","Name or service not known","syntax error","ADB_HANDSHAKE_FAILED") if k.lower() in ident.lower()),"none"),flush=True)
            if serial_match and model_match:
                found=True;break
        assert found,"No verified tablet ADB server from HA terminal"
        print("ADB_TARGET_VERIFIED",flush=True)





        root=adb("monkey -p local.y700.googlevoice -c android.intent.category.LAUNCHER 1 2>&1; sleep 2; echo Y7DONE")
        print("SLIDESHOW_APP_LAUNCH","Events injected: 1" in root,flush=True)
        def read_ui():
            return adb("uiautomator dump --compressed /sdcard/y700_frame_test.xml 2>&1 && cat /sdcard/y700_frame_test.xml; rm -f /sdcard/y700_frame_test.xml; echo Y7DONE",45)
        def attr(node,k):
            m=re.search(r'\b'+re.escape(k)+r'="([^"]*)"',node)
            return m.group(1) if m else ""
        clicked=False
        for attempt in range(5):
            raw=read_ui();nodes=re.findall(r"<node\b[^>]*>",raw)
            frame_nodes=[n for n in nodes if attr(n,"package")=="local.y700.googlevoice"]
            print("SLIDESHOW_UI",attempt+1,"node_count",len(frame_nodes),flush=True)
            button=next((n for n in frame_nodes if attr(n,"text")=="Fotoo 바로 실행" or attr(n,"content-desc")=="Fotoo 바로 실행"),None)
            if button:
                coords=[int(v) for v in re.findall(r"\d+",attr(button,"bounds"))]
                if len(coords)==4:
                    adb("input tap "+str((coords[0]+coords[2])//2)+" "+str((coords[1]+coords[3])//2)+"; sleep 3; echo Y7DONE")
                    clicked=True;break
            if not frame_nodes:break
            # Only scroll the verified Slideshow settings app, not Melon or other apps.
            dims=adb("wm size; echo Y7DONE");m=re.findall(r"(\d+)x(\d+)",dims)
            if not m:break
            width,height=map(int,m[-1])
            # Physical pixel dimensions are portrait; current Y700 use is landscape, determine from UI bounds.
            coords=[tuple(map(int,re.findall(r"\d+",attr(n,"bounds")))) for n in frame_nodes if len(re.findall(r"\d+",attr(n,"bounds")))==4]
            if coords:width=max(v[2] for v in coords);height=max(v[3] for v in coords)
            adb("input swipe %d %d %d %d 400; echo Y7DONE"%(width//2,height*4//5,width//2,height//4))
        print("SLIDESHOW_FOTOO_BUTTON_CLICKED",clicked,flush=True)
        focus=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='; echo Y7DONE")
        print("FOTOO_FOREGROUND","com.bo.fotoo" in focus,"FOTOO_SLIDESHOW_ACTIVITY",bool(re.search(r"slideshow|slide.?show|playback|viewer|photo.?view",focus,re.I)),flush=True)
        service=adb("dumpsys activity services local.y700.googlevoice | grep 'FrameService' | head -8; echo Y7DONE")
        print("FRAME_SERVICE_PRESENT","FrameService" in service,flush=True)
        logs=adb("logcat -d -t 1800 | grep -E 'Y700Lyrics|TRACK_VERIFIED' | tail -70; echo Y7DONE")
        for pattern,label in [(r"TRACK_VERIFIED","TRACK_VERIFIED"),(r"lookup matched lines=\d+","LRC_MATCHED"),(r"overlay visible: lyric slots=\d+ populated=\d+","LRC_VISIBLE"),(r"enabled=true show=true mode=external","EXTERNAL_ENABLED")]:
            print(label,bool(re.search(pattern,logs)),flush=True)
        win=adb("dumpsys window | grep -E 'Window #|Window\\{|mAttrs=|mOwnerUid=|mHasSurface=|mAppOpVisibility=|mViewVisibility=|isVisible=|isOnScreen=|mWindowFrames|mFrame=|Frames:|mLayer=|mBaseLayer=|mSurfaceLayer=|ty=|type=|package=|frame=' | head -1600; echo Y7DONE",45)
        print("WINDOW_DATA_LENGTH",len(win),"WINDOW_OBJECTS",len(re.findall(r"Window\{",win)),"NUMBERED_HEADERS",len(re.findall(r"Window #\d+",win)),"MELON_PRESENT","com.iloen.melon" in win,"LRC_PRESENT","Slideshow Lyrics" in win,"OVERLAY_TYPES",len(re.findall(r"APPLICATION_OVERLAY",win)),flush=True)
        # WMS versions can print "Window #N Window{...}" or "Window{...}:".
        blocks=re.split(r"(?=^\s*(?:Window #\d+ )?Window\{)",win,flags=re.M)
        for order,block in enumerate(blocks[1:],1):
            if "com.iloen.melon" not in block and "Slideshow Lyrics" not in block:continue
            typ=re.search(r"ty=([A-Z_0-9]+)",block)
            visible=not re.search(r"mAppOpVisibility=false|mHasSurface=false|isVisible=false|isOnScreen=false|mViewVisibility=0x[48]",block) and bool(re.search(r"isVisible=true|isOnScreen=true|mHasSurface=true|mViewVisibility=0x0",block))
            frames=re.findall(r"(?:mFrame=|frame=|Frame:)\s*(\[-?\d+,-?\d+\]\[-?\d+,-?\d+\]|Rect\(-?\d+, ?-?\d+ - -?\d+, ?-?\d+\))",block)
            print("WINDOW","LRC" if "Slideshow Lyrics" in block else "MELON",order,"type",typ.group(1) if typ else "unknown","visible",visible,"frame",frames[:2],flush=True)
        sf=adb("dumpsys SurfaceFlinger --list | grep -E 'com.iloen.melon|Slideshow Lyrics|FloatingLyrics|FloatLyric' | head -40; echo Y7DONE")
        print("SURFACE_NATIVE_CANDIDATES",sum("com.iloen.melon" in l or "FloatingLyrics" in l or "FloatLyric" in l for l in sf.splitlines()),"SURFACE_EXPLICIT_FLOAT",sum(bool(re.search(r"float|lyric",l,re.I)) and "Slideshow Lyrics" not in l for l in sf.splitlines()),"SURFACE_LRC_CANDIDATES",sum("Slideshow Lyrics" in l for l in sf.splitlines()),flush=True)
        perm=adb("cmd appops get --user current com.iloen.melon SYSTEM_ALERT_WINDOW; echo Y7DONE")
        m=re.search(r"SYSTEM_ALERT_WINDOW:\s*(allow|ignore|deny|default|foreground)",perm)
        print("MELON_PERMISSION",m.group(1) if m else "unknown","PERMISSION_UNCHANGED",True,flush=True)
    finally:
        if term: term.close()
        sock.close()
if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__, "line", __import__("traceback").extract_tb(exc.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
