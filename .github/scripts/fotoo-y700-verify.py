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
        host="127.0.0.1"; port="5037"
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
            if serial_match and not model_match:
                more=adb("getprop ro.product.model; getprop ro.product.vendor.model; getprop ro.product.device; getprop ro.product.name; getprop ro.product.brand; pm path local.y700.googlevoice; getprop ro.serialno")
                rows=[x.strip().casefold() for x in more.splitlines()]
                family=any(re.fullmatch(r"(?:tb-?)?320f[cx].*|.*y700.*|.*legion.*",x) for x in rows)
                same=hardware.casefold() in rows
                slideshow=any(x.startswith("package:") and ("local.y700.googlevoice" in x) for x in rows)
                print("ADB_RECHECK","same_serial",same,"y700_family",family,"slideshow",slideshow,flush=True)
                model_match=same and family and slideshow
            if serial_match and model_match:
                found=True;break
        assert found,"No verified tablet ADB server from HA terminal"
        print("ADB_TARGET_VERIFIED",flush=True)







        p="local.y700.googlevoice"; mel="com.iloen.melon"
        probe="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method frame_status"
        ctx=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
        print("FOCUS","FOTOO" if "com.bo.fotoo" in ctx else "MELON" if mel in ctx else "OTHER",flush=True)

        if "com.bo.fotoo" not in ctx:
            r=adb("am start -W -n "+p+"/local.y700.sensevoice.DirectVoiceActivity; sleep 2")
            now=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
            assert p in now,"Slideshow activity is not in foreground; no taps sent"
            import xml.etree.ElementTree as ET
            done=False
            for n in range(3):
                q=adb("uiautomator dump --compressed /dev/tty 2>&1",35)
                a=q.find("<hierarchy");b=q.rfind("</hierarchy>")
                items=[]
                if a>=0 and b>=a:
                    d=ET.fromstring(q[a:b+len("</hierarchy>")])
                    for e in d.iter("node"):
                        if e.get("package")!=p or e.get("clickable")!="true" or e.get("enabled")!="true":continue
                        if (e.get("text") or e.get("content-desc") or "").strip()!="Fotoo 바로 실행":continue
                        z=re.findall(r"\d+",e.get("bounds",""))
                        if len(z)==4:
                            v,w,x,y=map(int,z);items.append(((v+x)//2,(w+y)//2))
                print("SLIDESHOW_UI","button_count",len(items),"parse_ok",a>=0 and b>=a,flush=True)
                if len(items)==1:
                    x,y=items[0];adb(f"input tap {x} {y}; sleep 5")
                    done=True
                    break
                if n<2:
                    # Scroll only after confirming the correct foreground package each time.
                    assert p in adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
                    z=adb("wm size")
                    xy=re.findall(r"(\d+)x(\d+)",z)
                    if not xy:break
                    w,h=map(int,xy[-1]);adb(f"input swipe {w//2} {h*3//4} {w//2} {h//3} 400; sleep 1")
            print("SLIDESHOW_UI_BUTTON_USED",done,flush=True)
        ctx=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
        print("VERIFIED_FOTOO","com.bo.fotoo" in ctx,flush=True)
        adb("sleep 8")
        adb(probe+"; sleep 1")
        l=adb("logcat -d -t 4500 | grep -E 'Y700LyricProbe|Y700LyricHybrid|Y700Lyrics' | tail -65")
        probes=re.findall(r"frame_running=(?:true|false) frame_enabled=(?:true|false) voice_active=(?:true|false) mode=\w+ show=(?:true|false) accessibility=(?:true|false) session=(?:true|false) playback=-?\d+",l)
        print("FRAME_STATUS",probes[-1] if probes else "unavailable",flush=True)
        states=re.findall(r"lookup started|lookup matched lines=\d+|lookup no matching synced lyrics|lookup error=\w+|LRC priority trusted=\w+ native_window=\w+ covers=\w+|native fallback active|overlay visible: lyric slots=\d+ populated=\d+",l)
        print("LYRIC_EVENTS",states[-12:],flush=True)
        w=adb("dumpsys window windows")
        blocks=re.split(r"(?=^\s*Window #\d+ Window\{)",w,flags=re.M)[1:]
        for x in blocks:
            kind="NATIVE" if mel in x else "LRC" if "Slideshow Lyrics" in x else None
            if not kind:continue
            ty=re.search(r"\bty=([A-Z0-9_]+)",x)
            active="mHasSurface=true" in x and not re.search(r"isVisible=false|mAppOpVisibility=false|mViewVisibility=0x(?:4|8)\b",x)
            box=re.findall(r"(?:mFrame=|frame=|Frame:)\s*(\[-?\d+,-?\d+\]\[-?\d+,-?\d+\]|Rect\(-?\d+, ?-?\d+ - -?\d+, ?-?\d+\))",x)
            print("WINDOW",kind,"type",ty[1] if ty else "unknown","visible",active,"size",box[:1],flush=True)
        sf=adb("dumpsys SurfaceFlinger --list | grep -Ei 'Slideshow Lyrics|FloatingLyric|FloatLyric'")
        services=adb("dumpsys activity services com.iloen.melon | grep -i lyric | head -20")
        print("SURFACES","OURS","Slideshow Lyrics" in sf,"NATIVE",bool(re.search(r"FloatingLyric|FloatLyric",sf,re.I)),"NATIVE_SERVICE",bool(re.search(r"FloatingLyric|FloatLyric",services,re.I)),flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
