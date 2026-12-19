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
        base="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method "
        assert "versionName=2.7.16" in adb("dumpsys package "+p+" | grep -m1 versionName="),"No verified 2.7.16; no playback sent"
        print("DEVICE_2_7_16",True,flush=True)
        def focus():
            return adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
        def return_frame():
            if "com.bo.fotoo" in focus():return True
            adb(base+"frame_open; sleep 3")
            if "com.bo.fotoo" in focus():return True
            adb("am start -W -n "+p+"/local.y700.sensevoice.DirectVoiceActivity; sleep 2")
            if p not in focus():return False
            import xml.etree.ElementTree as ET
            for i in range(3):
                q=adb("uiautomator dump --compressed /dev/tty 2>&1")
                a=q.find("<hierarchy");b=q.rfind("</hierarchy>")
                points=set()
                if a>=0 and b>=a:
                    t=ET.fromstring(q[a:b+len("</hierarchy>")])
                    for n in t.iter("node"):
                        if n.get("package")!=p or n.get("enabled")!="true" or n.get("clickable")!="true":continue
                        if (n.get("text") or n.get("content-desc") or "").strip()!="Fotoo 바로 실행":continue
                        box=re.findall(r"\d+",n.get("bounds",""))
                        if len(box)==4:
                            l,t,r,b=map(int,box);points.add(((l+r)//2,(t+b)//2))
                if len(points)==1:
                    x,y=points.pop();adb(f"input tap {x} {y}; sleep 4")
                    return "com.bo.fotoo" in focus()
                if i<2 and p in focus():
                    xy=re.findall(r"(\d+)x(\d+)",adb("wm size"))
                    if xy:
                        w,h=map(int,xy[-1]);adb(f"input swipe {w//2} {h*3//4} {w//2} {h//3} 400; sleep 1")
            return False
        def stamp():
            a=adb("date '+%m-%d %H:%M:%S.000'").strip()
            assert re.fullmatch(r"\d\d-\d\d \d\d:\d\d:\d\d\.000",a)
            return a
        def read_logs(start):
            return adb("logcat -d -T "+shlex.quote(start)+" -s Y700LyricProbe:I Y700LyricsGate:I Y700LyricHybrid:I Y700Lyrics:I Y700Melon:I '*:S' | tail -160")
        def status(start):
            adb(base+"frame_status; sleep 1")
            q=read_logs(start)
            lines=re.findall(r"frame_running=(?:true|false) frame_enabled=(?:true|false) voice_active=(?:true|false) mode=\w+ show=(?:true|false) accessibility=(?:true|false) session=(?:true|false) playback=-?\d+",q)
            return lines[-1] if lines else ""
        def inspect(tag, expected, start):
            state=status(start)
            media=adb("dumpsys media_session | grep -E 'state=PlaybackState|description=' | head -80")
            q=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mOwnerUid=|mAttrs=|mHasSurface=|isVisible=|mAppOpVisibility=|mViewVisibility=|ForceHideNonSystemOverlay|mCurrentFocus='")
            blocks=re.split(r"(?=^\s*Window #\d+ Window\{)",q,flags=re.M)[1:]
            package_info=adb("dumpsys package com.iloen.melon | grep -m1 -E 'userId=|appId='")
            uid=re.search(r"\b(?:userId|appId)=(\d+)\b",package_info)
            def melon(x):
                return mel in x or (uid and re.search(r"\bmOwnerUid="+uid[1]+r"\b",x))
            def overlay(x):
                return bool(re.search(r"\b(?:ty|type)=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY|2038|2003|2002|2006)\b",x))
            overlays=[x for x in blocks if melon(x) and overlay(x)]
            sf=adb("dumpsys SurfaceFlinger --list | grep -E 'com\.iloen\.melon|Slideshow Lyrics|FloatingLyrics|FloatingLyric|MelonLyrics' | head -60")
            active_focus=focus()
            logs=read_logs(start)
            print(tag,"expected",expected in media,
                "playing","session=true playback=3" in state,
                "fotoo","com.bo.fotoo" in active_focus,
                "launcher",bool(re.search(r"launcher|quickstep|legionhome",active_focus,re.I)),
                "mel_main",mel in active_focus,
                "window_records",len(blocks),
                "melon_owned",sum(bool(melon(x)) for x in blocks),
                "melon_overlay",len(overlays),
                "melon_surface",sum("mHasSurface=true" in x for x in overlays),
                "melon_appop_hidden",sum("mAppOpVisibility=false" in x for x in overlays),
                "melon_sf_named",len(re.findall(r"(?im)^.*(?:FloatingLyric|MelonLyrics).*$",sf)),
                "lrc_sf_named","Slideshow Lyrics" in sf,
                "lrc_log","lookup matched lines=" in logs,
                "no_lrc","lookup no matching synced lyrics" in logs,
                "native_log","native visible=true" in logs,
                "hide_system_overlay_true",bool(re.search(r"ForceHideNonSystemOverlay\w*=true",q)),
                flush=True)
            return expected in media and "session=true playback=3" in state
        def launch_home():
            adb("input keyevent KEYCODE_HOME; sleep 3")
        def play_case(label,phrase,expected,full):
            if not return_frame():
                print(label,"FOTOO_COULD_NOT_OPEN",flush=True)
            start=stamp()
            adb(base+"command --es phrase "+shlex.quote(phrase)+"; sleep 11")
            if not return_frame():
                print(label,"FOTOO_COULD_NOT_RETURN",flush=True)
            adb("sleep 8")
            ok=inspect(label+"_FOTOO",expected,start)
            if full and ok:
                launch_home()
                inspect(label+"_HOME",expected,start)
                back=return_frame()
                print(label,"FOTOO_RESTORED",back,flush=True)
                if back:inspect(label+"_FOTOO_RETURN",expected,start)
        start=stamp()
        expected="밤편지"
        state=inspect("BEFORE",expected,start)
        if not state:
            play_case("CONTROL","아이유 밤편지 틀어 줘",expected,False)
            state=inspect("AFTER_REQUEST",expected,start)
        assert state,"No confirmed Melon track playing; no media keys sent"
        q=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
        main_activity=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",q)
        assert main_activity,"Cannot identify normal Melon launcher"
        adb("am start -W -n "+shlex.quote(main_activity[0])+"; sleep 4")
        def current_melon():
            q=adb("dumpsys window | grep 'mCurrentFocus='; dumpsys activity activities | grep -m2 -E 'topResumedActivity|mResumedActivity'")
            focus_lines=[x for x in q.splitlines() if "mCurrentFocus=" in x and "Window{" in x]
            if focus_lines:return any(mel+"/" in x for x in focus_lines)
            return bool(re.search(r"(?:topResumedActivity|mResumedActivity).*com\.iloen\.melon/",q))
        actual=current_melon()
        print("MELON_APP_FOREGROUND",actual,flush=True)
        if actual:
            adb("input keyevent KEYCODE_MEDIA_PAUSE; sleep 2; input keyevent KEYCODE_MEDIA_PLAY; sleep 5")
            inspect("MELON_AFTER_RESUME",expected,start)
            launch_home()
            inspect("HOME_AFTER_MELON_RESUME",expected,start)
        restored=return_frame()
        print("FOTOO_RESTORED",restored,flush=True)
        if restored:inspect("FOTOO_AFTER_MELON_RESUME",expected,start)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
