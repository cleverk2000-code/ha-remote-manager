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
        probe="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method "
        def media():
            m=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -100")
            target="퇴사할게" in m
            known=target or any(x in m for x in ("가짜 아이돌","밤편지"))
            playing=bool(re.search(r"state=PlaybackState\s*\{state=(?:PLAYING\()?3\b",m))
            return known,target,playing
        def native_windows():
            z=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mDisplayId=|mAttrs=|mHasSurface=|mViewVisibility=|Frames:'")
            out=[]
            for w in re.split(r"(?=^\s*Window #\d+ Window\{)",z,flags=re.M):
                if mel not in w or "mHasSurface=true" not in w:continue
                d=re.search(r"mDisplayId=(\d+)",w)
                box=re.search(r"(?<!\w)frame=\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]",w)
                cls=re.search(r"com\.iloen\.melon/([A-Za-z0-9_.$]+)",w.splitlines()[0])
                ty=re.search(r"\b(?:ty|type)=([A-Za-z_0-9]+)",w)
                if box:out.append({"display":int(d[1]) if d else None,"activity":cls[1].split(".")[-1] if cls else None,"type":ty[1] if ty else None,"bounds":list(map(int,box.groups()))})
            return out
        def primary():
            q=adb("dumpsys window displays | grep -E 'Display: mDisplayId=|mCurrentFocus=' | head -30")
            lines=q.splitlines()
            main_id=None
            for ln in lines:
                m=re.search(r"mDisplayId=(\d+)",ln)
                if m:main_id=int(m[1]);continue
                if main_id in (0,None) and "mCurrentFocus=" in ln:
                    if "com.bo.fotoo" in ln:return "fotoo"
                    if "com.iloen.melon" in ln:return "melon"
                    if re.search(r"keyguard|statusbar|systemui",ln,re.I):return "system"
                    if "Window{" in ln:return "other"
            return "other"
        def launch_primary_fotoo():
            c=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER com.bo.fotoo")
            if not re.search(r"(?m)^com\.bo\.fotoo/(?:com\.bo\.fotoo\.ui\.splash\.FTSplashActivity|\.ui\.splash\.FTSplashActivity)$",c):return False
            adb("am start -W --display 0 -f 0x10200000 -n com.bo.fotoo/com.bo.fotoo.ui.splash.FTSplashActivity --ez EXTRA_ALARM_START true --ei EXTRA_SRC 5; sleep 2")
            return primary()=="fotoo"

        pre=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen' | head -10")
        assert not re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen)[=:]\s*true",pre,re.I),"Keyguard visible; no UI interaction"
        current=primary()
        known,target,playing_before=media()
        assert known or not playing_before,"Unrelated media active; did not alter"
        v=adb("dumpsys package "+mel+" | grep -m1 versionName=")
        print("MELON_VERSION",re.findall(r"versionName=([0-9.]+)",v)[:1],flush=True)
        feat=adb("pm has-feature android.software.freeform_window_management")
        print("FREEFORM_FEATURE",feat.strip() in ("true","1"),flush=True)
        command=adb("am help | grep -E -- 'windowingMode|resize' | head -24")
        print("ADB_FREEFORM_OPTIONS","windowingMode" in command,"task resize" in command,flush=True)
        assert "windowingMode" in command,"The normal activity launch cannot request a freeform window"
        action="com.iloen.melon.MELON_LYRIC_START_ACTION"
        intent=" -a "+action+" -c android.intent.category.DEFAULT -p "+mel
        matched=adb("cmd package resolve-activity --brief"+intent)
        if not re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",matched):
            exported=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
            public_main=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]*MusicBrowserActivity$",exported)
            assert public_main,"Could not verify the installed Melon public activity"
            intent=" -a "+action+" -c android.intent.category.DEFAULT -n "+shlex.quote(public_main[0])
        print("NATIVE_WIDGET_LYRIC_INTENT_SELECTED",True,flush=True)
        sent=False
        try:
            if not playing_before:
                if current!="fotoo":launch_primary_fotoo()
                adb(probe+"command --es phrase "+shlex.quote("멜론에서 소연의 퇴사할게요 틀어 줘")+"; sleep 6")
            known,target,playing=media()
            print("NATIVE_WINDOW_TEST_MEDIA",known,playing,flush=True)
            assert known and playing,"No confirmed test playback"
            r=adb("am start -W --display 0 --windowingMode 5"+intent+" --es activitystartactionname player; sleep 3")
            sent="Status: ok" in r or "Warning: Activity not started" in r
            print("NATIVE_LYRIC_ACTIVITY_RESULT",sent,"SECURITY_DENIED",bool(re.search(r"Permission Denial|SecurityException|not allowed",r,re.I)),flush=True)
            w=native_windows()
            print("NATIVE_FREEFORM_INITIAL",w,"focus",primary(),flush=True)
            tasks=adb("dumpsys activity activities | grep -E 'Task\\{.*com\\.iloen\\.melon|Task\\{.*freeform|topResumedActivity' | head -28")
            choices=[]
            for line in tasks.splitlines():
                if mel in line and re.search(r"freeform",line,re.I):
                    m=re.search(r"#(\d+)",line)
                    if m:choices.append(int(m[1]))
            choices=sorted(set(choices))
            print("VERIFIED_NATIVE_FREEFORM_TASK_COUNT",len(choices),flush=True)
            if len(choices)==1 and "task resize" in command:
                adb("am task resize "+str(choices[0])+" 1730 175 2490 755; sleep 2")
                w=native_windows()
                print("NATIVE_FREEFORM_RESIZED",w,"focus",primary(),flush=True)
        finally:
            if sent and primary()=="melon":
                adb("input keyevent KEYCODE_BACK; sleep 1")
            if current in ("fotoo","other") and not launch_primary_fotoo():adb(probe+"frame_open; sleep 2")
            _,target,playing=media()
            if not playing_before and target and playing:
                adb("input keyevent KEYCODE_MEDIA_PAUSE; sleep 1")
                print("ONLY_TEST_TRACK_PAUSED",not media()[2],flush=True)
            print("FOTOO_RESTORED_AFTER_TEST",primary()=="fotoo",flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("NATIVE_FREEFORM_PROBE_STOPPED",type(e).__name__,str(e)[:112],flush=True)
        sys.exit(1)
