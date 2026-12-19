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
        def focus():
            z=adb("dumpsys window displays | grep -E 'mDisplayId=|mCurrentFocus=|mFocusedApp=' | head -50")
            section={}
            cursor=0
            for line in z.splitlines():
                m=re.search(r"mDisplayId=(\d+)",line)
                if m:cursor=int(m[1]);section.setdefault(cursor,[])
                elif "mCurrentFocus=" in line or "mFocusedApp=" in line:
                    section.setdefault(cursor,[]).append(line)
            return section
        def task_displays():
            z=adb("dumpsys activity activities | grep -E 'Display #[0-9]+|com.iloen.melon|com.bo.fotoo|com.android.settings' | head -75")
            result={}
            current=None
            for ln in z.splitlines():
                d=re.search(r"Display #(\d+)",ln)
                if d:current=int(d[1]);result.setdefault(current,set())
                if current is not None:
                    for tag,pkg in (("melon",mel),("fotoo","com.bo.fotoo"),("settings","com.android.settings")):
                        if pkg in ln:result[current].add(tag)
            return {i:sorted(tags) for i,tags in result.items()}
        def display_ids():
            z=adb("dumpsys display | grep -E 'OverlayDisplayDevice|Overlay #|mDisplayId=|type OVERLAY' | head -60")
            ids=set(map(int,re.findall(r"mDisplayId=(\d+)",z)))
            return ids,("type OVERLAY" in z or "Overlay #" in z)
        def overlays():
            z=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mDisplayId=|mAttrs=|mHasSurface=|mViewVisibility=|Frames:'")
            chunks=re.split(r"(?=^\s*Window #\d+ Window\{)",z,flags=re.M)
            out=[]
            for w in chunks:
                if mel not in w or not re.search(r"\b(?:ty|type)=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY|2038|2003|2002|2006)\b",w):continue
                d=re.search(r"mDisplayId=(\d+)",w)
                box=re.search(r"(?<!\w)frame=\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]",w)
                out.append({"display":int(d[1]) if d else None,"visible":"mHasSurface=true" in w and not re.search(r"mViewVisibility=0x(?:4|8)\b",w),"bounds":list(map(int,box.groups())) if box else None})
            return out
        def media():
            m=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -120")
            target="퇴사할게" in m
            known=target or any(x in m for x in ("가짜 아이돌","밤편지"))
            playing=bool(re.search(r"state=PlaybackState\s*\{state=(?:PLAYING\()?3\b",m))
            return (known,target,playing)
        prev_setting=adb("settings get global overlay_display_devices").strip()
        assert prev_setting in ("","null"),"Existing secondary displays are configured; leave them intact"
        guard=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen' | head -10")
        assert not re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen)[=:]\s*true",guard,re.I),"Lock screen is active; no display operation"
        baseline=task_displays()
        known,target,is_playing=media()
        assert known or not is_playing,"Unrelated music is playing; no playback operation"
        is_playing_before=is_playing
        old_ids,_=display_ids()
        print("DISPLAY_BASELINE",sorted(old_ids),"tasks",baseline,"known_test_media",known,flush=True)
        created=False
        try:
            adb("input keyevent KEYCODE_WAKEUP")
            spec="640x360/160,own_content_only"
            created=True
            adb("settings put global overlay_display_devices "+shlex.quote(spec)+"; sleep 2")
            virtual=None
            for _ in range(4):
                ids,overlay=display_ids()
                new=ids-old_ids-{0}
                if overlay and len(new)==1:
                    virtual=next(iter(new));break
                time.sleep(1)
            configured=adb("settings get global overlay_display_devices").strip()==spec
            print("VIRTUAL_SPEC_APPLIED",configured,"DISPLAY_ID",virtual,flush=True)
            assert configured and virtual is not None,"The simulated 640x360 display was not exposed"
            standard=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
            cname=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",standard)
            assert cname,"No verified exported Melon launcher"
            cmd=f"am start -W --display {virtual} -n "+shlex.quote(cname[0])
            r=adb(cmd+"; sleep 2")
            ds=task_displays()
            print("MELON_ON_VIRTUAL","melon" in ds.get(virtual,[]),"MELON_ON_PRIMARY","melon" in ds.get(0,[]),
                  "START_OK","Status: ok" in r,"SECURITY_DENIED",bool(re.search(r"Permission Denial|SecurityException|not allowed",r,re.I)),
                  "FOTOO_TASK_ON_PRIMARY","fotoo" in ds.get(0,[]),flush=True)
            assert "melon" in ds.get(virtual,[]),"Android did not place the Melon activity on the added display"
            known,target,is_playing=media()
            if not is_playing:
                adb(probe+"command --es phrase "+shlex.quote("멜론에서 소연의 퇴사할게요 틀어 줘")+"; sleep 6")
                known,target,is_playing=media()
            print("VIRTUAL_TEST_MUSIC_PLAYING",is_playing,known,flush=True)
            if not (is_playing and known):
                raise RuntimeError("No verified playback to trigger the native floating widget")
            print("MELON_LAYER_WITH_PLAYER",overlays(),flush=True)
            # Leave Melon playing on that display and make a neutral, official
            # Android screen foreground on the same display, not on Fotoo.
            w=adb(f"am start -W --display {virtual} -a android.settings.SETTINGS; sleep 3")
            areas=task_displays()
            print("VIRTUAL_BACKGROUND_TRIGGER", "Status: ok" in w,
                "SETTINGS_ON_VIRTUAL","settings" in areas.get(virtual,[]),
                "FOTOO_ON_PRIMARY","fotoo" in areas.get(0,[]),flush=True)
            for step in range(3):
                ds=focus()
                layers=overlays()
                print("LIVE_NATIVE_LAYER",step,"virtual",any(x["display"]==virtual and x["visible"] for x in layers),
                      "primary",any(x["display"]==0 and x["visible"] for x in layers),layers,
                      "FOTOO_PRIMARY_FOCUS",any("com.bo.fotoo" in x for x in ds.get(0,[])),flush=True)
                time.sleep(2)
        finally:
            if created:
                if prev_setting=="null":adb("settings delete global overlay_display_devices; sleep 2")
                else:adb("settings put global overlay_display_devices '' ; sleep 2")
                check=adb("settings get global overlay_display_devices").strip()
                after_ids,_=display_ids()
                print("TEMP_DISPLAY_REMOVED",check==prev_setting,after_ids==old_ids,flush=True)
            _,test,playing=media()
            if test and playing and not is_playing_before:
                adb("input keyevent KEYCODE_MEDIA_PAUSE; sleep 1")
                print("ONLY_TEST_TRACK_PAUSED",not media()[2],flush=True)
            if "fotoo" in baseline.get(0,[]) or not baseline.get(0):
                adb(probe+"frame_open; sleep 2")
                print("FOTOO_BACK_ON_PRIMARY", "fotoo" in task_displays().get(0,[]),flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("VIRTUAL_PROBE_STOPPED",type(e).__name__,str(e)[:110],flush=True)
        sys.exit(1)
