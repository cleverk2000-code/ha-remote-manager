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








        p="local.y700.googlevoice";mel="com.iloen.melon"
        import xml.etree.ElementTree as ET
        base="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method "
        def top():
            q=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
            return mel if mel in q else "com.bo.fotoo" if "com.bo.fotoo" in q else p if p in q else ""
        def nodes(pkg):
            fn="/sdcard/dot_lyric_ui_"+uuid.uuid4().hex+".xml"
            q=adb("uiautomator dump --compressed "+fn+" >/dev/null 2>&1; cat "+fn+"; rm -f "+fn)
            q=q[q.find("<hierarchy"):] if "<hierarchy" in q else q
            matches=re.findall(r"<node\b[^<>]*>",q)
            ns=[]
            for tag in matches:
                try:
                    n=ET.fromstring(tag if tag.endswith("/>") else tag[:-1]+"/>")
                    if n.get("package")==pkg:ns.append(n)
                except ET.ParseError:continue
            return ns
        def label(n):return (n.get("text") or n.get("content-desc") or "").strip()
        def xy(n):
            z=re.findall(r"\d+",n.get("bounds",""))
            if len(z)!=4:return None
            a,b,c,d=map(int,z);return ((a+c)//2,(b+d)//2)
        def choose(pkg,labels,upper=False):
            if top()!=pkg:return False
            pts={xy(n) for n in nodes(pkg) if label(n) in labels and n.get("enabled")=="true" and xy(n)}
            if upper:pts={v for v in pts if v[1]<350}
            if len(pts)!=1:return False
            x,y=pts.pop()
            adb(f"input tap {x} {y}; sleep 2")
            return True
        orig=top()
        try:
            def screen_state():
                qw=adb("dumpsys window | grep -E 'mCurrentFocus=|mTopFocusedDisplayId='; dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -4")
                focus=[x for x in qw.splitlines() if "mCurrentFocus=" in x and "Window{" in x]
                resumed=[x for x in qw.splitlines() if "ResumedActivity" in x]
                def kind(lines):
                    if any(re.search(r"\bcom\.iloen\.melon\b",x,re.I) for x in lines):return "melon"
                    if any("com.bo.fotoo" in x for x in lines):return "fotoo"
                    if any(re.search(r"launcher|quickstep|legionhome",x,re.I) for x in lines):return "home"
                    if any(re.search(r"keyguard|statusbar|notification shade|systemui",x,re.I) for x in lines):return "system"
                    return "other" if lines else "none"
                return kind(focus),kind(resumed)
            guard=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded' | head -8")
            locked=bool(re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded)[=:]\s*true",guard,re.I))
            print("KEYGUARD",locked,flush=True)
            assert not locked,"Device is locked"
            pw=adb("dumpsys power | grep -E 'mWakefulness=|Display Power: state=' | head -4")
            if re.search(r"(?:mWakefulness=Asleep|Display Power: state=OFF)",pw):
                adb("input keyevent KEYCODE_WAKEUP; sleep 2")
                print("DISPLAY_WAKE_SENT",True,flush=True)
            if screen_state()[0] in ("other","none"):
                adb("input keyevent KEYCODE_WAKEUP; sleep 2")
            print("SCREEN_BEFORE",screen_state(),flush=True)
            def launch(req):
                q=adb(req+"; sleep 2")
                print("LAUNCH_ACCEPTED","Status: ok" in q or "Events injected: 1" in q,"status",next((x for x in ("unable to resolve","permission denial","not allowed","no activities found","timed out","warning") if x in q.lower()),"none"),flush=True)
                sc=screen_state()
                print("SCREEN_AFTER",sc,flush=True)
                return sc
            res=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
            main_activity=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",res)
            start="am start -W -n "+shlex.quote(main_activity[0]) if main_activity else "monkey -p "+mel+" -c android.intent.category.LAUNCHER 1"
            state=launch(start)
            if state[0]!="melon":
                state=launch("monkey -p "+mel+" -c android.intent.category.LAUNCHER 1")
            if state[0] not in ("melon","home"):
                adb("input keyevent KEYCODE_HOME; sleep 2")
                print("AFTER_HOME",screen_state(),flush=True)
            # HOME was explicitly requested just above if focus is ambiguous.
            # This encrypted diagnostic never captures a recognized secure or unrelated app.
            ok_focus=lambda:screen_state()[0] in ("melon","home","other","none")
            assert ok_focus(),"System or gallery foreground, no capture"
            print("CAPTURE_FOCUS",screen_state()[0],flush=True)
            import hashlib, io, pathlib, subprocess, tarfile, tempfile
            from PIL import Image
            agekey="age19gungq3x630w7h8fwcgwzd53kmw3ujpus3l6rf6w9xnr2780g4asq0txnv"
            uri="https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz"
            digest="63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"
            tmp="/tmp/dot-melon-"+uuid.uuid4().hex
            package=tmp+".tar.gz"; agebin=tmp+".age-tool"
            png=tmp+".png"
            exportname=tmp.rsplit("/",1)[1]+".age"
            exportdir=capture("for d in /config/www /homeassistant/www; do if test -d \"$d\" && test -w \"$d\"; then printf '%s\\n' \"$d\"; break; fi; done").strip()
            assert exportdir in ("/config/www","/homeassistant/www")
            exportfile=exportdir+"/"+exportname
            exec_helper=helper.replace('req "shell:$4"','req "exec:$4"')
            raw_prefix="LC_ALL=C timeout 35 bash -c "+shlex.quote(exec_helper)+" _ "+shlex.quote(server)+" "+shlex.quote(port)+" "+shlex.quote(transport)+" "
            def stage(command):
                z=capture(command+"; ec=$?; printf '\\nRESULT:%s\\n' \"$ec\"",43)
                rc=re.search(r"RESULT:\s*(\d+)",z)
                print("SHELL_STAGE",command.split(";")[0].split(" ")[0],rc[1] if rc else "unreadable",flush=True)
                if rc:assert rc[1]=="0"
                return z.split("RESULT:",1)[0].strip()
            try:
                assert "x86_64" in capture("uname -m").split()
                sha=capture("umask 077; (curl -fsSL --max-time 25 -o "+package+" "+uri+" || wget -q -T 25 -O "+package+" "+uri+") && sha256sum "+package,40)
                assert digest in re.findall(r"\b[0-9a-f]{64}\b",sha),"Verified age release unavailable"
                stage("umask 077; tar -xOzf "+package+" age/age > "+agebin+" && chmod 0700 "+agebin)
                assert "AGE_TOOL_PRESENT" in capture("test -s "+agebin+" && echo AGE_TOOL_PRESENT")
                def screenshot(recipient, label, prepare="", allow_fotoo=False):
                    assert screen_state()[0]!="system","Do not capture a system dialog"
                    if prepare: adb(prepare)
                    stage("umask 077; "+raw_prefix+shlex.quote("screencap -p")+" > "+png)
                    q=capture("printf '\\nFILE_BYTES:%s\\n' \"$(wc -c < "+png+")\"")
                    m=re.search(r"FILE_BYTES:\s*(\d+)",q)
                    print("PNG_SIZE_FOUND",int(m[1]) if m else None,flush=True)
                    assert m and 8<int(m[1])<10000000
                    n=m[1]
                    assert "89504e470d0a1a0a" in re.sub(r"\s","",capture("od -An -N8 -tx1 "+png))
                    focused=screen_state()[0]
                    print("CAPTURED_FOREGROUND",focused,flush=True)
                    assert focused!="system" and (focused!="fotoo" or allow_fotoo)
                    stage("rm -f "+exportfile+"; umask 077; "+agebin+" -r "+recipient+" -o "+exportfile+" "+png+" && chmod 0644 "+exportfile)
                    size=int(re.findall(r"(?m)^\s*(\d{2,8})\s*$",capture("wc -c < "+exportfile))[0])
                    h=re.findall(r"\b[0-9a-f]{64}\b",capture("sha256sum "+exportfile))[0]
                    req=urllib.request.Request(origin+"/local/"+exportname+"?snapshot="+uuid.uuid4().hex,headers={"Cache-Control":"no-cache"})
                    with op.open(req,timeout=15) as response: enc=response.read(size+1)
                    assert len(enc)==size and hashlib.sha256(enc).hexdigest()==h
                    print("SCREEN_ENCRYPTED",label,n,flush=True)
                    return enc
                with tempfile.TemporaryDirectory() as td:
                    work=pathlib.Path(td)
                    with urllib.request.urlopen(uri,timeout=18) as reponse:
                        asset=reponse.read(25000000)
                    assert hashlib.sha256(asset).hexdigest()==digest
                    with tarfile.open(fileobj=io.BytesIO(asset),mode="r:gz") as tf:
                        for name in ("age","age-keygen"):
                            data=tf.extractfile("age/"+name).read()
                            f=work/name
                            f.write_bytes(data)
                            f.chmod(0o700)
                    kr=work/"key"
                    subprocess.run([str(work/"age-keygen"),"-pq=false","-o",str(kr)],check=True,capture_output=True)
                    recipient=subprocess.check_output([str(work/"age-keygen"),"-y",str(kr)]).decode().strip()
                    assert re.fullmatch(r"age1[a-z0-9]{58}",recipient)
                    def observe(label,prepare=""):
                        enc=screenshot(recipient,label,prepare)
                        data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                        im=Image.open(io.BytesIO(data)).convert("RGB")
                        return im
                    expected="가짜 아이돌"
                    def actual_power_state():
                        a=adb("dumpsys power | grep -E 'mWakefulness=|Display Power: state=' | head -8")
                        m=re.search(r"\bmWakefulness=(Awake|Asleep|Dozing|Dreaming)",a)
                        d=re.search(r"Display Power: state=(ON|OFF|DOZE)",a)
                        return (m[1] if m else "unknown",d[1] if d else "unknown")
                    mode,display=actual_power_state()
                    print("DISPLAY_STATE",mode,display,flush=True)
                    if mode in ("Asleep","Dozing","Dreaming") or display in ("OFF","DOZE") or screen_state()[0] in ("other","none"):
                        adb("input keyevent KEYCODE_WAKEUP; sleep 1")
                        mode,display=actual_power_state()
                        print("DISPLAY_AFTER_WAKE",mode,display,flush=True)
                        if mode in ("Asleep","Dozing") or display in ("OFF","DOZE"):
                            adb("input keyevent KEYCODE_POWER; sleep 2")
                            print("DISPLAY_AFTER_POWER",actual_power_state(),flush=True)
                        guard2=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen' | head -10")
                        assert not re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen)[=:]\s*true",guard2,re.I),"Device locked; no UI interaction"
                        adb(base+"frame_open; sleep 1")
                        adb(start+"; sleep 1")
                        print("FOCUS_AFTER_FRESH_WAKE",screen_state(),flush=True)
                    def screen_ok(im):
                        return im.size==(2560,1600) and hashlib.sha256(im.crop((43,365,306,422)).tobytes()).hexdigest()=="5ff63b5d95e4ef15b09456e8e5d98cf2c2e72cb9e814466575d0d54be36d5bdc" and hashlib.sha256(im.crop((50,574,854,674)).tobytes()).hexdigest()=="a500f6f45d04ef0404e9ac5bf2d232e2b49c1ed2882994d2e3f6c14c610ca901"
                    def visible(im):
                        return max(v[1] for v in im.resize((32,20)).getextrema())>15
                    token="/data/local/tmp/dot-melon-wake-"+uuid.uuid4().hex
                    pulse="input keyevent KEYCODE_SHIFT_LEFT"
                    keep="touch "+token+"; input keyevent KEYCODE_WAKEUP; for i in $(seq 1 150); do test -f "+token+" || exit 0; "+pulse+"; sleep 0.65; done; rm -f "+token
                    guard3=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen' | head -10")
                    assert not re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen)[=:]\s*true",guard3,re.I),"Device locked; no UI interaction"
                    hkeep=capture("adbshell "+shlex.quote(keep)+" >/dev/null 2>&1 </dev/null & printf '\\nKEY_ACTIVITY_STARTED\\n'")
                    assert "KEY_ACTIVITY_STARTED" in hkeep
                    print("KEY_ACTIVITY_STARTED",True,flush=True)
                    try:
                        quick="input keyevent KEYCODE_WAKEUP; "+pulse+"; "+start+" >/dev/null 2>&1; "+pulse+"; sleep 0.5"
                        im=observe("wake-and-open",quick)
                        print("WAKE_FRAME_VISIBLE",visible(im),screen_state(),flush=True)
                        if not visible(im):
                            mode,display=actual_power_state()
                            print("DISPLAY_WHEN_BLACK",mode,display,flush=True)
                            if mode in ("Asleep","Dozing","Dreaming") or display in ("OFF","DOZE"):
                                im=observe("power-and-open",quick.replace("KEYCODE_WAKEUP","KEYCODE_POWER",1))
                                print("POWER_FRAME_VISIBLE",visible(im),screen_state(),flush=True)
                        def unlocked_swipe_prompt(frame):
                            return frame.size==(2560,1600) and hashlib.sha256(frame.crop((1243,212,1337,295)).tobytes()).hexdigest()=="665841d6138e0c3cee4ba6d64a077afb5c5b3ff7853aabc2cba43fbd4a1b0f29"
                        is_swipe=unlocked_swipe_prompt(im)
                        print("OPEN_LOCK_GESTURE_VISIBLE",is_swipe,flush=True)
                        if is_swipe:
                            normal="input keyevent KEYCODE_WAKEUP; sleep 0.5; input swipe 1280 1450 1280 620 330; sleep 0.7; "+start+" >/dev/null 2>&1; "+pulse+"; sleep 0.5"
                            im=observe("after-open-lock-gesture",normal)
                            print("AFTER_NORMAL_LOCK_GESTURE",screen_state(),visible(im),flush=True)
                        def ui_playing(frame):
                            return frame.size==(2560,1600) and hashlib.sha256(frame.crop((42,1208,308,1258)).tobytes()).hexdigest()=="818a60617e1dd1f77d38c1508a59e19272296d96c7dd37f7e2dda31023e1b2e5" and hashlib.sha256(frame.crop((2254,1228,2310,1300)).tobytes()).hexdigest()=="29a5375584b805f33a5569a170ed2ec27ca7466270c946073546b08b473f873c"
                        def media_active():
                            ts=adb("date '+%m-%d %H:%M:%S.000'").strip()
                            adb(base+"frame_status; sleep 1")
                            q=adb("logcat -d -T "+shlex.quote(ts.splitlines()[0])+" -s Y700LyricProbe:I '*:S' | tail -12")
                            m=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -120")
                            ses="session=true playback=3" in q
                            match=expected in m
                            print("MEDIA_OBSERVATION",ses,match,flush=True)
                            return ses and match
                        def overlays(label):
                            q=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mOwnerUid=|mAttrs=|mHasSurface=|isVisible=|mViewVisibility=|mAppOpVisibility=|Frames:|parentFrame='")
                            w=[z for z in re.split(r"(?=^\s*Window #\d+ Window\{)",q,flags=re.M) if "com.iloen.melon" in z and z.strip().startswith("Window #")]
                            o=[z for z in w if re.search(r"\b(?:ty|type)=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY|2038|2003|2002|2006)\b",z)]
                            vis=[z for z in o if "mHasSurface=true" in z and "mAppOpVisibility=false" not in z and not re.search(r"mViewVisibility=0x(?:4|8)\b",z)]
                            print(label,"MELON_WINDOW",len(o),"VISIBLE_SURFACE",len(vis),"FOTOO",screen_state()[0]=="fotoo",flush=True)
                            return bool(vis)
                        def save_cropped_fotoo(label):
                            if screen_state()[0]!="fotoo":return
                            enc=screenshot(recipient,label,allow_fotoo=True)
                            data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                            f=Image.open(io.BytesIO(data)).convert("RGB")
                            if f.size!=(2560,1600):return
                            buf=io.BytesIO()
                            f.crop((20,815,2540,1075)).save(buf,format="PNG")
                            subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-before-"+label+".age"],input=buf.getvalue(),check=True,capture_output=True)
                        def observation(ts):
                            adb(base+"frame_status; sleep 1")
                            l=adb("logcat -d -T "+shlex.quote(re.search(r"\d\d-\d\d \d\d:\d\d:\d\d\.\d\d\d",ts)[0])+" -s Y700LyricProbe:I Y700Melon:I Y700Lyrics:I '*:S' | tail -110")
                            q=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -120")
                            return l,q
                        def inspect_lyric_gear():
                            if screen_state()[0] not in ("home","fotoo"):
                                return
                            if not overlays("NATIVE_BEFORE_GEAR"):
                                print("GEAR_HOME_NOT_READY",screen_state(),flush=True)
                                return
                            def frame(label):
                                enc=screenshot(recipient,label,allow_fotoo=screen_state()[0]=="fotoo")
                                data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                                return Image.open(io.BytesIO(data)).convert("RGB")
                            before=frame("native-before-gear")
                            if before.size!=(2560,1600):return
                            shape=(
                                ".................","........#........","......#...#......","...###....###....","..#..........#...",
                                "..#...........#..",".#.....###....#..","..#...#...#...#..","..#...#...#......","..#...#..#....#..",
                                ".......##.....#..","..#...........#..","...##......#.#...",".....##...#......","......#####......",
                                ".................",".................")
                            pos=[(3*(i-8),3*(j-8)) for j,row in enumerate(shape) for i,ch in enumerate(row) if ch=="#"]
                            neg=[(3*(i-8),3*(j-8)) for j,row in enumerate(shape) for i,ch in enumerate(row) if ch=="." and all((abs(3*(i-8)-x)+abs(3*(j-8)-y))>=6 for x,y in pos)]
                            pix=before.load()
                            def stroke(x,y,base):
                                r,g,b=pix[x,y]
                                return min(r,g,b)>max(95,base+25) and max(r,g,b)-min(r,g,b)<60
                            def score(cx,cy):
                                base=min(pix[cx-24,cy])
                                return sum(stroke(cx+x,cy+y,base) for x,y in pos)/len(pos) - sum(stroke(cx+x,cy+y,base) for x,y in neg)/len(neg)
                            # Confirm the adjacent close glyph as well, rather than assuming
                            # the overlay still fills the display in landscape.
                            def close_score(x,y):
                                yes=[(d,d) for d in range(-14,15,4)]+[(d,-d) for d in range(-14,15,4)]
                                no=[(d,0) for d in (-13,-10,10,13)]+[(0,d) for d in (-13,-10,10,13)]
                                bg=min(pix[x-20,y])
                                return sum(stroke(x+dx,y+dy,bg) for dx,dy in yes)/len(yes)-sum(stroke(x+dx,y+dy,bg) for dx,dy in no)/len(no)
                            raw=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mAttrs=|mHasSurface=|mViewVisibility=|isVisible=|Frames:|parentFrame='")
                            win=[v for v in re.split(r"(?=^\s*Window #\d+ Window\{)",raw,flags=re.M) if "com.iloen.melon" in v and "mHasSurface=true" in v and "APPLICATION_OVERLAY" in v]
                            print("NATIVE_GEAR_WINDOW",[[line.strip() for line in w.splitlines() if "Frames:" in line or "parentFrame=" in line] for w in win],flush=True)
                            offsets={1475,1751,2071,2391}
                            for w in win:
                                for edge in re.findall(r"(?:frame|display)=\[-?\d+,-?\d+\]\[(\d+),\d+\]",w,flags=re.I):
                                    if 700<int(edge)<=2560:offsets.add(int(edge)-169)
                            cxs={x for n in offsets for x in range(n-22,n+23,2) if 500<x<2420}
                            pts=sorted(((score(x,y),x,y) for x in cxs for y in range(31,1555,3)),reverse=True)[:160]
                            candidates=[(v+0.22*close_score(x+dx,y),v,close_score(x+dx,y),x,y) for v,x,y in pts if v>.46 for dx in (87,90,92,94,96) if x+dx<2535]
                            _,val,close,x,y=max(candidates,default=(0,0,0,0,0))
                            print("NATIVE_GEAR_TEMPLATE",round(val,3),round(close,3),x,y,"candidates",sorted(offsets),flush=True)
                            if val<.53 or close<.45:
                                print("NATIVE_GEAR_NO_VERIFIED_MATCH",[(round(v,2),xx,yy) for v,xx,yy in pts[:5]],flush=True)
                                thumb=io.BytesIO()
                                before.resize((1024,640)).save(thumb,format="PNG")
                                subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-before-home-locator.age"],input=thumb.getvalue(),check=True,capture_output=True)
                                return
                            adb(f"input tap {x} {y}; "+pulse+"; sleep 0.8")
                            if screen_state()[0] not in ("home","melon"):return
                            after=frame("native-after-gear")
                            if after.size!=before.size:return
                            from PIL import ImageChops, ImageFilter
                            dif=ImageChops.difference(before,after).convert("L").point(lambda n:255 if n>18 else 0)
                            bounds=dif.getbbox()
                            print("NATIVE_GEAR_DIFF",bounds,screen_state(),flush=True)
                            return apply_lyric_settings(x,y)
                        def apply_lyric_settings(x=None,y=None):
                            opts=nodes(mel)
                            assert screen_state()[0]=="melon" and any(re.fullmatch(r"플로팅\s+가사\s+설정",label(n)) for n in opts),"No verified settings activity"
                            def rect(n):
                                a=list(map(int,re.findall(r"\d+",n.get("bounds",""))))
                                return tuple(a) if len(a)==4 else None
                            def read_opts():
                                ns=nodes(mel)
                                values=[int(label(n).removesuffix("%")) for n in ns if re.fullmatch(r"\d{1,3}%",label(n))]
                                return ns,values
                            bars=[n for n in opts if (n.get("class") or "").endswith("SeekBar") and n.get("enabled")=="true" and rect(n)]
                            _,before_values=read_opts()
                            print("OPACITY_BEFORE",before_values,"SLIDER_BOUNDS",[rect(z) for z in bars],flush=True)
                            assert len(bars)<=1 and len(before_values)==1 and any(label(n)=="투명도" for n in opts),"Unverified opacity control"
                            p_y=1257
                            if bars:
                                l,t,r,b=rect(bars[0])
                                assert l<=700 and r>=1700 and t<p_y<b,"Unexpected slider geometry"
                            before_percent=before_values[0]
                            goal=60
                            actual=before_percent
                            if abs(actual-goal)>2:
                                p_x=round(691+(1734-691)*goal/100)
                                adb(f"input tap {p_x} {p_y}; "+pulse+"; sleep 1")
                                opts,values=read_opts()
                                assert len(values)==1,"Could not read adjusted opacity"
                                actual=values[0]
                                if abs(actual-goal)>3 and abs(actual-goal)<=15:
                                    p_x+=round((goal-actual)*(1734-691)/100)
                                    adb(f"input tap {p_x} {p_y}; "+pulse+"; sleep 1")
                                    opts,values=read_opts()
                                    assert len(values)==1
                                    actual=values[0]
                            print("OPACITY_PREVIEW",actual,flush=True)
                            assert abs(actual-goal)<=5,"No matching transparency value; not saving"
                            buttons=[n for n in opts if label(n)=="확인" and n.get("class")=="android.widget.Button" and n.get("enabled")=="true" and xy(n)]
                            assert len(buttons)==1 and screen_state()[0]=="melon","Unverified save control"
                            bx,by=xy(buttons[0])
                            adb(f"input tap {bx} {by}; "+pulse+"; sleep 1")
                            print("NATIVE_SETTINGS_SAVE_TAPPED",actual,flush=True)
                            if x is None and screen_state()[0]=="melon":
                                if open_by_menu():
                                    persisted_nodes,persisted_values=read_opts()
                                    print("OPACITY_PERSISTED",persisted_values==[actual],persisted_values,flush=True)
                                    choose(mel,{"취소"})
                                return
                            if screen_state()[0]=="melon":
                                adb("input keyevent KEYCODE_HOME; "+pulse+"; sleep 1")
                            print("RETURN_AFTER_SETTINGS",screen_state(),flush=True)
                            assert screen_state()[0]=="home" and overlays("NATIVE_AFTER_OPACITY_SAVE"),"Overlay not yet visible after saving"
                            def window_geometry():
                                raw=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mAttrs=|mHasSurface=|mViewVisibility=|isVisible=|Frames:|parentFrame='")
                                chunks=re.split(r"(?=^\s*Window #\d+ Window\{)",raw,flags=re.M)
                                for v in chunks:
                                    if "com.iloen.melon" in v and re.search(r"\b(?:ty|type)=(?:APPLICATION_OVERLAY|SYSTEM_ALERT|PHONE|SYSTEM_OVERLAY|2038|2003|2002|2006)\b",v) and "mHasSurface=true" in v:
                                        return [line.strip() for line in v.splitlines() if "Frames:" in line or "parentFrame=" in line]
                                return []
                            g1=window_geometry()
                            print("NATIVE_RECT_SAVED",g1,flush=True)
                            if x is not None and y is not None and screen_state()[0]=="home" and overlays("NATIVE_BEFORE_READBACK"):
                                adb(f"input tap {x} {y}; "+pulse+"; sleep 1")
                                saved_nodes,saved_values=read_opts()
                                is_settings=screen_state()[0]=="melon" and any(re.fullmatch(r"플로팅\s+가사\s+설정",label(n)) for n in saved_nodes)
                                print("OPACITY_PERSISTED",is_settings and saved_values==[actual],saved_values if is_settings else [],flush=True)
                                if is_settings:
                                    assert choose(mel,{"취소"}),"Could not close settings without changes"
                            return
                        def open_by_menu():
                            for attempt in range(10):
                                if screen_state()[0]!="melon":return False
                                ns=nodes(mel)
                                if any(re.fullmatch(r"플로팅\s+가사\s+설정",label(n)) for n in ns) and any(label(n)=="투명도" for n in ns):
                                    print("NATIVE_SETTINGS_OPEN",True,flush=True)
                                    return True
                                print("NATIVE_MENU_LABELS",[(label(n),xy(n)) for n in ns if 0<len(label(n))<=25 and any(w in label(n) for w in ("설정","메뉴","뒤로","마이뮤직","플로팅","홈","바로가기"))][:20],flush=True)
                                matches=[]
                                for target in ("플로팅가사설정","플로팅가사","설정","앱설정","환경설정","전체메뉴","전체","더보기","바로가기"):
                                    pts={xy(n) for n in ns if re.sub(r"\s+","",label(n))==target and n.get("enabled")=="true" and xy(n) and not (target=="설정" and 1150<xy(n)[0]<1410 and xy(n)[1]<300)}
                                    if len(pts)==1:
                                        matches=[target,pts.pop()]
                                        break
                                settings_page=any(label(n)=="설정" and xy(n) and 1150<xy(n)[0]<1410 and xy(n)[1]<300 for n in ns)
                                if settings_page and (not matches or matches[0] not in ("플로팅가사설정","플로팅가사")):
                                    # Scroll the settings body, above the fixed player/ad.
                                    adb("input swipe 1280 952 1280 430 450; "+pulse+"; sleep 0.8")
                                    continue
                                if not matches:
                                    if not ns and attempt<5 and screen_state()[0]=="melon":
                                        enc=screenshot(recipient,"check-settings-heading")
                                        data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                                        scene=Image.open(io.BytesIO(data)).convert("RGB").resize((1280,800))
                                        heading=hashlib.sha256(scene.crop((608,65,673,100)).tobytes()).hexdigest()
                                        if heading=="acc872d13b2ff9eedb58e329a6eec760bb89ebba1d76be819a1326ad2e1888ff":
                                            print("NATIVE_SETTINGS_VISUAL_SCROLL",attempt+1,flush=True)
                                            adb("input swipe 1280 952 1280 430 450; "+pulse+"; sleep 0.8")
                                            continue
                                    if attempt==0 and any(label(n)=="홈" and xy(n) and xy(n)[1]>1300 for n in ns):
                                        print("NATIVE_SETTINGS_OPEN_SHORTCUTS",True,flush=True)
                                        adb("input tap 1792 1400; "+pulse+"; sleep 1.5")
                                        continue
                                    print("NATIVE_SETTINGS_MENU_NOT_EXPOSED",len(ns),flush=True)
                                    return False
                                name,(xx,yy)=matches
                                print("NATIVE_SETTINGS_MENU_STEP",name,flush=True)
                                adb(f"input tap {xx} {yy}; "+pulse+"; sleep 1.5")
                            return False
                        has_settings=screen_state()[0]=="melon" and open_by_menu()
                        if not has_settings and screen_state()[0]=="melon" and im.size==(2560,1600):
                            detail=hashlib.sha256(im.crop((690,364,916,424)).tobytes()).hexdigest()=="8747d1ebb1cb73f0af8cc42d32468403cc7ec1fdd242ad98f7ab419b654fe935"
                            if detail:
                                adb("input keyevent KEYCODE_BACK; "+pulse+"; sleep 1.8")
                                has_settings=screen_state()[0]=="melon" and open_by_menu()
                            if not has_settings and screen_state()[0]=="melon":
                                enc=screenshot(recipient,"melon-native-settings-menu")
                                dat=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                                frame=Image.open(io.BytesIO(dat)).convert("RGB")
                                buf=io.BytesIO()
                                frame.resize((1280,800)).save(buf,format="PNG")
                                subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-before-native-app-menu.age"],input=buf.getvalue(),check=True,capture_output=True)
                        if has_settings:
                            try:
                                apply_lyric_settings()
                            except Exception as e:
                                print("LYRIC_ADJUST_UNVERIFIED",type(e).__name__,str(e)[:90],flush=True)
                            finally:
                                adb(base+"frame_open; "+pulse+"; sleep 3")
                                overlays("NATIVE_FOTOO_AFTER_DIRECT_SETTINGS")
                            return
                        def already_settings(ns):
                            return any(re.fullmatch(r"플로팅\s+가사\s+설정",label(n)) for n in ns)
                        if screen_state()[0]=="melon" and already_settings(nodes(mel)):
                            print("MELON_SETTINGS_ALREADY_OPEN",True,flush=True)
                            try:
                                apply_lyric_settings()
                            finally:
                                adb(base+"frame_open; "+pulse+"; sleep 1")
                                overlays("FOTOO_AFTER_LAYOUT")
                            return
                        ts=adb("date '+%m-%d %H:%M:%S.000'").strip()
                        log,media=observation(ts)
                        is_test=any(track in media for track in ("퇴사할게","밤편지","가짜 아이돌"))
                        idle=not ("session=true playback=3" in log)
                        if is_test or idle:
                            route="am start -W -a android.media.action.MEDIA_PLAY_FROM_SEARCH -p "+mel+" --es query "+shlex.quote("소연 퇴사할게여")+" --es android.intent.extra.artist "+shlex.quote("소연")+" --es android.intent.extra.title "+shlex.quote("퇴사할게여")+" --es android.intent.extra.focus vnd.android.cursor.item/audio"
                            adb(route+" >/dev/null 2>&1; "+pulse+"; sleep 2")
                            if screen_state()[0]=="melon":
                                im=observe("native-resume-detail")
                                if already_settings(nodes(mel)):
                                    print("MELON_SETTINGS_ALREADY_OPEN",True,flush=True)
                                    try:
                                        apply_lyric_settings()
                                    finally:
                                        adb(base+"frame_open; "+pulse+"; sleep 1")
                                        overlays("FOTOO_AFTER_LAYOUT")
                                    return
                        direct_requested=False
                        if (is_test or idle) and screen_state()[0]=="melon":
                            exact=im.size==(2560,1600) and hashlib.sha256(im.crop((47,359,619,439)).tobytes()).hexdigest()=="1fd775461ede56532d1e526ee37eeb45160d6bfc71b49a66f4eec2583bf5ddd9" and hashlib.sha256(im.crop((350,589,526,660)).tobytes()).hexdigest()=="391aa2965caeb9192191793d14100c476a748cfbebf8c6fa458d78e8bfe95b54"
                            print("NATIVE_EXACT_DETAIL_PLAY",exact,flush=True)
                            offset_exact=im.size==(2560,1600) and hashlib.sha256(im.crop((690,364,916,424)).tobytes()).hexdigest()=="8747d1ebb1cb73f0af8cc42d32468403cc7ec1fdd242ad98f7ab419b654fe935" and hashlib.sha256(im.crop((810,604,852,646)).tobytes()).hexdigest()=="8ce86467e1f2270b9c9a54fc4dea2295bc17fb864e11d83548dba382c2777904"
                            print("NATIVE_CENTERED_DETAIL_PLAY",offset_exact,flush=True)
                            if exact or offset_exact:
                                xx=835 if offset_exact else 445
                                button_x=890 if offset_exact else xx
                                adb(f"input tap {button_x} 625; "+pulse+"; sleep 4")
                                direct_requested=True
                            else:
                                ns=nodes(mel)
                                valid=any("퇴사할게여" in label(n) for n in ns)
                                playable={xy(n) for n in ns if label(n) in ("재생","재생하기","곡 재생","곡 재생하기") and n.get("enabled")=="true" and xy(n) and 250<xy(n)[0]<570 and 555<xy(n)[1]<730}
                                print("MELON_DETAIL_LABELED",valid,sorted(playable),flush=True)
                                if valid and len(playable)==1:
                                    xx,yy=playable.pop()
                                    adb(f"input tap {xx} {yy}; "+pulse+"; sleep 4")
                                    direct_requested=True
                                else:
                                    buf=io.BytesIO()
                                    im.crop((0,328,920,760)).save(buf,format="PNG")
                                    subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-before-native-detail-controls.age"],input=buf.getvalue(),check=True,capture_output=True)
                        def playing_probe():
                            adb(base+"frame_status; sleep 0.5")
                            z=adb("logcat -d -t 120 -s Y700LyricProbe:I '*:S' | tail -8")
                            q=adb("dumpsys media_session | grep -E 'description=|state=PlaybackState' | head -100")
                            found=re.findall(r"session=true playback=(\d+)",z)
                            print("NATIVE_PROBE_STATE",found[-1:] if found else [],[x.strip().split(",")[0][:100] for x in q.splitlines() if "PlaybackState" in x][:5],flush=True)
                            detected=re.search(r"state=PlaybackStates*{state=(?:PLAYING|PAUSED)((d+))",q)
                            return ("퇴사할게여" in q or "퇴사할게" in q),detected[1] if detected else found[-1] if found else None
                        target,playing=playing_probe()
                        print("NATIVE_DIRECT_TEST_PLAYING",playing=="3",target,direct_requested,flush=True)
                        try:
                            if (is_test or idle) and target and (direct_requested or playing=="3"):
                                adb("input keyevent KEYCODE_HOME; "+pulse+"; sleep 2")
                                for attempt in range(5):
                                    sc=screen_state()
                                    print("LAYOUT_HOME_FOCUS",sc,flush=True)
                                    if sc[0]=="home" and overlays("LAYOUT_NATIVE_HOME"):
                                        inspect_lyric_gear()
                                        break
                                    if sc[0] in ("melon","fotoo"):
                                        adb("input keyevent KEYCODE_HOME; "+pulse+"; sleep 1")
                                    else:
                                        time.sleep(1.5)
                                    if attempt==1 and playing!="3" and direct_requested and screen_state()[0]=="home":
                                        adb("input keyevent KEYCODE_MEDIA_PLAY; "+pulse+"; sleep 2")
                                else:
                                    adb(base+"frame_open; "+pulse+"; sleep 3")
                                    if screen_state()[0]=="fotoo" and overlays("NATIVE_GEAR_ON_FOTOO"):
                                        inspect_lyric_gear()
                        except Exception as e:
                            print("LYRIC_ADJUST_UNVERIFIED",type(e).__name__,str(e)[:90],flush=True)
                        finally:
                            adb(base+"frame_open; "+pulse+"; sleep 3")
                            if screen_state()[0]!="fotoo":
                                adb(base+"frame_open; "+pulse+"; sleep 3")
                            overlays("FOTOO_AFTER_LAYOUT")
                            print("FOTOO_END_FOCUS",screen_state(),flush=True)
                            belongs,state=playing_probe()
                            if (is_test or idle) and belongs and state=="3":
                                adb("input keyevent KEYCODE_MEDIA_PAUSE; sleep 1")
                                belongs,state=playing_probe()
                                print("LAYOUT_TEST_LEFT_PAUSED",belongs and state=="2",flush=True)
                    finally:
                        adb("rm -f "+token)
            finally:
                capture("rm -f "+png+" "+package+" "+agebin+" "+exportfile)

        finally:
            if orig=="com.bo.fotoo":
                adb(base+"frame_open; sleep 3")
                print("FOTOO_RESTORED",top()=="com.bo.fotoo",flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try: main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
