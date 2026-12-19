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
                label=w.splitlines()[0].lower()
                markers={k:(k in label) for k in ("lyric","toast","floating")}
                out.append({"kind":markers,"display":int(d[1]) if d else None,"visible":"mHasSurface=true" in w and not re.search(r"mViewVisibility=0x(?:4|8)\b",w),"bounds":list(map(int,box.groups())) if box else None})
            return out
        def media():
            m=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -120")
            target="퇴사할게" in m
            known=target or any(x in m for x in ("가짜 아이돌","밤편지"))
            playing=bool(re.search(r"state=PlaybackState\s*\{state=(?:PLAYING\()?3\b",m))
            return (known,target,playing)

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
        def save_live_samples(bounds,virtual,require_fotoo=True):
            def screen_state():return (primary(),None)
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
                    x1,y1,x2,y2=bounds
                    if min(x2-x1,y2-y1)<24 or x2-x1>650 or y2-y1>350:return
                    crops=[]
                    for j in range(2):
                        if (require_fotoo and primary()!="fotoo") or primary()=="system":
                            print("LIVE_CAPTURE_UNVERIFIED_FOTOO",primary(),flush=True)
                            return
                        enc=screenshot(recipient,"virtual-scaled-native-"+str(j),allow_fotoo=True)
                        data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                        f=Image.open(io.BytesIO(data)).convert("RGB")
                        if f.size!=(2560,1600):return
                        clipped=f.crop((max(0,x1-3),max(0,y1-3),min(2560,x2+3),min(1600,y2+3)))
                        buf=io.BytesIO()
                        clipped.save(buf,format="PNG")
                        crops.append(buf.getvalue())
                        subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-before-virtual-lyric-"+str(j)+".age"],input=crops[-1],check=True,capture_output=True)
                        time.sleep(5)
                    print("LIVE_CROPS_CAPTURED",len(crops),"PIXELS_CHANGED",crops[0]!=crops[1],flush=True)
            finally:
                capture("rm -f "+png+" "+package+" "+agebin+" "+exportfile)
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
            was_fotoo="fotoo" in baseline.get(0,[]) or not baseline.get(0)
            preview=launch_primary_fotoo() if was_fotoo else False
            print("PRIMARY_FOTOO_WITH_VIRTUAL",preview,primary(),task_displays(),flush=True)
            found=None
            physical_only=None
            for step in range(4):
                ds=focus()
                layers=overlays()
                print("LIVE_NATIVE_LAYER",step,"virtual",any(x["display"]==virtual and x["visible"] for x in layers),
                      "primary",any(x["display"]==0 and x["visible"] for x in layers),layers,
                      "FOTOO_PRIMARY_FOCUS",any("com.bo.fotoo" in x for x in ds.get(0,[])),flush=True)
                for w in layers:
                    if w["display"]==0 and w["visible"] and w["bounds"]:
                        physical_only=w["bounds"]
                        if preview and primary()=="fotoo":found=w["bounds"]
                time.sleep(1)
                if found:break
            if found or physical_only:
                try:save_live_samples(found or physical_only,virtual,bool(found))
                except Exception as e:print("VIRTUAL_CAPTURE_UNVERIFIED",type(e).__name__,str(e)[:70],flush=True)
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
                if not launch_primary_fotoo():adb(probe+"frame_open; sleep 2")
                print("FOTOO_BACK_ON_PRIMARY", primary()=="fotoo","tasks",task_displays(),flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("VIRTUAL_PROBE_STOPPED",type(e).__name__,str(e)[:110],flush=True)
        sys.exit(1)
