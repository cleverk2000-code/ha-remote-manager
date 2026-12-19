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











        import xml.etree.ElementTree as ET
        p="local.y700.googlevoice"; mel="com.iloen.melon"
        probe="am broadcast -n "+p+"/local.y700.sensevoice.MelonProbeReceiver -a "+p+".MELON_MEDIA_PROBE --es method "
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



        def sample(label,for_artifact=False):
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
                    enc=screenshot(recipient,label,allow_fotoo=True)
                    data=subprocess.check_output([str(work/"age"),"-d","-i",str(kr)],input=enc,stderr=subprocess.DEVNULL)
                    im=Image.open(io.BytesIO(data)).convert("RGB")
                    if for_artifact and primary()=="melon":
                        out=io.BytesIO()
                        im.resize((1280,800)).save(out,format="PNG")
                        subprocess.run([str(work/"age"),"-r",agekey,"-o","melon-native-layout-proof.age"],input=out.getvalue(),check=True,capture_output=True)
                    return im
            finally:
                capture("rm -f "+png+" "+package+" "+agebin+" "+exportfile)
        def note():
            adb(probe+"frame_status; sleep 1")
            z=adb("logcat -d -s Y700LyricProbe:I '*:S' | tail -12")
            hit=re.findall(r"calendar_transparency=(\d+)",z)
            return min(100,int(hit[-1])) if hit else None
        def media():
            m=adb("dumpsys media_session | grep -E 'package=|description=|state=PlaybackState' | head -100")
            target="퇴사할게" in m
            known=target or any(x in m for x in ("가짜 아이돌","밤편지"))
            playing=bool(re.search(r"state=PlaybackState\s*\{state=(?:PLAYING\()?3\b",m))
            return known,target,playing
        def native():
            z=adb("dumpsys window windows | grep -E 'Window #[0-9]+ Window|mDisplayId=|mAttrs=|mHasSurface=|mViewVisibility=|Frames:'")
            found=[]
            for w in re.split(r"(?=^\s*Window #\d+ Window\{)",z,flags=re.M):
                if mel not in w or "mDisplayId=0" not in w or "mHasSurface=true" not in w or not re.search(r"\b(?:ty|type)=(?:APPLICATION_OVERLAY|2038)\b",w) or re.search(r"mViewVisibility=0x(?:4|8)\b",w):continue
                m=re.search(r"(?<!\w)frame=\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]",w)
                if m:
                    x1,y1,x2,y2=map(int,m.groups())
                    if x2-x1>=1040 and 130<=y2-y1<=550 and 0<=x1<x2<=2560 and 0<=y1<y2<=1600:found.append((x1,y1,x2,y2))
            return found[0] if len(found)==1 else None
        def nodes():
            fn="/sdcard/dot_lyric_ui_"+uuid.uuid4().hex+".xml"
            raw=adb("uiautomator dump --compressed "+fn+" >/dev/null 2>&1; cat "+fn+"; rm -f "+fn)
            ns=[]
            for tag in re.findall(r"<node\b[^<>]*>",raw):
                try:
                    n=ET.fromstring(tag if tag.endswith("/>") else tag[:-1]+"/>")
                    if n.get("package")==mel:ns.append(n)
                except ET.ParseError:continue
            return ns
        def label(n):return (n.get("text") or n.get("content-desc") or "").strip()
        def rect(n):
            a=list(map(int,re.findall(r"\d+",n.get("bounds",""))))
            return tuple(a) if len(a)==4 else None
        def press(ns,title):
            pts=set()
            for n in ns:
                b=rect(n)
                if b and label(n)==title and n.get("enabled")=="true":
                    pts.add(((b[0]+b[2])//2,(b[1]+b[3])//2))
            if len(pts)!=1:return False
            x,y=pts.pop()
            adb(f"input tap {x} {y}; sleep 1")
            return True
        def setting_state():
            for _ in range(2):
                ns=nodes()
                is_setting=any(re.fullmatch(r"플로팅\s+가사\s+설정",label(n)) for n in ns) and any(label(n)=="투명도" for n in ns)
                if is_setting:
                    values=[int(label(n).replace("%","").strip()) for n in ns if re.fullmatch(r"\d{1,3}\s*%",label(n))]
                    return ns,values
            return [],[]
        def center_native(box):
            if not box:return None
            print("NATIVE_POSITION_BEFORE",box,flush=True)
            for n in range(4):
                x1,y1,x2,y2=box
                delta=800-(y1+y2)//2
                if abs(delta)<=28:break
                x=([x1+175,(x1+x2)//2,(x1+x2)//2,x1+75])[n]
                y=y1+([48,60,(y2-y1)//2,75])[n]
                dst=max(38,min(1560,y+delta))
                adb(f"input swipe {x} {y} {x} {dst} 460; sleep 1")
                now=native()
                if now:box=now
            print("NATIVE_POSITION_RESULT",box,"center_verified",abs((box[1]+box[3])//2-800)<=28,flush=True)
            return box
        def gear_visual(box,tag):
            if not box:return None
            im=sample(tag)
            if im.size!=(2560,1600):return None
            shape=(".................","........#........","......#...#......","...###....###....","..#..........#...",
                "..#...........#..",".#.....###....#..","..#...#...#...#..","..#...#...#......","..#...#..#....#..",
                ".......##.....#..","..#...........#..","...##......#.#...",".....##...#......","......#####......",
                ".................",".................")
            pos=[(3*(i-8),3*(j-8)) for j,row in enumerate(shape) for i,ch in enumerate(row) if ch=="#"]
            neg=[(3*(i-8),3*(j-8)) for j,row in enumerate(shape) for i,ch in enumerate(row) if ch=="." and all((abs(3*(i-8)-xx)+abs(3*(j-8)-yy))>=6 for xx,yy in pos)]
            pix=im.load()
            def stroke(x,y,b):
                r,g,z=pix[x,y]
                return min(r,g,z)>max(91,b+24) and max(r,g,z)-min(r,g,z)<65
            def score(x,y):
                b=min(pix[x-24,y])
                return sum(stroke(x+i,y+j,b) for i,j in pos)/len(pos)-sum(stroke(x+i,y+j,b) for i,j in neg)/len(neg)
            def xmark(x,y):
                b=min(pix[x-20,y])
                yes=[(d,d) for d in range(-14,15,4)]+[(d,-d) for d in range(-14,15,4)]
                no=[(d,0) for d in (-13,-10,10,13)]+[(0,d) for d in (-13,-10,10,13)]
                return sum(stroke(x+i,y+j,b) for i,j in yes)/len(yes)-sum(stroke(x+i,y+j,b) for i,j in no)/len(no)
            _,y1,x2,y2=box
            xs=range(max(25,x2-165),min(2440,x2-113),2)
            ys=set(y for y in range(max(27,y1-105),min(1554,y1+95),2))
            picks=sorted(((score(x,y),x,y) for x in xs for y in ys),reverse=True)[:15]
            both=[(v+.2*k,v,k,x,y) for v,x,y in picks if v>=.54 for f in (87,90,92,95) if x+f<2535 for k in (xmark(x+f,y),)]
            _,v,k,x,y=max(both,default=(0,0,0,0,0))
            print("NATIVE_GEAR_VISUAL",round(v,3),round(k,3),x,y,flush=True)
            if v>=.54 and k>=.43:return x,y
            return None
        def open_gear(box):
            try:xy=gear_visual(box,"melon-overlay-gear")
            except Exception as e:
                print("GEAR_IMAGE_UNVERIFIED",type(e).__name__,flush=True)
                xy=None
            if xy:
                x,y=xy
                adb(f"input tap {x} {y}; sleep 1")
                ns,values=setting_state()
                if ns:return ns,values
            existing=setting_state()
            if existing[0]:return existing
            if primary() not in ("fotoo","melon"):return [],[]
            if primary()=="fotoo":
                adb("input keyevent KEYCODE_HOME; sleep 2")
                other=native()
                if other:
                    try:xy=gear_visual(other,"melon-overlay-on-home")
                    except Exception:xy=None
                    if xy:
                        adb(f"input tap {xy[0]} {xy[1]}; sleep 1")
                        read=setting_state()
                        if read[0]:return read
            return [],[]
        def apply(box,goal):
            ns,values=open_gear(box)
            print("NATIVE_OPACITY_SETTING_OPEN",bool(ns),"before",values,"target",goal,flush=True)
            if not ns or len(values)!=1:return False
            bars=[rect(n) for n in ns if n.get("enabled")=="true" and (n.get("class") or "").endswith("SeekBar") and rect(n)]
            left,right,y=691,1734,1257
            if len(bars)==1:
                x1,y1,x2,y2=bars[0]
                if x2-x1>600:
                    left,right=x1+10,x2-10
                    y=(y1+y2)//2
            actual=values[0]
            x=round(left+(right-left)*goal/100)
            for n in range(3):
                if abs(actual-goal)<=2:break
                adb(f"input tap {x} {y}; sleep 1")
                ns,values=setting_state()
                if not ns or len(values)!=1:return False
                actual=values[0]
                x=max(left,min(right,round(x+(goal-actual)*(right-left)/100)))
            print("NATIVE_OPACITY_PREVIEW",actual,flush=True)
            if abs(actual-goal)>5:
                press(ns,"취소")
                return False
            if not press(ns,"확인"):return False
            print("NATIVE_OPACITY_CONFIRM_TAPPED",actual,flush=True)
            launch_primary_fotoo()
            now=native()
            if now:
                read,reported=open_gear(now)
                if read:
                    print("NATIVE_OPACITY_SAVED",reported==[actual],reported,flush=True)
                    press(read,"취소")
                    launch_primary_fotoo()
                    current=native()
                    if current:center_native(current)
                    return reported==[actual]
            return False
        assert "versionName=2.7.21" in adb("dumpsys package "+p+" | grep -m1 versionName="),"The verified Y700 build is not installed"
        current=primary()
        guard=adb("dumpsys window policy | grep -i -E 'isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen' | head -10")
        assert not re.search(r"(?:isKeyguardShowing|keyguardShowing|showingAndNotOccluded|mShowingLockscreen)[=:]\s*true",guard,re.I),"Y700 lock screen reported; no changes"
        known,_,before_playing=media()
        assert known or not before_playing,"Unrelated music playing; no changes"
        goal=note()
        print("CALENDAR_OPACITY_VALUE",goal,flush=True)
        assert goal is not None,"Actual calendar setting unavailable"
        try:
            if not before_playing:
                launch_primary_fotoo()
                adb(probe+"command --es phrase "+shlex.quote("멜론에서 소연의 퇴사할게요 틀어 줘")+"; sleep 8")
            known,_,playing=media()
            if not known or not playing:print("NATIVE_TEST_PLAYBACK_UNVERIFIED",flush=True);return
            box=native()
            if not box:
                q=adb("cmd package resolve-activity --brief -a com.iloen.melon.MELON_LYRIC_START_ACTION -c android.intent.category.DEFAULT -p "+mel)
                if re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",q):
                    adb("am start -W -a com.iloen.melon.MELON_LYRIC_START_ACTION -c android.intent.category.DEFAULT -p "+mel+" --es activitystartactionname player; sleep 2")
            launch_primary_fotoo()
            for n in range(6):
                box=native()
                if box and primary()=="fotoo":break
                time.sleep(1)
            else:
                print("NATIVE_FLOAT_ON_FOTOO_UNVERIFIED",primary(),flush=True)
                return
            adjusted=center_native(box)
            print("NATIVE_POSITION_AND_OPACITY","opacity_readback",apply(adjusted,goal),flush=True)
        finally:
            launch_primary_fotoo()
            _,test,playing=media()
            if not before_playing and test and playing:
                adb("input keyevent KEYCODE_MEDIA_PAUSE; sleep 1")
                print("ONLY_TEST_TRACK_PAUSED",not media()[2],flush=True)
            print("FOTOO_AFTER_NATIVE_LAYOUT",primary()=="fotoo",flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("NATIVE_LAYOUT_STOPPED",type(e).__name__,str(e)[:104],flush=True)
        sys.exit(1)
