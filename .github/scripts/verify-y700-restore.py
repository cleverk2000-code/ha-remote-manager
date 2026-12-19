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







        pkg="local.y700.googlevoice"; mel="com.iloen.melon"
        probe="am broadcast -n "+pkg+"/local.y700.sensevoice.MelonProbeReceiver -a "+pkg+".MELON_MEDIA_PROBE --es method "
        assert "versionName=2.7.13" in adb("dumpsys package "+pkg+" | grep -m1 versionName=")
        def focus_state():
            f=adb("dumpsys window | grep -m 4 -E 'mCurrentFocus=|mFocusedApp='")
            return "MELON" if mel in f else "FOTOO" if "com.bo.fotoo" in f else "OTHER"
        def sample():
            s=adb("dumpsys media_session")
            m=re.search(r"(?im)^\s*package\s*=\s*com\.iloen\.melon\b",s)
            p=s[m.start():m.start()+3600] if m else ""
            states=re.findall(r"PlaybackState\s*\{\s*state\s*=\s*(\d+)",p)
            return s, bool(m), states[0] if states else "-"
        start=adb("date '+%m-%d %H:%M:%S.000'").strip()
        print("ENTRY_FOCUS",focus_state(),flush=True)
        raw,track,state=sample()
        print("ENTRY",track,state,"ACTIVE_LIST",mel in adb("cmd media_session list-sessions"),flush=True)
        restore=False
        try:
            if state!="3":
                adb(probe+"play_current; sleep 3")
                raw,track,state=sample()
                log=adb("logcat -d -T "+shlex.quote(start)+" -s Y700LyricProbe:I '*:S' | tail -12")
                print("PLAY_CURRENT",track,state,"HAS_SESSION","play_current_session=true" in log,flush=True)
            if state!="3":
                restore=True
                c=adb("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "+mel)
                m=re.search(r"(?m)^com\.iloen\.melon/[A-Za-z0-9_.$]+$",c)
                print("EXPLICIT_LAUNCHER_FOUND",bool(m),flush=True)
                if m:
                    out=adb("am start -W -n "+shlex.quote(m[0])+"; sleep 3")
                    kind=next((v for v in ("Permission Denial","SecurityException","not exist","Error","Status: ok","Warning") if v.lower() in out.lower()),"unclassified")
                    print("EXPLICIT_LAUNCH",kind,"FOCUS",focus_state(),flush=True)
                    if focus_state()=="MELON":
                        if mel in adb("cmd media_session list-sessions"):
                            adb("cmd media_session dispatch play; sleep 3")
                        if sample()[2]!="3":
                            xml=adb("f=/data/local/tmp/dot-y700-play.xml; uiautomator dump \"$f\" >/dev/null 2>&1; cat \"$f\"; rm -f \"$f\"")
                            if "<?xml" in xml and "</hierarchy>" in xml:
                                import xml.etree.ElementTree as ET
                                candidates=set()
                                for n in ET.fromstring(xml[xml.index("<?xml"):xml.index("</hierarchy>")+len("</hierarchy>")]).iter("node"):
                                    if n.get("package")!=mel or n.get("clickable")!="true" or n.get("enabled")!="true":continue
                                    if (n.get("content-desc") or n.get("text") or "").strip() not in {"재생","음악 재생","재생 버튼","Play"}:continue
                                    a=re.findall(r"\d+",n.get("bounds",""))
                                    if len(a)==4:
                                        l,t,r,b=map(int,a);candidates.add(((l+r)//2,(t+b)//2))
                                print("VISIBLE_PLAY_MATCHES",len(candidates),flush=True)
                                if len(candidates)==1:
                                    x,y=candidates.pop();adb(f"input tap {x} {y}; sleep 4")
            raw,track,state=sample()
            print("PLAY_BEFORE_RESTORE",track,state,flush=True)
        finally:
            if restore:adb(probe+"frame_open; sleep 4")
        raw,track,state=sample(); f=focus_state()
        print("AFTER_RESTORE",f,track,state,flush=True)
        if state=="3" and f=="FOTOO":
            for marker,phrase,title in [("IU","아이유 밤편지 틀어 줘","밤편지"),("SOYEON","멜론에서 소연의 퇴사할게요 틀어 줘","퇴사할게")]:
                since=adb("date '+%m-%d %H:%M:%S.000'").strip()
                adb(probe+"command --es phrase "+shlex.quote(phrase)+"; sleep 9")
                adb("sleep 8")
                raw,mel_session,st=sample()
                l=adb("logcat -d -T "+shlex.quote(since)+" -s Y700LyricHybrid:I Y700Lyrics:I Y700Melon:I '*:S' | tail -90")
                w=adb("dumpsys SurfaceFlinger --list | grep -Ei 'Slideshow Lyrics|FloatingLyric|FloatLyric'")
                print(marker,"TITLE",title in raw,"PLAYING",st=="3","FOTOO",focus_state()=="FOTOO","FIVE", "lyric slots=5" in l,"MISSING","lookup no matching synced lyrics" in l,"MASK","native_window=true covers=true" in l,"LRC_WIN","Slideshow Lyrics" in w,"NATIVE_WIN",bool(re.search(r"FloatingLyric|FloatLyric",w,re.I)),flush=True)
    finally:
        if term: term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
