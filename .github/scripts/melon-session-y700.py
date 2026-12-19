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







        app="local.y700.googlevoice";mel="com.iloen.melon"
        probe="am broadcast -n "+app+"/local.y700.sensevoice.MelonProbeReceiver -a "+app+".MELON_MEDIA_PROBE --es method "
        before=adb("dumpsys window | grep -m3 -E 'mCurrentFocus=|mFocusedApp='")
        def measure(label):
            m=adb("dumpsys media_session")
            # Exact Melon record headings only. Ignore references in dispatch history.
            s=re.findall(r"(?im)^\s*package\s*=\s*com\.iloen\.melon.+?(?=^\s*package\s*=|\Z)",m,re.S|re.M)
            codes=[re.search(r"PlaybackState\s*\{\s*state\s*=\s*(\d+)",x) for x in s]
            s3=any(x and x[1]=="3" for x in codes)
            package=adb("cmd package list packages -U com.iloen.melon")
            muid=re.search(r"package:com\.iloen\.melon\s+uid:(\d+)",package)
            audio=adb("dumpsys audio | grep -Ei 'state:started|state:paused|state:stopped|player piid' | tail -140")
            active=bool(muid and any(re.search(r"(?<!\d)"+re.escape(muid[1])+r"(?!\d)",line) and re.search(r"state:\s*started",line,re.I) for line in audio.splitlines()))
            print(label,"EXACT_MELON_RECORDS",len(s),"STATES",[x[1] for x in codes if x],"AUDIO_ACTIVE",active,"TITLE_VERIFY",any("좋은 날" in x for x in s),flush=True)
            return s3 or active
        listener=adb("settings get secure enabled_notification_listeners")
        print("LISTENER_GRANTED",bool(re.search(r"local\.y700\.googlevoice/[A-Za-z0-9_.]*MelonListener",listener)),flush=True)
        adb(probe+"frame_status; sleep 1")
        def state():
            o=adb("logcat -d -s Y700LyricProbe:I '*:S' | tail -10")
            pat=r"frame_running=(?:true|false) frame_enabled=(?:true|false) voice_active=(?:true|false) mode=\w+ show=(?:true|false) accessibility=(?:true|false) session=(?:true|false) playback=-?\d+"
            s=re.findall(pat,o);return s[-1] if s else "unavailable"
        print("SLIDESHOW",state(),flush=True)
        if not measure("BASE"):
            try:
                uri="melonapp://play?ctype=1&menuid=0&cid=3051244"
                v=adb("am start -W -a android.intent.action.VIEW -d "+shlex.quote(uri)+" -p "+mel+"; sleep 3")
                print("DEEPLINK",next((x for x in ["Status: ok","Permission Denial","Error","Warning"] if x.lower() in v.lower()),"other"),flush=True)
                measure("AFTER_DEEPLINK")
                xml=adb("uiautomator dump --compressed /dev/tty 2>&1")
                i=xml.find("<hierarchy");j=xml.rfind("</hierarchy>")
                print("UI","xml",i>=0 and j>=i,"idle","idle state" in xml.lower(),"null_root","null root" in xml.lower(),"permission_error","permission denied" in xml.lower(),"invocation_error",bool(re.search(r"exception|failed|not found",xml,re.I)),flush=True)
                if i>=0 and j>=i:
                    import xml.etree.ElementTree as ET
                    doc=ET.fromstring(xml[i:j+len("</hierarchy>")])
                    nodes=list(doc.iter("node"))
                    labels=[" ".join((n.get("text",""),n.get("content-desc",""))) for n in nodes]
                    print("MELON_PROMPT","ACCOUNT",any(re.search(r"로그인이 필요|로그인해 주세요|로그인하세요",s) for s in labels),"NETWORK",any(re.search(r"네트워크|연결할 수 없",s) for s in labels),"PLAY_CONFIRM",any(re.search(r"재생하시겠|곡을 재생",s) for s in labels),flush=True)
                    # Confirm a track only if the actual track-replay modal is present.
                    if any(re.search(r"재생하시겠|곡을 재생",s) for s in labels):
                        controls=set()
                        for n in nodes:
                            if n.get("package")!=mel or n.get("clickable")!="true":continue
                            if (n.get("text") or n.get("content-desc") or "").strip() not in {"확인","재생","예"}:continue
                            bounds=re.findall(r"\d+",n.get("bounds",""))
                            if len(bounds)==4:
                                a,b,c,d=map(int,bounds);controls.add(((a+c)//2,(b+d)//2))
                        if len(controls)==1:
                            x,y=controls.pop();adb(f"input tap {x} {y}; sleep 4")
                measure("AFTER_UI")
            finally:
                if "com.bo.fotoo" in before:adb(probe+"frame_open; sleep 4")
        measure("FINAL")
        adb(probe+"frame_status; sleep 1")
        print("SLIDESHOW_FINAL",state(),flush=True)
    finally:
        if term:term.close()
        sock.close()
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("FAILED",type(e).__name__,"line",__import__("traceback").extract_tb(e.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
