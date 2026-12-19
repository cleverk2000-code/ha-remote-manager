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
        # Use the existing signed-release installer, after verifying the configured tablet.
        with op.open(req,timeout=35) as response: before=json.load(response)["service_response"]
        expected=json.loads(os.environ["HA_LAN_CONFIG"])["Y700_SERIAL"]
        assert before.get("hardware_serial")==expected and before.get("model")=="TB320FC","Wrong tablet"
        version=before.get("slideshow","")
        assert re.fullmatch(r"versionName=2\.\d+\.\d+",version),"Unexpected installed APK"
        assert tuple(map(int,version.split("=")[1].split("."))) <= (2,7,24),"Refusing downgrade"
        print("VERIFIED_BEFORE",version,flush=True)
        if version!="versionName=2.7.24":
            install=urllib.request.Request(origin+"/api/services/y700adb/install_apk?return_response",data=json.dumps({"version":"2.7.24","confirm":True}).encode(),headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},method="POST")
            try:
                with op.open(install,timeout=180) as response: result=json.load(response)["service_response"]
                assert result.get("installed") and result.get("version_requested")=="2.7.24","APK install not confirmed"
                print("SIGNED_INSTALL_OK",True,flush=True)
            except (TimeoutError,urllib.error.URLError) as exc:
                if getattr(exc,"code",None) in (401,403,404):raise
                print("INSTALL_RESPONSE_UNCERTAIN_VERIFYING",flush=True)
        for retry in range(5):
            with op.open(req,timeout=35) as response: status=json.load(response)["service_response"]
            assert status.get("hardware_serial")==expected and status.get("model")=="TB320FC"
            if status.get("slideshow")=="versionName=2.7.24":break
            time.sleep(4)
        else:raise RuntimeError("2.7.24 not verified")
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






        pkg="local.y700.googlevoice"
        comp=pkg+"/local.y700.sensevoice.MelonProbeReceiver"
        base="am broadcast -n "+comp+" -a "+pkg+".MELON_MEDIA_PROBE --es method "
        def probe(method):
            out=adb(base+method+"; echo Y7DONE")
            assert "Broadcast completed" in out, "Probe broadcast failed"
        actual=adb("dumpsys package "+pkg+" | grep -m 1 versionName; echo Y7DONE")
        assert "versionName=2.7.24" in actual,"Device version has not updated"
        print("DEVICE_VERSION_2_7_24_VERIFIED",True,flush=True)
        def state():
            probe("voice_cue_status")
            raw=adb("sleep 1; logcat -d -s Y700VoiceCue:I '*:S' | tail -30; echo Y7DONE")
            rows=re.findall(r"mode=(internal|bluetooth|system) wake_running=(true|false) voice_active=(true|false)",raw)
            return rows[-1] if rows else None
        for _ in range(6):
            current=state()
            if current and current[2]=="false":break
            time.sleep(5)
        assert current and current[2]=="false","Voice active or status unavailable; no probe played"
        print("CUE_SETTINGS mode="+current[0]+" wake_running="+current[1],flush=True)
        # Snapshot only the two relevant volume streams. No device names or user data.
        raw=adb("dumpsys audio | grep -A 6 -E '^[- ]*STREAM_(SYSTEM|MUSIC):' | head -20; echo Y7DONE")
        for name,muted in re.findall(r"STREAM_(SYSTEM|MUSIC):[\s\S]*?Muted:\s*(true|false)",raw):
            print("STREAM_"+name+"_MUTED",muted,flush=True)
        # Log offsets avoid mistaking an earlier ready cue for this specific probe.
        before=adb("logcat -d -s Y700VoiceCue:I '*:S' | grep 'probe_ready played=' | tail -10; echo Y7DONE")
        probe("voice_cue_test")
        time.sleep(5)
        raw=adb("logcat -d -s Y700VoiceCue:I '*:S' | tail -40; echo Y7DONE")
        sanitized=re.findall(r"(?:route_ok policy=sonification mode=(?:internal|bluetooth|system)|sonification_unavailable mode=(?:internal|bluetooth|system); retry media policy|media_policy_ok=(?:true|false) mode=(?:internal|bluetooth|system)|probe_ready played=(?:true|false))",raw)
        print("CUE_LOG",sanitized[-8:],flush=True)
        assert "probe_ready played=true" in sanitized[-1:], "Ready PCM output was not verified"
        print("READY_CUE_PLAYBACK_OK",True,flush=True)
        # Wait briefly for real Google callback, should the user invoke the wake word.
        raw=adb("logcat -d -s Y700VoiceCue:I '*:S' | tail -60; echo Y7DONE")
        results=re.findall(r"(?:recognizer_ready|phase=ready played=(?:true|false)|phase=end played=(?:true|false))",raw)
        print("LIVE_RECOGNIZER_LOG",results[-10:],flush=True)
        probe("frame_status")
        raw=adb("sleep 1; logcat -d -s Y700LyricProbe:I '*:S' | tail -12; echo Y7DONE")
        matches=re.findall(r"frame_running=(?:true|false) frame_enabled=(?:true|false) voice_active=(?:true|false)",raw)
        print("SLIDESHOW_STATE",matches[-1] if matches else "unavailable",flush=True)
    finally:
        if term: term.close()
        sock.close()
if __name__=="__main__":
    try: main()
    except Exception as exc:
        print("FAILED",type(exc).__name__,"line",__import__("traceback").extract_tb(exc.__traceback__)[-1].lineno,flush=True)
        sys.exit(1)
